use crate::{rncryptor_decrypt, DecryptStatus, SebValue};
use base64::Engine;
use seb_native::crypto::{hex_encode, pkcs12_parse_rsa_and_spki_sha1, EvpPrivateKey};
use seb_native::secret::{load_identity_secrets, store_identity_secret};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

const SEB_IDENTITY_P12_PASSWORD: &str = "Di\u{1D22D}l\u{1D216}Ch\u{1D212}ah\u{1D247}t\u{1D201}a\u{1D248}Hai1972";
const IDENTITY_CERT_TYPE: i64 = 1;
const PUBKEY_HASH_LEN: usize = 20;

#[derive(Debug, Clone)]
pub struct StoredIdentity {
    pub pubkey_sha1: [u8; PUBKEY_HASH_LEN],
    pub rsa_key: EvpPrivateKey,
    pub modulus_size: usize,
}

#[derive(Debug, Default)]
pub struct CertificateStore {
    identities: HashMap<[u8; PUBKEY_HASH_LEN], StoredIdentity>,
}

impl CertificateStore {
    pub fn load() -> Self {
        let mut store = Self::default();
        store.load_persisted_identities();
        store
    }

    fn identity_dir() -> PathBuf {
        let base = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        base.join("Safe Exam Browser").join("identities")
    }

    fn load_persisted_identities(&mut self) {
        for raw_b64 in load_identity_secrets() {
            if let Ok(p12) = base64::engine::general_purpose::STANDARD.decode(raw_b64.trim()) {
                let _ = self.import_pkcs12(&p12, false);
            }
        }

        let dir = Self::identity_dir();
        if let Ok(rd) = fs::read_dir(&dir) {
            for entry in rd.flatten() {
                if entry.path().extension().and_then(|e| e.to_str()) == Some("p12") {
                    if let Ok(p12) = fs::read(entry.path()) {
                        let _ = self.import_pkcs12(&p12, false);
                    }
                }
            }
        }
    }

    fn persist_identity(&self, hash: &[u8; PUBKEY_HASH_LEN], p12: &[u8]) {
        let hex_hash = hex_encode(hash);
        let b64 = base64::engine::general_purpose::STANDARD.encode(p12);
        let label = format!("Safe Exam Browser identity {hex_hash}");

        if store_identity_secret(&label, &hex_hash, &b64) {
            return;
        }

        let dir = Self::identity_dir();
        if fs::create_dir_all(&dir).is_ok() {
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
            let path = dir.join(format!("{hex_hash}.p12"));
            if fs::write(&path, p12).is_ok() {
                let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
            }
        }
    }

    pub fn extract_and_import_identities(&mut self, root: &mut SebValue) {
        let SebValue::Map(entries) = root else { return };
        let Some((_, SebValue::List(certs))) = entries
            .iter_mut()
            .find(|(k, _)| k == "embeddedCertificates")
        else {
            return;
        };

        certs.retain(|item| {
            let SebValue::Map(m) = item else { return true };
            let ctype = m.iter().find(|(k, _)| k == "type").and_then(|(_, v)| match v {
                SebValue::Int(i) => Some(*i),
                _ => None,
            });
            if ctype != Some(IDENTITY_CERT_TYPE) {
                return true;
            }
            let raw_b64 = m
                .iter()
                .find(|(k, _)| k == "certificateData" || k == "certificateDataBase64")
                .and_then(|(_, v)| match v {
                    SebValue::Bytes(b) | SebValue::String(b) => Some(b.as_str()),
                    _ => None,
                });
            let Some(b64) = raw_b64 else { return true };
            let Ok(p12) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) else {
                return true;
            };
            self.import_pkcs12(&p12, true).is_err()
        });
    }

    pub fn import_pkcs12(&mut self, p12: &[u8], persist: bool) -> Result<[u8; PUBKEY_HASH_LEN], String> {
        let (rsa_key, hash) = pkcs12_parse_rsa_and_spki_sha1(p12, SEB_IDENTITY_P12_PASSWORD)?;
        let modulus_size = rsa_key.modulus_size();
        let id = StoredIdentity {
            pubkey_sha1: hash,
            rsa_key,
            modulus_size,
        };
        if persist {
            self.persist_identity(&hash, p12);
        }
        self.identities.insert(hash, id);
        Ok(hash)
    }

    pub fn decrypt_pkhs(&self, payload: &[u8]) -> Result<Vec<u8>, DecryptStatus> {
        if payload.len() <= PUBKEY_HASH_LEN {
            return Err(DecryptStatus::InvalidData);
        }
        let mut hash = [0u8; PUBKEY_HASH_LEN];
        hash.copy_from_slice(&payload[..PUBKEY_HASH_LEN]);
        let Some(identity) = self.identities.get(&hash) else {
            return Err(DecryptStatus::PasswordNeeded);
        };
        rsa_decrypt_blocks(identity, &payload[PUBKEY_HASH_LEN..])
            .map_err(|_| DecryptStatus::InvalidData)
    }

    pub fn decrypt_phsk(&self, payload: &[u8]) -> Result<Vec<u8>, DecryptStatus> {
        if payload.len() <= PUBKEY_HASH_LEN + 4 {
            return Err(DecryptStatus::InvalidData);
        }
        let mut hash = [0u8; PUBKEY_HASH_LEN];
        hash.copy_from_slice(&payload[..PUBKEY_HASH_LEN]);
        let key_len = u32::from_le_bytes([
            payload[PUBKEY_HASH_LEN],
            payload[PUBKEY_HASH_LEN + 1],
            payload[PUBKEY_HASH_LEN + 2],
            payload[PUBKEY_HASH_LEN + 3],
        ]) as usize;
        let key_start = PUBKEY_HASH_LEN + 4;
        if key_len == 0 || key_start + key_len >= payload.len() {
            return Err(DecryptStatus::InvalidData);
        }
        let Some(identity) = self.identities.get(&hash) else {
            return Err(DecryptStatus::PasswordNeeded);
        };
        let enc_key = &payload[key_start..key_start + key_len];
        let rncryptor_payload = &payload[key_start + key_len..];
        let decrypted_key =
            rsa_decrypt_blocks(identity, enc_key).map_err(|_| DecryptStatus::InvalidData)?;
        let symmetric_pw = base64::engine::general_purpose::STANDARD.encode(&decrypted_key);
        rncryptor_decrypt(rncryptor_payload, &symmetric_pw)
    }
}

fn rsa_decrypt_blocks(identity: &StoredIdentity, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    if ciphertext.is_empty() || identity.modulus_size == 0 {
        return Err("Invalid RSA ciphertext".to_string());
    }
    let mut plain = Vec::new();
    for chunk in ciphertext.chunks(identity.modulus_size) {
        let block = identity.rsa_key.decrypt_pkcs1_v15(chunk)?;
        plain.extend_from_slice(&block);
    }
    Ok(plain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_openssl_rsa_pkhs_decrypt_roundtrip() {
        let priv_key = EvpPrivateKey::generate_rsa(1024).expect("rsa keygen");
        let modulus_size = priv_key.modulus_size();

        let pubkey_sha1 = [0x42u8; PUBKEY_HASH_LEN];
        let plaintext = b"seb-native-openssl-secret-payload";
        let enc = priv_key.encrypt_pkcs1_v15(plaintext).expect("rsa encrypt");

        let mut store = CertificateStore::default();
        store.identities.insert(
            pubkey_sha1,
            StoredIdentity {
                pubkey_sha1,
                rsa_key: priv_key,
                modulus_size,
            },
        );

        let mut payload = Vec::with_capacity(PUBKEY_HASH_LEN + enc.len());
        payload.extend_from_slice(&pubkey_sha1);
        payload.extend_from_slice(&enc);

        let decrypted = store.decrypt_pkhs(&payload).expect("pkhs decrypt");
        assert_eq!(decrypted, plaintext);

        let mut wrong = payload.clone();
        wrong[0] ^= 0xff;
        assert_eq!(store.decrypt_pkhs(&wrong), Err(DecryptStatus::PasswordNeeded));
    }
}
