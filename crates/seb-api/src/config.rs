//! Read/write `.seb` configurations and derive the Config Key / Browser Exam Key.

use seb_config::loader::{load_from_bytes, LoadStatus};
use seb_config::settings::{AppConfig, AppSettings, SessionConfiguration};
use seb_config::{
    calculate_browser_exam_key_hash, calculate_configuration_key_hash, compute_browser_exam_key,
    plist, serialize_canonical_json, SebValue, sha256_hex as sha256_hex_str,
};
use serde_json::{json, Map, Value};

pub struct Config {
    pub root: SebValue,
    pub settings: AppSettings,
    pub raw: Vec<u8>,
}

fn b64_decode(text: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(text).ok()
}

impl Config {
    pub fn from_bytes(data: &[u8], password: Option<&str>) -> Result<Self, String> {
        let loaded = load_from_bytes(data, password, false);
        if loaded.status != LoadStatus::Success {
            return Err(match loaded.status {
                LoadStatus::PasswordNeeded => "configuration is password protected".to_string(),
                _ => format!("could not load configuration: {}", loaded.message),
            });
        }
        let root = loaded
            .parsed_plist
            .clone()
            .ok_or_else(|| "configuration has no plist tree".to_string())?;
        Ok(Config {
            root,
            settings: loaded.settings,
            raw: data.to_vec(),
        })
    }

    pub fn load(path: &str, password: Option<&str>) -> Result<Self, String> {
        let data = std::fs::read(path).map_err(|e| format!("read {path}: {e}"))?;
        Self::from_bytes(&data, password)
    }

    pub fn get(&self, dotted: &str) -> Option<&SebValue> {
        let mut node = &self.root;
        for part in dotted.split('.').filter(|p| !p.is_empty()) {
            match node {
                SebValue::Map(entries) => {
                    node = &entries.iter().find(|(k, _)| k == part)?.1;
                }
                SebValue::List(items) => {
                    let idx: usize = part.parse().ok()?;
                    node = items.get(idx)?;
                }
                _ => return None,
            }
        }
        Some(node)
    }

    /// Set a dotted path, creating intermediate maps as needed.
    pub fn set(&mut self, dotted: &str, value: &Value) -> Result<(), String> {
        let parts: Vec<&str> = dotted.split('.').filter(|p| !p.is_empty()).collect();
        if parts.is_empty() {
            return Err("empty path".to_string());
        }
        let mut node = &mut self.root;
        for part in &parts[..parts.len() - 1] {
            if !matches!(node, SebValue::Map(_)) {
                *node = SebValue::Map(Vec::new());
            }
            let SebValue::Map(entries) = node else {
                unreachable!()
            };
            if !entries.iter().any(|(k, _)| k == part) {
                entries.push(((*part).to_string(), SebValue::Map(Vec::new())));
            }
            let pos = entries.iter().position(|(k, _)| k == part).unwrap();
            node = &mut entries[pos].1;
        }
        let leaf = parts[parts.len() - 1];
        if !matches!(node, SebValue::Map(_)) {
            *node = SebValue::Map(Vec::new());
        }
        let SebValue::Map(entries) = node else {
            unreachable!()
        };
        let new_value = json_to_seb(value)?;
        match entries.iter().position(|(k, _)| k == leaf) {
            Some(pos) => entries[pos].1 = new_value,
            None => entries.push((leaf.to_string(), new_value)),
        }
        Ok(())
    }

    pub fn to_xml(&self) -> Vec<u8> {
        plist::serialize_xml_plist(&self.root)
    }

    /// `xml`, `binary` (plain, gzipped) or `binary-password`.
    pub fn to_bytes(&self, format: &str, password: Option<&str>) -> Result<Vec<u8>, String> {
        match format {
            "xml" => Ok(self.to_xml()),
            "binary" => {
                plist::serialize_binary_plain(&self.root).ok_or_else(|| "binary encode failed".to_string())
            }
            "binary-password" => {
                let pw = password.ok_or_else(|| "binary-password needs a password".to_string())?;
                plist::serialize_binary_password(&self.root, pw, false)
                    .ok_or_else(|| "password encode failed".to_string())
            }
            other => Err(format!("unknown format {other:?} (xml|binary|binary-password)")),
        }
    }

    pub fn save(&self, path: &str, format: &str, password: Option<&str>) -> Result<usize, String> {
        let bytes = self.to_bytes(format, password)?;
        std::fs::write(path, &bytes).map_err(|e| format!("write {path}: {e}"))?;
        Ok(bytes.len())
    }

    fn salt(&self) -> Vec<u8> {
        match self.get("examKeySalt") {
            Some(SebValue::Bytes(b64)) => b64_decode(b64).unwrap_or_default(),
            Some(SebValue::String(hex)) => decode_hex(hex).unwrap_or_default(),
            _ => self.settings.browser.exam_key_salt.clone(),
        }
    }

    pub fn config_key(&self) -> String {
        sha256_hex_str(&serialize_canonical_json(&self.root))
    }

    /// Verification keys as the real client would send them.
    pub fn keys(&self, url: Option<&str>) -> Value {
        let app: AppConfig = SessionConfiguration::default_session().app_config;
        let ck = self.config_key();
        let salt = self.salt();
        let bek = compute_browser_exam_key(
            &app.code_signature_hash,
            &app.program_build_version,
            &ck,
            &salt,
        );
        let start = tree_str(&self.root, "startURL").or_else(|| start_url(&self.settings));
        let server = tree_str(&self.root, "sebServerURL").or_else(|| server_url(&self.settings));
        let mut out = json!({
            "config_key": ck,
            "browser_exam_key": if salt.is_empty() { Value::Null } else { json!(bek) },
            "exam_key_salt": if salt.is_empty() { Value::Null } else { json!(hex_encode(&salt)) },
            "browser_exam_key_note": if salt.is_empty() {
                json!("no examKeySalt in config; the client derives one at runtime, so the Browser Exam Key is not stable")
            } else {
                Value::Null
            },
            "start_url": start,
            "server_url": server,
            "requires_server": self.settings.session_mode == seb_config::settings::SessionMode::Server,
            "config_key_hash": calculate_configuration_key_hash(&ck, url.unwrap_or("")),
        });
        if let Some(u) = url {
            if !salt.is_empty() {
                out["request_hash"] = json!(calculate_browser_exam_key_hash(&bek, u));
            }
        }
        out
    }
}

fn tree_str(root: &SebValue, key: &str) -> Option<Value> {
    let SebValue::Map(entries) = root else {
        return None;
    };
    match entries.iter().find(|(k, _)| k == key).map(|(_, v)| v) {
        Some(SebValue::String(s)) if !s.trim().is_empty() => Some(json!(s.trim())),
        _ => None,
    }
}

fn start_url(settings: &AppSettings) -> Option<Value> {
    let url = settings.browser.start_url.trim();
    if url.is_empty() {
        None
    } else {
        Some(json!(url))
    }
}

fn server_url(settings: &AppSettings) -> Option<Value> {
    let url = settings.server.server_url.trim();
    if url.is_empty() {
        None
    } else {
        Some(json!(url))
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    seb_native::crypto::hex_encode(bytes)
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let cleaned: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.len() % 2 != 0 || !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    let bytes = cleaned.as_bytes();
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16)? as u8;
        let lo = (pair[1] as char).to_digit(16)? as u8;
        out.push(hi * 16 + lo);
    }
    Some(out)
}

pub fn seb_to_json(value: &SebValue) -> Value {
    match value {
        SebValue::Map(entries) => {
            let mut map = Map::new();
            for (k, v) in entries {
                map.insert(k.clone(), seb_to_json(v));
            }
            Value::Object(map)
        }
        SebValue::List(items) => Value::Array(items.iter().map(seb_to_json).collect()),
        SebValue::Bytes(b64) => json!({ "$data": b64 }),
        SebValue::DateTime(s) => json!({ "$date": s }),
        SebValue::Bool(b) => json!(b),
        SebValue::Int(i) => json!(i),
        SebValue::Uint(u) => json!(u),
        SebValue::Float(f) => json!(f),
        SebValue::String(s) => json!(s),
        SebValue::Empty => Value::Null,
    }
}

fn json_to_seb(value: &Value) -> Result<SebValue, String> {
    Ok(match value {
        Value::Null => SebValue::Empty,
        Value::Bool(b) => SebValue::Bool(*b),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                SebValue::Int(i)
            } else if let Some(u) = n.as_u64() {
                SebValue::Uint(u)
            } else {
                SebValue::Float(n.as_f64().unwrap_or(0.0))
            }
        }
        Value::String(s) => SebValue::String(s.clone()),
        Value::Array(items) => SebValue::List(
            items
                .iter()
                .map(json_to_seb)
                .collect::<Result<Vec<_>, String>>()?,
        ),
        Value::Object(map) => {
            if let Some(b64) = map.get("$data").and_then(Value::as_str) {
                SebValue::Bytes(b64.to_string())
            } else if let Some(dt) = map.get("$date").and_then(Value::as_str) {
                SebValue::DateTime(dt.to_string())
            } else {
                SebValue::Map(
                    map.iter()
                        .map(|(k, v)| Ok((k.clone(), json_to_seb(v)?)))
                        .collect::<Result<Vec<_>, String>>()?,
                )
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>startURL</key><string>https://lama.test/mulai</string>
<key>examKeySalt</key><data>iKZ0mD0KqYb1f3qZ0m2s1A==</data>
</dict></plist>"#;

    #[test]
    fn set_rewrites_start_url_and_changes_config_key() {
        let mut cfg = Config::from_bytes(FIXTURE.as_bytes(), None).expect("fixture loads");
        let before = cfg.config_key();
        assert_eq!(cfg.keys(None)["start_url"], json!("https://lama.test/mulai"));

        cfg.set("startURL", &json!("https://baru.test/mulai"))
            .expect("set applies");
        assert_ne!(cfg.config_key(), before, "config key must follow settings");
        assert_eq!(cfg.keys(None)["start_url"], json!("https://baru.test/mulai"));

        let binary = cfg.to_bytes("binary", None).expect("binary encode");
        let reloaded = Config::from_bytes(&binary, None).expect("binary reloads");
        assert_eq!(reloaded.keys(None)["start_url"], json!("https://baru.test/mulai"));
        assert_eq!(reloaded.config_key(), cfg.config_key());
    }

    #[test]
    fn salted_config_derives_a_browser_exam_key() {
        let cfg = Config::from_bytes(FIXTURE.as_bytes(), None).expect("fixture loads");
        let keys = cfg.keys(Some("https://lama.test/mulai#frag"));
        assert_eq!(keys["exam_key_salt"], json!(hex_encode(&decode_hex("88a674983d0aa986f57f7a99d26dacd4").unwrap())));
        assert_eq!(
            keys["browser_exam_key"].as_str().map(str::len),
            Some(64)
        );
        assert!(keys["request_hash"].as_str().is_some());
        assert_eq!(
            keys["config_key_hash"],
            json!(calculate_configuration_key_hash(
                cfg.config_key().as_str(),
                "https://lama.test/mulai#frag"
            ))
        );
    }
}
