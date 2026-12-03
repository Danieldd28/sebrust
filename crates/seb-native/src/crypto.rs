use crate::dl::DynLib;
use libc::{c_char, c_int, c_long, c_uchar, c_void, size_t};
use std::cell::RefCell;
use std::ffi::CString;
use std::ptr;
use std::sync::OnceLock;

const EVP_CTRL_GCM_SET_IVLEN: c_int = 9;
const EVP_CTRL_GCM_GET_TAG: c_int = 16;
const EVP_CTRL_GCM_SET_TAG: c_int = 17;
const EVP_PKEY_OP_ENCRYPT: c_int = 512;
const EVP_PKEY_OP_DECRYPT: c_int = 1024;
const EVP_PKEY_CTRL_RSA_PADDING: c_int = 4097;
const RSA_PKCS1_PADDING: c_int = 1;

const HEX_CHARS: &[u8; 16] = b"0123456789abcdef";

const SHA256_H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const SHA1_H0: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];

#[repr(C)]
struct Asn1String {
    length: c_int,
    asn1_type: c_int,
    data: *const c_uchar,
    flags: c_long,
}

struct OpenSslFns {
    _lib: DynLib,
    evp_aes_256_cbc: unsafe extern "C" fn() -> *const c_void,
    evp_aes_128_gcm: unsafe extern "C" fn() -> *const c_void,
    evp_aes_256_gcm: unsafe extern "C" fn() -> *const c_void,
    evp_cipher_ctx_new: unsafe extern "C" fn() -> *mut c_void,
    evp_cipher_ctx_free: unsafe extern "C" fn(*mut c_void),
    evp_cipher_ctx_reset: unsafe extern "C" fn(*mut c_void) -> c_int,
    evp_encrypt_init_ex: unsafe extern "C" fn(
        *mut c_void,
        *const c_void,
        *mut c_void,
        *const c_uchar,
        *const c_uchar,
    ) -> c_int,
    evp_encrypt_update: unsafe extern "C" fn(
        *mut c_void,
        *mut c_uchar,
        *mut c_int,
        *const c_uchar,
        c_int,
    ) -> c_int,
    evp_encrypt_final_ex: unsafe extern "C" fn(*mut c_void, *mut c_uchar, *mut c_int) -> c_int,
    evp_decrypt_init_ex: unsafe extern "C" fn(
        *mut c_void,
        *const c_void,
        *mut c_void,
        *const c_uchar,
        *const c_uchar,
    ) -> c_int,
    evp_decrypt_update: unsafe extern "C" fn(
        *mut c_void,
        *mut c_uchar,
        *mut c_int,
        *const c_uchar,
        c_int,
    ) -> c_int,
    evp_decrypt_final_ex: unsafe extern "C" fn(*mut c_void, *mut c_uchar, *mut c_int) -> c_int,
    evp_cipher_ctx_ctrl: unsafe extern "C" fn(*mut c_void, c_int, c_int, *mut c_void) -> c_int,
    d2i_pkcs12: unsafe extern "C" fn(*mut *mut c_void, *mut *const c_uchar, c_long) -> *mut c_void,
    pkcs12_parse: unsafe extern "C" fn(
        *mut c_void,
        *const c_char,
        *mut *mut c_void,
        *mut *mut c_void,
        *mut *mut c_void,
    ) -> c_int,
    pkcs12_free: unsafe extern "C" fn(*mut c_void),
    x509_free: unsafe extern "C" fn(*mut c_void),
    x509_get0_pubkey_bitstr: unsafe extern "C" fn(*const c_void) -> *const Asn1String,
    evp_pkey_free: unsafe extern "C" fn(*mut c_void),
    evp_pkey_up_ref: unsafe extern "C" fn(*mut c_void) -> c_int,
    evp_pkey_get_size: unsafe extern "C" fn(*const c_void) -> c_int,
    evp_pkey_ctx_new: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void,
    evp_pkey_ctx_free: unsafe extern "C" fn(*mut c_void),
    evp_pkey_ctx_ctrl: unsafe extern "C" fn(
        *mut c_void,
        c_int,
        c_int,
        c_int,
        c_int,
        *mut c_void,
    ) -> c_int,
    evp_pkey_decrypt_init: unsafe extern "C" fn(*mut c_void) -> c_int,
    evp_pkey_decrypt: unsafe extern "C" fn(
        *mut c_void,
        *mut c_uchar,
        *mut size_t,
        *const c_uchar,
        size_t,
    ) -> c_int,
    evp_pkey_encrypt_init: unsafe extern "C" fn(*mut c_void) -> c_int,
    evp_pkey_encrypt: unsafe extern "C" fn(
        *mut c_void,
        *mut c_uchar,
        *mut size_t,
        *const c_uchar,
        size_t,
    ) -> c_int,
    evp_pkey_q_keygen: unsafe extern "C" fn(
        *mut c_void,
        *const c_char,
        *const c_char,
        ...
    ) -> *mut c_void,
}

static OPENSSL: OnceLock<Option<OpenSslFns>> = OnceLock::new();

fn openssl() -> Option<&'static OpenSslFns> {
    OPENSSL
        .get_or_init(|| {
            let lib = DynLib::open_any(&[b"libcrypto.so.3\0", b"libcrypto.so\0"])?;
            unsafe {
                Some(OpenSslFns {
                    evp_aes_256_cbc: lib.sym(b"EVP_aes_256_cbc\0")?,
                    evp_aes_128_gcm: lib.sym(b"EVP_aes_128_gcm\0")?,
                    evp_aes_256_gcm: lib.sym(b"EVP_aes_256_gcm\0")?,
                    evp_cipher_ctx_new: lib.sym(b"EVP_CIPHER_CTX_new\0")?,
                    evp_cipher_ctx_free: lib.sym(b"EVP_CIPHER_CTX_free\0")?,
                    evp_cipher_ctx_reset: lib.sym(b"EVP_CIPHER_CTX_reset\0")?,
                    evp_encrypt_init_ex: lib.sym(b"EVP_EncryptInit_ex\0")?,
                    evp_encrypt_update: lib.sym(b"EVP_EncryptUpdate\0")?,
                    evp_encrypt_final_ex: lib.sym(b"EVP_EncryptFinal_ex\0")?,
                    evp_decrypt_init_ex: lib.sym(b"EVP_DecryptInit_ex\0")?,
                    evp_decrypt_update: lib.sym(b"EVP_DecryptUpdate\0")?,
                    evp_decrypt_final_ex: lib.sym(b"EVP_DecryptFinal_ex\0")?,
                    evp_cipher_ctx_ctrl: lib.sym(b"EVP_CIPHER_CTX_ctrl\0")?,
                    d2i_pkcs12: lib.sym(b"d2i_PKCS12\0")?,
                    pkcs12_parse: lib.sym(b"PKCS12_parse\0")?,
                    pkcs12_free: lib.sym(b"PKCS12_free\0")?,
                    x509_free: lib.sym(b"X509_free\0")?,
                    x509_get0_pubkey_bitstr: lib.sym(b"X509_get0_pubkey_bitstr\0")?,
                    evp_pkey_free: lib.sym(b"EVP_PKEY_free\0")?,
                    evp_pkey_up_ref: lib.sym(b"EVP_PKEY_up_ref\0")?,
                    evp_pkey_get_size: lib.sym(b"EVP_PKEY_get_size\0")?,
                    evp_pkey_ctx_new: lib.sym(b"EVP_PKEY_CTX_new\0")?,
                    evp_pkey_ctx_free: lib.sym(b"EVP_PKEY_CTX_free\0")?,
                    evp_pkey_ctx_ctrl: lib.sym(b"EVP_PKEY_CTX_ctrl\0")?,
                    evp_pkey_decrypt_init: lib.sym(b"EVP_PKEY_decrypt_init\0")?,
                    evp_pkey_decrypt: lib.sym(b"EVP_PKEY_decrypt\0")?,
                    evp_pkey_encrypt_init: lib.sym(b"EVP_PKEY_encrypt_init\0")?,
                    evp_pkey_encrypt: lib.sym(b"EVP_PKEY_encrypt\0")?,
                    evp_pkey_q_keygen: lib.sym(b"EVP_PKEY_Q_keygen\0")?,
                    _lib: lib,
                })
            }
        })
        .as_ref()
}

struct ThreadCipherCtx(*mut c_void);

impl Drop for ThreadCipherCtx {
    fn drop(&mut self) {
        if !self.0.is_null() {
            if let Some(ssl) = openssl() {
                unsafe { (ssl.evp_cipher_ctx_free)(self.0) };
            }
        }
    }
}

thread_local! {
    static TLS_CIPHER_CTX: RefCell<Option<ThreadCipherCtx>> = const { RefCell::new(None) };
}

fn with_cipher_ctx<R>(ssl: &OpenSslFns, f: impl FnOnce(*mut c_void) -> R) -> Option<R> {
    TLS_CIPHER_CTX.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            let ptr = unsafe { (ssl.evp_cipher_ctx_new)() };
            if ptr.is_null() {
                return None;
            }
            *slot = Some(ThreadCipherCtx(ptr));
        }
        let ctx = slot.as_ref()?.0;
        unsafe { (ssl.evp_cipher_ctx_reset)(ctx) };
        Some(f(ctx))
    })
}

#[inline]
pub fn hex_encode_into(bytes: &[u8], out: &mut [u8]) {
    for (i, &b) in bytes.iter().enumerate() {
        out[i * 2] = HEX_CHARS[(b >> 4) as usize];
        out[i * 2 + 1] = HEX_CHARS[(b & 0x0f) as usize];
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut buf = vec![0u8; bytes.len() * 2];
    hex_encode_into(bytes, &mut buf);
    unsafe { String::from_utf8_unchecked(buf) }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sha", target_feature = "sse4.1"))]
#[inline(always)]
fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    use std::arch::x86_64::*;
    unsafe {
        let shuf = _mm_setr_epi8(3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12);
        let mut abef = _mm_set_epi32(
            state[0] as i32,
            state[1] as i32,
            state[4] as i32,
            state[5] as i32,
        );
        let mut cdgh = _mm_set_epi32(
            state[2] as i32,
            state[3] as i32,
            state[6] as i32,
            state[7] as i32,
        );
        let abef_save = abef;
        let cdgh_save = cdgh;

        let p = block.as_ptr();
        let mut msg0 = _mm_shuffle_epi8(_mm_loadu_si128(p as *const __m128i), shuf);
        let mut msg1 = _mm_shuffle_epi8(_mm_loadu_si128(p.add(16) as *const __m128i), shuf);
        let mut msg2 = _mm_shuffle_epi8(_mm_loadu_si128(p.add(32) as *const __m128i), shuf);
        let mut msg3 = _mm_shuffle_epi8(_mm_loadu_si128(p.add(48) as *const __m128i), shuf);

        macro_rules! rounds4 {
            ($m:expr, $k:expr) => {{
                let k = _mm_loadu_si128(SHA256_K.as_ptr().add($k) as *const __m128i);
                let msg = _mm_add_epi32($m, k);
                cdgh = _mm_sha256rnds2_epu32(cdgh, abef, msg);
                let msg = _mm_shuffle_epi32::<0x0e>(msg);
                abef = _mm_sha256rnds2_epu32(abef, cdgh, msg);
            }};
        }

        macro_rules! schedule {
            ($m0:expr, $m1:expr, $m2:expr, $m3:expr) => {{
                $m0 = _mm_sha256msg1_epu32($m0, $m1);
                let tmp = _mm_alignr_epi8::<4>($m3, $m2);
                $m0 = _mm_add_epi32($m0, tmp);
                $m0 = _mm_sha256msg2_epu32($m0, $m3);
            }};
        }

        rounds4!(msg0, 0);
        schedule!(msg0, msg1, msg2, msg3);
        rounds4!(msg1, 4);
        schedule!(msg1, msg2, msg3, msg0);
        rounds4!(msg2, 8);
        schedule!(msg2, msg3, msg0, msg1);
        rounds4!(msg3, 12);
        schedule!(msg3, msg0, msg1, msg2);

        rounds4!(msg0, 16);
        schedule!(msg0, msg1, msg2, msg3);
        rounds4!(msg1, 20);
        schedule!(msg1, msg2, msg3, msg0);
        rounds4!(msg2, 24);
        schedule!(msg2, msg3, msg0, msg1);
        rounds4!(msg3, 28);
        schedule!(msg3, msg0, msg1, msg2);

        rounds4!(msg0, 32);
        schedule!(msg0, msg1, msg2, msg3);
        rounds4!(msg1, 36);
        schedule!(msg1, msg2, msg3, msg0);
        rounds4!(msg2, 40);
        schedule!(msg2, msg3, msg0, msg1);
        rounds4!(msg3, 44);
        schedule!(msg3, msg0, msg1, msg2);

        rounds4!(msg0, 48);
        rounds4!(msg1, 52);
        rounds4!(msg2, 56);
        rounds4!(msg3, 60);

        abef = _mm_add_epi32(abef, abef_save);
        cdgh = _mm_add_epi32(cdgh, cdgh_save);

        let mut a_arr = [0u32; 4];
        let mut c_arr = [0u32; 4];
        _mm_storeu_si128(a_arr.as_mut_ptr() as *mut __m128i, abef);
        _mm_storeu_si128(c_arr.as_mut_ptr() as *mut __m128i, cdgh);
        state[0] = a_arr[3];
        state[1] = a_arr[2];
        state[2] = c_arr[3];
        state[3] = c_arr[2];
        state[4] = a_arr[1];
        state[5] = a_arr[0];
        state[6] = c_arr[1];
        state[7] = c_arr[0];
    }
}

#[cfg(not(all(target_arch = "x86_64", target_feature = "sha", target_feature = "sse4.1")))]
#[inline]
fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        let j = i * 4;
        w[i] = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    #[inline(always)]
    fn new() -> Self {
        Self {
            state: SHA256_H0,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    #[inline(always)]
    fn update(&mut self, mut data: &[u8]) {
        self.total_len += data.len() as u64;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                sha256_compress(&mut self.state, &self.buf);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: &[u8; 64] = unsafe { &*(data.as_ptr() as *const [u8; 64]) };
            sha256_compress(&mut self.state, block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    #[inline(always)]
    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len * 8;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            sha256_compress(&mut self.state, &self.buf);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        sha256_compress(&mut self.state, &self.buf);

        let mut out = [0u8; 32];
        for (i, &w) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }
}

#[inline]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

#[inline]
pub fn sha256_hex(data: &[u8]) -> String {
    let md = sha256(data);
    let mut out = vec![0u8; 64];
    hex_encode_into(&md, &mut out);
    unsafe { String::from_utf8_unchecked(out) }
}

#[inline]
pub fn sha256_two_bytes(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(a);
    h.update(b);
    h.finalize()
}

#[inline]
pub fn sha256_two_hex(a: &[u8], b: &[u8]) -> String {
    let md = sha256_two_bytes(a, b);
    let mut out = vec![0u8; 64];
    hex_encode_into(&md, &mut out);
    unsafe { String::from_utf8_unchecked(out) }
}

#[inline]
pub fn sha256_two_hex_cstr(a: &[u8], b: &[u8]) -> [u8; 65] {
    let md = sha256_two_bytes(a, b);
    let mut out = [0u8; 65];
    hex_encode_into(&md, &mut out[..64]);
    out[64] = 0;
    out
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Option<[u8; 32]> {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    Some(outer.finalize())
}

#[cfg(all(target_arch = "x86_64", target_feature = "sha", target_feature = "sse4.1"))]
#[inline(always)]
unsafe fn sha1_compress_vecs(
    mut abcd: std::arch::x86_64::__m128i,
    mut e0: std::arch::x86_64::__m128i,
    mut msg0: std::arch::x86_64::__m128i,
    mut msg1: std::arch::x86_64::__m128i,
    mut msg2: std::arch::x86_64::__m128i,
    mut msg3: std::arch::x86_64::__m128i,
) -> (std::arch::x86_64::__m128i, std::arch::x86_64::__m128i) {
    use std::arch::x86_64::*;
    let abcd_save = abcd;
    let e_save = e0;

    e0 = _mm_add_epi32(e0, msg0);
    let mut e1 = abcd;
    abcd = _mm_sha1rnds4_epu32::<0>(abcd, e0);

    e1 = _mm_sha1nexte_epu32(e1, msg1);
    e0 = abcd;
    abcd = _mm_sha1rnds4_epu32::<0>(abcd, e1);
    msg0 = _mm_sha1msg1_epu32(msg0, msg1);

    e0 = _mm_sha1nexte_epu32(e0, msg2);
    e1 = abcd;
    abcd = _mm_sha1rnds4_epu32::<0>(abcd, e0);
    msg1 = _mm_sha1msg1_epu32(msg1, msg2);
    msg0 = _mm_xor_si128(msg0, msg2);

    e1 = _mm_sha1nexte_epu32(e1, msg3);
    e0 = abcd;
    abcd = _mm_sha1rnds4_epu32::<0>(abcd, e1);
    msg2 = _mm_sha1msg1_epu32(msg2, msg3);
    msg1 = _mm_xor_si128(msg1, msg3);
    msg0 = _mm_sha1msg2_epu32(msg0, msg3);

    macro_rules! step_even {
        ($imm:literal, $ma:expr, $mb:expr, $mc:expr, $md:expr) => {
            e0 = _mm_sha1nexte_epu32(e0, $ma);
            e1 = abcd;
            abcd = _mm_sha1rnds4_epu32::<$imm>(abcd, e0);
            $md = _mm_sha1msg1_epu32($md, $ma);
            $mc = _mm_xor_si128($mc, $ma);
            $mb = _mm_sha1msg2_epu32($mb, $ma);
        };
    }

    macro_rules! step_odd {
        ($imm:literal, $ma:expr, $mb:expr, $mc:expr, $md:expr) => {
            e1 = _mm_sha1nexte_epu32(e1, $ma);
            e0 = abcd;
            abcd = _mm_sha1rnds4_epu32::<$imm>(abcd, e1);
            $md = _mm_sha1msg1_epu32($md, $ma);
            $mc = _mm_xor_si128($mc, $ma);
            $mb = _mm_sha1msg2_epu32($mb, $ma);
        };
    }

    step_even!(0, msg0, msg1, msg2, msg3);
    step_odd!(1, msg1, msg2, msg3, msg0);
    step_even!(1, msg2, msg3, msg0, msg1);
    step_odd!(1, msg3, msg0, msg1, msg2);

    step_even!(1, msg0, msg1, msg2, msg3);
    step_odd!(1, msg1, msg2, msg3, msg0);
    step_even!(2, msg2, msg3, msg0, msg1);
    step_odd!(2, msg3, msg0, msg1, msg2);

    step_even!(2, msg0, msg1, msg2, msg3);
    step_odd!(2, msg1, msg2, msg3, msg0);
    step_even!(2, msg2, msg3, msg0, msg1);
    step_odd!(3, msg3, msg0, msg1, msg2);

    step_even!(3, msg0, msg1, msg2, msg3);

    e1 = _mm_sha1nexte_epu32(e1, msg1);
    e0 = abcd;
    abcd = _mm_sha1rnds4_epu32::<3>(abcd, e1);
    msg3 = _mm_xor_si128(msg3, msg1);
    msg2 = _mm_sha1msg2_epu32(msg2, msg1);

    e0 = _mm_sha1nexte_epu32(e0, msg2);
    e1 = abcd;
    abcd = _mm_sha1rnds4_epu32::<3>(abcd, e0);
    msg3 = _mm_sha1msg2_epu32(msg3, msg2);

    e1 = _mm_sha1nexte_epu32(e1, msg3);
    e0 = abcd;
    abcd = _mm_sha1rnds4_epu32::<3>(abcd, e1);

    e0 = _mm_sha1nexte_epu32(e0, e_save);
    abcd = _mm_add_epi32(abcd, abcd_save);
    (abcd, e0)
}

#[cfg(all(target_arch = "x86_64", target_feature = "sha", target_feature = "sse4.1"))]
#[inline(always)]
unsafe fn sha1_compress_vecs_2way(
    mut a_abcd: std::arch::x86_64::__m128i,
    mut a_e0: std::arch::x86_64::__m128i,
    mut a_m0: std::arch::x86_64::__m128i,
    mut a_m1: std::arch::x86_64::__m128i,
    mut a_m2: std::arch::x86_64::__m128i,
    mut a_m3: std::arch::x86_64::__m128i,
    mut b_abcd: std::arch::x86_64::__m128i,
    mut b_e0: std::arch::x86_64::__m128i,
    mut b_m0: std::arch::x86_64::__m128i,
    mut b_m1: std::arch::x86_64::__m128i,
    mut b_m2: std::arch::x86_64::__m128i,
    mut b_m3: std::arch::x86_64::__m128i,
) -> (
    std::arch::x86_64::__m128i,
    std::arch::x86_64::__m128i,
    std::arch::x86_64::__m128i,
    std::arch::x86_64::__m128i,
) {
    use std::arch::x86_64::*;
    let a_abcd_save = a_abcd;
    let a_e_save = a_e0;
    let b_abcd_save = b_abcd;
    let b_e_save = b_e0;

    a_e0 = _mm_add_epi32(a_e0, a_m0);
    b_e0 = _mm_add_epi32(b_e0, b_m0);
    let mut a_e1 = a_abcd;
    let mut b_e1 = b_abcd;
    a_abcd = _mm_sha1rnds4_epu32::<0>(a_abcd, a_e0);
    b_abcd = _mm_sha1rnds4_epu32::<0>(b_abcd, b_e0);

    a_e1 = _mm_sha1nexte_epu32(a_e1, a_m1);
    b_e1 = _mm_sha1nexte_epu32(b_e1, b_m1);
    a_e0 = a_abcd;
    b_e0 = b_abcd;
    a_abcd = _mm_sha1rnds4_epu32::<0>(a_abcd, a_e1);
    b_abcd = _mm_sha1rnds4_epu32::<0>(b_abcd, b_e1);
    a_m0 = _mm_sha1msg1_epu32(a_m0, a_m1);
    b_m0 = _mm_sha1msg1_epu32(b_m0, b_m1);

    a_e0 = _mm_sha1nexte_epu32(a_e0, a_m2);
    b_e0 = _mm_sha1nexte_epu32(b_e0, b_m2);
    a_e1 = a_abcd;
    b_e1 = b_abcd;
    a_abcd = _mm_sha1rnds4_epu32::<0>(a_abcd, a_e0);
    b_abcd = _mm_sha1rnds4_epu32::<0>(b_abcd, b_e0);
    a_m1 = _mm_sha1msg1_epu32(a_m1, a_m2);
    b_m1 = _mm_sha1msg1_epu32(b_m1, b_m2);
    a_m0 = _mm_xor_si128(a_m0, a_m2);
    b_m0 = _mm_xor_si128(b_m0, b_m2);

    a_e1 = _mm_sha1nexte_epu32(a_e1, a_m3);
    b_e1 = _mm_sha1nexte_epu32(b_e1, b_m3);
    a_e0 = a_abcd;
    b_e0 = b_abcd;
    a_abcd = _mm_sha1rnds4_epu32::<0>(a_abcd, a_e1);
    b_abcd = _mm_sha1rnds4_epu32::<0>(b_abcd, b_e1);
    a_m2 = _mm_sha1msg1_epu32(a_m2, a_m3);
    b_m2 = _mm_sha1msg1_epu32(b_m2, b_m3);
    a_m1 = _mm_xor_si128(a_m1, a_m3);
    b_m1 = _mm_xor_si128(b_m1, b_m3);
    a_m0 = _mm_sha1msg2_epu32(a_m0, a_m3);
    b_m0 = _mm_sha1msg2_epu32(b_m0, b_m3);

    macro_rules! step2_even {
        ($imm:literal, $a0:expr, $a1:expr, $a2:expr, $a3:expr, $b0:expr, $b1:expr, $b2:expr, $b3:expr) => {
            a_e0 = _mm_sha1nexte_epu32(a_e0, $a0);
            b_e0 = _mm_sha1nexte_epu32(b_e0, $b0);
            a_e1 = a_abcd;
            b_e1 = b_abcd;
            a_abcd = _mm_sha1rnds4_epu32::<$imm>(a_abcd, a_e0);
            b_abcd = _mm_sha1rnds4_epu32::<$imm>(b_abcd, b_e0);
            $a3 = _mm_sha1msg1_epu32($a3, $a0);
            $b3 = _mm_sha1msg1_epu32($b3, $b0);
            $a2 = _mm_xor_si128($a2, $a0);
            $b2 = _mm_xor_si128($b2, $b0);
            $a1 = _mm_sha1msg2_epu32($a1, $a0);
            $b1 = _mm_sha1msg2_epu32($b1, $b0);
        };
    }

    macro_rules! step2_odd {
        ($imm:literal, $a0:expr, $a1:expr, $a2:expr, $a3:expr, $b0:expr, $b1:expr, $b2:expr, $b3:expr) => {
            a_e1 = _mm_sha1nexte_epu32(a_e1, $a0);
            b_e1 = _mm_sha1nexte_epu32(b_e1, $b0);
            a_e0 = a_abcd;
            b_e0 = b_abcd;
            a_abcd = _mm_sha1rnds4_epu32::<$imm>(a_abcd, a_e1);
            b_abcd = _mm_sha1rnds4_epu32::<$imm>(b_abcd, b_e1);
            $a3 = _mm_sha1msg1_epu32($a3, $a0);
            $b3 = _mm_sha1msg1_epu32($b3, $b0);
            $a2 = _mm_xor_si128($a2, $a0);
            $b2 = _mm_xor_si128($b2, $b0);
            $a1 = _mm_sha1msg2_epu32($a1, $a0);
            $b1 = _mm_sha1msg2_epu32($b1, $b0);
        };
    }

    step2_even!(0, a_m0, a_m1, a_m2, a_m3, b_m0, b_m1, b_m2, b_m3);
    step2_odd!(1, a_m1, a_m2, a_m3, a_m0, b_m1, b_m2, b_m3, b_m0);
    step2_even!(1, a_m2, a_m3, a_m0, a_m1, b_m2, b_m3, b_m0, b_m1);
    step2_odd!(1, a_m3, a_m0, a_m1, a_m2, b_m3, b_m0, b_m1, b_m2);

    step2_even!(1, a_m0, a_m1, a_m2, a_m3, b_m0, b_m1, b_m2, b_m3);
    step2_odd!(1, a_m1, a_m2, a_m3, a_m0, b_m1, b_m2, b_m3, b_m0);
    step2_even!(2, a_m2, a_m3, a_m0, a_m1, b_m2, b_m3, b_m0, b_m1);
    step2_odd!(2, a_m3, a_m0, a_m1, a_m2, b_m3, b_m0, b_m1, b_m2);

    step2_even!(2, a_m0, a_m1, a_m2, a_m3, b_m0, b_m1, b_m2, b_m3);
    step2_odd!(2, a_m1, a_m2, a_m3, a_m0, b_m1, b_m2, b_m3, b_m0);
    step2_even!(2, a_m2, a_m3, a_m0, a_m1, b_m2, b_m3, b_m0, b_m1);
    step2_odd!(3, a_m3, a_m0, a_m1, a_m2, b_m3, b_m0, b_m1, b_m2);

    step2_even!(3, a_m0, a_m1, a_m2, a_m3, b_m0, b_m1, b_m2, b_m3);

    a_e1 = _mm_sha1nexte_epu32(a_e1, a_m1);
    b_e1 = _mm_sha1nexte_epu32(b_e1, b_m1);
    a_e0 = a_abcd;
    b_e0 = b_abcd;
    a_abcd = _mm_sha1rnds4_epu32::<3>(a_abcd, a_e1);
    b_abcd = _mm_sha1rnds4_epu32::<3>(b_abcd, b_e1);
    a_m3 = _mm_xor_si128(a_m3, a_m1);
    b_m3 = _mm_xor_si128(b_m3, b_m1);
    a_m2 = _mm_sha1msg2_epu32(a_m2, a_m1);
    b_m2 = _mm_sha1msg2_epu32(b_m2, b_m1);

    a_e0 = _mm_sha1nexte_epu32(a_e0, a_m2);
    b_e0 = _mm_sha1nexte_epu32(b_e0, b_m2);
    a_e1 = a_abcd;
    b_e1 = b_abcd;
    a_abcd = _mm_sha1rnds4_epu32::<3>(a_abcd, a_e0);
    b_abcd = _mm_sha1rnds4_epu32::<3>(b_abcd, b_e0);
    a_m3 = _mm_sha1msg2_epu32(a_m3, a_m2);
    b_m3 = _mm_sha1msg2_epu32(b_m3, b_m2);

    a_e1 = _mm_sha1nexte_epu32(a_e1, a_m3);
    b_e1 = _mm_sha1nexte_epu32(b_e1, b_m3);
    a_e0 = a_abcd;
    b_e0 = b_abcd;
    a_abcd = _mm_sha1rnds4_epu32::<3>(a_abcd, a_e1);
    b_abcd = _mm_sha1rnds4_epu32::<3>(b_abcd, b_e1);

    a_e0 = _mm_sha1nexte_epu32(a_e0, a_e_save);
    b_e0 = _mm_sha1nexte_epu32(b_e0, b_e_save);
    a_abcd = _mm_add_epi32(a_abcd, a_abcd_save);
    b_abcd = _mm_add_epi32(b_abcd, b_abcd_save);
    (a_abcd, a_e0, b_abcd, b_e0)
}

#[cfg(all(target_arch = "x86_64", target_feature = "sha", target_feature = "sse4.1"))]
#[inline(always)]
fn sha1_compress(state: &mut [u32; 5], block: &[u8; 64]) {
    use std::arch::x86_64::*;
    unsafe {
        let shuf = _mm_setr_epi8(15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0);
        let abcd = _mm_set_epi32(
            state[0] as i32,
            state[1] as i32,
            state[2] as i32,
            state[3] as i32,
        );
        let e0 = _mm_set_epi32(state[4] as i32, 0, 0, 0);
        let p = block.as_ptr();
        let msg0 = _mm_shuffle_epi8(_mm_loadu_si128(p as *const __m128i), shuf);
        let msg1 = _mm_shuffle_epi8(_mm_loadu_si128(p.add(16) as *const __m128i), shuf);
        let msg2 = _mm_shuffle_epi8(_mm_loadu_si128(p.add(32) as *const __m128i), shuf);
        let msg3 = _mm_shuffle_epi8(_mm_loadu_si128(p.add(48) as *const __m128i), shuf);

        let (abcd, e0) = sha1_compress_vecs(abcd, e0, msg0, msg1, msg2, msg3);
        let mut out_a = [0u32; 4];
        _mm_storeu_si128(out_a.as_mut_ptr() as *mut __m128i, abcd);
        state[0] = out_a[3];
        state[1] = out_a[2];
        state[2] = out_a[1];
        state[3] = out_a[0];
        state[4] = _mm_extract_epi32::<3>(e0) as u32;
    }
}

#[cfg(not(all(target_arch = "x86_64", target_feature = "sha", target_feature = "sse4.1")))]
#[inline]
fn sha1_compress(state: &mut [u32; 5], block: &[u8; 64]) {
    let mut w = [0u32; 80];
    for i in 0..16 {
        let j = i * 4;
        w[i] = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }
    let [mut a, mut b, mut c, mut d, mut e] = *state;
    for i in 0..80 {
        let (f, k) = match i {
            0..=19 => ((b & c) | ((!b) & d), 0x5a827999u32),
            20..=39 => (b ^ c ^ d, 0x6ed9eba1u32),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdcu32),
            _ => (b ^ c ^ d, 0xca62c1d6u32),
        };
        let temp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(w[i]);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = temp;
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
}

struct Sha1 {
    state: [u32; 5],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha1 {
    #[inline(always)]
    fn new() -> Self {
        Self {
            state: SHA1_H0,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    #[inline(always)]
    fn from_midstate(state: [u32; 5], processed_bytes: u64) -> Self {
        Self {
            state,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: processed_bytes,
        }
    }

    #[inline(always)]
    fn update(&mut self, mut data: &[u8]) {
        self.total_len += data.len() as u64;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                sha1_compress(&mut self.state, &self.buf);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: &[u8; 64] = unsafe { &*(data.as_ptr() as *const [u8; 64]) };
            sha1_compress(&mut self.state, block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    #[inline(always)]
    fn finalize_words(mut self) -> [u32; 5] {
        let bit_len = self.total_len * 8;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            sha1_compress(&mut self.state, &self.buf);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        sha1_compress(&mut self.state, &self.buf);
        self.state
    }

    #[inline(always)]
    fn finalize(self) -> [u8; 20] {
        let words = self.finalize_words();
        let mut out = [0u8; 20];
        for (i, &w) in words.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }
}

#[inline]
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h = Sha1::new();
    h.update(data);
    h.finalize()
}

fn hmac_sha1_midstates(password: &[u8]) -> ([u32; 5], [u32; 5]) {
    let mut key_block = [0u8; 64];
    if password.len() > 64 {
        let h = sha1(password);
        key_block[..20].copy_from_slice(&h);
    } else {
        key_block[..password.len()].copy_from_slice(password);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = SHA1_H0;
    let mut outer = SHA1_H0;
    sha1_compress(&mut inner, &ipad);
    sha1_compress(&mut outer, &opad);
    (inner, outer)
}

fn hmac_sha1_u1(ipad_state: [u32; 5], opad_state: [u32; 5], salt: &[u8], block_idx: u32) -> [u32; 5] {
    let mut inner = Sha1::from_midstate(ipad_state, 64);
    inner.update(salt);
    inner.update(&block_idx.to_be_bytes());
    let inner_bytes = inner.finalize();

    let mut outer = Sha1::from_midstate(opad_state, 64);
    outer.update(&inner_bytes);
    outer.finalize_words()
}

#[cfg(all(target_arch = "x86_64", target_feature = "sha", target_feature = "sse4.1"))]
fn pbkdf2_run_blocks_shani(
    ipad_state: [u32; 5],
    opad_state: [u32; 5],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8],
) {
    use std::arch::x86_64::*;
    unsafe {
        let ipad_abcd = _mm_set_epi32(
            ipad_state[0] as i32,
            ipad_state[1] as i32,
            ipad_state[2] as i32,
            ipad_state[3] as i32,
        );
        let ipad_e = _mm_set_epi32(ipad_state[4] as i32, 0, 0, 0);
        let opad_abcd = _mm_set_epi32(
            opad_state[0] as i32,
            opad_state[1] as i32,
            opad_state[2] as i32,
            opad_state[3] as i32,
        );
        let opad_e = _mm_set_epi32(opad_state[4] as i32, 0, 0, 0);
        let pad_80 = _mm_set_epi32(0, 0x8000_0000u32 as i32, 0, 0);
        let zero = _mm_setzero_si128();
        let len_672 = _mm_set_epi32(0, 0, 0, 672);

        let num_blocks = out.len().div_ceil(20);
        let mut blk = 0usize;

        while blk + 2 <= num_blocks {
            let u1_a = hmac_sha1_u1(ipad_state, opad_state, salt, (blk + 1) as u32);
            let u1_b = hmac_sha1_u1(ipad_state, opad_state, salt, (blk + 2) as u32);

            let mut ua_abcd = _mm_set_epi32(u1_a[0] as i32, u1_a[1] as i32, u1_a[2] as i32, u1_a[3] as i32);
            let mut ua_e = _mm_set_epi32(u1_a[4] as i32, 0, 0, 0);
            let mut ub_abcd = _mm_set_epi32(u1_b[0] as i32, u1_b[1] as i32, u1_b[2] as i32, u1_b[3] as i32);
            let mut ub_e = _mm_set_epi32(u1_b[4] as i32, 0, 0, 0);

            let mut acc_a_abcd = ua_abcd;
            let mut acc_a_e = ua_e;
            let mut acc_b_abcd = ub_abcd;
            let mut acc_b_e = ub_e;

            for _ in 1..iterations {
                let (ia_abcd, ia_e, ib_abcd, ib_e) = sha1_compress_vecs_2way(
                    ipad_abcd,
                    ipad_e,
                    ua_abcd,
                    _mm_or_si128(ua_e, pad_80),
                    zero,
                    len_672,
                    ipad_abcd,
                    ipad_e,
                    ub_abcd,
                    _mm_or_si128(ub_e, pad_80),
                    zero,
                    len_672,
                );
                let (oa_abcd, oa_e, ob_abcd, ob_e) = sha1_compress_vecs_2way(
                    opad_abcd,
                    opad_e,
                    ia_abcd,
                    _mm_or_si128(ia_e, pad_80),
                    zero,
                    len_672,
                    opad_abcd,
                    opad_e,
                    ib_abcd,
                    _mm_or_si128(ib_e, pad_80),
                    zero,
                    len_672,
                );
                ua_abcd = oa_abcd;
                ua_e = oa_e;
                ub_abcd = ob_abcd;
                ub_e = ob_e;
                acc_a_abcd = _mm_xor_si128(acc_a_abcd, ua_abcd);
                acc_a_e = _mm_xor_si128(acc_a_e, ua_e);
                acc_b_abcd = _mm_xor_si128(acc_b_abcd, ub_abcd);
                acc_b_e = _mm_xor_si128(acc_b_e, ub_e);
            }

            let store_block = |abcd: __m128i, e: __m128i, dst: &mut [u8]| {
                let mut w = [0u32; 4];
                _mm_storeu_si128(w.as_mut_ptr() as *mut __m128i, abcd);
                let words = [w[3], w[2], w[1], w[0], _mm_extract_epi32::<3>(e) as u32];
                let mut bytes = [0u8; 20];
                for (i, &val) in words.iter().enumerate() {
                    bytes[i * 4..i * 4 + 4].copy_from_slice(&val.to_be_bytes());
                }
                let take = dst.len().min(20);
                dst[..take].copy_from_slice(&bytes[..take]);
            };

            let off_a = blk * 20;
            store_block(acc_a_abcd, acc_a_e, &mut out[off_a..]);
            let off_b = (blk + 1) * 20;
            store_block(acc_b_abcd, acc_b_e, &mut out[off_b..]);
            blk += 2;
        }

        if blk < num_blocks {
            let u1 = hmac_sha1_u1(ipad_state, opad_state, salt, (blk + 1) as u32);
            let mut u_abcd = _mm_set_epi32(u1[0] as i32, u1[1] as i32, u1[2] as i32, u1[3] as i32);
            let mut u_e = _mm_set_epi32(u1[4] as i32, 0, 0, 0);
            let mut acc_abcd = u_abcd;
            let mut acc_e = u_e;

            for _ in 1..iterations {
                let (i_abcd, i_e) = sha1_compress_vecs(
                    ipad_abcd,
                    ipad_e,
                    u_abcd,
                    _mm_or_si128(u_e, pad_80),
                    zero,
                    len_672,
                );
                let (o_abcd, o_e) = sha1_compress_vecs(
                    opad_abcd,
                    opad_e,
                    i_abcd,
                    _mm_or_si128(i_e, pad_80),
                    zero,
                    len_672,
                );
                u_abcd = o_abcd;
                u_e = o_e;
                acc_abcd = _mm_xor_si128(acc_abcd, u_abcd);
                acc_e = _mm_xor_si128(acc_e, u_e);
            }

            let mut w = [0u32; 4];
            _mm_storeu_si128(w.as_mut_ptr() as *mut __m128i, acc_abcd);
            let words = [w[3], w[2], w[1], w[0], _mm_extract_epi32::<3>(acc_e) as u32];
            let mut bytes = [0u8; 20];
            for (i, &val) in words.iter().enumerate() {
                bytes[i * 4..i * 4 + 4].copy_from_slice(&val.to_be_bytes());
            }
            let off = blk * 20;
            let take = (out.len() - off).min(20);
            out[off..off + take].copy_from_slice(&bytes[..take]);
        }
    }
}

#[cfg(not(all(target_arch = "x86_64", target_feature = "sha", target_feature = "sse4.1")))]
fn pbkdf2_run_blocks_scalar(
    ipad_state: [u32; 5],
    opad_state: [u32; 5],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8],
) {
    let mut blk_buf = [0u8; 64];
    blk_buf[20] = 0x80;
    blk_buf[62] = 0x02;
    blk_buf[63] = 0xa0;

    for (blk_idx, chunk) in out.chunks_mut(20).enumerate() {
        let mut u = hmac_sha1_u1(ipad_state, opad_state, salt, (blk_idx + 1) as u32);
        let mut acc = u;
        for _ in 1..iterations {
            for (i, &w) in u.iter().enumerate() {
                blk_buf[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
            }
            let mut inner = ipad_state;
            sha1_compress(&mut inner, &blk_buf);
            for (i, &w) in inner.iter().enumerate() {
                blk_buf[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
            }
            let mut outer = opad_state;
            sha1_compress(&mut outer, &blk_buf);
            u = outer;
            for i in 0..5 {
                acc[i] ^= u[i];
            }
        }
        let mut bytes = [0u8; 20];
        for (i, &w) in acc.iter().enumerate() {
            bytes[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
}

pub fn pbkdf2_hmac_sha1(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) -> bool {
    if iterations == 0 {
        return false;
    }
    if out.is_empty() {
        return true;
    }
    let (ipad_state, opad_state) = hmac_sha1_midstates(password);
    #[cfg(all(target_arch = "x86_64", target_feature = "sha", target_feature = "sse4.1"))]
    {
        pbkdf2_run_blocks_shani(ipad_state, opad_state, salt, iterations, out);
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "sha", target_feature = "sse4.1")))]
    {
        pbkdf2_run_blocks_scalar(ipad_state, opad_state, salt, iterations, out);
    }
    true
}

pub fn rand_bytes(out: &mut [u8]) -> bool {
    let mut offset = 0usize;
    while offset < out.len() {
        let n = unsafe {
            libc::getrandom(
                out.as_mut_ptr().add(offset) as *mut c_void,
                out.len() - offset,
                0,
            )
        };
        if n > 0 {
            offset += n as usize;
        } else if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return false;
        } else {
            return false;
        }
    }
    true
}

#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

pub fn aes256_cbc_encrypt(key: &[u8; 32], iv: &[u8; 16], plain: &[u8]) -> Option<Vec<u8>> {
    let plain_len = c_int::try_from(plain.len()).ok()?;
    let ssl = openssl()?;
    with_cipher_ctx(ssl, |ctx| {
        let mut out = vec![0u8; plain.len().checked_add(32)?];
        let mut out_len1: c_int = 0;
        let mut out_len2: c_int = 0;
        let ok = unsafe {
            (ssl.evp_encrypt_init_ex)(
                ctx,
                (ssl.evp_aes_256_cbc)(),
                ptr::null_mut(),
                key.as_ptr(),
                iv.as_ptr(),
            ) == 1
                && (ssl.evp_encrypt_update)(
                    ctx,
                    out.as_mut_ptr(),
                    &mut out_len1,
                    plain.as_ptr(),
                    plain_len,
                ) == 1
                && (ssl.evp_encrypt_final_ex)(
                    ctx,
                    out.as_mut_ptr().add(out_len1 as usize),
                    &mut out_len2,
                ) == 1
        };
        if !ok {
            return None;
        }
        out.truncate((out_len1 + out_len2) as usize);
        Some(out)
    })
    .flatten()
}

pub fn aes256_cbc_decrypt(key: &[u8; 32], iv: &[u8; 16], cipher: &[u8]) -> Option<Vec<u8>> {
    if cipher.is_empty() || cipher.len() % 16 != 0 {
        return None;
    }
    let cipher_len = c_int::try_from(cipher.len()).ok()?;
    let ssl = openssl()?;
    with_cipher_ctx(ssl, |ctx| {
        let mut out = vec![0u8; cipher.len().checked_add(16)?];
        let mut out_len1: c_int = 0;
        let mut out_len2: c_int = 0;
        let ok = unsafe {
            (ssl.evp_decrypt_init_ex)(
                ctx,
                (ssl.evp_aes_256_cbc)(),
                ptr::null_mut(),
                key.as_ptr(),
                iv.as_ptr(),
            ) == 1
                && (ssl.evp_decrypt_update)(
                    ctx,
                    out.as_mut_ptr(),
                    &mut out_len1,
                    cipher.as_ptr(),
                    cipher_len,
                ) == 1
                && (ssl.evp_decrypt_final_ex)(
                    ctx,
                    out.as_mut_ptr().add(out_len1 as usize),
                    &mut out_len2,
                ) == 1
        };
        if !ok {
            return None;
        }
        out.truncate((out_len1 + out_len2) as usize);
        Some(out)
    })
    .flatten()
}

pub fn aes_gcm_encrypt(key: &[u8], nonce: &[u8; 12], plaintext: &[u8]) -> Option<Vec<u8>> {
    let plain_len = c_int::try_from(plaintext.len()).ok()?;
    let ssl = openssl()?;
    let cipher = match key.len() {
        16 => unsafe { (ssl.evp_aes_128_gcm)() },
        32 => unsafe { (ssl.evp_aes_256_gcm)() },
        _ => return None,
    };
    with_cipher_ctx(ssl, |ctx| {
        let mut out = vec![0u8; plaintext.len().checked_add(28)?];
        out[..12].copy_from_slice(nonce);
        let mut len1: c_int = 0;
        let mut len2: c_int = 0;
        let ok = unsafe {
            (ssl.evp_encrypt_init_ex)(ctx, cipher, ptr::null_mut(), ptr::null(), ptr::null()) == 1
                && (ssl.evp_cipher_ctx_ctrl)(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, ptr::null_mut()) == 1
                && (ssl.evp_encrypt_init_ex)(
                    ctx,
                    ptr::null(),
                    ptr::null_mut(),
                    key.as_ptr(),
                    nonce.as_ptr(),
                ) == 1
                && (ssl.evp_encrypt_update)(
                    ctx,
                    out.as_mut_ptr().add(12),
                    &mut len1,
                    plaintext.as_ptr(),
                    plain_len,
                ) == 1
                && (ssl.evp_encrypt_final_ex)(
                    ctx,
                    out.as_mut_ptr().add(12 + len1 as usize),
                    &mut len2,
                ) == 1
                && (ssl.evp_cipher_ctx_ctrl)(
                    ctx,
                    EVP_CTRL_GCM_GET_TAG,
                    16,
                    out.as_mut_ptr().add(12 + (len1 + len2) as usize) as *mut c_void,
                ) == 1
        };
        if !ok {
            return None;
        }
        out.truncate(12 + (len1 + len2) as usize + 16);
        Some(out)
    })
    .flatten()
}

pub fn aes_gcm_decrypt(key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 28 {
        return None;
    }
    let ssl = openssl()?;
    let cipher = match key.len() {
        16 => unsafe { (ssl.evp_aes_128_gcm)() },
        32 => unsafe { (ssl.evp_aes_256_gcm)() },
        _ => return None,
    };
    let nonce = &data[..12];
    let ct_len = data.len() - 28;
    let ct_len_c = c_int::try_from(ct_len).ok()?;
    let ct = &data[12..12 + ct_len];
    let tag = &data[12 + ct_len..];

    with_cipher_ctx(ssl, |ctx| {
        let mut out = vec![0u8; ct_len];
        let mut len1: c_int = 0;
        let mut len2: c_int = 0;
        let ok = unsafe {
            (ssl.evp_decrypt_init_ex)(ctx, cipher, ptr::null_mut(), ptr::null(), ptr::null()) == 1
                && (ssl.evp_cipher_ctx_ctrl)(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, ptr::null_mut()) == 1
                && (ssl.evp_decrypt_init_ex)(
                    ctx,
                    ptr::null(),
                    ptr::null_mut(),
                    key.as_ptr(),
                    nonce.as_ptr(),
                ) == 1
                && (ssl.evp_decrypt_update)(
                    ctx,
                    out.as_mut_ptr(),
                    &mut len1,
                    ct.as_ptr(),
                    ct_len_c,
                ) == 1
                && (ssl.evp_cipher_ctx_ctrl)(
                    ctx,
                    EVP_CTRL_GCM_SET_TAG,
                    16,
                    tag.as_ptr() as *mut c_void,
                ) == 1
                && (ssl.evp_decrypt_final_ex)(
                    ctx,
                    out.as_mut_ptr().add(len1 as usize),
                    &mut len2,
                ) == 1
        };
        if !ok {
            return None;
        }
        out.truncate((len1 + len2) as usize);
        Some(out)
    })
    .flatten()
}

pub struct EvpPrivateKey {
    ptr: *mut c_void,
    modulus_size: usize,
}

unsafe impl Send for EvpPrivateKey {}
unsafe impl Sync for EvpPrivateKey {}

impl Clone for EvpPrivateKey {
    fn clone(&self) -> Self {
        if let Some(ssl) = openssl() {
            unsafe {
                (ssl.evp_pkey_up_ref)(self.ptr);
            }
        }
        Self {
            ptr: self.ptr,
            modulus_size: self.modulus_size,
        }
    }
}

impl Drop for EvpPrivateKey {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            if let Some(ssl) = openssl() {
                unsafe {
                    (ssl.evp_pkey_free)(self.ptr);
                }
            }
        }
    }
}

impl std::fmt::Debug for EvpPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EvpPrivateKey")
            .field("modulus_size", &self.modulus_size)
            .finish()
    }
}

impl EvpPrivateKey {
    pub fn modulus_size(&self) -> usize {
        self.modulus_size
    }

    pub fn decrypt_pkcs1_v15(&self, chunk: &[u8]) -> Result<Vec<u8>, String> {
        let ssl = openssl().ok_or_else(|| "libcrypto unavailable".to_string())?;
        let ctx = unsafe { (ssl.evp_pkey_ctx_new)(self.ptr, ptr::null_mut()) };
        if ctx.is_null() {
            return Err("EVP_PKEY_CTX_new failed".to_string());
        }
        let res = unsafe {
            if (ssl.evp_pkey_decrypt_init)(ctx) <= 0 {
                Err("EVP_PKEY_decrypt_init failed".to_string())
            } else if (ssl.evp_pkey_ctx_ctrl)(
                ctx,
                -1,
                EVP_PKEY_OP_DECRYPT,
                EVP_PKEY_CTRL_RSA_PADDING,
                RSA_PKCS1_PADDING,
                ptr::null_mut(),
            ) <= 0
            {
                Err("Failed setting RSA PKCS1 padding".to_string())
            } else {
                let mut out_len: size_t = 0;
                if (ssl.evp_pkey_decrypt)(
                    ctx,
                    ptr::null_mut(),
                    &mut out_len,
                    chunk.as_ptr(),
                    chunk.len(),
                ) <= 0
                {
                    Err("RSA decrypt size query failed".to_string())
                } else {
                    let mut out = vec![0u8; out_len];
                    if (ssl.evp_pkey_decrypt)(
                        ctx,
                        out.as_mut_ptr(),
                        &mut out_len,
                        chunk.as_ptr(),
                        chunk.len(),
                    ) <= 0
                    {
                        Err("RSA PKCS1 block decryption failed".to_string())
                    } else {
                        out.truncate(out_len);
                        Ok(out)
                    }
                }
            }
        };
        unsafe { (ssl.evp_pkey_ctx_free)(ctx) };
        res
    }

    pub fn encrypt_pkcs1_v15(&self, plain: &[u8]) -> Result<Vec<u8>, String> {
        let ssl = openssl().ok_or_else(|| "libcrypto unavailable".to_string())?;
        let ctx = unsafe { (ssl.evp_pkey_ctx_new)(self.ptr, ptr::null_mut()) };
        if ctx.is_null() {
            return Err("EVP_PKEY_CTX_new failed".to_string());
        }
        let res = unsafe {
            if (ssl.evp_pkey_encrypt_init)(ctx) <= 0 {
                Err("EVP_PKEY_encrypt_init failed".to_string())
            } else if (ssl.evp_pkey_ctx_ctrl)(
                ctx,
                -1,
                EVP_PKEY_OP_ENCRYPT,
                EVP_PKEY_CTRL_RSA_PADDING,
                RSA_PKCS1_PADDING,
                ptr::null_mut(),
            ) <= 0
            {
                Err("Failed setting RSA PKCS1 padding".to_string())
            } else {
                let mut out_len: size_t = 0;
                if (ssl.evp_pkey_encrypt)(
                    ctx,
                    ptr::null_mut(),
                    &mut out_len,
                    plain.as_ptr(),
                    plain.len(),
                ) <= 0
                {
                    Err("RSA encrypt size query failed".to_string())
                } else {
                    let mut out = vec![0u8; out_len];
                    if (ssl.evp_pkey_encrypt)(
                        ctx,
                        out.as_mut_ptr(),
                        &mut out_len,
                        plain.as_ptr(),
                        plain.len(),
                    ) <= 0
                    {
                        Err("RSA PKCS1 encryption failed".to_string())
                    } else {
                        out.truncate(out_len);
                        Ok(out)
                    }
                }
            }
        };
        unsafe { (ssl.evp_pkey_ctx_free)(ctx) };
        res
    }

    pub fn generate_rsa(bits: u32) -> Result<Self, String> {
        let ssl = openssl().ok_or_else(|| "libcrypto unavailable".to_string())?;
        let pkey = unsafe {
            (ssl.evp_pkey_q_keygen)(
                ptr::null_mut(),
                ptr::null(),
                b"RSA\0".as_ptr() as *const c_char,
                bits as size_t,
            )
        };
        if pkey.is_null() {
            return Err("EVP_PKEY_Q_keygen failed".to_string());
        }
        let sz = unsafe { (ssl.evp_pkey_get_size)(pkey) };
        if sz <= 0 {
            unsafe { (ssl.evp_pkey_free)(pkey) };
            return Err("Invalid RSA modulus size".to_string());
        }
        Ok(Self {
            ptr: pkey,
            modulus_size: sz as usize,
        })
    }
}

pub fn pkcs12_parse_rsa_and_spki_sha1(
    p12_der: &[u8],
    password: &str,
) -> Result<(EvpPrivateKey, [u8; 20]), String> {
    let ssl = openssl().ok_or_else(|| "libcrypto unavailable".to_string())?;
    let mut ptr_in = p12_der.as_ptr();
    let p12 = unsafe { (ssl.d2i_pkcs12)(ptr::null_mut(), &mut ptr_in, p12_der.len() as c_long) };
    if p12.is_null() {
        return Err("Failed parsing PKCS#12 archive.".to_string());
    }
    let pass_c = CString::new(password).map_err(|_| "Invalid PKCS#12 password.".to_string())?;
    let mut pkey: *mut c_void = ptr::null_mut();
    let mut cert: *mut c_void = ptr::null_mut();
    let ok = unsafe {
        (ssl.pkcs12_parse)(p12, pass_c.as_ptr(), &mut pkey, &mut cert, ptr::null_mut())
    };
    unsafe { (ssl.pkcs12_free)(p12) };
    if ok != 1 || pkey.is_null() || cert.is_null() {
        if !pkey.is_null() {
            unsafe { (ssl.evp_pkey_free)(pkey) };
        }
        if !cert.is_null() {
            unsafe { (ssl.x509_free)(cert) };
        }
        return Err("PKCS#12 parse failed or missing key/certificate.".to_string());
    }

    let bitstr = unsafe { (ssl.x509_get0_pubkey_bitstr)(cert) };
    let hash = if bitstr.is_null() || unsafe { (*bitstr).data.is_null() || (*bitstr).length <= 0 } {
        unsafe {
            (ssl.evp_pkey_free)(pkey);
            (ssl.x509_free)(cert);
        }
        return Err("Failed extracting X.509 SPKI bitstring.".to_string());
    } else {
        let slice = unsafe {
            std::slice::from_raw_parts((*bitstr).data, (*bitstr).length as usize)
        };
        sha1(slice)
    };
    unsafe { (ssl.x509_free)(cert) };

    let modulus_size = unsafe { (ssl.evp_pkey_get_size)(pkey) };
    if modulus_size <= 0 {
        unsafe { (ssl.evp_pkey_free)(pkey) };
        return Err("Invalid RSA private key modulus size.".to_string());
    }

    Ok((
        EvpPrivateKey {
            ptr: pkey,
            modulus_size: modulus_size as usize,
        },
        hash,
    ))
}
