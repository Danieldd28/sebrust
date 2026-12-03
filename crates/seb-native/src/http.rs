use crate::dl::DynLib;
use libc::{c_char, c_int, c_long, c_void, size_t};
use std::ffi::{CStr, CString};
use std::ptr;
use std::sync::OnceLock;
use std::time::Duration;

const CURLE_OK: c_int = 0;
const CURL_GLOBAL_DEFAULT: c_long = 3;
const CURLOPT_WRITEDATA: c_int = 10001;
const CURLOPT_URL: c_int = 10002;
const CURLOPT_POSTFIELDS: c_int = 10015;
const CURLOPT_USERAGENT: c_int = 10018;
const CURLOPT_HTTPHEADER: c_int = 10023;
const CURLOPT_HEADERDATA: c_int = 10029;
const CURLOPT_CUSTOMREQUEST: c_int = 10036;
const CURLOPT_NOBODY: c_int = 44;
const CURLOPT_POST: c_int = 47;
const CURLOPT_FOLLOWLOCATION: c_int = 52;
const CURLOPT_NOSIGNAL: c_int = 99;
const CURLOPT_ACCEPT_ENCODING: c_int = 10102;
const CURLOPT_TIMEOUT_MS: c_int = 155;
const CURLOPT_CONNECTTIMEOUT_MS: c_int = 156;
const CURLOPT_WRITEFUNCTION: c_int = 20011;
const CURLOPT_HEADERFUNCTION: c_int = 20079;
const CURLOPT_POSTFIELDSIZE_LARGE: c_int = 30120;
const CURLINFO_RESPONSE_CODE: c_int = 2097154;

struct CurlFns {
    _lib: DynLib,
    global_init: unsafe extern "C" fn(c_long) -> c_int,
    easy_init: unsafe extern "C" fn() -> *mut c_void,
    easy_reset: unsafe extern "C" fn(*mut c_void),
    easy_cleanup: unsafe extern "C" fn(*mut c_void),
    easy_setopt: unsafe extern "C" fn(*mut c_void, c_int, ...) -> c_int,
    easy_perform: unsafe extern "C" fn(*mut c_void) -> c_int,
    easy_getinfo: unsafe extern "C" fn(*mut c_void, c_int, ...) -> c_int,
    easy_strerror: unsafe extern "C" fn(c_int) -> *const c_char,
    slist_append: unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void,
    slist_free_all: unsafe extern "C" fn(*mut c_void),
}

static CURL: OnceLock<Option<CurlFns>> = OnceLock::new();

fn curl() -> Option<&'static CurlFns> {
    CURL.get_or_init(|| {
        let lib = DynLib::open_any(&[b"libcurl.so.4\0", b"libcurl.so\0"])?;
        let fns = unsafe {
            CurlFns {
                global_init: lib.sym(b"curl_global_init\0")?,
                easy_init: lib.sym(b"curl_easy_init\0")?,
                easy_reset: lib.sym(b"curl_easy_reset\0")?,
                easy_cleanup: lib.sym(b"curl_easy_cleanup\0")?,
                easy_setopt: lib.sym(b"curl_easy_setopt\0")?,
                easy_perform: lib.sym(b"curl_easy_perform\0")?,
                easy_getinfo: lib.sym(b"curl_easy_getinfo\0")?,
                easy_strerror: lib.sym(b"curl_easy_strerror\0")?,
                slist_append: lib.sym(b"curl_slist_append\0")?,
                slist_free_all: lib.sym(b"curl_slist_free_all\0")?,
                _lib: lib,
            }
        };
        unsafe {
            (fns.global_init)(CURL_GLOBAL_DEFAULT);
        }
        Some(fns)
    })
    .as_ref()
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .rev()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn content_type(&self) -> &str {
        self.header("content-type").unwrap_or("")
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

#[derive(Debug)]
pub enum HttpError {
    Status(u16, HttpResponse),
    Transport(String),
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HttpError::Status(code, _) => write!(f, "HTTP status {code}"),
            HttpError::Transport(msg) => f.write_str(msg),
        }
    }
}

struct WriteState {
    buf: Vec<u8>,
    max_bytes: usize,
}

unsafe extern "C" fn write_cb(
    ptr: *const c_char,
    size: size_t,
    nmemb: size_t,
    userdata: *mut c_void,
) -> size_t {
    let total = size.saturating_mul(nmemb);
    if total == 0 || userdata.is_null() {
        return 0;
    }
    let state = &mut *(userdata as *mut WriteState);
    let remaining = state.max_bytes.saturating_sub(state.buf.len());
    let to_copy = total.min(remaining);
    if to_copy > 0 {
        let slice = std::slice::from_raw_parts(ptr as *const u8, to_copy);
        state.buf.extend_from_slice(slice);
    }
    if to_copy < total {
        return 0;
    }
    total
}

unsafe extern "C" fn header_cb(
    ptr: *const c_char,
    size: size_t,
    nmemb: size_t,
    userdata: *mut c_void,
) -> size_t {
    let total = size.saturating_mul(nmemb);
    if total == 0 || userdata.is_null() {
        return 0;
    }
    let headers = &mut *(userdata as *mut Vec<(String, String)>);
    let slice = std::slice::from_raw_parts(ptr as *const u8, total);
    if let Ok(line) = std::str::from_utf8(slice) {
        let trimmed = line.trim();
        if trimmed.starts_with("HTTP/") {
            headers.clear();
        } else if let Some((k, v)) = trimmed.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    total
}

pub struct HttpClient {
    handle: *mut c_void,
    timeout_ms: c_long,
    connect_timeout_ms: c_long,
    follow_redirects: bool,
    max_body_bytes: usize,
}

unsafe impl Send for HttpClient {}

impl HttpClient {
    pub fn new(timeout: Duration, follow_redirects: bool) -> Self {
        let handle = curl()
            .map(|c| unsafe { (c.easy_init)() })
            .unwrap_or(ptr::null_mut());
        Self {
            handle,
            timeout_ms: timeout.as_millis().min(i64::MAX as u128) as c_long,
            connect_timeout_ms: timeout.min(Duration::from_secs(10)).as_millis() as c_long,
            follow_redirects,
            max_body_bytes: 64 * 1024 * 1024,
        }
    }

    pub fn with_max_body(mut self, max_bytes: usize) -> Self {
        self.max_body_bytes = max_bytes;
        self
    }

    pub fn request(
        &mut self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, HttpError> {
        let c = curl().ok_or_else(|| HttpError::Transport("libcurl unavailable".to_string()))?;
        if self.handle.is_null() {
            return Err(HttpError::Transport("libcurl init failed".to_string()));
        }
        let url_c = CString::new(url)
            .map_err(|_| HttpError::Transport("Invalid URL containing NUL".to_string()))?;
        let method_upper = method.to_ascii_uppercase();
        let method_c = CString::new(method_upper.as_str())
            .map_err(|_| HttpError::Transport("Invalid HTTP method".to_string()))?;

        let mut slist: *mut c_void = ptr::null_mut();
        for (k, v) in headers {
            if let Ok(line) = CString::new(format!("{k}: {v}")) {
                slist = unsafe { (c.slist_append)(slist, line.as_ptr()) };
            }
        }
        if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("Expect")) {
            slist = unsafe { (c.slist_append)(slist, b"Expect:\0".as_ptr() as *const c_char) };
        }

        let mut write_state = WriteState {
            buf: Vec::new(),
            max_bytes: self.max_body_bytes,
        };
        let mut resp_headers: Vec<(String, String)> = Vec::new();

        let rc = unsafe {
            (c.easy_reset)(self.handle);
            (c.easy_setopt)(self.handle, CURLOPT_URL, url_c.as_ptr());
            match method_upper.as_str() {
                "GET" => {
                    if body.is_some() {
                        (c.easy_setopt)(self.handle, CURLOPT_CUSTOMREQUEST, method_c.as_ptr());
                    }
                }
                "HEAD" => {
                    (c.easy_setopt)(self.handle, CURLOPT_NOBODY, 1 as c_long);
                }
                "POST" => {
                    (c.easy_setopt)(self.handle, CURLOPT_POST, 1 as c_long);
                    if body.is_none() {
                        (c.easy_setopt)(self.handle, CURLOPT_POSTFIELDS, b"\0".as_ptr());
                        (c.easy_setopt)(self.handle, CURLOPT_POSTFIELDSIZE_LARGE, 0i64);
                    }
                }
                _ => {
                    (c.easy_setopt)(self.handle, CURLOPT_CUSTOMREQUEST, method_c.as_ptr());
                }
            }
            (c.easy_setopt)(
                self.handle,
                CURLOPT_FOLLOWLOCATION,
                if self.follow_redirects { 1 as c_long } else { 0 as c_long },
            );
            (c.easy_setopt)(self.handle, CURLOPT_NOSIGNAL, 1 as c_long);
            (c.easy_setopt)(
                self.handle,
                CURLOPT_ACCEPT_ENCODING,
                b"gzip\0".as_ptr() as *const c_char,
            );
            (c.easy_setopt)(
                self.handle,
                CURLOPT_USERAGENT,
                b"SEB/3.10.2 (Linux)\0".as_ptr() as *const c_char,
            );
            (c.easy_setopt)(self.handle, CURLOPT_TIMEOUT_MS, self.timeout_ms);
            (c.easy_setopt)(
                self.handle,
                CURLOPT_CONNECTTIMEOUT_MS,
                self.connect_timeout_ms,
            );
            if !slist.is_null() {
                (c.easy_setopt)(self.handle, CURLOPT_HTTPHEADER, slist);
            }
            if let Some(payload) = body {
                (c.easy_setopt)(self.handle, CURLOPT_POSTFIELDS, payload.as_ptr());
                (c.easy_setopt)(
                    self.handle,
                    CURLOPT_POSTFIELDSIZE_LARGE,
                    payload.len() as i64,
                );
            }
            (c.easy_setopt)(
                self.handle,
                CURLOPT_WRITEFUNCTION,
                write_cb as *const c_void,
            );
            (c.easy_setopt)(
                self.handle,
                CURLOPT_WRITEDATA,
                &mut write_state as *mut WriteState as *mut c_void,
            );
            (c.easy_setopt)(
                self.handle,
                CURLOPT_HEADERFUNCTION,
                header_cb as *const c_void,
            );
            (c.easy_setopt)(
                self.handle,
                CURLOPT_HEADERDATA,
                &mut resp_headers as *mut Vec<(String, String)> as *mut c_void,
            );
            (c.easy_perform)(self.handle)
        };

        if !slist.is_null() {
            unsafe { (c.slist_free_all)(slist) };
        }

        if rc != CURLE_OK {
            let err_str = unsafe {
                let p = (c.easy_strerror)(rc);
                if p.is_null() {
                    format!("curl error {rc}")
                } else {
                    CStr::from_ptr(p).to_string_lossy().into_owned()
                }
            };
            return Err(HttpError::Transport(err_str));
        }

        let mut code: c_long = 0;
        unsafe {
            (c.easy_getinfo)(self.handle, CURLINFO_RESPONSE_CODE, &mut code);
        }
        let status = code as u16;
        let resp = HttpResponse {
            status,
            headers: resp_headers,
            body: write_state.buf,
        };
        if status >= 400 {
            Err(HttpError::Status(status, resp))
        } else {
            Ok(resp)
        }
    }
}

impl Drop for HttpClient {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            if let Some(c) = curl() {
                unsafe {
                    (c.easy_cleanup)(self.handle);
                }
            }
        }
    }
}
