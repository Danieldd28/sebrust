use libc::{c_char, c_int, c_uint, c_ulong, c_void, size_t};
use seb_filter::{FilterConfig, FilterDecision, RequestFilter, ResourceType};
use seb_native::crypto::sha256_two_hex_cstr;
use seb_native::url::same_host_fast;
use serde::{Deserialize, Serialize};
use std::ffi::{CStr, CString};
use std::sync::Arc;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebExtensionInitConfig {
    pub send_configuration_key: bool,
    pub send_browser_exam_key: bool,
    pub configuration_key: String,
    pub browser_exam_key: String,
    pub accept_language: String,
    pub filter: FilterConfig,
}

struct ExtensionState {
    send_configuration_key: bool,
    send_browser_exam_key: bool,
    configuration_key: String,
    browser_exam_key: String,
    accept_language_c: Option<CString>,
    filter: RequestFilter,
}

#[link(name = "webkit2gtk-4.1")]
#[link(name = "soup-3.0")]
#[link(name = "gobject-2.0")]
#[link(name = "glib-2.0")]
extern "C" {
    fn g_variant_get_string(value: *mut c_void, length: *mut size_t) -> *const c_char;
    fn g_signal_connect_data(
        instance: *mut c_void,
        detailed_signal: *const c_char,
        c_handler: *const c_void,
        data: *mut c_void,
        destroy_data: *const c_void,
        connect_flags: c_uint,
    ) -> c_ulong;

    fn webkit_web_page_get_uri(web_page: *mut c_void) -> *const c_char;
    fn webkit_web_page_get_main_frame(web_page: *mut c_void) -> *mut c_void;
    fn webkit_frame_get_uri(frame: *mut c_void) -> *const c_char;
    fn webkit_uri_request_get_uri(request: *mut c_void) -> *const c_char;
    fn webkit_uri_request_get_http_headers(request: *mut c_void) -> *mut c_void;
    fn soup_message_headers_get_one(hdrs: *mut c_void, name: *const c_char) -> *const c_char;
    fn soup_message_headers_replace(hdrs: *mut c_void, name: *const c_char, value: *const c_char);
}

#[inline]
fn url_without_fragment(url: &str) -> &str {
    match url.find('#') {
        Some(idx) => &url[..idx],
        None => url,
    }
}

unsafe fn is_main_frame_request(
    page: *mut c_void,
    request: *mut c_void,
    _redirect_response: *mut c_void,
    uri: &str,
    page_uri: &str,
) -> bool {
    if page_uri.is_empty() || page_uri == uri {
        return true;
    }
    let headers = webkit_uri_request_get_http_headers(request);
    if !headers.is_null() {
        let dest_ptr =
            soup_message_headers_get_one(headers, b"Sec-Fetch-Dest\0".as_ptr() as *const c_char);
        if !dest_ptr.is_null() {
            if let Ok(dest) = CStr::from_ptr(dest_ptr).to_str() {
                return dest.eq_ignore_ascii_case("document");
            }
        }
    }
    if !page.is_null() {
        let main_frame = webkit_web_page_get_main_frame(page);
        if !main_frame.is_null() {
            let mf_ptr = webkit_frame_get_uri(main_frame);
            if !mf_ptr.is_null() {
                if let Ok(mf_uri) = CStr::from_ptr(mf_ptr).to_str() {
                    if mf_uri.is_empty() || mf_uri == uri {
                        return true;
                    }
                }
            }
        }
    }
    if !headers.is_null() {
        let accept_ptr =
            soup_message_headers_get_one(headers, b"Accept\0".as_ptr() as *const c_char);
        if !accept_ptr.is_null() {
            if let Ok(accept) = CStr::from_ptr(accept_ptr).to_str() {
                if accept.contains("text/html") {
                    return true;
                }
            }
        }
    }
    false
}

unsafe extern "C" fn on_send_request(
    page: *mut c_void,
    request: *mut c_void,
    redirect_response: *mut c_void,
    user_data: *mut c_void,
) -> c_int {
    if request.is_null() || user_data.is_null() {
        return 0;
    }
    let state = &*(user_data as *const ExtensionState);

    let uri_ptr = webkit_uri_request_get_uri(request);
    if uri_ptr.is_null() {
        return 0;
    }
    let Ok(uri) = CStr::from_ptr(uri_ptr).to_str() else {
        return 0;
    };

    if uri
        .as_bytes()
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"mailto:"))
    {
        return 1;
    }

    let page_uri_ptr = if page.is_null() {
        std::ptr::null()
    } else {
        webkit_web_page_get_uri(page)
    };
    let page_uri = if page_uri_ptr.is_null() {
        ""
    } else {
        CStr::from_ptr(page_uri_ptr).to_str().unwrap_or("")
    };

    let is_main = is_main_frame_request(page, request, redirect_response, uri, page_uri);
    let rtype = if is_main {
        ResourceType::MainFrame
    } else {
        ResourceType::Other
    };

    if state.filter.evaluate(uri, rtype) == FilterDecision::Block {
        return 1;
    }

    if uri.starts_with("http://") || uri.starts_with("https://") {
        let headers = webkit_uri_request_get_http_headers(request);
        if !headers.is_null() {
            if is_main || same_host_fast(page_uri, uri) {
                let base_url = url_without_fragment(uri).as_bytes();
                if state.send_configuration_key && !state.configuration_key.is_empty() {
                    let hash = sha256_two_hex_cstr(base_url, state.configuration_key.as_bytes());
                    soup_message_headers_replace(
                        headers,
                        b"X-SafeExamBrowser-ConfigKeyHash\0".as_ptr() as *const c_char,
                        hash.as_ptr() as *const c_char,
                    );
                }
                if state.send_browser_exam_key && !state.browser_exam_key.is_empty() {
                    let hash = sha256_two_hex_cstr(base_url, state.browser_exam_key.as_bytes());
                    soup_message_headers_replace(
                        headers,
                        b"X-SafeExamBrowser-RequestHash\0".as_ptr() as *const c_char,
                        hash.as_ptr() as *const c_char,
                    );
                }
            }
            if let Some(ref lang) = state.accept_language_c {
                soup_message_headers_replace(
                    headers,
                    b"Accept-Language\0".as_ptr() as *const c_char,
                    lang.as_ptr(),
                );
            }
        }
    }

    0
}

unsafe extern "C" fn on_page_created(
    _extension: *mut c_void,
    page: *mut c_void,
    user_data: *mut c_void,
) {
    if page.is_null() || user_data.is_null() {
        return;
    }
    g_signal_connect_data(
        page,
        b"send-request\0".as_ptr() as *const c_char,
        on_send_request as *const c_void,
        user_data,
        std::ptr::null(),
        0,
    );
}

#[no_mangle]
pub unsafe extern "C" fn webkit_web_extension_initialize_with_user_data(
    extension: *mut c_void,
    user_data: *mut c_void,
) {
    if extension.is_null() {
        return;
    }
    let cfg: WebExtensionInitConfig = if user_data.is_null() {
        WebExtensionInitConfig::default()
    } else {
        let mut len: size_t = 0;
        let ptr = g_variant_get_string(user_data, &mut len);
        if ptr.is_null() {
            WebExtensionInitConfig::default()
        } else {
            let bytes = std::slice::from_raw_parts(ptr as *const u8, len);
            std::str::from_utf8(bytes)
                .ok()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_default()
        }
    };

    let accept_language_c = if cfg.accept_language.is_empty() {
        None
    } else {
        CString::new(cfg.accept_language.as_str()).ok()
    };

    let state = Arc::new(ExtensionState {
        send_configuration_key: cfg.send_configuration_key,
        send_browser_exam_key: cfg.send_browser_exam_key,
        configuration_key: cfg.configuration_key,
        browser_exam_key: cfg.browser_exam_key,
        accept_language_c,
        filter: RequestFilter::new(&cfg.filter),
    });
    let raw_state = Arc::into_raw(state) as *mut c_void;

    g_signal_connect_data(
        extension,
        b"page-created\0".as_ptr() as *const c_char,
        on_page_created as *const c_void,
        raw_state,
        std::ptr::null(),
        0,
    );
}
