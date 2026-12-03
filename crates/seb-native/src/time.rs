use std::ffi::CString;

pub fn format_local_time(fmt: &str) -> String {
    let Ok(fmt_c) = CString::new(fmt) else {
        return String::new();
    };
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&now, &mut tm).is_null() {
            return String::new();
        }
        let mut buf = [0u8; 128];
        let n = libc::strftime(
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            fmt_c.as_ptr(),
            &tm,
        );
        if n == 0 {
            return String::new();
        }
        String::from_utf8_lossy(&buf[..n]).into_owned()
    }
}
