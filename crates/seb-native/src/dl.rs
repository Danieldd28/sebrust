use libc::{c_char, c_void};
use std::ptr;

pub struct DynLib {
    handle: *mut c_void,
}

unsafe impl Send for DynLib {}
unsafe impl Sync for DynLib {}

impl DynLib {
    pub fn open_any(names: &[&[u8]]) -> Option<Self> {
        for name in names {
            let h = unsafe { libc::dlopen(name.as_ptr() as *const c_char, libc::RTLD_LAZY | libc::RTLD_LOCAL) };
            if !h.is_null() {
                return Some(Self { handle: h });
            }
        }
        None
    }

    pub unsafe fn sym<T: Copy>(&self, name: &[u8]) -> Option<T> {
        let p = libc::dlsym(self.handle, name.as_ptr() as *const c_char);
        if p.is_null() {
            return None;
        }
        Some(ptr::read(&p as *const *mut c_void as *const T))
    }
}
