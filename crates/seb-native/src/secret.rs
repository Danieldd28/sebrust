use crate::dl::DynLib;
use libc::{c_char, c_int, c_uint, c_void};
use std::ffi::{CStr, CString};
use std::ptr;
use std::sync::OnceLock;

const SECRET_SCHEMA_NONE: c_int = 0;
const SECRET_SCHEMA_ATTRIBUTE_STRING: c_int = 0;
const SECRET_SEARCH_ALL: c_uint = 2;
const SECRET_SEARCH_UNLOCK: c_uint = 4;
const SECRET_SEARCH_LOAD_SECRETS: c_uint = 8;

#[repr(C)]
#[derive(Copy, Clone)]
struct SecretSchemaAttribute {
    name: *const c_char,
    attr_type: c_int,
}

#[repr(C)]
struct SecretSchema {
    name: *const c_char,
    flags: c_int,
    attributes: [SecretSchemaAttribute; 32],
    reserved: c_int,
    reserved1: *mut c_void,
    reserved2: *mut c_void,
    reserved3: *mut c_void,
    reserved4: *mut c_void,
    reserved5: *mut c_void,
    reserved6: *mut c_void,
    reserved7: *mut c_void,
}

#[repr(C)]
struct GList {
    data: *mut c_void,
    next: *mut GList,
    prev: *mut GList,
}

struct SecretFns {
    _lib_secret: DynLib,
    _lib_glib: DynLib,
    _lib_gobj: DynLib,
    password_store_sync: unsafe extern "C" fn(
        *const SecretSchema,
        *const c_char,
        *const c_char,
        *const c_char,
        *mut c_void,
        *mut *mut c_void,
        ...
    ) -> c_int,
    service_search_sync: unsafe extern "C" fn(
        *mut c_void,
        *const SecretSchema,
        *mut c_void,
        c_uint,
        *mut c_void,
        *mut *mut c_void,
    ) -> *mut GList,
    item_get_secret: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    value_get_text: unsafe extern "C" fn(*mut c_void) -> *const c_char,
    value_unref: unsafe extern "C" fn(*mut c_void),
    g_hash_table_new: unsafe extern "C" fn(*const c_void, *const c_void) -> *mut c_void,
    g_hash_table_unref: unsafe extern "C" fn(*mut c_void),
    g_str_hash: *const c_void,
    g_str_equal: *const c_void,
    g_list_free: unsafe extern "C" fn(*mut GList),
    g_object_unref: unsafe extern "C" fn(*mut c_void),
    g_error_free: unsafe extern "C" fn(*mut c_void),
}

unsafe impl Send for SecretFns {}
unsafe impl Sync for SecretFns {}

static SECRET_LIB: OnceLock<Option<SecretFns>> = OnceLock::new();

fn secret_fns() -> Option<&'static SecretFns> {
    SECRET_LIB
        .get_or_init(|| {
            let lib_secret = DynLib::open_any(&[b"libsecret-1.so.0\0", b"libsecret-1.so\0"])?;
            let lib_glib = DynLib::open_any(&[b"libglib-2.0.so.0\0", b"libglib-2.0.so\0"])?;
            let lib_gobj = DynLib::open_any(&[b"libgobject-2.0.so.0\0", b"libgobject-2.0.so\0"])?;
            unsafe {
                Some(SecretFns {
                    password_store_sync: lib_secret.sym(b"secret_password_store_sync\0")?,
                    service_search_sync: lib_secret.sym(b"secret_service_search_sync\0")?,
                    item_get_secret: lib_secret.sym(b"secret_item_get_secret\0")?,
                    value_get_text: lib_secret.sym(b"secret_value_get_text\0")?,
                    value_unref: lib_secret.sym(b"secret_value_unref\0")?,
                    g_hash_table_new: lib_glib.sym(b"g_hash_table_new\0")?,
                    g_hash_table_unref: lib_glib.sym(b"g_hash_table_unref\0")?,
                    g_str_hash: lib_glib.sym(b"g_str_hash\0")?,
                    g_str_equal: lib_glib.sym(b"g_str_equal\0")?,
                    g_list_free: lib_glib.sym(b"g_list_free\0")?,
                    g_object_unref: lib_gobj.sym(b"g_object_unref\0")?,
                    g_error_free: lib_glib.sym(b"g_error_free\0")?,
                    _lib_secret: lib_secret,
                    _lib_glib: lib_glib,
                    _lib_gobj: lib_gobj,
                })
            }
        })
        .as_ref()
}

fn build_identity_schema() -> SecretSchema {
    let mut attrs = [SecretSchemaAttribute {
        name: ptr::null(),
        attr_type: 0,
    }; 32];
    attrs[0] = SecretSchemaAttribute {
        name: b"public-key-sha1\0".as_ptr() as *const c_char,
        attr_type: SECRET_SCHEMA_ATTRIBUTE_STRING,
    };
    SecretSchema {
        name: b"org.safeexambrowser.seb.identity\0".as_ptr() as *const c_char,
        flags: SECRET_SCHEMA_NONE,
        attributes: attrs,
        reserved: 0,
        reserved1: ptr::null_mut(),
        reserved2: ptr::null_mut(),
        reserved3: ptr::null_mut(),
        reserved4: ptr::null_mut(),
        reserved5: ptr::null_mut(),
        reserved6: ptr::null_mut(),
        reserved7: ptr::null_mut(),
    }
}

pub fn load_identity_secrets() -> Vec<String> {
    let mut results = Vec::new();
    let Some(s) = secret_fns() else {
        return results;
    };
    let schema = build_identity_schema();
    unsafe {
        let table = (s.g_hash_table_new)(s.g_str_hash, s.g_str_equal);
        if table.is_null() {
            return results;
        }
        let mut err: *mut c_void = ptr::null_mut();
        let list = (s.service_search_sync)(
            ptr::null_mut(),
            &schema,
            table,
            SECRET_SEARCH_ALL | SECRET_SEARCH_UNLOCK | SECRET_SEARCH_LOAD_SECRETS,
            ptr::null_mut(),
            &mut err,
        );
        (s.g_hash_table_unref)(table);
        if !err.is_null() {
            (s.g_error_free)(err);
        }
        let mut node = list;
        while !node.is_null() {
            let item = (*node).data;
            if !item.is_null() {
                let val = (s.item_get_secret)(item);
                if !val.is_null() {
                    let txt = (s.value_get_text)(val);
                    if !txt.is_null() {
                        if let Ok(text) = CStr::from_ptr(txt).to_str() {
                            results.push(text.to_string());
                        }
                    }
                    (s.value_unref)(val);
                }
                (s.g_object_unref)(item);
            }
            node = (*node).next;
        }
        if !list.is_null() {
            (s.g_list_free)(list);
        }
    }
    results
}

pub fn store_identity_secret(label: &str, hex_hash: &str, secret_b64: &str) -> bool {
    let Some(s) = secret_fns() else {
        return false;
    };
    let (Ok(label_c), Ok(hash_c), Ok(secret_c)) = (
        CString::new(label),
        CString::new(hex_hash),
        CString::new(secret_b64),
    ) else {
        return false;
    };
    let schema = build_identity_schema();
    let mut err: *mut c_void = ptr::null_mut();
    let ok = unsafe {
        (s.password_store_sync)(
            &schema,
            b"default\0".as_ptr() as *const c_char,
            label_c.as_ptr(),
            secret_c.as_ptr(),
            ptr::null_mut(),
            &mut err,
            b"public-key-sha1\0".as_ptr() as *const c_char,
            hash_c.as_ptr(),
            ptr::null::<c_char>(),
        )
    };
    if !err.is_null() {
        unsafe { (s.g_error_free)(err) };
    }
    ok != 0
}
