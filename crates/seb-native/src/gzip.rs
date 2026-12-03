use libc::{c_char, c_int, c_uchar, c_uint, c_ulong, c_void};
use std::ptr;

const Z_OK: c_int = 0;
const Z_STREAM_END: c_int = 1;
const Z_BUF_ERROR: c_int = -5;
const Z_NO_FLUSH: c_int = 0;
const Z_FINISH: c_int = 4;
const Z_DEFLATED: c_int = 8;
const Z_DEFAULT_COMPRESSION: c_int = -1;
const Z_DEFAULT_STRATEGY: c_int = 0;
const ZLIB_VERSION: &[u8] = b"1.3.2\0";
const MAX_GZIP_OUTPUT_BYTES: usize = 256 * 1024 * 1024;

#[repr(C)]
struct ZStream {
    next_in: *const c_uchar,
    avail_in: c_uint,
    total_in: c_ulong,
    next_out: *mut c_uchar,
    avail_out: c_uint,
    total_out: c_ulong,
    msg: *const c_char,
    state: *mut c_void,
    zalloc: *const c_void,
    zfree: *const c_void,
    opaque: *mut c_void,
    data_type: c_int,
    adler: c_ulong,
    reserved: c_ulong,
}

#[link(name = "z")]
extern "C" {
    fn deflateInit2_(
        strm: *mut ZStream,
        level: c_int,
        method: c_int,
        window_bits: c_int,
        mem_level: c_int,
        strategy: c_int,
        version: *const c_char,
        stream_size: c_int,
    ) -> c_int;
    fn deflate(strm: *mut ZStream, flush: c_int) -> c_int;
    fn deflateEnd(strm: *mut ZStream) -> c_int;
    fn inflateInit2_(
        strm: *mut ZStream,
        window_bits: c_int,
        version: *const c_char,
        stream_size: c_int,
    ) -> c_int;
    fn inflate(strm: *mut ZStream, flush: c_int) -> c_int;
    fn inflateEnd(strm: *mut ZStream) -> c_int;
}

impl Default for ZStream {
    fn default() -> Self {
        Self {
            next_in: ptr::null(),
            avail_in: 0,
            total_in: 0,
            next_out: ptr::null_mut(),
            avail_out: 0,
            total_out: 0,
            msg: ptr::null(),
            state: ptr::null_mut(),
            zalloc: ptr::null(),
            zfree: ptr::null(),
            opaque: ptr::null_mut(),
            data_type: 0,
            adler: 0,
            reserved: 0,
        }
    }
}

#[inline]
pub fn gzip_is_compressed(data: &[u8]) -> bool {
    data.len() >= 3 && data[0] == 0x1f && data[1] == 0x8b && data[2] == 0x08
}

pub fn gzip_compress(data: &[u8]) -> Option<Vec<u8>> {
    let in_len = c_uint::try_from(data.len()).ok()?;
    let mut strm = ZStream::default();
    let init_rc = unsafe {
        deflateInit2_(
            &mut strm,
            Z_DEFAULT_COMPRESSION,
            Z_DEFLATED,
            15 + 16,
            8,
            Z_DEFAULT_STRATEGY,
            ZLIB_VERSION.as_ptr() as *const c_char,
            std::mem::size_of::<ZStream>() as c_int,
        )
    };
    if init_rc != Z_OK {
        return None;
    }

    let mut out = vec![0u8; data.len().saturating_add(64)];
    strm.next_in = data.as_ptr();
    strm.avail_in = in_len;

    loop {
        let produced = strm.total_out as usize;
        if produced == out.len() {
            let next_len = out.len().saturating_mul(2);
            if next_len > MAX_GZIP_OUTPUT_BYTES {
                unsafe { deflateEnd(&mut strm) };
                return None;
            }
            out.resize(next_len, 0);
        }
        strm.next_out = unsafe { out.as_mut_ptr().add(produced) };
        strm.avail_out = (out.len() - produced).min(c_uint::MAX as usize) as c_uint;
        let rc = unsafe { deflate(&mut strm, Z_FINISH) };
        if rc == Z_STREAM_END {
            let final_len = strm.total_out as usize;
            unsafe { deflateEnd(&mut strm) };
            out.truncate(final_len);
            return Some(out);
        }
        if rc != Z_OK {
            unsafe { deflateEnd(&mut strm) };
            return None;
        }
    }
}

pub fn gzip_decompress(data: &[u8]) -> Option<Vec<u8>> {
    if !gzip_is_compressed(data) {
        return None;
    }
    let in_len = c_uint::try_from(data.len()).ok()?;
    let mut strm = ZStream::default();
    let init_rc = unsafe {
        inflateInit2_(
            &mut strm,
            15 + 16,
            ZLIB_VERSION.as_ptr() as *const c_char,
            std::mem::size_of::<ZStream>() as c_int,
        )
    };
    if init_rc != Z_OK {
        return None;
    }

    let mut out = vec![0u8; (data.len().saturating_mul(4)).clamp(256, MAX_GZIP_OUTPUT_BYTES)];
    strm.next_in = data.as_ptr();
    strm.avail_in = in_len;

    loop {
        let produced = strm.total_out as usize;
        if produced == out.len() {
            if out.len() >= MAX_GZIP_OUTPUT_BYTES {
                unsafe { inflateEnd(&mut strm) };
                return None;
            }
            let next_len = out.len().saturating_mul(2).min(MAX_GZIP_OUTPUT_BYTES);
            out.resize(next_len, 0);
        }
        strm.next_out = unsafe { out.as_mut_ptr().add(produced) };
        strm.avail_out = (out.len() - produced).min(c_uint::MAX as usize) as c_uint;
        let rc = unsafe { inflate(&mut strm, Z_NO_FLUSH) };
        if rc == Z_STREAM_END {
            let final_len = strm.total_out as usize;
            unsafe { inflateEnd(&mut strm) };
            out.truncate(final_len);
            return Some(out);
        }
        if rc != Z_OK {
            unsafe { inflateEnd(&mut strm) };
            return None;
        }
    }
}

pub fn gzip_peek(data: &[u8], count: usize) -> Option<Vec<u8>> {
    if count == 0 || !gzip_is_compressed(data) {
        return None;
    }
    let in_len = c_uint::try_from(data.len()).ok()?;
    let out_len = c_uint::try_from(count).ok()?;
    let mut strm = ZStream::default();
    let init_rc = unsafe {
        inflateInit2_(
            &mut strm,
            15 + 16,
            ZLIB_VERSION.as_ptr() as *const c_char,
            std::mem::size_of::<ZStream>() as c_int,
        )
    };
    if init_rc != Z_OK {
        return None;
    }

    let mut buf = vec![0u8; count];
    strm.next_in = data.as_ptr();
    strm.avail_in = in_len;
    strm.next_out = buf.as_mut_ptr();
    strm.avail_out = out_len;

    let rc = unsafe { inflate(&mut strm, Z_NO_FLUSH) };
    let produced = strm.total_out as usize;
    unsafe { inflateEnd(&mut strm) };
    if rc != Z_OK && rc != Z_STREAM_END && rc != Z_BUF_ERROR {
        return None;
    }
    if produced == 0 && rc != Z_STREAM_END {
        return None;
    }
    buf.truncate(produced);
    Some(buf)
}
