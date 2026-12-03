pub mod client;

use libc::{c_char, c_int, c_uchar, c_uint, c_ulong, c_void, size_t};
use seb_native::crypto::{aes_gcm_decrypt, aes_gcm_encrypt, rand_bytes, sha256};
use seb_native::dl::DynLib;
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::ptr;
use std::sync::OnceLock;

pub const MAX_METADATA_BYTES: usize = 4000;

const TJPF_RGB: c_int = 0;
const TJPF_GRAY: c_int = 6;
const TJSAMP_420: c_int = 2;
const TJSAMP_GRAY: c_int = 3;
const TJFLAG_FASTDCT: c_int = 2048;

const PNG_COLOR_TYPE_GRAY: c_int = 0;
const PNG_COLOR_TYPE_RGB: c_int = 2;
const PNG_INTERLACE_NONE: c_int = 0;
const PNG_COMPRESSION_TYPE_DEFAULT: c_int = 0;
const PNG_FILTER_TYPE_DEFAULT: c_int = 0;

struct TurboJpegFns {
    _lib: DynLib,
    init_compress: unsafe extern "C" fn() -> *mut c_void,
    compress2: unsafe extern "C" fn(
        *mut c_void,
        *const c_uchar,
        c_int,
        c_int,
        c_int,
        c_int,
        *mut *mut c_uchar,
        *mut c_ulong,
        c_int,
        c_int,
        c_int,
    ) -> c_int,
    free: unsafe extern "C" fn(*mut c_uchar),
    destroy: unsafe extern "C" fn(*mut c_void) -> c_int,
}

static TURBOJPEG: OnceLock<Option<TurboJpegFns>> = OnceLock::new();

fn turbojpeg() -> Option<&'static TurboJpegFns> {
    TURBOJPEG
        .get_or_init(|| {
            let lib = DynLib::open_any(&[b"libturbojpeg.so.0\0", b"libturbojpeg.so\0"])?;
            unsafe {
                Some(TurboJpegFns {
                    init_compress: lib.sym(b"tjInitCompress\0")?,
                    compress2: lib.sym(b"tjCompress2\0")?,
                    free: lib.sym(b"tjFree\0")?,
                    destroy: lib.sym(b"tjDestroy\0")?,
                    _lib: lib,
                })
            }
        })
        .as_ref()
}

struct ThreadTjHandle(*mut c_void);

impl Drop for ThreadTjHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            if let Some(tj) = turbojpeg() {
                unsafe {
                    (tj.destroy)(self.0);
                }
            }
        }
    }
}

thread_local! {
    static TLS_TJ_HANDLE: RefCell<Option<ThreadTjHandle>> = const { RefCell::new(None) };
}

struct PngFns {
    _lib: DynLib,
    get_header_ver: unsafe extern "C" fn(*const c_void) -> *const c_char,
    create_write_struct:
        unsafe extern "C" fn(*const c_char, *mut c_void, *const c_void, *const c_void) -> *mut c_void,
    create_info_struct: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    destroy_write_struct: unsafe extern "C" fn(*mut *mut c_void, *mut *mut c_void),
    set_write_fn: unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_void, *const c_void),
    get_io_ptr: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    set_ihdr: unsafe extern "C" fn(
        *mut c_void,
        *mut c_void,
        c_uint,
        c_uint,
        c_int,
        c_int,
        c_int,
        c_int,
        c_int,
    ),
    set_compression_level: unsafe extern "C" fn(*mut c_void, c_int),
    set_filter: unsafe extern "C" fn(*mut c_void, c_int, c_int),
    write_info: unsafe extern "C" fn(*mut c_void, *mut c_void),
    write_image: unsafe extern "C" fn(*mut c_void, *mut *mut c_uchar),
    write_end: unsafe extern "C" fn(*mut c_void, *mut c_void),
}

static LIBPNG: OnceLock<Option<PngFns>> = OnceLock::new();

fn libpng() -> Option<&'static PngFns> {
    LIBPNG
        .get_or_init(|| {
            let lib = DynLib::open_any(&[b"libpng16.so.16\0", b"libpng16.so\0"])?;
            unsafe {
                Some(PngFns {
                    get_header_ver: lib.sym(b"png_get_header_ver\0")?,
                    create_write_struct: lib.sym(b"png_create_write_struct\0")?,
                    create_info_struct: lib.sym(b"png_create_info_struct\0")?,
                    destroy_write_struct: lib.sym(b"png_destroy_write_struct\0")?,
                    set_write_fn: lib.sym(b"png_set_write_fn\0")?,
                    get_io_ptr: lib.sym(b"png_get_io_ptr\0")?,
                    set_ihdr: lib.sym(b"png_set_IHDR\0")?,
                    set_compression_level: lib.sym(b"png_set_compression_level\0")?,
                    set_filter: lib.sym(b"png_set_filter\0")?,
                    write_info: lib.sym(b"png_write_info\0")?,
                    write_image: lib.sym(b"png_write_image\0")?,
                    write_end: lib.sym(b"png_write_end\0")?,
                    _lib: lib,
                })
            }
        })
        .as_ref()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum ImageFormatKind {
    Bmp = 0,
    Gif = 1,
    Jpg = 2,
    Png = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum ImageQuantizationKind {
    BlackAndWhite1bpp = 0,
    Grayscale2bpp = 1,
    Grayscale4bpp = 2,
    Grayscale8bpp = 3,
    Color8bpp = 4,
    Color16bpp = 5,
    Color24bpp = 6,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MetadataInput {
    pub capture_application_data: bool,
    pub capture_browser_data: bool,
    pub capture_window_title: bool,
    pub app_name: String,
    pub is_main_window: bool,
    pub window_title: String,
    pub browser_url: String,
    pub trigger_action: String,
}

pub struct EncodedScreenshot {
    pub format_name: String,
    pub bytes: Vec<u8>,
}

const fn build_quant_lut(levels: u32) -> [u8; 256] {
    let mut lut = [0u8; 256];
    let mut v = 0usize;
    while v < 256 {
        let step = ((v as u32) * (levels - 1) + 127) / 255;
        lut[v] = ((step * 255) / (levels - 1)) as u8;
        v += 1;
    }
    lut
}

const fn build_bw_lut() -> [u8; 256] {
    let mut lut = [0u8; 256];
    let mut v = 0usize;
    while v < 256 {
        lut[v] = if v >= 128 { 255 } else { 0 };
        v += 1;
    }
    lut
}

const fn build_5bit_lut() -> [u8; 256] {
    let mut lut = [0u8; 256];
    let mut v = 0usize;
    while v < 256 {
        let b = v as u8;
        lut[v] = (b & 0xf8) | (b >> 5);
        v += 1;
    }
    lut
}

const fn build_6bit_lut() -> [u8; 256] {
    let mut lut = [0u8; 256];
    let mut v = 0usize;
    while v < 256 {
        let b = v as u8;
        lut[v] = (b & 0xfc) | (b >> 6);
        v += 1;
    }
    lut
}

const fn build_identity_lut() -> [u8; 256] {
    let mut lut = [0u8; 256];
    let mut v = 0usize;
    while v < 256 {
        lut[v] = v as u8;
        v += 1;
    }
    lut
}

static LUT_BW: [u8; 256] = build_bw_lut();
static LUT_4: [u8; 256] = build_quant_lut(4);
static LUT_8: [u8; 256] = build_quant_lut(8);
static LUT_16: [u8; 256] = build_quant_lut(16);
static LUT_5BIT: [u8; 256] = build_5bit_lut();
static LUT_6BIT: [u8; 256] = build_6bit_lut();
static LUT_ID: [u8; 256] = build_identity_lut();

#[inline]
fn rgba_to_luma(r: u8, g: u8, b: u8) -> u8 {
    (((r as u32) * 54 + (g as u32) * 183 + (b as u32) * 19) >> 8) as u8
}

fn resample_and_quantize_luma(
    rgba: &[u8],
    src_w: usize,
    src_h: usize,
    dst_w: usize,
    dst_h: usize,
    lut: &[u8; 256],
) -> Vec<u8> {
    let mut out = vec![0u8; dst_w * dst_h];
    if dst_w == src_w && dst_h == src_h {
        for (i, px) in rgba.chunks_exact(4).take(dst_w * dst_h).enumerate() {
            out[i] = lut[rgba_to_luma(px[0], px[1], px[2]) as usize];
        }
        return out;
    }
    let scale_x = ((src_w as u64) << 16) / (dst_w as u64);
    let scale_y = ((src_h as u64) << 16) / (dst_h as u64);
    let max_x = src_w - 1;
    let max_y = src_h - 1;

    let mut x_idx0 = Vec::with_capacity(dst_w);
    let mut x_idx1 = Vec::with_capacity(dst_w);
    let mut x_frac = Vec::with_capacity(dst_w);
    for x in 0..dst_w {
        let sx = (((x as u64) * scale_x) + (scale_x >> 1)).saturating_sub(32768);
        let x0 = ((sx >> 16) as usize).min(max_x);
        let x1 = (x0 + 1).min(max_x);
        x_idx0.push(x0 * 4);
        x_idx1.push(x1 * 4);
        x_frac.push(((sx >> 8) & 0xff) as u32);
    }

    for y in 0..dst_h {
        let sy = (((y as u64) * scale_y) + (scale_y >> 1)).saturating_sub(32768);
        let y0 = ((sy >> 16) as usize).min(max_y);
        let y1 = (y0 + 1).min(max_y);
        let fy = ((sy >> 8) & 0xff) as u32;
        let iy = 256 - fy;
        let row0 = &rgba[y0 * src_w * 4..(y0 + 1) * src_w * 4];
        let row1 = &rgba[y1 * src_w * 4..(y1 + 1) * src_w * 4];
        let out_row = &mut out[y * dst_w..(y + 1) * dst_w];

        for x in 0..dst_w {
            let o0 = x_idx0[x];
            let o1 = x_idx1[x];
            let fx = x_frac[x];
            let ix = 256 - fx;
            let w00 = ix * iy;
            let w10 = fx * iy;
            let w01 = ix * fy;
            let w11 = fx * fy;

            let r = (row0[o0] as u32 * w00
                + row0[o1] as u32 * w10
                + row1[o0] as u32 * w01
                + row1[o1] as u32 * w11)
                >> 16;
            let g = (row0[o0 + 1] as u32 * w00
                + row0[o1 + 1] as u32 * w10
                + row1[o0 + 1] as u32 * w01
                + row1[o1 + 1] as u32 * w11)
                >> 16;
            let b = (row0[o0 + 2] as u32 * w00
                + row0[o1 + 2] as u32 * w10
                + row1[o0 + 2] as u32 * w01
                + row1[o1 + 2] as u32 * w11)
                >> 16;
            out_row[x] = lut[rgba_to_luma(r as u8, g as u8, b as u8) as usize];
        }
    }
    out
}

fn resample_and_quantize_rgb(
    rgba: &[u8],
    src_w: usize,
    src_h: usize,
    dst_w: usize,
    dst_h: usize,
    lut_r: &[u8; 256],
    lut_g: &[u8; 256],
    lut_b: &[u8; 256],
) -> Vec<u8> {
    let mut out = vec![0u8; dst_w * dst_h * 3];
    if dst_w == src_w && dst_h == src_h {
        let mut dst_i = 0usize;
        for px in rgba.chunks_exact(4).take(dst_w * dst_h) {
            out[dst_i] = lut_r[px[0] as usize];
            out[dst_i + 1] = lut_g[px[1] as usize];
            out[dst_i + 2] = lut_b[px[2] as usize];
            dst_i += 3;
        }
        return out;
    }

    if src_w == dst_w * 2 && src_h == dst_h * 2 {
        let stride = src_w * 4;
        for y in 0..dst_h {
            let row0 = &rgba[(y * 2) * stride..(y * 2 + 1) * stride];
            let row1 = &rgba[(y * 2 + 1) * stride..(y * 2 + 2) * stride];
            let out_row = &mut out[y * dst_w * 3..(y + 1) * dst_w * 3];
            for x in 0..dst_w {
                let s0 = x * 8;
                let s1 = s0 + 4;
                let r = ((row0[s0] as u32
                    + row0[s1] as u32
                    + row1[s0] as u32
                    + row1[s1] as u32
                    + 2)
                    >> 2) as usize;
                let g = ((row0[s0 + 1] as u32
                    + row0[s1 + 1] as u32
                    + row1[s0 + 1] as u32
                    + row1[s1 + 1] as u32
                    + 2)
                    >> 2) as usize;
                let b = ((row0[s0 + 2] as u32
                    + row0[s1 + 2] as u32
                    + row1[s0 + 2] as u32
                    + row1[s1 + 2] as u32
                    + 2)
                    >> 2) as usize;
                let d = x * 3;
                out_row[d] = lut_r[r];
                out_row[d + 1] = lut_g[g];
                out_row[d + 2] = lut_b[b];
            }
        }
        return out;
    }

    let scale_x = ((src_w as u64) << 16) / (dst_w as u64);
    let scale_y = ((src_h as u64) << 16) / (dst_h as u64);
    let max_x = src_w - 1;
    let max_y = src_h - 1;

    let mut x_idx0 = Vec::with_capacity(dst_w);
    let mut x_idx1 = Vec::with_capacity(dst_w);
    let mut x_frac = Vec::with_capacity(dst_w);
    for x in 0..dst_w {
        let sx = (((x as u64) * scale_x) + (scale_x >> 1)).saturating_sub(32768);
        let x0 = ((sx >> 16) as usize).min(max_x);
        let x1 = (x0 + 1).min(max_x);
        x_idx0.push(x0 * 4);
        x_idx1.push(x1 * 4);
        x_frac.push(((sx >> 8) & 0xff) as u32);
    }

    for y in 0..dst_h {
        let sy = (((y as u64) * scale_y) + (scale_y >> 1)).saturating_sub(32768);
        let y0 = ((sy >> 16) as usize).min(max_y);
        let y1 = (y0 + 1).min(max_y);
        let fy = ((sy >> 8) & 0xff) as u32;
        let iy = 256 - fy;
        let row0 = &rgba[y0 * src_w * 4..(y0 + 1) * src_w * 4];
        let row1 = &rgba[y1 * src_w * 4..(y1 + 1) * src_w * 4];
        let out_row = &mut out[y * dst_w * 3..(y + 1) * dst_w * 3];

        for x in 0..dst_w {
            let o0 = x_idx0[x];
            let o1 = x_idx1[x];
            let fx = x_frac[x];
            let ix = 256 - fx;
            let w00 = ix * iy;
            let w10 = fx * iy;
            let w01 = ix * fy;
            let w11 = fx * fy;

            let r = ((row0[o0] as u32 * w00
                + row0[o1] as u32 * w10
                + row1[o0] as u32 * w01
                + row1[o1] as u32 * w11)
                >> 16) as usize;
            let g = ((row0[o0 + 1] as u32 * w00
                + row0[o1 + 1] as u32 * w10
                + row1[o0 + 1] as u32 * w01
                + row1[o1 + 1] as u32 * w11)
                >> 16) as usize;
            let b = ((row0[o0 + 2] as u32 * w00
                + row0[o1 + 2] as u32 * w10
                + row1[o0 + 2] as u32 * w01
                + row1[o1 + 2] as u32 * w11)
                >> 16) as usize;
            let d = x * 3;
            out_row[d] = lut_r[r];
            out_row[d + 1] = lut_g[g];
            out_row[d + 2] = lut_b[b];
        }
    }
    out
}

fn encode_jpeg_turbo(pixels: &[u8], w: u32, h: u32, is_gray: bool, quality: i32) -> Option<Vec<u8>> {
    let bpp: usize = if is_gray { 1 } else { 3 };
    let required = (w as usize).checked_mul(h as usize)?.checked_mul(bpp)?;
    if required == 0 || pixels.len() < required {
        return None;
    }
    let tj = turbojpeg()?;
    TLS_TJ_HANDLE.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            let h = unsafe { (tj.init_compress)() };
            if h.is_null() {
                return None;
            }
            *slot = Some(ThreadTjHandle(h));
        }
        let handle = slot.as_ref()?.0;
        let mut jpeg_buf: *mut c_uchar = ptr::null_mut();
        let mut jpeg_size: c_ulong = 0;
        let (pf, subsamp, pitch) = if is_gray {
            (TJPF_GRAY, TJSAMP_GRAY, w as c_int)
        } else {
            (TJPF_RGB, TJSAMP_420, (w * 3) as c_int)
        };
        let rc = unsafe {
            (tj.compress2)(
                handle,
                pixels.as_ptr(),
                w as c_int,
                pitch,
                h as c_int,
                pf,
                &mut jpeg_buf,
                &mut jpeg_size,
                subsamp,
                quality as c_int,
                TJFLAG_FASTDCT,
            )
        };
        if rc != 0 || jpeg_buf.is_null() || jpeg_size == 0 {
            if !jpeg_buf.is_null() {
                unsafe { (tj.free)(jpeg_buf) };
            }
            return None;
        }
        let out = unsafe { std::slice::from_raw_parts(jpeg_buf, jpeg_size as usize).to_vec() };
        unsafe { (tj.free)(jpeg_buf) };
        Some(out)
    })
}

unsafe extern "C" fn png_write_vec_cb(png_ptr: *mut c_void, data: *mut c_uchar, length: size_t) {
    let Some(png) = libpng() else {
        return;
    };
    let io_ptr = (png.get_io_ptr)(png_ptr);
    if !io_ptr.is_null() && !data.is_null() && length > 0 {
        let buf = &mut *(io_ptr as *mut Vec<u8>);
        buf.extend_from_slice(std::slice::from_raw_parts(data, length));
    }
}

unsafe extern "C" fn png_flush_noop(_png_ptr: *mut c_void) {}

fn encode_png_native(pixels: &[u8], w: u32, h: u32, is_gray: bool) -> Option<Vec<u8>> {
    let bpp: usize = if is_gray { 1 } else { 3 };
    let stride = (w as usize).checked_mul(bpp)?;
    let required = stride.checked_mul(h as usize)?;
    if required == 0 || pixels.len() < required {
        return None;
    }
    let png = libpng()?;
    let ver = unsafe { (png.get_header_ver)(ptr::null()) };
    let mut png_ptr = unsafe {
        (png.create_write_struct)(ver, ptr::null_mut(), ptr::null(), ptr::null())
    };
    if png_ptr.is_null() {
        return None;
    }
    let mut info_ptr = unsafe { (png.create_info_struct)(png_ptr) };
    if info_ptr.is_null() {
        unsafe { (png.destroy_write_struct)(&mut png_ptr, ptr::null_mut()) };
        return None;
    }

    let mut out = Vec::with_capacity((w as usize * h as usize) / 2);
    let mut rows: Vec<*mut c_uchar> = (0..h as usize)
        .map(|y| unsafe { pixels.as_ptr().add(y * stride) as *mut c_uchar })
        .collect();

    unsafe {
        (png.set_write_fn)(
            png_ptr,
            &mut out as *mut Vec<u8> as *mut c_void,
            png_write_vec_cb as *const c_void,
            png_flush_noop as *const c_void,
        );
        (png.set_compression_level)(png_ptr, 1);
        (png.set_filter)(png_ptr, 0, 0x08 | 0x10);
        (png.set_ihdr)(
            png_ptr,
            info_ptr,
            w,
            h,
            8,
            if is_gray {
                PNG_COLOR_TYPE_GRAY
            } else {
                PNG_COLOR_TYPE_RGB
            },
            PNG_INTERLACE_NONE,
            PNG_COMPRESSION_TYPE_DEFAULT,
            PNG_FILTER_TYPE_DEFAULT,
        );
        (png.write_info)(png_ptr, info_ptr);
        (png.write_image)(png_ptr, rows.as_mut_ptr());
        (png.write_end)(png_ptr, info_ptr);
        (png.destroy_write_struct)(&mut png_ptr, &mut info_ptr);
    }
    Some(out)
}

fn encode_bmp_native(pixels: &[u8], w: u32, h: u32, is_gray: bool) -> Vec<u8> {
    let row_bytes = (w as usize) * 3;
    let row_padded = (row_bytes + 3) & !3;
    let img_size = row_padded * (h as usize);
    let file_size = 54 + img_size;
    let mut out = Vec::with_capacity(file_size);

    out.extend_from_slice(b"BM");
    out.extend_from_slice(&(file_size as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&54u32.to_le_bytes());

    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(w as i32).to_le_bytes());
    out.extend_from_slice(&(h as i32).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&24u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(img_size as u32).to_le_bytes());
    out.extend_from_slice(&2835i32.to_le_bytes());
    out.extend_from_slice(&2835i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());

    let pad = row_padded - row_bytes;
    let pad_zeros = [0u8; 3];
    for y in (0..h as usize).rev() {
        if is_gray {
            let row = &pixels[y * w as usize..(y + 1) * w as usize];
            for &g in row {
                out.extend_from_slice(&[g, g, g]);
            }
        } else {
            let row = &pixels[y * w as usize * 3..(y + 1) * w as usize * 3];
            for px in row.chunks_exact(3) {
                out.extend_from_slice(&[px[2], px[1], px[0]]);
            }
        }
        if pad > 0 {
            out.extend_from_slice(&pad_zeros[..pad]);
        }
    }
    out
}

fn encode_gif_native(pixels: &[u8], w: u32, h: u32, is_gray: bool) -> Option<Vec<u8>> {
    if w > u16::MAX as u32 || h > u16::MAX as u32 {
        return None;
    }
    let mut palette = [0u8; 256 * 3];
    let mut indices = Vec::with_capacity((w as usize) * (h as usize));
    if is_gray {
        for i in 0..256usize {
            let v = i as u8;
            palette[i * 3] = v;
            palette[i * 3 + 1] = v;
            palette[i * 3 + 2] = v;
        }
        indices.extend_from_slice(pixels);
    } else {
        for i in 0..256usize {
            let r = ((i >> 5) & 0x07) as u32;
            let g = ((i >> 2) & 0x07) as u32;
            let b = (i & 0x03) as u32;
            palette[i * 3] = ((r * 255) / 7) as u8;
            palette[i * 3 + 1] = ((g * 255) / 7) as u8;
            palette[i * 3 + 2] = ((b * 255) / 3) as u8;
        }
        for px in pixels.chunks_exact(3) {
            let idx = (px[0] & 0xe0) | ((px[1] >> 3) & 0x1c) | (px[2] >> 6);
            indices.push(idx);
        }
    }

    let mut out = Vec::with_capacity(1024 + indices.len() / 2);
    out.extend_from_slice(b"GIF89a");
    out.extend_from_slice(&(w as u16).to_le_bytes());
    out.extend_from_slice(&(h as u16).to_le_bytes());
    out.push(0xf7);
    out.push(0);
    out.push(0);
    out.extend_from_slice(&palette);

    out.push(0x2c);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(w as u16).to_le_bytes());
    out.extend_from_slice(&(h as u16).to_le_bytes());
    out.push(0);

    let min_code_size: u8 = 8;
    out.push(min_code_size);

    let clear_code: u16 = 256;
    let eoi_code: u16 = 257;
    let mut bit_buf: u32 = 0;
    let mut bit_cnt: u32 = 0;
    let mut block = [0u8; 255];
    let mut block_len = 0usize;

    let mut emit_code = |code: u16, code_size: u32, out_vec: &mut Vec<u8>| {
        bit_buf |= (code as u32) << bit_cnt;
        bit_cnt += code_size;
        while bit_cnt >= 8 {
            block[block_len] = (bit_buf & 0xff) as u8;
            block_len += 1;
            if block_len == 255 {
                out_vec.push(255);
                out_vec.extend_from_slice(&block);
                block_len = 0;
            }
            bit_buf >>= 8;
            bit_cnt -= 8;
        }
    };

    const TABLE_SIZE: usize = 8192;
    let mut keys = vec![u32::MAX; TABLE_SIZE];
    let mut vals = vec![0u16; TABLE_SIZE];
    let mut next_code: u16 = 258;
    let mut code_size: u32 = 9;

    emit_code(clear_code, code_size, &mut out);

    if let Some(&first) = indices.first() {
        let mut prefix = first as u16;
        for &sym in &indices[1..] {
            let key = ((prefix as u32) << 8) | (sym as u32);
            let mut slot = ((key.wrapping_mul(2654435761)) as usize) & (TABLE_SIZE - 1);
            let mut found = None;
            loop {
                let k = keys[slot];
                if k == key {
                    found = Some(vals[slot]);
                    break;
                }
                if k == u32::MAX {
                    break;
                }
                slot = (slot + 1) & (TABLE_SIZE - 1);
            }
            if let Some(code) = found {
                prefix = code;
            } else {
                emit_code(prefix, code_size, &mut out);
                if next_code < 4096 {
                    keys[slot] = key;
                    vals[slot] = next_code;
                    next_code += 1;
                    if next_code > (1u16 << code_size) && code_size < 12 {
                        code_size += 1;
                    }
                } else {
                    emit_code(clear_code, code_size, &mut out);
                    keys.fill(u32::MAX);
                    next_code = 258;
                    code_size = 9;
                }
                prefix = sym as u16;
            }
        }
        emit_code(prefix, code_size, &mut out);
    }

    emit_code(eoi_code, code_size, &mut out);
    if bit_cnt > 0 {
        block[block_len] = (bit_buf & 0xff) as u8;
        block_len += 1;
    }
    if block_len > 0 {
        out.push(block_len as u8);
        out.extend_from_slice(&block[..block_len]);
    }
    out.push(0);
    out.push(0x3b);
    Some(out)
}

pub fn process_and_encode_rgba(
    rgba: &[u8],
    width: u32,
    height: u32,
    downscaling: f64,
    quantization: ImageQuantizationKind,
    format: ImageFormatKind,
) -> Option<EncodedScreenshot> {
    let expected = (width as usize)
        .checked_mul(height as usize)?
        .checked_mul(4)?;
    if expected == 0 || rgba.len() < expected {
        return None;
    }

    let (dst_w, dst_h) = if downscaling > 1.0 {
        let tw = ((width as f64) / downscaling).max(16.0) as u32;
        let th = ((height as f64) / downscaling).max(16.0) as u32;
        (tw, th)
    } else {
        (width, height)
    };

    let is_gray = matches!(
        quantization,
        ImageQuantizationKind::BlackAndWhite1bpp
            | ImageQuantizationKind::Grayscale2bpp
            | ImageQuantizationKind::Grayscale4bpp
            | ImageQuantizationKind::Grayscale8bpp
    );

    let raw_pixels = if is_gray {
        let lut = match quantization {
            ImageQuantizationKind::BlackAndWhite1bpp => &LUT_BW,
            ImageQuantizationKind::Grayscale2bpp => &LUT_4,
            ImageQuantizationKind::Grayscale4bpp => &LUT_16,
            _ => &LUT_ID,
        };
        resample_and_quantize_luma(
            &rgba[..expected],
            width as usize,
            height as usize,
            dst_w as usize,
            dst_h as usize,
            lut,
        )
    } else {
        let (lr, lg, lb) = match quantization {
            ImageQuantizationKind::Color8bpp => (&LUT_8, &LUT_8, &LUT_4),
            ImageQuantizationKind::Color16bpp => (&LUT_5BIT, &LUT_6BIT, &LUT_5BIT),
            _ => (&LUT_ID, &LUT_ID, &LUT_ID),
        };
        resample_and_quantize_rgb(
            &rgba[..expected],
            width as usize,
            height as usize,
            dst_w as usize,
            dst_h as usize,
            lr,
            lg,
            lb,
        )
    };

    let (format_name, bytes) = match format {
        ImageFormatKind::Jpg => (
            "jpg".to_string(),
            encode_jpeg_turbo(&raw_pixels, dst_w, dst_h, is_gray, 75)?,
        ),
        ImageFormatKind::Png => (
            "png".to_string(),
            encode_png_native(&raw_pixels, dst_w, dst_h, is_gray)?,
        ),
        ImageFormatKind::Bmp => (
            "bmp".to_string(),
            encode_bmp_native(&raw_pixels, dst_w, dst_h, is_gray),
        ),
        ImageFormatKind::Gif => (
            "gif".to_string(),
            encode_gif_native(&raw_pixels, dst_w, dst_h, is_gray)?,
        ),
    };

    Some(EncodedScreenshot { format_name, bytes })
}

pub fn encrypt_cache_bytes(secret: &str, plaintext: &[u8]) -> Option<Vec<u8>> {
    let raw = secret.as_bytes();
    if raw.is_empty() {
        return None;
    }
    let mut nonce = [0u8; 12];
    if !rand_bytes(&mut nonce) {
        return None;
    }
    if raw.len() == 16 || raw.len() == 32 {
        aes_gcm_encrypt(raw, &nonce, plaintext)
    } else {
        let derived = sha256(raw);
        aes_gcm_encrypt(&derived, &nonce, plaintext)
    }
}

pub fn decrypt_cache_bytes(secret: &str, data: &[u8]) -> Option<Vec<u8>> {
    let raw = secret.as_bytes();
    if raw.is_empty() || data.len() <= 12 {
        return None;
    }
    if raw.len() == 16 || raw.len() == 32 {
        aes_gcm_decrypt(raw, data)
    } else {
        let derived = sha256(raw);
        aes_gcm_decrypt(&derived, data)
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    if max_chars <= 3 {
        return s.chars().take(max_chars).collect();
    }
    let mut out: String = s.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

pub fn build_metadata_json(input: &MetadataInput) -> Vec<u8> {
    let mut executable = if input.capture_application_data {
        format!("safe-exam-browser ({})", input.app_name)
    } else {
        String::new()
    };

    let effective_title = if input.window_title.trim().is_empty() {
        "Safe Exam Browser".to_string()
    } else {
        input.window_title.clone()
    };

    let mut browser_info = if input.capture_browser_data {
        let prefix = if input.is_main_window {
            "Main Window: "
        } else {
            "Additional Window: "
        };
        format!("{prefix}{effective_title}")
    } else {
        String::new()
    };

    let mut browser_url = if input.capture_browser_data {
        input.browser_url.clone()
    } else {
        String::new()
    };

    let mut window_title = if input.capture_window_title {
        effective_title
    } else {
        String::new()
    };

    let mut user_action = if input.trigger_action.trim().is_empty() {
        "Interval".to_string()
    } else {
        input.trigger_action.trim().to_string()
    };

    let serialize = |exe: &str, br: &str, url: &str, act: &str, wt: &str| -> Vec<u8> {
        let mut map = serde_json::Map::new();
        if !exe.is_empty() {
            map.insert("executable".into(), exe.into());
        }
        if !br.is_empty() {
            map.insert("screenProctoringMetadataBrowser".into(), br.into());
        }
        if !url.is_empty() {
            map.insert("screenProctoringMetadataURL".into(), url.into());
        }
        if !act.is_empty() {
            map.insert("screenProctoringMetadataUserAction".into(), act.into());
        }
        if !wt.is_empty() {
            map.insert("screenProctoringMetadataWindowTitle".into(), wt.into());
        }
        serde_json::Value::Object(map).to_string().into_bytes()
    };

    let encoded = serialize(&executable, &browser_info, &browser_url, &user_action, &window_title);
    if encoded.len() <= MAX_METADATA_BYTES {
        return encoded;
    }

    browser_url = truncate_chars(&browser_url, 1024);
    browser_info = truncate_chars(&browser_info, 512);
    window_title = truncate_chars(&window_title, 512);
    user_action = truncate_chars(&user_action, 256);
    executable = truncate_chars(&executable, 256);
    let encoded = serialize(&executable, &browser_info, &browser_url, &user_action, &window_title);
    if encoded.len() <= MAX_METADATA_BYTES {
        return encoded;
    }

    browser_url = truncate_chars(&browser_url, 256);
    browser_info = truncate_chars(&browser_info, 128);
    window_title = truncate_chars(&window_title, 128);
    let mut encoded = serialize(&executable, &browser_info, &browser_url, &user_action, &window_title);
    let mut limit = 128usize;
    while encoded.len() > MAX_METADATA_BYTES && limit > 8 {
        limit /= 2;
        browser_url = truncate_chars(&browser_url, limit);
        browser_info = truncate_chars(&browser_info, limit);
        window_title = truncate_chars(&window_title, limit);
        user_action = truncate_chars(&user_action, limit);
        executable = truncate_chars(&executable, limit);
        encoded = serialize(&executable, &browser_info, &browser_url, &user_action, &window_title);
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_downscaled_quantized_png_and_jpg() {
        let rgba = vec![120u8; 64 * 64 * 4];
        let png = process_and_encode_rgba(
            &rgba,
            64,
            64,
            2.0,
            ImageQuantizationKind::Grayscale4bpp,
            ImageFormatKind::Png,
        )
        .unwrap();
        assert_eq!(png.format_name, "png");
        assert!(png.bytes.starts_with(b"\x89PNG"));

        let jpg = process_and_encode_rgba(
            &rgba,
            64,
            64,
            1.0,
            ImageQuantizationKind::Color24bpp,
            ImageFormatKind::Jpg,
        )
        .unwrap();
        assert_eq!(jpg.format_name, "jpg");
        assert!(jpg.bytes.starts_with(&[0xff, 0xd8]));

        let bmp = process_and_encode_rgba(
            &rgba,
            64,
            64,
            2.0,
            ImageQuantizationKind::Color16bpp,
            ImageFormatKind::Bmp,
        )
        .unwrap();
        assert_eq!(bmp.format_name, "bmp");
        assert_eq!(&bmp.bytes[..2], b"BM");

        let gif = process_and_encode_rgba(
            &rgba,
            64,
            64,
            2.0,
            ImageQuantizationKind::Color8bpp,
            ImageFormatKind::Gif,
        )
        .unwrap();
        assert_eq!(gif.format_name, "gif");
        assert!(gif.bytes.starts_with(b"GIF8"));
    }

    #[test]
    fn aes_gcm_cache_roundtrip_and_tamper_rejection() {
        let payload = b"screen-proctoring-frame-payload";
        let secret = "0123456789abcdef";
        let enc = encrypt_cache_bytes(secret, payload).unwrap();
        assert_ne!(&enc[12..], payload);
        let dec = decrypt_cache_bytes(secret, &enc).unwrap();
        assert_eq!(dec, payload);

        let mut tampered = enc.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        assert!(decrypt_cache_bytes(secret, &tampered).is_none());
        assert!(decrypt_cache_bytes("wrong-secret-key", &enc).is_none());
    }

    #[test]
    fn metadata_enforces_4000_byte_limit_with_valid_json() {
        let input = MetadataInput {
            capture_application_data: true,
            capture_browser_data: true,
            capture_window_title: true,
            app_name: "Safe Exam Browser".into(),
            is_main_window: true,
            window_title: "T".repeat(3000),
            browser_url: format!("https://example.org/{}", "a".repeat(3000)),
            trigger_action: "Click".into(),
        };
        let bytes = build_metadata_json(&input);
        assert!(bytes.len() <= MAX_METADATA_BYTES);
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(parsed.is_object());
    }

    #[test]
    fn metadata_with_multibyte_utf8_and_overflow_rgba_dimensions_are_safe() {
        let input = MetadataInput {
            capture_application_data: true,
            capture_browser_data: true,
            capture_window_title: true,
            app_name: "Safe Exam Browser".into(),
            is_main_window: true,
            window_title: "🔒".repeat(1500),
            browser_url: format!("https://example.org/{}", "😀".repeat(1500)),
            trigger_action: "Click".into(),
        };
        let bytes = build_metadata_json(&input);
        assert!(bytes.len() <= MAX_METADATA_BYTES);
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(parsed.is_object());

        let res = process_and_encode_rgba(
            &[0u8; 16],
            u32::MAX,
            u32::MAX,
            1.0,
            ImageQuantizationKind::Color24bpp,
            ImageFormatKind::Png,
        );
        assert!(res.is_none());
    }
}
