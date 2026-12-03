use libc::{c_char, c_int, c_void};
use seb_native::dl::DynLib;
use serde::{Deserialize, Serialize};
use std::ffi::{CStr, CString};
use std::process::Command as ProcessCommand;
use std::ptr;
use std::sync::{Mutex, OnceLock};

const PA_CONTEXT_READY: c_int = 4;
const PA_CONTEXT_FAILED: c_int = 5;
const PA_CONTEXT_TERMINATED: c_int = 6;
const PA_CONTEXT_NOFLAGS: c_int = 0;
const PA_VOLUME_NORM: u64 = 0x1_0000;

#[repr(C)]
#[derive(Copy, Clone)]
struct PaCVolume {
    channels: u8,
    values: [u32; 32],
}

struct PulseFns {
    _lib: DynLib,
    mainloop_new: unsafe extern "C" fn() -> *mut c_void,
    mainloop_get_api: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    mainloop_iterate: unsafe extern "C" fn(*mut c_void, c_int, *mut c_int) -> c_int,
    mainloop_free: unsafe extern "C" fn(*mut c_void),
    context_new: unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void,
    context_connect: unsafe extern "C" fn(*mut c_void, *const c_char, c_int, *const c_void) -> c_int,
    context_get_state: unsafe extern "C" fn(*mut c_void) -> c_int,
    context_disconnect: unsafe extern "C" fn(*mut c_void),
    context_unref: unsafe extern "C" fn(*mut c_void),
    context_get_server_info: unsafe extern "C" fn(*mut c_void, *const c_void, *mut c_void) -> *mut c_void,
    context_get_sink_info_by_name:
        unsafe extern "C" fn(*mut c_void, *const c_char, *const c_void, *mut c_void) -> *mut c_void,
    context_set_sink_mute_by_index:
        unsafe extern "C" fn(*mut c_void, u32, c_int, *const c_void, *mut c_void) -> *mut c_void,
    context_set_sink_volume_by_name: unsafe extern "C" fn(
        *mut c_void,
        *const c_char,
        *const PaCVolume,
        *const c_void,
        *mut c_void,
    ) -> *mut c_void,
    operation_get_state: unsafe extern "C" fn(*mut c_void) -> c_int,
    operation_unref: unsafe extern "C" fn(*mut c_void),
}

static PULSE_LIB: OnceLock<Option<PulseFns>> = OnceLock::new();

fn pulse() -> Option<&'static PulseFns> {
    PULSE_LIB
        .get_or_init(|| {
            let lib = DynLib::open_any(&[b"libpulse.so.0\0", b"libpulse.so\0"])?;
            unsafe {
                Some(PulseFns {
                    mainloop_new: lib.sym(b"pa_mainloop_new\0")?,
                    mainloop_get_api: lib.sym(b"pa_mainloop_get_api\0")?,
                    mainloop_iterate: lib.sym(b"pa_mainloop_iterate\0")?,
                    mainloop_free: lib.sym(b"pa_mainloop_free\0")?,
                    context_new: lib.sym(b"pa_context_new\0")?,
                    context_connect: lib.sym(b"pa_context_connect\0")?,
                    context_get_state: lib.sym(b"pa_context_get_state\0")?,
                    context_disconnect: lib.sym(b"pa_context_disconnect\0")?,
                    context_unref: lib.sym(b"pa_context_unref\0")?,
                    context_get_server_info: lib.sym(b"pa_context_get_server_info\0")?,
                    context_get_sink_info_by_name: lib.sym(b"pa_context_get_sink_info_by_name\0")?,
                    context_set_sink_mute_by_index: lib.sym(b"pa_context_set_sink_mute_by_index\0")?,
                    context_set_sink_volume_by_name: lib
                        .sym(b"pa_context_set_sink_volume_by_name\0")?,
                    operation_get_state: lib.sym(b"pa_operation_get_state\0")?,
                    operation_unref: lib.sym(b"pa_operation_unref\0")?,
                    _lib: lib,
                })
            }
        })
        .as_ref()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AudioState {
    pub available: bool,
    pub muted: bool,
    pub volume_percent: i32,
}

struct PaSession {
    ml: *mut c_void,
    ctx: *mut c_void,
}

unsafe impl Send for PaSession {}

impl PaSession {
    fn connect(pa: &PulseFns) -> Option<Self> {
        let ml = unsafe { (pa.mainloop_new)() };
        if ml.is_null() {
            return None;
        }
        let api = unsafe { (pa.mainloop_get_api)(ml) };
        let ctx = unsafe { (pa.context_new)(api, b"Safe Exam Browser\0".as_ptr() as *const c_char) };
        if ctx.is_null() {
            unsafe { (pa.mainloop_free)(ml) };
            return None;
        }
        if unsafe { (pa.context_connect)(ctx, ptr::null(), PA_CONTEXT_NOFLAGS, ptr::null()) } < 0 {
            unsafe {
                (pa.context_unref)(ctx);
                (pa.mainloop_free)(ml);
            }
            return None;
        }
        for _ in 0..200 {
            let st = unsafe { (pa.context_get_state)(ctx) };
            if st == PA_CONTEXT_READY {
                return Some(Self { ml, ctx });
            }
            if st == PA_CONTEXT_FAILED || st == PA_CONTEXT_TERMINATED {
                break;
            }
            if unsafe { (pa.mainloop_iterate)(ml, 1, ptr::null_mut()) } < 0 {
                break;
            }
        }
        unsafe {
            (pa.context_disconnect)(ctx);
            (pa.context_unref)(ctx);
            (pa.mainloop_free)(ml);
        }
        None
    }

    fn is_ready(&self, pa: &PulseFns) -> bool {
        unsafe { (pa.context_get_state)(self.ctx) == PA_CONTEXT_READY }
    }

    fn wait_op(&self, pa: &PulseFns, op: *mut c_void) -> bool {
        if op.is_null() {
            return false;
        }
        let mut ok = false;
        for _ in 0..200 {
            let st = unsafe { (pa.operation_get_state)(op) };
            if st != 0 {
                ok = st == 1;
                break;
            }
            if unsafe { (pa.mainloop_iterate)(self.ml, 1, ptr::null_mut()) } < 0 {
                break;
            }
        }
        unsafe { (pa.operation_unref)(op) };
        ok
    }
}

impl Drop for PaSession {
    fn drop(&mut self) {
        if let Some(pa) = pulse() {
            unsafe {
                (pa.context_disconnect)(self.ctx);
                (pa.context_unref)(self.ctx);
                (pa.mainloop_free)(self.ml);
            }
        }
    }
}

static PA_SESSION: OnceLock<Mutex<Option<PaSession>>> = OnceLock::new();

fn with_pa_session<R>(f: impl Fn(&PulseFns, &PaSession) -> Option<R>) -> Option<R> {
    let pa = pulse()?;
    let lock = PA_SESSION.get_or_init(|| Mutex::new(None));
    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    for _ in 0..2 {
        let needs_connect = guard.as_ref().map(|s| !s.is_ready(pa)).unwrap_or(true);
        if needs_connect {
            *guard = PaSession::connect(pa);
        }
        let sess = guard.as_ref()?;
        if let Some(res) = f(pa, sess) {
            return Some(res);
        }
        *guard = None;
    }
    None
}

struct SinkInfoResult {
    found: bool,
    name: String,
    index: u32,
    channels: u8,
    volume_avg: u64,
    muted: bool,
}

unsafe extern "C" fn server_info_cb(
    _ctx: *mut c_void,
    info: *const c_void,
    userdata: *mut c_void,
) {
    if info.is_null() || userdata.is_null() {
        return;
    }
    let default_sink_ptr = *((info as *const u8).add(48) as *const *const c_char);
    if !default_sink_ptr.is_null() {
        let out = &mut *(userdata as *mut Option<String>);
        if let Ok(s) = CStr::from_ptr(default_sink_ptr).to_str() {
            *out = Some(s.to_string());
        }
    }
}

unsafe extern "C" fn sink_info_cb(
    _ctx: *mut c_void,
    info: *const c_void,
    eol: c_int,
    userdata: *mut c_void,
) {
    if eol != 0 || info.is_null() || userdata.is_null() {
        return;
    }
    let out = &mut *(userdata as *mut SinkInfoResult);
    let base = info as *const u8;
    let name_ptr = *(base as *const *const c_char);
    let index = *(base.add(8) as *const u32);
    let cvol = *(base.add(172) as *const PaCVolume);
    let mute = *(base.add(304) as *const c_int);

    out.found = true;
    out.index = index;
    out.channels = cvol.channels.min(32);
    out.muted = mute != 0;
    if !name_ptr.is_null() {
        if let Ok(s) = CStr::from_ptr(name_ptr).to_str() {
            out.name = s.to_string();
        }
    }
    if out.channels > 0 {
        let mut sum: u64 = 0;
        for i in 0..out.channels as usize {
            sum += cvol.values[i] as u64;
        }
        out.volume_avg = sum / out.channels as u64;
    }
}

unsafe extern "C" fn success_cb(_ctx: *mut c_void, success: c_int, userdata: *mut c_void) {
    if !userdata.is_null() {
        *(userdata as *mut bool) = success != 0;
    }
}

fn pa_default_sink(pa: &PulseFns, sess: &PaSession) -> Option<SinkInfoResult> {
    let mut default_name: Option<String> = None;
    let op1 = unsafe {
        (pa.context_get_server_info)(
            sess.ctx,
            server_info_cb as *const c_void,
            &mut default_name as *mut Option<String> as *mut c_void,
        )
    };
    if !sess.wait_op(pa, op1) {
        return None;
    }
    let sink_name = default_name.unwrap_or_else(|| "@DEFAULT_SINK@".to_string());
    let c_name = CString::new(sink_name).ok()?;
    let mut res = SinkInfoResult {
        found: false,
        name: String::new(),
        index: 0,
        channels: 0,
        volume_avg: 0,
        muted: false,
    };
    let op2 = unsafe {
        (pa.context_get_sink_info_by_name)(
            sess.ctx,
            c_name.as_ptr(),
            sink_info_cb as *const c_void,
            &mut res as *mut SinkInfoResult as *mut c_void,
        )
    };
    if !sess.wait_op(pa, op2) || !res.found {
        return None;
    }
    Some(res)
}

fn pa_query_audio() -> Option<AudioState> {
    with_pa_session(|pa, sess| {
        let sink = pa_default_sink(pa, sess)?;
        let pct = if sink.channels == 0 {
            0
        } else {
            ((sink.volume_avg * 100 + PA_VOLUME_NORM / 2) / PA_VOLUME_NORM).clamp(0, 100) as i32
        };
        Some(AudioState {
            available: true,
            muted: sink.muted,
            volume_percent: pct,
        })
    })
}

fn pa_set_muted(muted: bool) -> bool {
    with_pa_session(|pa, sess| {
        let sink = pa_default_sink(pa, sess)?;
        let mut ok = false;
        let op = unsafe {
            (pa.context_set_sink_mute_by_index)(
                sess.ctx,
                sink.index,
                if muted { 1 } else { 0 },
                success_cb as *const c_void,
                &mut ok as *mut bool as *mut c_void,
            )
        };
        if sess.wait_op(pa, op) && ok {
            Some(())
        } else {
            None
        }
    })
    .is_some()
}

fn pa_set_volume(percent: i32) -> bool {
    let bounded = percent.clamp(0, 100) as u64;
    let raw = ((bounded * PA_VOLUME_NORM + 50) / 100) as u32;
    with_pa_session(|pa, sess| {
        let sink = pa_default_sink(pa, sess)?;
        let c_name = CString::new(sink.name.as_str()).ok()?;
        let channels = sink.channels.clamp(1, 32);
        let mut cvol = PaCVolume {
            channels,
            values: [0u32; 32],
        };
        for i in 0..channels as usize {
            cvol.values[i] = raw;
        }
        let mut ok = false;
        let op = unsafe {
            (pa.context_set_sink_volume_by_name)(
                sess.ctx,
                c_name.as_ptr(),
                &cvol,
                success_cb as *const c_void,
                &mut ok as *mut bool as *mut c_void,
            )
        };
        if sess.wait_op(pa, op) && ok {
            Some(())
        } else {
            None
        }
    })
    .is_some()
}

fn run_cmd(program: &str, args: &[&str]) -> String {
    ProcessCommand::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

fn parse_first_float(s: &str) -> Option<f64> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            let mut seen_dot = false;
            while i < bytes.len() {
                if bytes[i].is_ascii_digit() {
                    i += 1;
                } else if bytes[i] == b'.'
                    && !seen_dot
                    && i + 1 < bytes.len()
                    && bytes[i + 1].is_ascii_digit()
                {
                    seen_dot = true;
                    i += 1;
                } else {
                    break;
                }
            }
            if let Ok(v) = s[start..i].parse::<f64>() {
                return Some(v);
            }
        } else {
            i += 1;
        }
    }
    None
}

fn parse_bracketed_percent(s: &str) -> Option<i32> {
    let mut rest = s;
    while let Some(open) = rest.find('[') {
        let after = &rest[open + 1..];
        if let Some(close) = after.find(']') {
            let inner = &after[..close];
            if let Some(num) = inner.strip_suffix('%') {
                if let Ok(v) = num.parse::<i32>() {
                    return Some(v);
                }
            }
            rest = &after[close + 1..];
        } else {
            break;
        }
    }
    None
}

pub fn parse_wpctl_volume(output: &str) -> AudioState {
    let mut next = AudioState::default();
    if output.is_empty() {
        return next;
    }
    next.available = true;
    next.muted = output.to_ascii_lowercase().contains("[muted]");
    if let Some(val) = parse_first_float(output) {
        next.volume_percent = ((val * 100.0).round() as i32).clamp(0, 100);
    }
    next
}

pub fn query_audio() -> AudioState {
    if let Some(state) = pa_query_audio() {
        return state;
    }
    let out = run_cmd("wpctl", &["get-volume", "@DEFAULT_AUDIO_SINK@"]);
    if !out.is_empty() {
        return parse_wpctl_volume(&out);
    }
    let amix = run_cmd("amixer", &["get", "Master"]);
    if !amix.is_empty() {
        let mut next = AudioState {
            available: true,
            muted: amix.contains("[off]"),
            volume_percent: 0,
        };
        if let Some(v) = parse_bracketed_percent(&amix) {
            next.volume_percent = v.clamp(0, 100);
        }
        return next;
    }
    AudioState::default()
}

pub fn set_audio_muted(muted: bool) {
    if pa_set_muted(muted) {
        return;
    }
    if ProcessCommand::new("wpctl")
        .args(["set-mute", "@DEFAULT_AUDIO_SINK@", if muted { "1" } else { "0" }])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
    {
        return;
    }
    let _ = run_cmd("amixer", &["set", "Master", if muted { "mute" } else { "unmute" }]);
}

pub fn set_audio_volume(percent: i32) {
    let bounded = percent.clamp(0, 100);
    if pa_set_volume(bounded) {
        return;
    }
    let arg = format!("{bounded}%");
    if ProcessCommand::new("wpctl")
        .args(["set-volume", "@DEFAULT_AUDIO_SINK@", &arg])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
    {
        return;
    }
    let _ = run_cmd("amixer", &["set", "Master", &arg]);
}
