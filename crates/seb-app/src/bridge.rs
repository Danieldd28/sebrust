//! Local JSON bridge for `--windowed` sessions.
//!
//! WebKitGTK exposes no DevTools port, so SEB itself serves the same surface as
//! `seb-api` over loopback HTTP: read the active page as Markdown, click, type,
//! eval, screenshot. Off in lockdown mode (no extra attack surface for exams).

use crate::shell::SebAppShell;
use javascriptcore::ValueExt;
use seb_api::js::{CLICK_JS, FILL_JS, MARKDOWN_JS};
use seb_api::serve::{read_request, write_response};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::net::TcpListener;
use std::rc::{Rc, Weak};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;
use webkit2gtk::{SnapshotOptions, SnapshotRegion, WebView, WebViewExt};

pub const DEFAULT_PORT: u16 = 8917;

thread_local! {
    static SHELL: RefCell<Option<Weak<SebAppShell>>> = const { RefCell::new(None) };
}

/// Bind the bridge and serve requests until the process exits.
pub fn start(shell: Weak<SebAppShell>, port: u16) {
    SHELL.with(|cell| *cell.borrow_mut() = Some(shell));
    thread::spawn(move || {
        let listener = match TcpListener::bind(("127.0.0.1", port)) {
            Ok(listener) => listener,
            Err(e) => {
                eprintln!("[Bridge] cannot bind 127.0.0.1:{port}: {e}");
                return;
            }
        };
        eprintln!("[Bridge] page API on http://127.0.0.1:{port} (POST JSON)");
        for connection in listener.incoming() {
            let Ok(mut stream) = connection else { continue };
            let (status, payload) = match read_request(&mut stream) {
                Ok((method, path, body)) => match handle(&method, &path, &body) {
                    Ok(value) => (200u16, value),
                    Err(e) => (400, json!({ "error": e })),
                },
                Err(e) => (400, json!({ "error": e })),
            };
            write_response(&mut stream, status, &payload);
        }
    });
}

fn handle(method: &str, path: &str, body: &Value) -> Result<Value, String> {
    let body = if body.is_null() { &Value::Null } else { body };
    match (method, path) {
        ("GET", "/health") => Ok(json!({ "status": "ok", "app": "seb-linux", "bridge": true })),
        ("GET", "/") | ("GET", "/spec") => Ok(spec()),
        ("POST", "/browser/goto") => {
            let url = body
                .get("url")
                .and_then(Value::as_str)
                .ok_or("url is required")?;
            eval_js(format!("location.assign({}); true", json!(url)))?;
            thread::sleep(Duration::from_millis(1200));
            let raw = eval_js("JSON.stringify({url:location.href,title:document.title})".to_string())?;
            Ok(parse_js_json(&raw))
        }
        ("POST", "/browser/back") => {
            eval_js("history.back(); true".to_string())?;
            thread::sleep(Duration::from_millis(1200));
            let raw = eval_js("JSON.stringify({url:location.href,title:document.title})".to_string())?;
            Ok(parse_js_json(&raw))
        }
        ("POST", "/browser/reload") => {
            eval_js("location.reload(); true".to_string())?;
            thread::sleep(Duration::from_millis(1500));
            let raw = eval_js("JSON.stringify({url:location.href,title:document.title})".to_string())?;
            Ok(parse_js_json(&raw))
        }
        ("GET" | "POST", "/browser/state") => {
            let raw = eval_js("JSON.stringify({url:location.href,title:document.title})".to_string())?;
            Ok(parse_js_json(&raw))
        }
        ("GET" | "POST", "/browser/read") => {
            let opts = json!({
                "selector": body.get("selector").cloned().unwrap_or(Value::Null),
                "mode": body.get("mode").and_then(Value::as_str).unwrap_or("markdown"),
                "maxChars": body.get("maxChars").and_then(Value::as_u64).unwrap_or(0),
            });
            let raw = eval_js(json_stringify(MARKDOWN_JS, &opts))?;
            Ok(parse_js_json(&raw))
        }
        ("POST", "/browser/click") => {
            let opts = json!({
                "selector": body.get("selector").cloned().unwrap_or(Value::Null),
                "text": body.get("text").cloned().unwrap_or(Value::Null),
                "exact": body.get("exact").and_then(Value::as_bool).unwrap_or(false),
            });
            let raw = eval_js(json_stringify(CLICK_JS, &opts))?;
            Ok(parse_js_json(&raw))
        }
        ("POST", "/browser/type") => {
            let selector = body
                .get("selector")
                .and_then(Value::as_str)
                .ok_or("selector is required")?;
            let text = body.get("text").and_then(Value::as_str).unwrap_or("");
            let opts = json!({
                "selector": selector,
                "text": text,
                "clear": body.get("clear").and_then(Value::as_bool).unwrap_or(true),
                "submit": body.get("submit").and_then(Value::as_bool).unwrap_or(false),
            });
            let raw = eval_js(json_stringify(FILL_JS, &opts))?;
            Ok(parse_js_json(&raw))
        }
        ("POST", "/browser/press") => {
            let key = body.get("key").and_then(Value::as_str).unwrap_or("Enter");
            let selector = body.get("selector").and_then(Value::as_str);
            let js = match (selector, key) {
                (Some(sel), "Enter") => format!(
                    "(function(){{var el=document.querySelector({sel});if(!el)return false;\
                     var f=el.form;if(f){{if(f.requestSubmit){{f.requestSubmit();}}else{{f.submit();}}}}return true;}})()",
                    sel = json!(sel)
                ),
                (Some(sel), _) => format!(
                    "(function(){{var el=document.querySelector({sel});if(!el)return false;el.focus();\
                     el.dispatchEvent(new KeyboardEvent('keydown',{{key:{k},bubbles:true}}));\
                     el.dispatchEvent(new KeyboardEvent('keyup',{{key:{k},bubbles:true}}));return true;}})()",
                    sel = json!(sel),
                    k = json!(key)
                ),
                (None, _) => "true".to_string(),
            };
            let raw = eval_js(js)?;
            Ok(json!({ "pressed": key, "result": raw }))
        }
        ("POST", "/browser/eval") => {
            let expression = body
                .get("expression")
                .and_then(Value::as_str)
                .ok_or("expression is required")?;
            let raw = eval_js(format!("JSON.stringify(({expression}))"))?;
            Ok(parse_js_json(&raw))
        }
        ("POST", "/browser/screenshot") => {
            let path = body
                .get("path")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| {
                    std::env::temp_dir()
                        .join("seb-bridge-shot.png")
                        .to_string_lossy()
                        .into_owned()
                });
            snapshot_to_png(path)
        }
        _ => Err(format!("no route for {method} {path}")),
    }
}

/// JSC hands us a JS string whose content is JSON; decode both layers.
/// Self-describing API surface, so any agent can discover the bridge with one GET.
fn spec() -> Value {
    json!({
        "app": "seb-linux bridge",
        "what": "Drive the page inside a running Safe Exam Browser window (WebKitGTK).",
        "base": "http://127.0.0.1:8917",
        "transport": "HTTP/1.1, JSON in / JSON out, loopback only",
        "read_first": "GET / returns this document",
        "endpoints": [
            {"method": "GET",  "path": "/browser/state", "body": {},
             "result": "{url, title}"},
            {"method": "POST", "path": "/browser/read", "body": {"mode": "markdown|text|html", "selector": "css (optional)", "maxChars": 0},
             "result": "{url, title, mode, content, length, truncated, links[], fields[]}"},
            {"method": "POST", "path": "/browser/click", "body": {"text": "visible label"} , "or": {"selector": "css"} , "or": {"x": 1, "y": 2},
             "result": "{found, tag, text}"},
            {"method": "POST", "path": "/browser/type", "body": {"selector": "css", "text": "value", "clear": true, "submit": false},
             "result": "{found, tag, value}"},
            {"method": "POST", "path": "/browser/press", "body": {"selector": "css", "key": "Enter"},
             "result": "{pressed, result}"},
            {"method": "POST", "path": "/browser/goto", "body": {"url": "https://..."}, "result": "{url, title}"},
            {"method": "POST", "path": "/browser/back", "body": {}, "result": "{url, title}"},
            {"method": "POST", "path": "/browser/reload", "body": {}, "result": "{url, title}"},
            {"method": "POST", "path": "/browser/eval", "body": {"expression": "js expression"},
             "result": "the JSON value of the expression"},
            {"method": "POST", "path": "/browser/screenshot", "body": {"path": "/tmp/shot.png"},
             "result": "{path, bytes} (visible viewport only)"}
        ],
        "rules": [
            "read before click: the page is a live DOM, not a screenshot.",
            "click takes a visible text label (case-sensitive substring) or a CSS selector; it scrolls the element into view first.",
            "type sets the value and fires input+change; submit=true submits the enclosing form.",
            "click/type run in-page JavaScript, so pages that require event.isTrusted may ignore them.",
            "never press a final Submit/Finish button without the human saying so.",
            "this is a real exam session: do not reload or navigate away unless asked."
        ],
        "curl_examples": [
            "curl -s 127.0.0.1:8917/browser/state",
            "curl -s -X POST 127.0.0.1:8917/browser/read -d '{}'",
            "curl -s -X POST 127.0.0.1:8917/browser/click -d '{\"text\":\"Next\"}'",
            "curl -s -X POST 127.0.0.1:8917/browser/type -d '{\"selector\":\"#answer\",\"text\":\"42\"}'"
        ]
    })
}

fn parse_js_json(raw: &str) -> Value {
    let inner = serde_json::from_str::<String>(raw).unwrap_or_else(|_| raw.to_string());
    serde_json::from_str(&inner).unwrap_or(Value::String(inner))
}

/// Wrap an IIFE extractor so the page returns JSON text we can parse in Rust.
fn json_stringify(script: &str, opts: &Value) -> String {
    format!(
        "JSON.stringify({})",
        script.replace("__OPTS__", &opts.to_string())
    )
}

fn with_active_webview<T: Send + 'static>(
    f: impl FnOnce(&WebView, mpsc::Sender<T>) + Send + 'static,
) -> Result<T, String> {
    let (tx, rx) = mpsc::channel::<T>();
    let mut callback = Some(f);
    let mut sender = Some(tx);
    // `invoke` runs on the GTK main thread; the WebView itself is reached through the
    // thread-local, so the queued closure only has to be Send.
    glib::MainContext::default().invoke(move || {
        let shell = SHELL.with(|cell| cell.borrow().as_ref().and_then(Weak::upgrade));
        let pane = shell.and_then(|sh| sh.active_pane());
        if let (Some(cb), Some(tx), Some(pane)) = (callback.take(), sender.take(), pane) {
            cb(&pane.web_view, tx);
        }
    });
    rx.recv_timeout(Duration::from_secs(30))
        .map_err(|_| "no active page in SEB (timeout waiting for the UI thread)".to_string())
}

fn eval_js(script: String) -> Result<String, String> {
    with_active_webview(move |web_view, tx: mpsc::Sender<Result<String, String>>| {
        web_view.evaluate_javascript(
            &script,
            None,
            None,
            gio::Cancellable::NONE,
            move |result| {
                let out = match result {
                    Ok(value) => match value.to_json(0) {
                        Some(json) => Ok(json.to_string()),
                        None => Ok(String::new()),
                    },
                    Err(e) => Err(format!("js: {e}")),
                };
                let _ = tx.send(out);
            },
        );
    })?
}

fn snapshot_to_png(path: String) -> Result<Value, String> {
    let target = path.clone();
    let result = with_active_webview(move |web_view, tx: mpsc::Sender<Result<usize, String>>| {
        let target = target.clone();
        web_view.snapshot(
            SnapshotRegion::Visible,
            SnapshotOptions::empty(),
            gio::Cancellable::NONE,
            move |result| {
                let out = match result {
                    Ok(surface) => match std::fs::File::create(&target) {
                        Ok(mut file) => match surface.write_to_png(&mut file) {
                            Ok(()) => Ok(std::fs::metadata(&target).map(|m| m.len() as usize).unwrap_or(0)),
                            Err(e) => Err(format!("png encode: {e}")),
                        },
                        Err(e) => Err(format!("create {target}: {e}")),
                    },
                    Err(e) => Err(format!("snapshot: {e}")),
                };
                let _ = tx.send(out);
            },
        );
    })??;
    Ok(json!({ "path": path, "bytes": result }))
}

/// Convenience: start the bridge when running windowed, honouring `SEB_BRIDGE_PORT`.
pub fn start_windowed(shell: &Rc<SebAppShell>) {
    let port = std::env::var("SEB_BRIDGE_PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(DEFAULT_PORT);
    start(Rc::downgrade(shell), port);
}
