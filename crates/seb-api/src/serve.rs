//! Local HTTP host server: the library exposed as JSON endpoints (no MCP).

use crate::browser::Browser;
use crate::config::Config;
use crate::server::{build_exam_config, SebServer};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

const MAX_BODY: usize = 16 * 1024 * 1024;

struct State {
    browser: Option<Browser>,
}

fn arg_str(body: &Value, key: &str) -> Option<String> {
    body.get(key).and_then(Value::as_str).map(str::to_string)
}

fn arg_u64(body: &Value, key: &str, default: u64) -> u64 {
    body.get(key).and_then(Value::as_u64).unwrap_or(default)
}

fn arg_i64(body: &Value, key: &str) -> Option<i64> {
    body.get(key).and_then(Value::as_i64)
}

fn server_from(body: &Value) -> SebServer {
    SebServer::new(
        arg_str(body, "baseUrl").as_deref(),
        arg_str(body, "username").as_deref(),
        arg_str(body, "password").as_deref(),
        arg_str(body, "clientId").as_deref(),
        arg_str(body, "clientSecret").as_deref(),
        arg_i64(body, "institutionId"),
    )
}

fn route(state: &mut State, method: &str, path: &str, body: &Value) -> Result<Value, String> {
    match (method, path) {
        ("GET", "/health") => Ok(json!({
            "status": "ok",
            "browser": state.browser.is_some(),
        })),

        ("POST", "/config/load") => {
            let path = arg_str(body, "path").ok_or("path is required")?;
            let password = arg_str(body, "password");
            let cfg = Config::load(&path, password.as_deref())?;
            Ok(json!({
                "keys": cfg.keys(arg_str(body, "url").as_deref()),
                "bytes": cfg.raw.len(),
                "startUrl": cfg.keys(None)["start_url"],
            }))
        }
        ("POST", "/config/set") => {
            let path = arg_str(body, "path").ok_or("path is required")?;
            let password = arg_str(body, "password");
            let mut cfg = Config::load(&path, password.as_deref())?;
            let updates = body
                .get("updates")
                .and_then(Value::as_object)
                .ok_or("updates must be an object of dotted paths")?;
            for (dotted, value) in updates {
                cfg.set(dotted, value)?;
            }
            let format = arg_str(body, "format").unwrap_or_else(|| "xml".to_string());
            let out = arg_str(body, "out").unwrap_or(path);
            let written = cfg.save(&out, &format, password.as_deref())?;
            Ok(json!({ "saved": out, "bytes": written, "keys": cfg.keys(None) }))
        }

        ("POST", "/browser/launch") => {
            let port = arg_u64(body, "port", 9222) as u16;
            let headless = body.get("headless").and_then(Value::as_bool).unwrap_or(false);
            let binary = arg_str(body, "binary");
            state.browser = Some(Browser::launch(port, headless, binary.as_deref())?);
            let browser = state.browser.as_mut().unwrap();
            Ok(json!({ "attached": true, "port": browser.port, "binary": browser.binary, "state": browser.state()? }))
        }
        ("POST", "/browser/attach") => {
            let port = arg_u64(body, "port", 9222) as u16;
            state.browser = Some(Browser::attach(port)?);
            let browser = state.browser.as_mut().unwrap();
            Ok(json!({ "attached": true, "port": browser.port, "state": browser.state()? }))
        }

        ("GET" | "POST", "/browser/state") => {
            let browser = state.browser.as_mut().ok_or("no browser attached")?;
            browser.state()
        }
        ("GET" | "POST", "/browser/read") => {
            let selector = arg_str(body, "selector");
            let mode = arg_str(body, "mode").unwrap_or_else(|| "markdown".to_string());
            let max_chars = arg_u64(body, "maxChars", 0) as usize;
            let browser = state.browser.as_mut().ok_or("no browser attached")?;
            browser.read(selector.as_deref(), &mode, max_chars)
        }
        ("POST", "/browser/goto") => {
            let url = arg_str(body, "url").ok_or("url is required")?;
            let wait = body.get("wait").and_then(Value::as_bool).unwrap_or(true);
            let browser = state.browser.as_mut().ok_or("no browser attached")?;
            browser.goto(&url, wait)
        }
        ("POST", "/browser/back") => state.browser.as_mut().ok_or("no browser attached")?.back(),
        ("POST", "/browser/forward") => {
            state.browser.as_mut().ok_or("no browser attached")?.forward()
        }
        ("POST", "/browser/reload") => {
            state.browser.as_mut().ok_or("no browser attached")?.reload()
        }
        ("POST", "/browser/click") => {
            let selector = arg_str(body, "selector");
            let text = arg_str(body, "text");
            let xy = match (body.get("x").and_then(Value::as_f64), body.get("y").and_then(Value::as_f64)) {
                (Some(x), Some(y)) => Some((x, y)),
                _ => None,
            };
            let index = arg_u64(body, "index", 0) as usize;
            let exact = body.get("exact").and_then(Value::as_bool).unwrap_or(false);
            let browser = state.browser.as_mut().ok_or("no browser attached")?;
            browser.click(selector.as_deref(), text.as_deref(), xy, index, exact)
        }
        ("POST", "/browser/type") => {
            let selector = arg_str(body, "selector").ok_or("selector is required")?;
            let text = arg_str(body, "text").ok_or("text is required")?;
            let clear = body.get("clear").and_then(Value::as_bool).unwrap_or(true);
            let submit = body.get("submit").and_then(Value::as_bool).unwrap_or(false);
            let browser = state.browser.as_mut().ok_or("no browser attached")?;
            browser.type_text(&selector, &text, clear, submit)
        }
        ("POST", "/browser/press") => {
            let key = arg_str(body, "key").ok_or("key is required")?;
            let selector = arg_str(body, "selector");
            let browser = state.browser.as_mut().ok_or("no browser attached")?;
            browser.press(selector.as_deref(), &key)
        }
        ("POST", "/browser/eval") => {
            let expression = arg_str(body, "expression").ok_or("expression is required")?;
            let browser = state.browser.as_mut().ok_or("no browser attached")?;
            browser.eval(&expression)
        }
        ("POST", "/browser/screenshot") => {
            let path = arg_str(body, "path").unwrap_or_else(|| {
                std::env::temp_dir()
                    .join("seb-api-shot.png")
                    .to_string_lossy()
                    .into_owned()
            });
            let browser = state.browser.as_mut().ok_or("no browser attached")?;
            browser.screenshot(&path)
        }
        ("GET", "/browser/tabs") => {
            let browser = state.browser.as_ref().ok_or("no browser attached")?;
            browser.tabs()
        }
        ("POST", "/browser/tab") => {
            let browser = state.browser.as_mut().ok_or("no browser attached")?;
            if let Some(close) = body.get("close").and_then(Value::as_u64) {
                return browser.close_tab(close as usize);
            }
            if let Some(url) = arg_str(body, "url") {
                return browser.open_tab(&url);
            }
            let index = arg_u64(body, "index", 0) as usize;
            browser.select_tab(index)
        }
        ("POST", "/browser/close") => {
            if let Some(mut browser) = state.browser.take() {
                browser.close();
            }
            Ok(json!({ "closed": true }))
        }

        ("POST" | "GET", "/server/health") => Ok(server_from(body).health()),
        ("POST", "/server/provision") => {
            let exam_base_url = arg_str(body, "examBaseUrl").unwrap_or_else(|| {
                crate::server::DEFAULT_EXAM_BASE_URL.to_string()
            });
            let template = match arg_str(body, "templateXml") {
                Some(xml) => xml.into_bytes(),
                None => {
                    let path = arg_str(body, "templatePath").ok_or("templatePath or templateXml is required")?;
                    std::fs::read(&path).map_err(|e| format!("read {path}: {e}"))?
                }
            };
            let template = build_exam_config(&template, &exam_base_url)?;
            let exam_config_name = arg_str(body, "examConfigName").unwrap_or_else(|| "seb-api Exam Config".to_string());
            let client_config_name = arg_str(body, "clientConfigName").unwrap_or_else(|| "seb-api Client Config".to_string());
            let mut server = server_from(body);
            let result = server.provision(&exam_base_url, &template, &exam_config_name, &client_config_name)?;
            if let Some(out) = arg_str(body, "out") {
                let client_config_id = result["clientConfigId"].as_i64().unwrap_or(0);
                let exam_id = result["examId"].as_i64().unwrap_or(0);
                let bytes = server.download_client_config(client_config_id, exam_id)?;
                std::fs::write(&out, &bytes).map_err(|e| format!("write {out}: {e}"))?;
                return Ok(json!({ "provisioned": result, "clientConfig": out, "bytes": bytes.len() }));
            }
            Ok(json!({ "provisioned": result }))
        }
        ("POST", "/server/download") => {
            let client_config_id = arg_i64(body, "clientConfigId").ok_or("clientConfigId is required")?;
            let exam_id = arg_i64(body, "examId").ok_or("examId is required")?;
            let out = arg_str(body, "out").ok_or("out is required")?;
            let mut server = server_from(body);
            server.login()?;
            let bytes = server.download_client_config(client_config_id, exam_id)?;
            std::fs::write(&out, &bytes).map_err(|e| format!("write {out}: {e}"))?;
            Ok(json!({ "clientConfig": out, "bytes": bytes.len() }))
        }

        _ => Err(format!("no route for {method} {path}")),
    }
}

pub fn read_request(stream: &mut TcpStream) -> Result<(String, String, Value), String> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if buffer.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        let n = stream.read(&mut chunk).map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            return Err("connection closed".to_string());
        }
        buffer.extend_from_slice(&chunk[..n]);
        if buffer.len() > 1024 * 1024 {
            return Err("request head too large".to_string());
        }
    }
    let head_end = buffer
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("malformed request")?;
    let head = String::from_utf8_lossy(&buffer[..head_end]).to_string();
    let mut lines = head.lines();
    let request_line = lines.next().ok_or("empty request")?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let path = parts.next().unwrap_or("/").to_string();

    let mut content_length = 0usize;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
    }
    if content_length > MAX_BODY {
        return Err("request body too large".to_string());
    }

    let mut body = buffer[head_end + 4..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut chunk).map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }

    let parsed = if body.is_empty() {
        Value::Object(Default::default())
    } else {
        serde_json::from_slice(&body).unwrap_or_else(|_| Value::Object(Default::default()))
    };
    Ok((method, path, parsed))
}

pub fn write_response(stream: &mut TcpStream, status: u16, payload: &Value) {
    let body = payload.to_string();
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: *\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
    let _ = stream.flush();
}

/// Blocking JSON server. One request at a time, one shared browser.
pub fn run(bind: &str, port: u16) -> Result<(), String> {
    let listener =
        TcpListener::bind((bind, port)).map_err(|e| format!("bind {bind}:{port}: {e}"))?;
    println!(
        "seb-api host server listening on http://{bind}:{port}  (POST JSON, GET /health)"
    );
    let mut state = State { browser: None };
    for connection in listener.incoming() {
        let Ok(mut stream) = connection else { continue };
        match read_request(&mut stream) {
            Ok((method, path, body)) => match route(&mut state, &method, &path, &body) {
                Ok(result) => write_response(&mut stream, 200, &result),
                Err(e) => write_response(&mut stream, 400, &json!({ "error": e })),
            },
            Err(e) => write_response(&mut stream, 400, &json!({ "error": e })),
        }
    }
    Ok(())
}
