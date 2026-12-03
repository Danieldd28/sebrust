//! Drive a real Chrome/Chromium: read the page as Markdown, click, type, screenshot.

use crate::cdp::Cdp;
use crate::js::{FIND_JS, FOCUS_JS, MARKDOWN_JS};
use base64::Engine;
use serde_json::{json, Value};
use std::io::Write;
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

pub struct Browser {
    child: Option<Child>,
    pub port: u16,
    pub binary: String,
    cdp: Cdp,
}

fn http_json(port: u16, path: &str, method: &str) -> Result<Vec<u8>, String> {
    let url = format!("http://127.0.0.1:{port}{path}");
    let mut client = seb_native::http::HttpClient::new(Duration::from_secs(10), true);
    match client.request(method, &url, &[], None) {
        Ok(resp) => Ok(resp.body),
        Err(seb_native::http::HttpError::Status(code, resp)) => {
            Err(format!("{method} {path} -> {code}: {}", resp.text()))
        }
        Err(seb_native::http::HttpError::Transport(e)) => {
            Err(format!("{method} {path} -> {e}"))
        }
    }
}

fn target_list(port: u16) -> Result<Vec<Value>, String> {
    let body = http_json(port, "/json/list", "GET")?;
    let parsed: Value = serde_json::from_slice(&body).map_err(|e| format!("bad /json/list: {e}"))?;
    Ok(parsed.as_array().cloned().unwrap_or_default())
}

fn page_targets(port: u16) -> Result<Vec<Value>, String> {
    Ok(target_list(port)?
        .into_iter()
        .filter(|t| t.get("type").and_then(Value::as_str) == Some("page"))
        .collect())
}

fn find_browser_binary() -> Option<String> {
    for name in [
        "google-chrome-stable",
        "google-chrome",
        "chromium",
        "chromium-browser",
        "brave-browser",
    ] {
        for dir in ["/usr/bin/", "/usr/local/bin/", "/bin/"] {
            let path = format!("{dir}{name}");
            if std::path::Path::new(&path).is_file() {
                return Some(path);
            }
        }
    }
    None
}

fn page_ws_url(port: u16, index: usize) -> Result<String, String> {
    let pages = page_targets(port)?;
    let target = pages
        .get(index)
        .ok_or_else(|| format!("no page target at index {index}"))?;
    target
        .get("webSocketDebuggerUrl")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| "page target has no webSocketDebuggerUrl".to_string())
}

fn wait_ready(port: u16, timeout: Duration) -> Result<(), String> {
    let start = Instant::now();
    let mut last = String::new();
    while start.elapsed() < timeout {
        match page_targets(port) {
            Ok(pages) if !pages.is_empty() => return Ok(()),
            Ok(_) => last = "no page target yet".to_string(),
            Err(e) => last = e,
        }
        sleep(Duration::from_millis(200));
    }
    Err(format!("CDP endpoint on port {port} not ready: {last}"))
}

impl Browser {
    /// Launch a browser with `--remote-debugging-port` and attach to its first page.
    pub fn launch(port: u16, headless: bool, binary: Option<&str>) -> Result<Self, String> {
        let exe = binary
            .map(|s| s.to_string())
            .or_else(find_browser_binary)
            .ok_or_else(|| "no Chrome/Chromium found on this system".to_string())?;
        let profile = std::env::temp_dir().join(format!("seb-api-profile-{port}"));
        let mut cmd = Command::new(&exe);
        cmd.arg(format!("--remote-debugging-port={port}"))
            .arg(format!("--user-data-dir={}", profile.display()))
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg("--remote-allow-origins=*")
            .arg("--disable-features=Translate,MediaRouter")
            .arg("about:blank")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if headless {
            cmd.arg("--headless=new");
        }
        let child = cmd
            .spawn()
            .map_err(|e| format!("spawn {exe}: {e}"))?;
        wait_ready(port, Duration::from_secs(30))?;
        let ws_url = page_ws_url(port, 0)?;
        Ok(Browser {
            child: Some(child),
            port,
            binary: exe,
            cdp: Cdp::attach(&ws_url)?,
        })
    }

    /// Attach to a browser already running with `--remote-debugging-port`.
    pub fn attach(port: u16) -> Result<Self, String> {
        let ws_url = page_ws_url(port, 0)?;
        Ok(Browser {
            child: None,
            port,
            binary: String::new(),
            cdp: Cdp::attach(&ws_url)?,
        })
    }

    fn attach_page(&mut self, index: usize) -> Result<(), String> {
        let ws_url = page_ws_url(self.port, index)?;
        self.cdp = Cdp::attach(&ws_url)?;
        Ok(())
    }

    fn wait_document_ready(&mut self, timeout: Duration) -> Result<(), String> {
        let start = Instant::now();
        while start.elapsed() < timeout {
            if let Ok(v) = self.cdp.eval("document.readyState") {
                if v.as_str() == Some("complete") {
                    return Ok(());
                }
            }
            sleep(Duration::from_millis(120));
        }
        Err("timed out waiting for document.readyState === 'complete'".to_string())
    }

    pub fn goto(&mut self, url: &str, wait: bool) -> Result<Value, String> {
        self.cdp.call("Page.navigate", json!({ "url": url }))?;
        if wait {
            self.wait_document_ready(Duration::from_secs(30))?;
        }
        let title = self.cdp.eval("document.title").unwrap_or(Value::Null);
        Ok(json!({ "url": url, "title": title }))
    }

    pub fn back(&mut self) -> Result<Value, String> {
        self.cdp.eval("history.back(); true")?;
        self.wait_document_ready(Duration::from_secs(15))?;
        self.state()
    }

    pub fn forward(&mut self) -> Result<Value, String> {
        self.cdp.eval("history.forward(); true")?;
        self.wait_document_ready(Duration::from_secs(15))?;
        self.state()
    }

    pub fn reload(&mut self) -> Result<Value, String> {
        self.cdp.eval("location.reload(); true")?;
        self.wait_document_ready(Duration::from_secs(20))?;
        self.state()
    }

    pub fn state(&mut self) -> Result<Value, String> {
        let raw = self
            .cdp
            .eval("JSON.stringify({url:location.href,title:document.title})")?;
        let text = raw.as_str().unwrap_or("{}");
        serde_json::from_str(text).map_err(|e| format!("bad state: {e}"))
    }

    pub fn read(
        &mut self,
        selector: Option<&str>,
        mode: &str,
        max_chars: usize,
    ) -> Result<Value, String> {
        let opts = json!({
            "selector": selector,
            "mode": mode,
            "maxChars": max_chars,
        });
        self.cdp.eval(&MARKDOWN_JS.replace("__OPTS__", &opts.to_string()))
    }

    /// Click by CSS selector, by visible text, or at viewport coordinates.
    pub fn click(
        &mut self,
        selector: Option<&str>,
        text: Option<&str>,
        xy: Option<(f64, f64)>,
        index: usize,
        exact: bool,
    ) -> Result<Value, String> {
        if let Some((x, y)) = xy {
            self.cdp.click_at(x, y)?;
            let state = self.state().unwrap_or(Value::Null);
            return Ok(json!({ "clicked": "#coordinates", "x": x, "y": y, "state": state }));
        }
        if selector.is_none() && text.is_none() {
            return Err("click needs a selector, a text, or x/y".to_string());
        }
        let opts = json!({ "selector": selector, "text": text, "exact": exact });
        let hit = self
            .cdp
            .eval(&FIND_JS.replace("__OPTS__", &opts.to_string()))?;
        if hit.get("found").and_then(Value::as_bool) != Some(true) {
            return Err(format!(
                "no visible element matched {}",
                selector
                    .map(|s| format!("selector {s}"))
                    .unwrap_or_else(|| format!("text {:?}", text.unwrap_or("")))
            ));
        }
        let x = hit.get("x").and_then(Value::as_f64).unwrap_or(0.0);
        let mut y = hit.get("y").and_then(Value::as_f64).unwrap_or(0.0);
        if index > 0 {
            // nth match: shift down by one element height per extra index.
            y += index as f64 * 18.0;
        }
        self.cdp.click_at(x, y)?;
        sleep(Duration::from_millis(60));
        let state = self.state().unwrap_or(Value::Null);
        Ok(json!({ "clicked": hit.get("text").cloned().unwrap_or(Value::Null), "tag": hit.get("tag").cloned().unwrap_or(Value::Null), "state": state }))
    }

    pub fn type_text(
        &mut self,
        selector: &str,
        text: &str,
        clear: bool,
        submit: bool,
    ) -> Result<Value, String> {
        let opts = json!({ "selector": selector, "clear": clear });
        let focused = self
            .cdp
            .eval(&FOCUS_JS.replace("__OPTS__", &opts.to_string()))?;
        if focused.get("found").and_then(Value::as_bool) != Some(true) {
            return Err(format!("no element matched selector {selector}"));
        }
        self.cdp.insert_text(text)?;
        if submit {
            self.cdp.press_key("Enter")?;
            sleep(Duration::from_millis(150));
        }
        let value = self
            .cdp
            .eval(&format!(
                "document.querySelector({}).value",
                json!(selector)
            ))
            .unwrap_or(Value::Null);
        let state = self.state().unwrap_or(Value::Null);
        Ok(json!({ "filled": selector, "value": value, "state": state }))
    }

    pub fn press(&mut self, selector: Option<&str>, key: &str) -> Result<Value, String> {
        if let Some(sel) = selector {
            let opts = json!({ "selector": sel, "clear": false });
            self.cdp
                .eval(&FOCUS_JS.replace("__OPTS__", &opts.to_string()))?;
        }
        self.cdp.press_key(key)?;
        Ok(json!({ "pressed": key }))
    }

    pub fn eval(&mut self, expression: &str) -> Result<Value, String> {
        self.cdp.eval(expression)
    }

    pub fn screenshot(&mut self, path: &str) -> Result<Value, String> {
        let result = self.cdp.call(
            "Page.captureScreenshot",
            json!({ "format": "png", "captureBeyondViewport": false }),
        )?;
        let data = result
            .get("data")
            .and_then(Value::as_str)
            .ok_or_else(|| "screenshot returned no data".to_string())?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(data)
            .map_err(|e| format!("bad screenshot base64: {e}"))?;
        let mut file = std::fs::File::create(path).map_err(|e| format!("create {path}: {e}"))?;
        file.write_all(&bytes).map_err(|e| format!("write {path}: {e}"))?;
        Ok(json!({ "path": path, "bytes": bytes.len() }))
    }

    pub fn tabs(&self) -> Result<Value, String> {
        let pages = page_targets(self.port)?;
        let list: Vec<Value> = pages
            .iter()
            .enumerate()
            .map(|(i, t)| {
                json!({
                    "index": i,
                    "id": t.get("id").cloned().unwrap_or(Value::Null),
                    "title": t.get("title").cloned().unwrap_or(Value::Null),
                    "url": t.get("url").cloned().unwrap_or(Value::Null),
                })
            })
            .collect();
        Ok(Value::Array(list))
    }

    pub fn select_tab(&mut self, index: usize) -> Result<Value, String> {
        self.attach_page(index)?;
        self.state()
    }

    pub fn open_tab(&mut self, url: &str) -> Result<Value, String> {
        let encoded: String = url
            .chars()
            .map(|c| match c {
                ' ' => "%20".to_string(),
                other => other.to_string(),
            })
            .collect();
        http_json(self.port, &format!("/json/new?{encoded}"), "PUT")?;
        let pages = page_targets(self.port)?;
        self.attach_page(pages.len().saturating_sub(1))?;
        self.state()
    }

    pub fn close_tab(&mut self, index: usize) -> Result<Value, String> {
        let pages = page_targets(self.port)?;
        let id = pages
            .get(index)
            .and_then(|t| t.get("id"))
            .and_then(Value::as_str)
            .ok_or_else(|| format!("no tab at index {index}"))?
            .to_string();
        http_json(self.port, &format!("/json/close/{id}"), "GET")?;
        sleep(Duration::from_millis(150));
        self.attach_page(0)?;
        Ok(json!({ "closed": id }))
    }

    pub fn close(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        self.close();
    }
}
