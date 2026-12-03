//! Chrome DevTools Protocol client: one WebSocket, one target.

use crate::ws::Ws;
use serde_json::{json, Value};

pub struct Cdp {
    ws: Ws,
    next_id: u64,
}

impl Cdp {
    pub fn attach(ws_url: &str) -> Result<Self, String> {
        let mut cdp = Cdp {
            ws: Ws::connect(ws_url)?,
            next_id: 1,
        };
        cdp.call("Page.enable", json!({}))?;
        cdp.call("Runtime.enable", json!({}))?;
        Ok(cdp)
    }

    /// Send one CDP command and wait for the response with the matching id.
    pub fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id += 1;
        let msg = json!({ "id": id, "method": method, "params": params });
        self.ws.send_text(&msg.to_string())?;
        loop {
            let text = self.ws.recv_text()?;
            let value: Value = match serde_json::from_str(&text) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if value.get("id").and_then(Value::as_u64) != Some(id) {
                continue; // event or stale response
            }
            if let Some(err) = value.get("error") {
                return Err(format!("{method} failed: {err}"));
            }
            return Ok(value.get("result").cloned().unwrap_or(Value::Null));
        }
    }

    /// Evaluate a JS expression and return its value (by value, awaits promises).
    pub fn eval(&mut self, expression: &str) -> Result<Value, String> {
        let result = self.call(
            "Runtime.evaluate",
            json!({
                "expression": expression,
                "returnByValue": true,
                "awaitPromise": true,
                "userGesture": true,
            }),
        )?;
        if let Some(details) = result.get("exceptionDetails") {
            let text = details
                .pointer("/exception/description")
                .or_else(|| details.get("text"))
                .and_then(Value::as_str)
                .unwrap_or("javascript exception");
            return Err(format!("js: {text}"));
        }
        Ok(result.pointer("/result/value").cloned().unwrap_or(Value::Null))
    }

    /// Mouse click at viewport coordinates via trusted input events.
    pub fn click_at(&mut self, x: f64, y: f64) -> Result<(), String> {
        let base = json!({ "x": x, "y": y, "button": "left", "clickCount": 1, "buttons": 1 });
        let mut down = base.clone();
        down["type"] = json!("mousePressed");
        self.call("Input.dispatchMouseEvent", down)?;
        let mut up = base;
        up["type"] = json!("mouseReleased");
        up["buttons"] = json!(0);
        self.call("Input.dispatchMouseEvent", up)?;
        Ok(())
    }

    pub fn insert_text(&mut self, text: &str) -> Result<(), String> {
        self.call("Input.insertText", json!({ "text": text }))?;
        Ok(())
    }

    pub fn press_key(&mut self, key: &str) -> Result<(), String> {
        let (code, key_code, text) = match key {
            "Enter" | "Return" => ("Enter", 13, Some("\r")),
            "Tab" => ("Tab", 9, None),
            "Escape" | "Esc" => ("Escape", 27, None),
            "Backspace" => ("Backspace", 8, None),
            "Delete" => ("Delete", 46, None),
            "Space" => ("Space", 32, Some(" ")),
            "ArrowUp" => ("ArrowUp", 38, None),
            "ArrowDown" => ("ArrowDown", 40, None),
            "ArrowLeft" => ("ArrowLeft", 37, None),
            "ArrowRight" => ("ArrowRight", 39, None),
            "Home" => ("Home", 36, None),
            "End" => ("End", 35, None),
            other => (other, 0, None),
        };
        let mut down = json!({
            "type": "keyDown", "key": key, "code": code,
            "windowsVirtualKeyCode": key_code, "nativeVirtualKeyCode": key_code,
        });
        if let Some(t) = text {
            down["text"] = json!(t);
            down["unmodifiedText"] = json!(t);
        }
        self.call("Input.dispatchKeyEvent", down)?;
        let mut up = json!({
            "type": "keyUp", "key": key, "code": code,
            "windowsVirtualKeyCode": key_code, "nativeVirtualKeyCode": key_code,
        });
        up["buttons"] = json!(0);
        self.call("Input.dispatchKeyEvent", up)?;
        Ok(())
    }
}
