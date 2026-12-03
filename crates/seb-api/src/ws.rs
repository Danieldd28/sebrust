//! Minimal RFC 6455 WebSocket client (text frames only, no TLS).
//!
//! Chromium's DevTools endpoint is plain `ws://127.0.0.1:<port>/devtools/page/<id>`,
//! so a hand-rolled client keeps the crate dependency-free.

use base64::Engine;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

pub struct Ws {
    stream: TcpStream,
}

fn parse_ws_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url
        .strip_prefix("ws://")
        .ok_or_else(|| format!("only ws:// is supported, got {url}"))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse::<u16>().map_err(|e| format!("bad ws port: {e}"))?,
        ),
        None => (authority.to_string(), 80),
    };
    Ok((host, port, path.to_string()))
}

impl Ws {
    pub fn connect(url: &str) -> Result<Self, String> {
        let (host, port, path) = parse_ws_url(url)?;
        let stream = TcpStream::connect((host.as_str(), port))
            .map_err(|e| format!("ws connect {host}:{port}: {e}"))?;
        stream.set_nodelay(true).ok();
        stream
            .set_read_timeout(Some(Duration::from_secs(120)))
            .ok();
        let mut ws = Ws { stream };
        ws.handshake(&host, port, &path)?;
        Ok(ws)
    }

    fn handshake(&mut self, host: &str, port: u16, path: &str) -> Result<(), String> {
        let mut key = [0u8; 16];
        if !seb_native::crypto::rand_bytes(&mut key) {
            for (i, b) in key.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(37).wrapping_add(11);
            }
        }
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(key);
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Key: {key_b64}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        self.stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("ws handshake write: {e}"))?;

        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            let n = self
                .stream
                .read(&mut byte)
                .map_err(|e| format!("ws handshake read: {e}"))?;
            if n == 0 {
                return Err("ws handshake closed by peer".to_string());
            }
            head.push(byte[0]);
            if head.len() > 8192 {
                return Err("ws handshake response too large".to_string());
            }
        }
        let text = String::from_utf8_lossy(&head);
        if !text.starts_with("HTTP/1.1 101") {
            return Err(format!(
                "ws handshake rejected: {}",
                text.lines().next().unwrap_or("")
            ));
        }
        Ok(())
    }

    pub fn send_text(&mut self, text: &str) -> Result<(), String> {
        self.send_frame(0x1, text.as_bytes())
    }

    fn send_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), String> {
        let mut frame = Vec::with_capacity(payload.len() + 14);
        frame.push(0x80 | opcode);
        let len = payload.len();
        if len < 126 {
            frame.push(0x80 | len as u8);
        } else if len <= 0xFFFF {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        let mut mask = [0u8; 4];
        if !seb_native::crypto::rand_bytes(&mut mask) {
            mask = [0x12, 0x34, 0x56, 0x78];
        }
        frame.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        self.stream
            .write_all(&frame)
            .map_err(|e| format!("ws write: {e}"))
    }

    fn read_n(&mut self, n: usize) -> Result<Vec<u8>, String> {
        let mut buf = vec![0u8; n];
        self.stream
            .read_exact(&mut buf)
            .map_err(|e| format!("ws read: {e}"))?;
        Ok(buf)
    }

    pub fn recv_text(&mut self) -> Result<String, String> {
        let mut assembled: Vec<u8> = Vec::new();
        loop {
            let head = self.read_n(2)?;
            let fin = head[0] & 0x80 != 0;
            let opcode = head[0] & 0x0F;
            let masked = head[1] & 0x80 != 0;
            let mut len = (head[1] & 0x7F) as u64;
            if len == 126 {
                let b = self.read_n(2)?;
                len = u16::from_be_bytes([b[0], b[1]]) as u64;
            } else if len == 127 {
                let b = self.read_n(8)?;
                let mut arr = [0u8; 8];
                arr.copy_from_slice(&b);
                len = u64::from_be_bytes(arr);
            }
            let mask = if masked { Some(self.read_n(4)?) } else { None };
            let mut payload = self.read_n(len as usize)?;
            if let Some(m) = mask {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= m[i % 4];
                }
            }
            match opcode {
                0x0 | 0x1 | 0x2 => {
                    assembled.extend_from_slice(&payload);
                    if assembled.len() > 64 * 1024 * 1024 {
                        return Err("ws message too large".to_string());
                    }
                    if fin {
                        return String::from_utf8(assembled)
                            .map_err(|e| format!("ws payload not utf-8: {e}"));
                    }
                }
                0x9 => self.send_frame(0xA, &payload)?,
                0xA => {}
                0x8 => return Err("ws closed by peer".to_string()),
                _ => {}
            }
        }
    }
}
