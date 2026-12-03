use std::borrow::Cow;

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn percent_decode_cow(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    if !bytes.contains(&b'%') {
        return Cow::Borrowed(input);
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(a), Some(b)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((a << 4) | b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

pub fn percent_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len() + 16);
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

pub fn extract_host_fast(raw: &str) -> Option<&str> {
    let after_scheme = raw.split_once("://")?.1;
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let host_port = match authority.rfind('@') {
        Some(idx) => &authority[idx + 1..],
        None => authority,
    };
    if host_port.is_empty() {
        return None;
    }
    if host_port.starts_with('[') {
        let end = host_port.find(']')?;
        Some(&host_port[..=end])
    } else {
        let host = match host_port.rfind(':') {
            Some(idx) => &host_port[..idx],
            None => host_port,
        };
        if host.is_empty() {
            None
        } else {
            Some(host)
        }
    }
}

#[inline]
pub fn same_host_fast(a: &str, b: &str) -> bool {
    match (extract_host_fast(a), extract_host_fast(b)) {
        (Some(ha), Some(hb)) => ha.eq_ignore_ascii_case(hb),
        _ => false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    scheme: String,
    username: String,
    password: Option<String>,
    host: Option<String>,
    port: Option<u16>,
    path: String,
    query: Option<String>,
    fragment: Option<String>,
    has_authority: bool,
}

impl ParsedUrl {
    pub fn parse(input: &str) -> Result<Self, String> {
        let s = input.trim();
        let Some(colon) = s.find(':') else {
            return Err("Missing URL scheme".to_string());
        };
        let scheme_raw = &s[..colon];
        if scheme_raw.is_empty()
            || !scheme_raw.as_bytes()[0].is_ascii_alphabetic()
            || !scheme_raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return Err("Invalid URL scheme".to_string());
        }
        let scheme = scheme_raw.to_ascii_lowercase();
        let rest = &s[colon + 1..];

        let (before_frag, fragment) = match rest.find('#') {
            Some(i) => (&rest[..i], Some(rest[i + 1..].to_string())),
            None => (rest, None),
        };
        let (before_query, query) = match before_frag.find('?') {
            Some(i) => (&before_frag[..i], Some(before_frag[i + 1..].to_string())),
            None => (before_frag, None),
        };

        let mut username = String::new();
        let mut password = None;
        let mut host = None;
        let mut port = None;
        let path;
        let has_authority;

        if let Some(after_slashes) = before_query.strip_prefix("//") {
            has_authority = true;
            let (authority, p) = match after_slashes.find('/') {
                Some(i) => (&after_slashes[..i], &after_slashes[i..]),
                None => (after_slashes, "/"),
            };
            path = normalize_dot_segments(p);
            let host_port = match authority.rfind('@') {
                Some(at) => {
                    let ui = &authority[..at];
                    match ui.find(':') {
                        Some(c) => {
                            username = ui[..c].to_string();
                            password = Some(ui[c + 1..].to_string());
                        }
                        None => {
                            username = ui.to_string();
                        }
                    }
                    &authority[at + 1..]
                }
                None => authority,
            };

            if host_port.starts_with('[') {
                let end = host_port
                    .find(']')
                    .ok_or_else(|| "Unclosed IPv6 literal".to_string())?;
                host = Some(host_port[..=end].to_ascii_lowercase());
                let after = &host_port[end + 1..];
                if let Some(port_str) = after.strip_prefix(':') {
                    if !port_str.is_empty() {
                        port = Some(
                            port_str
                                .parse::<u16>()
                                .map_err(|_| "Invalid port".to_string())?,
                        );
                    }
                } else if !after.is_empty() {
                    return Err("Invalid authority after IPv6".to_string());
                }
            } else if !host_port.is_empty() {
                match host_port.rfind(':') {
                    Some(c) => {
                        let h = &host_port[..c];
                        let p_str = &host_port[c + 1..];
                        if !p_str.is_empty() {
                            port = Some(
                                p_str
                                    .parse::<u16>()
                                    .map_err(|_| "Invalid port".to_string())?,
                            );
                        }
                        if !h.is_empty() {
                            host = Some(h.to_ascii_lowercase());
                        }
                    }
                    None => {
                        host = Some(host_port.to_ascii_lowercase());
                    }
                }
            }

            if matches!(scheme.as_str(), "http" | "https" | "ws" | "wss") && host.is_none() {
                return Err("Missing host".to_string());
            }
            if port == default_port(&scheme) {
                port = None;
            }
        } else {
            has_authority = false;
            path = before_query.to_string();
        }

        Ok(Self {
            scheme,
            username,
            password,
            host,
            port,
            path,
            query,
            fragment,
            has_authority,
        })
    }

    pub fn join(&self, relative: &str) -> Result<Self, String> {
        let rel = relative.trim();
        if rel.is_empty() {
            return Ok(self.clone());
        }
        if let Some(colon) = rel.find(':') {
            let prefix = &rel[..colon];
            if !prefix.is_empty()
                && prefix.as_bytes()[0].is_ascii_alphabetic()
                && prefix
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
            {
                return Self::parse(rel);
            }
        }
        if rel.starts_with("//") {
            return Self::parse(&format!("{}:{}", self.scheme, rel));
        }

        let (before_frag, frag) = match rel.find('#') {
            Some(i) => (&rel[..i], Some(rel[i + 1..].to_string())),
            None => (rel, None),
        };
        let (rel_path, rel_query) = match before_frag.find('?') {
            Some(i) => (&before_frag[..i], Some(before_frag[i + 1..].to_string())),
            None => (before_frag, None),
        };

        let mut next = self.clone();
        next.fragment = frag;
        if rel_path.is_empty() {
            if rel_query.is_some() {
                next.query = rel_query;
            }
        } else {
            next.query = rel_query;
            if rel_path.starts_with('/') {
                next.path = normalize_dot_segments(rel_path);
            } else {
                let base_dir = match self.path.rfind('/') {
                    Some(i) => &self.path[..=i],
                    None => "/",
                };
                next.path = normalize_dot_segments(&format!("{base_dir}{rel_path}"));
            }
        }
        Ok(next)
    }

    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn password(&self) -> Option<&str> {
        self.password.as_deref()
    }

    pub fn host_str(&self) -> Option<&str> {
        self.host.as_deref()
    }

    pub fn port(&self) -> Option<u16> {
        self.port
    }

    pub fn port_or_known_default(&self) -> Option<u16> {
        self.port.or_else(|| default_port(&self.scheme))
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn query(&self) -> Option<&str> {
        self.query.as_deref()
    }

    pub fn fragment(&self) -> Option<&str> {
        self.fragment.as_deref()
    }

    pub fn set_path(&mut self, path: &str) {
        self.path = if path.is_empty() && self.has_authority {
            String::new()
        } else {
            path.to_string()
        };
    }

    pub fn set_query(&mut self, query: Option<&str>) {
        self.query = query.map(|q| q.to_string());
    }

    pub fn set_fragment(&mut self, fragment: Option<&str>) {
        self.fragment = fragment.map(|f| f.to_string());
    }

    pub fn origin_string(&self) -> String {
        match (&self.host, self.port) {
            (Some(h), Some(p)) => format!("{}://{h}:{p}", self.scheme),
            (Some(h), None) => format!("{}://{h}", self.scheme),
            _ => "null".to_string(),
        }
    }

    pub fn as_string(&self) -> String {
        let mut out = String::with_capacity(self.scheme.len() + self.path.len() + 32);
        out.push_str(&self.scheme);
        out.push(':');
        if self.has_authority {
            out.push_str("//");
            if !self.username.is_empty() || self.password.is_some() {
                out.push_str(&self.username);
                if let Some(ref pw) = self.password {
                    out.push(':');
                    out.push_str(pw);
                }
                out.push('@');
            }
            if let Some(ref h) = self.host {
                out.push_str(h);
            }
            if let Some(p) = self.port {
                out.push(':');
                out.push_str(&p.to_string());
            }
        }
        out.push_str(&self.path);
        if let Some(ref q) = self.query {
            out.push('?');
            out.push_str(q);
        }
        if let Some(ref f) = self.fragment {
            out.push('#');
            out.push_str(f);
        }
        out
    }
}

impl std::fmt::Display for ParsedUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.as_string())
    }
}

fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        "ftp" => Some(21),
        _ => None,
    }
}

fn normalize_dot_segments(path: &str) -> String {
    if !path.contains("/.") && !path.starts_with('.') {
        return if path.is_empty() {
            "/".to_string()
        } else {
            path.to_string()
        };
    }
    let trailing_slash = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    let mut stack: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            s => stack.push(s),
        }
    }
    let mut out = String::from("/");
    for (i, seg) in stack.iter().enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.push_str(seg);
    }
    if trailing_slash && !out.ends_with('/') {
        out.push('/');
    }
    out
}
