use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use seb_native::url::{percent_decode_cow, ParsedUrl};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(i32)]
pub enum FilterDecision {
    Allow = 0,
    Block = 1,
    NoMatch = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(i32)]
pub enum ResourceType {
    MainFrame = 0,
    NavigationPreloadMainFrame = 1,
    SubFrame = 2,
    Other = 3,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FilterRuleConfig {
    pub active: bool,
    pub expression: String,
    pub is_regex: bool,
    pub allow: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FilterConfig {
    pub process_main_requests: bool,
    pub process_content_requests: bool,
    pub rules: Vec<FilterRuleConfig>,
}

#[derive(Debug, Clone)]
enum WildcardPattern {
    Any,
    Exact(Vec<u8>),
    Prefix(Vec<u8>),
    Suffix(Vec<u8>),
    Segments {
        anchored_start: bool,
        anchored_end: bool,
        parts: Vec<Vec<u8>>,
    },
}

impl WildcardPattern {
    fn compile(pattern: &str) -> Self {
        let lower = pattern.to_ascii_lowercase();
        let bytes = lower.as_bytes();
        if !bytes.contains(&b'*') {
            return WildcardPattern::Exact(bytes.to_vec());
        }
        let mut collapsed = Vec::with_capacity(bytes.len());
        let mut prev_star = false;
        for &b in bytes {
            if b == b'*' {
                if !prev_star {
                    collapsed.push(b'*');
                    prev_star = true;
                }
            } else {
                collapsed.push(b);
                prev_star = false;
            }
        }
        if collapsed == [b'*'] {
            return WildcardPattern::Any;
        }
        let anchored_start = collapsed[0] != b'*';
        let anchored_end = *collapsed.last().unwrap() != b'*';
        let parts: Vec<Vec<u8>> = collapsed
            .split(|&b| b == b'*')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_vec())
            .collect();
        if parts.len() == 1 {
            if anchored_start && !anchored_end {
                return WildcardPattern::Prefix(parts.into_iter().next().unwrap());
            }
            if !anchored_start && anchored_end {
                return WildcardPattern::Suffix(parts.into_iter().next().unwrap());
            }
        }
        WildcardPattern::Segments {
            anchored_start,
            anchored_end,
            parts,
        }
    }

    #[inline]
    fn matches_bytes(&self, text: &[u8]) -> bool {
        match self {
            WildcardPattern::Any => true,
            WildcardPattern::Exact(lit) => eq_ascii_ci(text, lit),
            WildcardPattern::Prefix(lit) => {
                text.len() >= lit.len() && eq_ascii_ci(&text[..lit.len()], lit)
            }
            WildcardPattern::Suffix(lit) => {
                text.len() >= lit.len() && eq_ascii_ci(&text[text.len() - lit.len()..], lit)
            }
            WildcardPattern::Segments {
                anchored_start,
                anchored_end,
                parts,
            } => {
                if parts.is_empty() {
                    return true;
                }
                let mut pos = 0usize;
                let mut start_idx = 0usize;
                let mut end_idx = parts.len();

                if *anchored_start {
                    let first = &parts[0];
                    if text.len() < first.len() || !eq_ascii_ci(&text[..first.len()], first) {
                        return false;
                    }
                    pos = first.len();
                    start_idx = 1;
                }

                let mut limit = text.len();
                if *anchored_end && end_idx > start_idx {
                    let last = &parts[end_idx - 1];
                    if limit < pos + last.len()
                        || !eq_ascii_ci(&text[limit - last.len()..limit], last)
                    {
                        return false;
                    }
                    limit -= last.len();
                    end_idx -= 1;
                }

                for part in &parts[start_idx..end_idx] {
                    match find_ascii_ci(&text[pos..limit], part) {
                        Some(rel) => pos += rel + part.len(),
                        None => return false,
                    }
                }
                true
            }
        }
    }

    #[inline]
    fn is_match(&self, text: &str) -> bool {
        self.matches_bytes(text.as_bytes())
    }
}

#[inline]
fn eq_ascii_ci(haystack: &[u8], lower_needle: &[u8]) -> bool {
    if haystack.len() != lower_needle.len() {
        return false;
    }
    for i in 0..haystack.len() {
        if haystack[i].to_ascii_lowercase() != lower_needle[i] {
            return false;
        }
    }
    true
}

#[inline]
fn find_ascii_ci(haystack: &[u8], lower_needle: &[u8]) -> Option<usize> {
    if lower_needle.is_empty() {
        return Some(0);
    }
    if lower_needle.len() > haystack.len() {
        return None;
    }
    let first = lower_needle[0];
    let last_start = haystack.len() - lower_needle.len();
    for i in 0..=last_start {
        if haystack[i].to_ascii_lowercase() == first
            && eq_ascii_ci(&haystack[i..i + lower_needle.len()], lower_needle)
        {
            return Some(i);
        }
    }
    None
}

enum UserInfoPattern {
    UserOptionalPass(WildcardPattern),
    UserAndPass(WildcardPattern, WildcardPattern),
}

impl UserInfoPattern {
    fn is_match(&self, username: &str, password: Option<&str>) -> bool {
        match self {
            UserInfoPattern::UserOptionalPass(user_pat) => user_pat.is_match(username),
            UserInfoPattern::UserAndPass(user_pat, pass_pat) => {
                user_pat.is_match(username)
                    && password.is_some_and(|p| pass_pat.is_match(p))
            }
        }
    }
}

enum HostMatcher {
    Exact(WildcardPattern),
    WithSubdomains(WildcardPattern),
}

impl HostMatcher {
    #[inline]
    fn is_match(&self, host: &str) -> bool {
        match self {
            HostMatcher::Exact(pat) => pat.is_match(host),
            HostMatcher::WithSubdomains(pat) => {
                if pat.is_match(host) {
                    return true;
                }
                let bytes = host.as_bytes();
                for i in 1..bytes.len() {
                    if bytes[i] == b'.' && i + 1 < bytes.len() && pat.matches_bytes(&bytes[i + 1..])
                    {
                        return true;
                    }
                }
                false
            }
        }
    }
}

enum QueryMatcher {
    EmptyOrQuestionMark,
    Pattern(WildcardPattern),
}

impl QueryMatcher {
    #[inline]
    fn is_match(&self, query: Option<&str>) -> bool {
        match self {
            QueryMatcher::EmptyOrQuestionMark => query.map_or(true, |q| q.is_empty()),
            QueryMatcher::Pattern(pat) => {
                let q = query.unwrap_or("");
                pat.is_match(q)
            }
        }
    }
}

struct CompiledSimplifiedRule {
    scheme: Option<WildcardPattern>,
    user_info: Option<UserInfoPattern>,
    host: HostMatcher,
    port: Option<u16>,
    path: Option<WildcardPattern>,
    query: Option<QueryMatcher>,
    fragment: Option<WildcardPattern>,
}

fn split_simplified_expression<'a>(
    expr: &'a str,
) -> (
    Option<&'a str>,
    Option<(&'a str, Option<&'a str>)>,
    &'a str,
    Option<&'a str>,
    &'a str,
    &'a str,
    &'a str,
) {
    let mut rest = expr;

    let scheme = if let Some(idx) = rest.find("://") {
        let candidate = &rest[..idx];
        if !candidate.contains(['/', '?', '#', ':']) {
            rest = &rest[idx + 3..];
            if candidate.is_empty() {
                None
            } else {
                Some(candidate)
            }
        } else {
            None
        }
    } else {
        None
    };

    let (before_frag, frag_raw) = match rest.find('#') {
        Some(i) => (&rest[..i], &rest[i + 1..]),
        None => (rest, ""),
    };

    let (before_query, query_raw) = match before_frag.find('?') {
        Some(i) => (&before_frag[..i], &before_frag[i + 1..]),
        None => (before_frag, ""),
    };

    let (authority, path_raw) = match before_query.find('/') {
        Some(i) => (&before_query[..i], &before_query[i..]),
        None => (before_query, ""),
    };

    let (user_info, host_port) = match authority.find('@') {
        Some(at) => {
            let ui = &authority[..at];
            let pair = if ui.is_empty() {
                None
            } else {
                match ui.find(':') {
                    Some(c) => {
                        let u = &ui[..c];
                        let p = &ui[c + 1..];
                        if u.is_empty() {
                            None
                        } else if p.is_empty() {
                            Some((u, None))
                        } else {
                            Some((u, Some(p)))
                        }
                    }
                    None => Some((ui, None)),
                }
            };
            (pair, &authority[at + 1..])
        }
        None => (None, authority),
    };

    let (host_raw, port_raw) = if host_port.starts_with('[') {
        match host_port.find(']') {
            Some(end) => {
                let h = &host_port[..=end];
                let p = host_port[end + 1..].strip_prefix(':');
                (h, p)
            }
            None => (host_port, None),
        }
    } else {
        match host_port.find(':') {
            Some(c) => (&host_port[..c], Some(&host_port[c + 1..])),
            None => (host_port, None),
        }
    };

    (
        scheme, user_info, host_raw, port_raw, path_raw, query_raw, frag_raw,
    )
}

impl CompiledSimplifiedRule {
    fn compile(expression: &str) -> Option<Self> {
        if !expression
            .bytes()
            .any(|b| b.is_ascii_alphanumeric() || b == b'*')
        {
            return None;
        }
        let (scheme_raw, user_info_raw, host_raw, port_raw, path_raw, query_raw, frag_raw) =
            split_simplified_expression(expression);

        let scheme = scheme_raw.map(WildcardPattern::compile);

        let user_info = user_info_raw.map(|(u, p)| match p {
            Some(pass) => UserInfoPattern::UserAndPass(
                WildcardPattern::compile(u),
                WildcardPattern::compile(pass),
            ),
            None => UserInfoPattern::UserOptionalPass(WildcardPattern::compile(u)),
        });

        let alphanumeric = !host_raw.is_empty() && host_raw.bytes().all(|b| b.is_ascii_alphanumeric());
        let exact_subdomain = host_raw.starts_with('.');
        let clean_host = if exact_subdomain {
            &host_raw[1..]
        } else {
            host_raw
        };
        let host_pat = WildcardPattern::compile(clean_host);
        let host = if alphanumeric || exact_subdomain {
            HostMatcher::Exact(host_pat)
        } else {
            HostMatcher::WithSubdomains(host_pat)
        };

        let port = port_raw.and_then(|s| s.parse::<u16>().ok());

        let path = if !path_raw.trim().is_empty() && path_raw != "/" {
            let trimmed = path_raw.strip_suffix('/').unwrap_or(path_raw);
            Some(WildcardPattern::compile(trimmed))
        } else {
            None
        };

        let query = if !query_raw.trim().is_empty() {
            if query_raw == "." {
                Some(QueryMatcher::EmptyOrQuestionMark)
            } else {
                Some(QueryMatcher::Pattern(WildcardPattern::compile(query_raw)))
            }
        } else {
            None
        };

        let fragment = if !frag_raw.trim().is_empty() {
            Some(WildcardPattern::compile(frag_raw))
        } else {
            None
        };

        Some(Self {
            scheme,
            user_info,
            host,
            port,
            path,
            query,
            fragment,
        })
    }

    #[inline]
    fn is_match(&self, parts: &DecodedUrlParts<'_>) -> bool {
        if let Some(p) = self.port {
            if parts.effective_port != Some(p) {
                return false;
            }
        }
        if !self.host.is_match(&parts.host) {
            return false;
        }
        if let Some(ref scheme_pat) = self.scheme {
            if !scheme_pat.is_match(parts.scheme) {
                return false;
            }
        }
        if let Some(ref path_pat) = self.path {
            let p = parts.path.as_ref();
            let stripped = p.strip_suffix('/').unwrap_or(p);
            if !path_pat.is_match(p) && !path_pat.is_match(stripped) {
                return false;
            }
        }
        if let Some(ref query_pat) = self.query {
            if !query_pat.is_match(parts.query.as_deref()) {
                return false;
            }
        }
        if let Some(ref frag_pat) = self.fragment {
            if !frag_pat.is_match(parts.fragment.as_deref().unwrap_or("")) {
                return false;
            }
        }
        if let Some(ref ui_pat) = self.user_info {
            if !ui_pat.is_match(parts.username, parts.password) {
                return false;
            }
        }
        true
    }
}

struct DecodedUrlParts<'a> {
    scheme: &'a str,
    username: &'a str,
    password: Option<&'a str>,
    host: Cow<'a, str>,
    effective_port: Option<u16>,
    path: Cow<'a, str>,
    query: Option<Cow<'a, str>>,
    fragment: Option<Cow<'a, str>>,
}

impl<'a> DecodedUrlParts<'a> {
    fn from_parsed(parsed: &'a ParsedUrl) -> Self {
        Self {
            scheme: parsed.scheme(),
            username: parsed.username(),
            password: parsed.password(),
            host: percent_decode_cow(parsed.host_str().unwrap_or("")),
            effective_port: parsed.port_or_known_default(),
            path: percent_decode_cow(parsed.path()),
            query: parsed.query().filter(|q| !q.is_empty()).map(percent_decode_cow),
            fragment: parsed
                .fragment()
                .filter(|f| !f.is_empty())
                .map(percent_decode_cow),
        }
    }
}

pub struct RequestFilter {
    process_main: bool,
    process_content: bool,
    block_simplified: Vec<CompiledSimplifiedRule>,
    block_regexes: Option<RegexSet>,
    allow_simplified: Vec<CompiledSimplifiedRule>,
    allow_regexes: Option<RegexSet>,
}

fn compile_regex_set(patterns: &[String]) -> Option<RegexSet> {
    if patterns.is_empty() {
        return None;
    }
    if let Ok(set) = RegexSetBuilder::new(patterns).case_insensitive(true).build() {
        return Some(set);
    }
    let valid: Vec<&str> = patterns
        .iter()
        .filter(|p| RegexBuilder::new(p).case_insensitive(true).build().is_ok())
        .map(|s| s.as_str())
        .collect();
    if valid.is_empty() {
        None
    } else {
        RegexSetBuilder::new(valid).case_insensitive(true).build().ok()
    }
}

impl RequestFilter {
    pub fn new(config: &FilterConfig) -> Self {
        let mut block_simplified = Vec::new();
        let mut allow_simplified = Vec::new();
        let mut block_regex_exprs = Vec::new();
        let mut allow_regex_exprs = Vec::new();

        for rule in &config.rules {
            if !rule.active {
                continue;
            }
            if rule.is_regex {
                if rule.allow {
                    allow_regex_exprs.push(rule.expression.clone());
                } else {
                    block_regex_exprs.push(rule.expression.clone());
                }
            } else if let Some(compiled) = CompiledSimplifiedRule::compile(&rule.expression) {
                if rule.allow {
                    allow_simplified.push(compiled);
                } else {
                    block_simplified.push(compiled);
                }
            }
        }

        Self {
            process_main: config.process_main_requests,
            process_content: config.process_content_requests,
            block_simplified,
            block_regexes: compile_regex_set(&block_regex_exprs),
            allow_simplified,
            allow_regexes: compile_regex_set(&allow_regex_exprs),
        }
    }

    pub fn evaluate(&self, raw_url: &str, resource_type: ResourceType) -> FilterDecision {
        let is_main = matches!(
            resource_type,
            ResourceType::MainFrame | ResourceType::NavigationPreloadMainFrame
        );
        if (is_main && !self.process_main) || (!is_main && !self.process_content) {
            return FilterDecision::NoMatch;
        }

        let parsed = ParsedUrl::parse(raw_url).ok();
        if is_main {
            if let Some(ref u) = parsed {
                if u.scheme().eq_ignore_ascii_case("chrome-extension") {
                    return FilterDecision::NoMatch;
                }
            }
        }

        let parts = parsed.as_ref().map(DecodedUrlParts::from_parsed);
        let mut decoded_raw: Option<Cow<'_, str>> = None;

        if let Some(ref p) = parts {
            for rule in &self.block_simplified {
                if rule.is_match(p) {
                    return FilterDecision::Block;
                }
            }
        }
        if let Some(ref set) = self.block_regexes {
            let dec = decoded_raw.get_or_insert_with(|| percent_decode_cow(raw_url));
            if set.is_match(dec.as_ref()) {
                return FilterDecision::Block;
            }
        }

        if let Some(ref p) = parts {
            for rule in &self.allow_simplified {
                if rule.is_match(p) {
                    return FilterDecision::Allow;
                }
            }
        }
        if let Some(ref set) = self.allow_regexes {
            let dec = decoded_raw.get_or_insert_with(|| percent_decode_cow(raw_url));
            if set.is_match(dec.as_ref()) {
                return FilterDecision::Allow;
            }
        }

        FilterDecision::Block
    }
}

fn contains_ascii_ci(haystack: &str, lower_needle: &str) -> bool {
    find_ascii_ci(haystack.as_bytes(), lower_needle.as_bytes()).is_some()
}

fn ends_with_ascii_ci(haystack: &str, lower_suffix: &str) -> bool {
    let hb = haystack.as_bytes();
    let sb = lower_suffix.as_bytes();
    hb.len() >= sb.len() && eq_ascii_ci(&hb[hb.len() - sb.len()..], sb)
}

pub fn is_configuration_resource(
    raw_url: &str,
    suggested_file_name: &str,
    mime_type: &str,
) -> bool {
    let mime_base = mime_type.split(';').next().unwrap_or("").trim();
    if mime_base.eq_ignore_ascii_case("application/seb")
        || mime_base.eq_ignore_ascii_case("application/x-seb")
    {
        return true;
    }
    if ends_with_ascii_ci(suggested_file_name, ".seb") {
        return true;
    }
    if let Ok(parsed) = ParsedUrl::parse(raw_url) {
        let scheme = parsed.scheme();
        if scheme == "seb" || scheme == "sebs" {
            return true;
        }
        let decoded_path = percent_decode_cow(parsed.path());
        if ends_with_ascii_ci(decoded_path.as_ref(), ".seb") {
            return true;
        }
        let is_download_context = !suggested_file_name.is_empty() || !mime_base.is_empty();
        if is_download_context
            && ends_with_ascii_ci(decoded_path.as_ref(), "/accessrule/seb/config.php")
        {
            return true;
        }
    }
    let decoded_full = percent_decode_cow(raw_url);
    contains_ascii_ci(decoded_full.as_ref(), "application/seb")
}

pub fn download_url(raw_url: &str) -> String {
    let is_data_config = contains_ascii_ci(raw_url, "application/seb");
    if is_data_config
        && (raw_url.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("seb://"))
            || raw_url.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("sebs://")))
    {
        if let Some(sep) = raw_url.find("://") {
            return format!("data:{}", &raw_url[sep + 3..]);
        }
    }
    if raw_url.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("sebs://")) {
        return format!("https://{}", &raw_url[7..]);
    }
    if raw_url.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("seb://")) {
        return format!("http://{}", &raw_url[6..]);
    }
    raw_url.to_string()
}

pub fn compile_wildcard_regex(pattern: &str) -> Result<Regex, regex::Error> {
    RegexBuilder::new(pattern).case_insensitive(true).build()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simplified_rule_matches_subdomains_and_blocks_others() {
        let cfg = FilterConfig {
            process_main_requests: true,
            process_content_requests: true,
            rules: vec![
                FilterRuleConfig {
                    active: true,
                    expression: "lms.example.edu/*".to_string(),
                    is_regex: false,
                    allow: true,
                },
                FilterRuleConfig {
                    active: true,
                    expression: "*://tracker.example/*".to_string(),
                    is_regex: false,
                    allow: false,
                },
            ],
        };
        let filter = RequestFilter::new(&cfg);
        assert_eq!(
            filter.evaluate(
                "https://lms.example.edu/mod/quiz/view.php?id=1",
                ResourceType::MainFrame
            ),
            FilterDecision::Allow
        );
        assert_eq!(
            filter.evaluate(
                "https://sub.lms.example.edu/mod/quiz/view.php?id=1",
                ResourceType::MainFrame
            ),
            FilterDecision::Allow
        );
        assert_eq!(
            filter.evaluate("https://tracker.example/pixel.js", ResourceType::Other),
            FilterDecision::Block
        );
        assert_eq!(
            filter.evaluate("https://google.com/", ResourceType::MainFrame),
            FilterDecision::Block
        );
    }

    #[test]
    fn moodle_config_resource_detection_and_url_normalization() {
        assert!(is_configuration_resource(
            "sebs://lms.example.edu/mod/quiz/accessrule/seb/config.php?cmid=12345",
            "",
            ""
        ));
        assert!(is_configuration_resource(
            "https://lms.example.edu/mod/quiz/accessrule/seb/config.php?cmid=12345",
            "config (1).seb",
            "application/seb; charset=utf-8"
        ));
        assert!(!is_configuration_resource(
            "https://lms.example.edu/mod/quiz/accessrule/seb/config.php?cmid=12345",
            "",
            ""
        ));
        assert_eq!(
            download_url("sebs://lms.example.edu/mod/quiz/config.php"),
            "https://lms.example.edu/mod/quiz/config.php"
        );
    }

    #[test]
    fn exact_subdomain_and_port_and_query_semantics() {
        let cfg = FilterConfig {
            process_main_requests: true,
            process_content_requests: true,
            rules: vec![
                FilterRuleConfig {
                    active: true,
                    expression: ".cdn.example.edu/assets/*".to_string(),
                    is_regex: false,
                    allow: true,
                },
                FilterRuleConfig {
                    active: true,
                    expression: "docs.example.edu/ref/*?lang=en".to_string(),
                    is_regex: false,
                    allow: true,
                },
            ],
        };
        let filter = RequestFilter::new(&cfg);
        assert_eq!(
            filter.evaluate("https://cdn.example.edu/assets/app.js", ResourceType::Other),
            FilterDecision::Allow
        );
        assert_eq!(
            filter.evaluate("https://sub.cdn.example.edu/assets/app.js", ResourceType::Other),
            FilterDecision::Block
        );
        assert_eq!(
            filter.evaluate("https://docs.example.edu/ref/intro?lang=en", ResourceType::MainFrame),
            FilterDecision::Allow
        );
        assert_eq!(
            filter.evaluate("https://docs.example.edu/ref/intro?lang=de", ResourceType::MainFrame),
            FilterDecision::Block
        );
    }
}
