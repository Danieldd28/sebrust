//! SEB Server admin API: login, provision an exam, export a client configuration.

use base64::Engine;
use serde_json::{json, Value};
use std::time::Duration;

pub const DEFAULT_SERVER_BASE_URL: &str = "http://127.0.0.1:18080";
pub const DEFAULT_EXAM_BASE_URL: &str = "http://127.0.0.1:18180";

pub struct SebServer {
    pub base_url: String,
    pub username: String,
    pub password: String,
    pub client_id: String,
    pub client_secret: String,
    pub institution_id: i64,
    token: Option<String>,
}

fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            b' ' => out.push('+'),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

fn utc_stamp(offset_secs: i64) -> String {
    unsafe {
        let now = libc::time(std::ptr::null_mut()) + offset_secs;
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::gmtime_r(&now, &mut tm).is_null() {
            return String::new();
        }
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec
        )
    }
}

impl SebServer {
    pub fn new(
        base_url: Option<&str>,
        username: Option<&str>,
        password: Option<&str>,
        client_id: Option<&str>,
        client_secret: Option<&str>,
        institution_id: Option<i64>,
    ) -> Self {
        SebServer {
            base_url: base_url.unwrap_or(DEFAULT_SERVER_BASE_URL).trim_end_matches('/').to_string(),
            username: username.unwrap_or("admin").to_string(),
            password: password.unwrap_or("admin").to_string(),
            client_id: client_id.unwrap_or("guiClient").to_string(),
            client_secret: client_secret.unwrap_or("admin").to_string(),
            institution_id: institution_id.unwrap_or(1),
            token: None,
        }
    }

    fn admin_base(&self) -> String {
        format!("{}/admin-api/v1", self.base_url)
    }

    fn raw(
        &self,
        url: &str,
        method: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<Vec<u8>, String> {
        let mut client = seb_native::http::HttpClient::new(Duration::from_secs(60), true);
        match client.request(method, url, headers, body) {
            Ok(resp) => Ok(resp.body),
            Err(seb_native::http::HttpError::Status(code, resp)) => Err(format!(
                "{method} {url} -> {code}: {}",
                resp.text()
            )),
            Err(seb_native::http::HttpError::Transport(e)) => {
                Err(format!("{method} {url} -> {e}"))
            }
        }
    }

    fn admin_request(
        &self,
        path: &str,
        method: &str,
        content_type: Option<&str>,
        body: Option<&[u8]>,
    ) -> Result<Value, String> {
        let token = self
            .token
            .as_ref()
            .ok_or_else(|| "SEB Server login required".to_string())?;
        let auth = format!("Bearer {token}");
        let mut headers: Vec<(&str, &str)> = vec![("Authorization", auth.as_str())];
        if let Some(ct) = content_type {
            headers.push(("Content-Type", ct));
        }
        let url = format!("{}{path}", self.admin_base());
        let bytes = self.raw(&url, method, &headers, body)?;
        if bytes.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&bytes).map_err(|e| format!("expected JSON from {path}: {e}"))
    }

    fn form_post(&self, path: &str, form: &[(&str, String)]) -> Result<Value, String> {
        let body: String = form
            .iter()
            .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        self.admin_request(
            path,
            "POST",
            Some("application/x-www-form-urlencoded"),
            Some(body.as_bytes()),
        )
    }

    pub fn health(&self) -> Value {
        let url = format!("{}/exam-api/discovery", self.base_url);
        match self.raw(&url, "GET", &[("Content-Type", "application/json")], None) {
            Ok(bytes) => {
                let discovery: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                json!({ "reachable": true, "discovery": discovery })
            }
            Err(e) => json!({ "reachable": false, "error": e }),
        }
    }

    pub fn login(&mut self) -> Result<(), String> {
        let basic = base64::engine::general_purpose::STANDARD.encode(format!(
            "{}:{}",
            self.client_id, self.client_secret
        ));
        let auth = format!("Basic {basic}");
        let body = format!(
            "grant_type=password&username={}&password={}",
            percent_encode(&self.username),
            percent_encode(&self.password)
        );
        let url = format!("{}/oauth/token", self.base_url);
        let bytes = self.raw(
            &url,
            "POST",
            &[
                ("Authorization", auth.as_str()),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            Some(body.as_bytes()),
        )?;
        let parsed: Value = serde_json::from_slice(&bytes)
            .map_err(|e| format!("oauth response is not JSON: {e}"))?;
        let token = parsed
            .get("access_token")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("no access_token in oauth response: {parsed}"))?;
        self.token = Some(token.to_string());
        Ok(())
    }

    pub fn provision(
        &mut self,
        exam_base_url: &str,
        template_xml: &[u8],
        exam_config_name: &str,
        client_config_name: &str,
    ) -> Result<Value, String> {
        self.login()?;

        let client_config = self.form_post(
            "/client_configuration",
            &[
                ("institutionId", self.institution_id.to_string()),
                ("name", client_config_name.to_string()),
                ("sebConfigPurpose", "START_EXAM".to_string()),
            ],
        )?;
        let client_config_id = client_config
            .get("id")
            .and_then(Value::as_i64)
            .ok_or_else(|| format!("client configuration has no id: {client_config}"))?;
        self.form_post(
            &format!("/client_configuration/{client_config_id}/active"),
            &[],
        )?;

        let import_path = format!("/configuration-node/import?institutionId={}", self.institution_id);
        let url = format!("{}{import_path}", self.admin_base());
        let token = self.token.clone().unwrap_or_default();
        let auth = format!("Bearer {token}");
        let exam_bytes = self.raw(
            &url,
            "POST",
            &[
                ("Authorization", auth.as_str()),
                ("Content-Type", "application/octet-stream"),
                ("name", exam_config_name),
                ("description", "Provisioned by seb-api"),
                ("importFile", "exam-template.seb"),
            ],
            Some(template_xml),
        )?;
        let imported: Value = serde_json::from_slice(&exam_bytes)
            .map_err(|e| format!("import response is not JSON: {e}"))?;
        let configuration_node_id = imported
            .get("configurationNodeId")
            .and_then(Value::as_i64)
            .ok_or_else(|| format!("import response has no configurationNodeId: {imported}"))?;

        let publish = json!({
            "id": configuration_node_id,
            "institutionId": self.institution_id,
            "templateId": 0,
            "name": exam_config_name,
            "description": "Provisioned by seb-api",
            "type": "EXAM_CONFIG",
            "owner": self.username,
            "status": "READY_TO_USE",
        });
        self.admin_request(
            "/configuration-node",
            "PUT",
            Some("application/json"),
            Some(publish.to_string().as_bytes()),
        )?;

        let exam_url = format!("{}/", exam_base_url.trim_end_matches('/'));
        let exam = self.form_post(
            "/exam",
            &[
                ("institutionId", self.institution_id.to_string()),
                ("externalId", "seb-api-exam".to_string()),
                ("quizName", "seb-api Exam".to_string()),
                ("quizStartTime", utc_stamp(-300)),
                ("quizEndTime", utc_stamp(4 * 3600)),
                ("type", "BYOD".to_string()),
                ("status", "TEST_RUN".to_string()),
                ("active", "true".to_string()),
                ("quiz_start_url", exam_url.clone()),
                ("quiz_description", "Provisioned by seb-api".to_string()),
                ("supporter", self.username.clone()),
            ],
        )?;
        let exam_id = exam
            .get("id")
            .and_then(Value::as_i64)
            .ok_or_else(|| format!("exam has no id: {exam}"))?;
        self.form_post(
            "/exam-configuration-map",
            &[
                ("institutionId", self.institution_id.to_string()),
                ("examId", exam_id.to_string()),
                ("configurationNodeId", configuration_node_id.to_string()),
            ],
        )?;

        Ok(json!({
            "serverBaseUrl": self.base_url,
            "examBaseUrl": exam_url,
            "clientConfigId": client_config_id,
            "examId": exam_id,
            "configurationNodeId": configuration_node_id,
        }))
    }

    /// Download the exported `.seb` for a provisioned exam.
    pub fn download_client_config(
        &self,
        client_config_id: i64,
        exam_id: i64,
    ) -> Result<Vec<u8>, String> {
        let token = self
            .token
            .as_ref()
            .ok_or_else(|| "SEB Server login required".to_string())?;
        let auth = format!("Bearer {token}");
        let path = format!(
            "/client_configuration/download/{client_config_id}?institutionId={}&examId={exam_id}",
            self.institution_id
        );
        let url = format!("{}{path}", self.admin_base());
        self.raw(
            &url,
            "GET",
            &[
                ("Authorization", auth.as_str()),
                ("Content-Type", "application/octet-stream"),
            ],
            None,
        )
    }
}

/// Replace the `__EXAM_URL__` placeholder used by local exam templates.
pub fn build_exam_config(template: &[u8], exam_base_url: &str) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(template).map_err(|e| format!("template is not UTF-8: {e}"))?;
    let url = format!("{}/", exam_base_url.trim_end_matches('/'));
    Ok(text.replace("__EXAM_URL__", &url).into_bytes())
}
