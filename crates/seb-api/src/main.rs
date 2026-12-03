use seb_api::{Browser, Config, SebServer};
use serde_json::{json, Value};
use std::time::Duration;

fn usage() -> ! {
    println!(
        "seb-api {} — native SEB automation\n\n\
         Usage:\n\
           seb-api serve [--bind 127.0.0.1] [--port 8917]\n\
           seb-api call <path> [json] [--port 8917] [--method POST]\n\
           seb-api config <file.seb> [--password P] [--set dotted=json ...]\n\
                         [--url URL] [--out FILE] [--format xml|binary|binary-password]\n\
           seb-api browser --port 9222 <read|goto|click|type|screenshot|tabs> [args]\n\
           seb-api server [--base URL] provision --template FILE --exam-url URL [--out FILE]\n",
        seb_api::VERSION
    );
    std::process::exit(0)
}

fn print_json(value: &Value) {
    println!("{}", serde_json::to_string_pretty(value).unwrap_or_default());
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }
    let command = args[0].clone();
    let rest = &args[1..];

    let code = match command.as_str() {
        "-h" | "--help" | "help" => usage(),
        "serve" => {
            let mut bind = "127.0.0.1".to_string();
            let mut port = 8917u16;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--bind" if i + 1 < rest.len() => {
                        bind = rest[i + 1].clone();
                        i += 2;
                    }
                    "--port" if i + 1 < rest.len() => {
                        port = rest[i + 1].parse().unwrap_or(8917);
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            seb_api::serve::run(&bind, port).map(|_| 0).unwrap_or(1)
        }

        "call" => {
            let mut path = String::new();
            let mut body = Value::Null;
            let mut port = 8917u16;
            let mut method = "POST".to_string();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--port" if i + 1 < rest.len() => {
                        port = rest[i + 1].parse().unwrap_or(8917);
                        i += 2;
                    }
                    "--method" if i + 1 < rest.len() => {
                        method = rest[i + 1].to_uppercase();
                        i += 2;
                    }
                    other if path.is_empty() => {
                        path = other.to_string();
                        i += 1;
                    }
                    other => {
                        body = serde_json::from_str(other).unwrap_or(json!(other));
                        i += 1;
                    }
                }
            }
            let url = if path.starts_with("http") {
                path.clone()
            } else {
                format!("http://127.0.0.1:{port}{path}")
            };
            let payload = if body.is_null() {
                None
            } else {
                Some(body.to_string().into_bytes())
            };
            let mut client = seb_native::http::HttpClient::new(Duration::from_secs(120), true);
            match client.request(
                &method,
                &url,
                &[("Content-Type", "application/json")],
                payload.as_deref(),
            ) {
                Ok(resp) => {
                    println!("{}", resp.text());
                    0
                }
                Err(seb_native::http::HttpError::Status(code, resp)) => {
                    eprintln!("{code}: {}", resp.text());
                    1
                }
                Err(seb_native::http::HttpError::Transport(e)) => {
                    eprintln!("{url}: {e}");
                    1
                }
            }
        }

        "config" => {
            let mut file = String::new();
            let mut password: Option<String> = None;
            let mut sets: Vec<(String, String)> = Vec::new();
            let mut url: Option<String> = None;
            let mut out: Option<String> = None;
            let mut format = "xml".to_string();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--password" if i + 1 < rest.len() => {
                        password = Some(rest[i + 1].clone());
                        i += 2;
                    }
                    "--set" if i + 1 < rest.len() => {
                        let spec = rest[i + 1].clone();
                        match spec.split_once('=') {
                            Some((k, v)) => sets.push((k.to_string(), v.to_string())),
                            None => {
                                eprintln!("--set expects dotted.path=json");
                                std::process::exit(1);
                            }
                        }
                        i += 2;
                    }
                    "--url" if i + 1 < rest.len() => {
                        url = Some(rest[i + 1].clone());
                        i += 2;
                    }
                    "--out" if i + 1 < rest.len() => {
                        out = Some(rest[i + 1].clone());
                        i += 2;
                    }
                    "--format" if i + 1 < rest.len() => {
                        format = rest[i + 1].clone();
                        i += 2;
                    }
                    other if file.is_empty() => {
                        file = other.to_string();
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            if file.is_empty() {
                eprintln!("config needs a .seb file path");
                std::process::exit(1);
            }
            match run_config(&file, password.as_deref(), &sets, url.as_deref(), out.as_deref(), &format) {
                Ok(value) => {
                    print_json(&value);
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }

        "browser" => {
            let mut port = 9222u16;
            let mut headless = false;
            let mut launch = false;
            let mut positional: Vec<String> = Vec::new();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--port" if i + 1 < rest.len() => {
                        port = rest[i + 1].parse().unwrap_or(9222);
                        i += 2;
                    }
                    "--headless" => {
                        headless = true;
                        i += 1;
                    }
                    "--launch" => {
                        launch = true;
                        i += 1;
                    }
                    other => {
                        positional.push(other.to_string());
                        i += 1;
                    }
                }
            }
            match run_browser(port, headless, launch, &positional) {
                Ok(value) => {
                    print_json(&value);
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }

        "server" => {
            let mut base: Option<String> = None;
            let mut template: Option<String> = None;
            let mut exam_url = seb_api::server::DEFAULT_EXAM_BASE_URL.to_string();
            let mut out: Option<String> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--base" if i + 1 < rest.len() => {
                        base = Some(rest[i + 1].clone());
                        i += 2;
                    }
                    "--template" if i + 1 < rest.len() => {
                        template = Some(rest[i + 1].clone());
                        i += 2;
                    }
                    "--exam-url" if i + 1 < rest.len() => {
                        exam_url = rest[i + 1].clone();
                        i += 2;
                    }
                    "--out" if i + 1 < rest.len() => {
                        out = Some(rest[i + 1].clone());
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            let Some(template) = template else {
                eprintln!("server provision needs --template FILE");
                std::process::exit(1);
            };
            match run_server(base.as_deref(), &template, &exam_url, out.as_deref()) {
                Ok(value) => {
                    print_json(&value);
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }

        other => {
            eprintln!("unknown command: {other}");
            1
        }
    };
    std::process::exit(code);
}

fn run_config(
    file: &str,
    password: Option<&str>,
    sets: &[(String, String)],
    url: Option<&str>,
    out: Option<&str>,
    format: &str,
) -> Result<Value, String> {
    let mut cfg = Config::load(file, password)?;
    for (dotted, raw) in sets {
        let value: Value = serde_json::from_str(raw).unwrap_or(json!(raw));
        cfg.set(dotted, &value)?;
    }
    if let Some(out) = out {
        let written = cfg.save(out, format, password)?;
        return Ok(json!({ "saved": out, "bytes": written, "keys": cfg.keys(url) }));
    }
    Ok(json!({ "keys": cfg.keys(url) }))
}

fn run_browser(
    port: u16,
    headless: bool,
    launch: bool,
    positional: &[String],
) -> Result<Value, String> {
    let mut browser = if launch {
        Browser::launch(port, headless, None)?
    } else {
        Browser::attach(port)?
    };
    let action = positional.first().map(String::as_str).unwrap_or("state");
    let result = match action {
        "state" => browser.state(),
        "read" => browser.read(None, "markdown", 0),
        "text" => browser.read(None, "text", 0),
        "html" => browser.read(None, "html", 0),
        "goto" => {
            let url = positional.get(1).ok_or("goto needs a URL")?;
            browser.goto(url, true)
        }
        "click" => {
            let target = positional.get(1).ok_or("click needs a selector or text")?;
            if target.starts_with('.') || target.starts_with('#') || target.contains('[') {
                browser.click(Some(target), None, None, 0, false)
            } else {
                browser.click(None, Some(target), None, 0, false)
            }
        }
        "type" => {
            let selector = positional.get(1).ok_or("type needs a selector")?;
            let text = positional.get(2).ok_or("type needs text")?;
            browser.type_text(selector, text, true, false)
        }
        "screenshot" => {
            let path = positional.get(1).ok_or("screenshot needs a path")?;
            browser.screenshot(path)
        }
        "tabs" => browser.tabs(),
        "close" => {
            browser.close();
            Ok(json!({ "closed": true }))
        }
        other => Err(format!("unknown browser action: {other}")),
    };
    if !matches!(action, "close") {
        browser.close();
    }
    result
}

fn run_server(
    base: Option<&str>,
    template: &str,
    exam_url: &str,
    out: Option<&str>,
) -> Result<Value, String> {
    let template_bytes = std::fs::read(template).map_err(|e| format!("read {template}: {e}"))?;
    let template_bytes = seb_api::server::build_exam_config(&template_bytes, exam_url)?;
    let mut server = SebServer::new(base, None, None, None, None, None);
    let result = server.provision(exam_url, &template_bytes, "seb-api Exam Config", "seb-api Client Config")?;
    if let Some(out) = out {
        let client_config_id = result["clientConfigId"].as_i64().unwrap_or(0);
        let exam_id = result["examId"].as_i64().unwrap_or(0);
        let bytes = server.download_client_config(client_config_id, exam_id)?;
        std::fs::write(out, &bytes).map_err(|e| format!("write {out}: {e}"))?;
        return Ok(json!({ "provisioned": result, "clientConfig": out, "bytes": bytes.len() }));
    }
    Ok(json!({ "provisioned": result }))
}
