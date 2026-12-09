//! The narrow model interface and an OpenAI-compatible local client.
//!
//! [`Model`] is the whole contract between repX and a language model: prompt
//! in, text out. No tools, no file access, no callbacks into repX — so the
//! model's influence ends at text a human reads.
//!
//! [`OpenAiCompat`] speaks `POST {endpoint}/chat/completions`, which Ollama,
//! LM Studio, llama.cpp's `llama-server`, and vLLM all serve locally.

use crate::http::{self, HttpError, Url};
use crate::prompt::Prompt;
use repx_core::Json;
use std::fmt;
use std::time::Duration;

/// Ollama's OpenAI-compatible endpoint on its default port.
pub const DEFAULT_ENDPOINT: &str = "http://127.0.0.1:11434/v1";

/// Local models can take minutes on long prompts; don't give up early.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Debug)]
pub enum AssistError {
    /// Endpoint is not loopback and `allow_remote` was not set.
    RemoteRefused(String),
    Http(HttpError),
    /// Server answered with a non-2xx status (and, if it said, why).
    Status(u16, String),
    BadResponse(String),
    /// The server lists no models to choose from.
    NoModel,
    /// remX (the in-process engine) couldn't find, load, or run a model.
    Local(String),
}

impl fmt::Display for AssistError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AssistError::RemoteRefused(h) => write!(
                f,
                "refusing to send binary analysis to non-local host {h}; \
                 pass --allow-remote if you really mean to"
            ),
            AssistError::Http(e) => write!(f, "{e}"),
            AssistError::Status(code, msg) => write!(f, "model server returned HTTP {code}: {msg}"),
            AssistError::BadResponse(why) => write!(f, "unexpected model response: {why}"),
            AssistError::NoModel => write!(f, "the model server has no models installed"),
            AssistError::Local(m) => write!(f, "remX: {m}"),
        }
    }
}

impl std::error::Error for AssistError {}

impl From<HttpError> for AssistError {
    fn from(e: HttpError) -> Self {
        AssistError::Http(e)
    }
}

/// Anything that can answer a [`Prompt`] with text.
pub trait Model {
    /// Human-readable model identity, shown next to its output.
    fn name(&self) -> String;
    fn complete(&self, prompt: &Prompt) -> Result<String, AssistError>;
}

/// Validate an endpoint URL and enforce the loopback-only default.
pub fn check_endpoint(endpoint: &str, allow_remote: bool) -> Result<Url, AssistError> {
    let url = http::parse_url(endpoint)?;
    if !allow_remote && !http::is_loopback(&url.host) {
        return Err(AssistError::RemoteRefused(url.host));
    }
    Ok(url)
}

/// Client for an OpenAI-compatible `/chat/completions` server.
#[derive(Clone, Debug)]
pub struct OpenAiCompat {
    url: Url,
    model: String,
    pub timeout: Duration,
    pub temperature: f64,
}

impl OpenAiCompat {
    pub fn new(endpoint: &str, model: &str, allow_remote: bool) -> Result<Self, AssistError> {
        Ok(OpenAiCompat {
            url: check_endpoint(endpoint, allow_remote)?,
            model: model.to_string(),
            timeout: DEFAULT_TIMEOUT,
            temperature: 0.2,
        })
    }

    pub fn endpoint(&self) -> String {
        self.url.to_string()
    }

    /// Model ids the server offers (`GET {endpoint}/models`).
    pub fn list_models(
        endpoint: &str,
        allow_remote: bool,
        timeout: Duration,
    ) -> Result<Vec<String>, AssistError> {
        let url = check_endpoint(endpoint, allow_remote)?;
        let resp = http::request(&url, "GET", "/models", None, timeout)?;
        let json = parse_ok(&resp)?;
        Ok(json
            .get("data")
            .and_then(Json::as_array)
            .unwrap_or(&[])
            .iter()
            .filter_map(|m| m.get("id").and_then(Json::as_str).map(str::to_string))
            .collect())
    }
}

impl Model for OpenAiCompat {
    fn name(&self) -> String {
        format!("{} @ {}", self.model, self.url)
    }

    fn complete(&self, prompt: &Prompt) -> Result<String, AssistError> {
        let msg = |role: &str, content: &str| {
            Json::Object(vec![
                ("role".into(), Json::str(role)),
                ("content".into(), Json::str(content)),
            ])
        };
        let body = Json::Object(vec![
            ("model".into(), Json::str(self.model.clone())),
            (
                "messages".into(),
                Json::Array(vec![
                    msg("system", &prompt.system),
                    msg("user", &prompt.user),
                ]),
            ),
            ("temperature".into(), Json::F64(self.temperature)),
            ("stream".into(), Json::Bool(false)),
        ])
        .to_string();
        let resp = http::request(
            &self.url,
            "POST",
            "/chat/completions",
            Some(&body),
            self.timeout,
        )?;
        let json = parse_ok(&resp)?;
        let content = json
            .get("choices")
            .and_then(|c| c.at(0))
            .and_then(|c| c.get("message"))
            .and_then(|m| m.get("content"))
            .and_then(Json::as_str)
            .ok_or_else(|| AssistError::BadResponse("no choices[0].message.content".into()))?;
        Ok(strip_think(content))
    }
}

/// Parse a 2xx JSON body, or turn an error response into [`AssistError::Status`].
fn parse_ok(resp: &http::Response) -> Result<Json, AssistError> {
    let text = resp.text();
    let json = Json::parse(&text);
    if !(200..300).contains(&resp.status) {
        // OpenAI-style {"error":{"message":…}} or Ollama-style {"error":"…"}.
        let why = json
            .ok()
            .and_then(|j| {
                let e = j.get("error")?;
                e.as_str()
                    .map(str::to_string)
                    .or_else(|| e.get("message").and_then(Json::as_str).map(str::to_string))
            })
            .unwrap_or_else(|| text.chars().take(200).collect());
        return Err(AssistError::Status(resp.status, why));
    }
    json.map_err(|e| AssistError::BadResponse(format!("invalid JSON ({e})")))
}

/// Drop a leading `<think>…</think>` reasoning block some local models emit.
pub fn strip_think(s: &str) -> String {
    let t = s.trim_start();
    if let Some(rest) = t.strip_prefix("<think>") {
        if let Some(end) = rest.find("</think>") {
            return rest[end + "</think>".len()..].trim_start().to_string();
        }
    }
    s.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;

    /// Serve exactly one canned response on an ephemeral loopback port and
    /// hand back the raw request the client sent.
    fn fake_server(response: String) -> (String, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            // Read headers, then exactly Content-Length body bytes.
            loop {
                let n = s.read(&mut buf).unwrap();
                req.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&req).to_string();
                if let Some(h) = text.find("\r\n\r\n") {
                    let len = text
                        .lines()
                        .find_map(|l| l.strip_prefix("Content-Length: "))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if req.len() >= h + 4 + len {
                        break;
                    }
                }
                if n == 0 {
                    break;
                }
            }
            s.write_all(response.as_bytes()).unwrap();
            tx.send(String::from_utf8_lossy(&req).into_owned()).unwrap();
        });
        (format!("http://{addr}/v1"), rx)
    }

    fn ok(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    fn prompt() -> Prompt {
        Prompt {
            system: "sys".into(),
            user: "facts \"quoted\"\nline2".into(),
        }
    }

    #[test]
    fn completes_against_openai_compatible_server() {
        let (endpoint, rx) = fake_server(ok(
            r#"{"choices":[{"message":{"role":"assistant","content":"<think>hmm</think>\n## Summary\nA probe."}}]}"#,
        ));
        let m = OpenAiCompat::new(&endpoint, "qwen-test", false).unwrap();
        assert_eq!(m.complete(&prompt()).unwrap(), "## Summary\nA probe.");
        let req = rx.recv().unwrap();
        assert!(
            req.starts_with("POST /v1/chat/completions HTTP/1.1\r\n"),
            "{req}"
        );
        assert!(req.contains("\"model\":\"qwen-test\""));
        assert!(req.contains("\"stream\":false"));
        // The prompt survived JSON escaping intact.
        let body = &req[req.find("\r\n\r\n").unwrap() + 4..];
        let j = Json::parse(body).unwrap();
        let user = j
            .get("messages")
            .and_then(|m| m.at(1))
            .and_then(|m| m.get("content"))
            .and_then(Json::as_str);
        assert_eq!(user, Some("facts \"quoted\"\nline2"));
    }

    #[test]
    fn chunked_responses_work() {
        let body = r#"{"choices":[{"message":{"content":"ok"}}]}"#;
        let (a, b) = body.split_at(10);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{a}\r\n{:x}\r\n{b}\r\n0\r\n\r\n",
            a.len(),
            b.len()
        );
        let (endpoint, _rx) = fake_server(resp);
        let m = OpenAiCompat::new(&endpoint, "m", false).unwrap();
        assert_eq!(m.complete(&prompt()).unwrap(), "ok");
    }

    #[test]
    fn server_errors_are_reported_with_reason() {
        let body = r#"{"error":"model 'nope' not found"}"#;
        let resp = format!(
            "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let (endpoint, _rx) = fake_server(resp);
        let m = OpenAiCompat::new(&endpoint, "nope", false).unwrap();
        match m.complete(&prompt()) {
            Err(AssistError::Status(404, why)) => assert!(why.contains("not found")),
            other => panic!("expected 404, got {other:?}"),
        }
    }

    #[test]
    fn lists_models() {
        let (endpoint, rx) = fake_server(ok(
            r#"{"object":"list","data":[{"id":"qwen3-coder:30b"},{"id":"llama3"}]}"#,
        ));
        let models = OpenAiCompat::list_models(&endpoint, false, Duration::from_secs(5)).unwrap();
        assert_eq!(models, vec!["qwen3-coder:30b", "llama3"]);
        assert!(rx.recv().unwrap().starts_with("GET /v1/models HTTP/1.1"));
    }

    #[test]
    fn refuses_remote_endpoints_by_default() {
        let e = OpenAiCompat::new("http://10.1.2.3:11434/v1", "m", false).unwrap_err();
        assert!(matches!(e, AssistError::RemoteRefused(ref h) if h == "10.1.2.3"));
        assert!(OpenAiCompat::new("http://10.1.2.3:11434/v1", "m", true).is_ok());
    }

    #[test]
    fn connection_refused_is_a_clean_error() {
        // Bind then drop to get a port that is (almost certainly) closed.
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let m = OpenAiCompat::new(&format!("http://127.0.0.1:{port}/v1"), "m", false).unwrap();
        assert!(matches!(
            m.complete(&prompt()),
            Err(AssistError::Http(HttpError::Connect(..)))
        ));
    }

    #[test]
    fn think_stripping() {
        assert_eq!(strip_think("<think>a\nb</think>\n\nanswer"), "answer");
        assert_eq!(strip_think("no think block"), "no think block");
        assert_eq!(strip_think("<think>unterminated"), "<think>unterminated");
    }
}
