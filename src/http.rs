//! JSON over HTTPS, shared by the Pass API and VaultSpec Cloud clients. Blocking: the apps call the core off their
//! UI thread.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::error::{ApiError, Error};

/// Servers and load balancers close idle connections after about 60 s, and ureq 2 would reuse one without knowing.
/// After a quiet spell the agent (and its pool) is replaced, so a POST never lands on a dead connection.
const POOL_IDLE: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub(crate) struct Http {
    pool: Arc<Mutex<(ureq::Agent, Instant)>>,
}

fn new_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(15))
        .timeout_read(Duration::from_secs(60))
        .max_idle_connections_per_host(1)
        .user_agent(concat!("vaultspec-pass-core/", env!("CARGO_PKG_VERSION")))
        .build()
}

impl Http {
    pub(crate) fn new() -> Self {
        Http { pool: Arc::new(Mutex::new((new_agent(), Instant::now()))) }
    }

    fn agent(&self) -> ureq::Agent {
        let mut p = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        if p.1.elapsed() > POOL_IDLE {
            p.0 = new_agent();
        }
        p.1 = Instant::now();
        p.0.clone()
    }

    /// Sends `body` as JSON (if any) and reads a JSON answer; a 204 or an empty body reads as `null`.
    pub(crate) fn json<T: DeserializeOwned>(
        &self,
        method: &str,
        url: &str,
        body: Option<&Value>,
        token: Option<&str>,
    ) -> Result<T, Error> {
        let mut req = self.agent().request(method, url);
        if let Some(t) = token {
            req = req.set("authorization", &format!("Bearer {t}"));
        }
        let res = match body {
            Some(b) => req.send_json(b),
            None => req.call(),
        };
        let res = match res {
            Ok(r) => r,
            Err(ureq::Error::Status(status, r)) => return Err(Error::Api(api_error(status, r))),
            Err(ureq::Error::Transport(_)) => return Err(Error::Offline),
        };
        let text = res.into_string().map_err(|_| Error::Offline)?;
        let value: Value = if text.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).map_err(|e| Error::Protocol(e.to_string()))?
        };
        serde_json::from_value(value).map_err(|e| Error::Protocol(e.to_string()))
    }
}

impl Http {
    /// Uploads bytes to a presigned storage URL: exactly `headers`, and never an `Authorization` header.
    pub(crate) fn put_bytes(&self, url: &str, headers: &[(String, String)], bytes: &[u8]) -> Result<(), Error> {
        let mut req = self.agent().put(url).timeout(Duration::from_secs(300));
        for (k, v) in headers {
            req = req.set(k, v);
        }
        match req.send_bytes(bytes) {
            Ok(_) => Ok(()),
            Err(ureq::Error::Status(status, r)) => Err(Error::Api(storage_error(status, r))),
            Err(ureq::Error::Transport(_)) => Err(Error::Offline),
        }
    }

    /// Downloads from a presigned storage URL, refusing more than `max` bytes.
    pub(crate) fn get_bytes(&self, url: &str, max: usize) -> Result<Vec<u8>, Error> {
        self.get_bytes_with(url, &[], max)
    }

    fn get_bytes_with(&self, url: &str, headers: &[(String, String)], max: usize) -> Result<Vec<u8>, Error> {
        use std::io::Read;
        let mut req = self.agent().get(url).timeout(Duration::from_secs(300));
        for (k, v) in headers {
            req = req.set(k, v);
        }
        let res = match req.call() {
            Ok(r) => r,
            Err(ureq::Error::Status(status, r)) => return Err(Error::Api(storage_error(status, r))),
            Err(ureq::Error::Transport(_)) => return Err(Error::Offline),
        };
        let mut out = Vec::new();
        res.into_reader().take(max as u64 + 1).read_to_end(&mut out).map_err(|_| Error::Offline)?;
        if out.len() > max {
            return Err(Error::Protocol("the file is larger than it should be".into()));
        }
        Ok(out)
    }
}

/// Plain requests, for an app that still builds some calls itself while it moves onto the core (Android): the same
/// connection pool, timeouts and error reading as the core's own clients.
#[derive(Clone)]
pub struct Requests(Http);

impl Default for Requests {
    fn default() -> Self {
        Requests(Http::new())
    }
}

impl Requests {
    /// JSON in and out; a 204 or an empty body reads as `null`.
    pub fn json(&self, method: &str, url: &str, body: Option<&Value>, token: Option<&str>) -> Result<Value, Error> {
        self.0.json(method, url, body, token)
    }

    /// To a presigned storage URL: exactly `headers`, never an `Authorization` header.
    pub fn put_bytes(&self, url: &str, headers: &[(String, String)], bytes: &[u8]) -> Result<(), Error> {
        self.0.put_bytes(url, headers, bytes)
    }

    /// At most `max` bytes, with `headers`.
    pub fn get_bytes(&self, url: &str, headers: &[(String, String)], max: usize) -> Result<Vec<u8>, Error> {
        self.0.get_bytes_with(url, headers, max)
    }
}

/// Storage answers in XML, not the API's JSON.
fn storage_error(status: u16, _r: ureq::Response) -> ApiError {
    let (code, message) = match status {
        403 => ("link_expired", "The file link expired. Try again."),
        404 => ("not_found", "The file isn't there."),
        _ => ("storage_error", "The file couldn't be transferred. Try again."),
    };
    ApiError { status, code: code.into(), message: message.into(), retry_after: None, current_version: None, key_epoch: None }
}

fn header_number(r: &ureq::Response, name: &str) -> Option<u64> {
    r.header(name).and_then(|v| v.trim().parse().ok())
}

fn api_error(status: u16, r: ureq::Response) -> ApiError {
    let retry_after = header_number(&r, "retry-after");
    let current_version = header_number(&r, "x-current-version");
    let key_epoch = header_number(&r, "x-key-epoch");
    let body: Option<Value> = r.into_string().ok().and_then(|t| serde_json::from_str(&t).ok());
    let field = |k: &str| body.as_ref().and_then(|b| b.get(k)).and_then(Value::as_str).map(str::to_owned);
    let code = field("error").unwrap_or_else(|| if status >= 500 { "server_error" } else { "error" }.into());
    let message = field("message").unwrap_or_else(|| {
        if status >= 500 {
            "The server isn't reachable right now. Try again shortly.".into()
        } else {
            format!("Request failed ({status}).")
        }
    });
    ApiError { status, code, message, retry_after, current_version, key_epoch }
}
