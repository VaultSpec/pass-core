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
