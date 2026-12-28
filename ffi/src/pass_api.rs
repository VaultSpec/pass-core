//! The Pass API and VaultSpec Cloud transport, for an app that still builds its own calls while it moves onto the
//! core (Android): the core's HTTPS, session tokens, refresh and error reading, under the app's own typed client.
//! Bodies cross as JSON text.

use std::sync::Arc;

use pass_core::api::PassClient;
use pass_core::{Error, Requests};
use serde_json::Value;

/// Told about every new Pass refresh token (each is single use, so the kept one must be the newest), and `None`
/// when the session ended.
#[uniffi::export(with_foreign)]
pub trait SessionKeeper: Send + Sync {
    fn refresh_token_changed(&self, token: Option<String>);
}

/// For a session shared with another process (the iPhone app and its AutoFill extension). Held around every refresh:
/// `acquire` takes the lock the processes share (waiting for it) and returns the refresh token saved there, which
/// another process may have replaced; `release` lets it go, once for every `acquire`. Called on the core's thread,
/// never the app's main one.
#[uniffi::export(with_foreign)]
pub trait SharedSession: Send + Sync {
    fn acquire(&self) -> Option<String>;
    fn release(&self);
}

pub(crate) struct ForeignLock(pub(crate) Arc<dyn SharedSession>);

impl pass_core::api::RefreshLock for ForeignLock {
    fn acquire(&self) -> Option<String> {
        self.0.acquire()
    }
    fn release(&self) {
        self.0.release()
    }
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum ApiCallError {
    /// No answer: no network, DNS, TLS or a timeout.
    #[error("Can't reach VaultSpec. Check your connection and try again.")]
    Offline,
    /// The session ended and couldn't be refreshed: sign in again.
    #[error("Your session has ended. Sign in again.")]
    SignedOut,
    /// The server answered with an error. `current_version` comes with 409 version_conflict, `key_epoch` with 409
    /// key_changed, `retry_after` (seconds) with 429.
    #[error("{reason}")]
    Server { status: u16, code: String, reason: String, current_version: Option<u64>, key_epoch: Option<u64>, retry_after: Option<u64> },
    /// An answer this version can't read.
    #[error("{reason}")]
    BadResponse { reason: String },
}

impl From<Error> for ApiCallError {
    fn from(e: Error) -> Self {
        match e {
            Error::Offline => ApiCallError::Offline,
            Error::Api(a) => ApiCallError::Server {
                status: a.status,
                code: a.code,
                reason: a.message,
                current_version: a.current_version,
                key_epoch: a.key_epoch,
                retry_after: a.retry_after,
            },
            other => ApiCallError::BadResponse { reason: other.to_string() },
        }
    }
}

type R<T> = Result<T, ApiCallError>;

#[derive(uniffi::Object)]
pub struct PassApi {
    pass: PassClient,
    pass_base: String,
    cloud_base: String,
    requests: Requests,
    keeper: Arc<dyn SessionKeeper>,
}

fn body_of(json: Option<String>) -> R<Option<Value>> {
    json.map(|j| serde_json::from_str(&j).map_err(|e| ApiCallError::BadResponse { reason: format!("bad request body: {e}") })).transpose()
}

fn text(v: Value) -> String {
    if v.is_null() { String::new() } else { v.to_string() }
}

#[uniffi::export]
impl PassApi {
    /// `refresh_token`: the one kept from the last session, if any; the first call refreshes it.
    #[uniffi::constructor]
    pub fn new(pass_api: String, cloud_api: String, device_name: String, refresh_token: Option<String>, keeper: Arc<dyn SessionKeeper>) -> Arc<Self> {
        Self::make(pass_api, cloud_api, device_name, refresh_token, keeper, None)
    }

    /// The same, for a session another process shares: every refresh happens under `shared`'s lock, with the
    /// newest refresh token saved there.
    #[uniffi::constructor]
    pub fn shared(
        pass_api: String,
        cloud_api: String,
        device_name: String,
        refresh_token: Option<String>,
        keeper: Arc<dyn SessionKeeper>,
        shared: Arc<dyn SharedSession>,
    ) -> Arc<Self> {
        Self::make(pass_api, cloud_api, device_name, refresh_token, keeper, Some(shared))
    }
}

impl PassApi {
    fn make(
        pass_api: String,
        cloud_api: String,
        device_name: String,
        refresh_token: Option<String>,
        keeper: Arc<dyn SessionKeeper>,
        shared: Option<Arc<dyn SharedSession>>,
    ) -> Arc<Self> {
        let hook = keeper.clone();
        let mut pass = PassClient::new(&pass_api, &device_name).on_refresh_token(move |t| hook.refresh_token_changed(Some(t.into())));
        if let Some(shared) = shared {
            pass = pass.with_refresh_lock(Arc::new(ForeignLock(shared)));
        }
        if let Some(t) = refresh_token.filter(|t| !t.is_empty()) {
            pass.resume(&t);
        }
        Arc::new(PassApi {
            pass,
            pass_base: pass_api.trim_end_matches('/').into(),
            cloud_base: cloud_api.trim_end_matches('/').into(),
            requests: Requests::default(),
            keeper,
        })
    }
}

#[uniffi::export]
impl PassApi {
    /// A new session from sign-in or setup.
    pub fn adopt(&self, access_token: String, refresh_token: String) {
        self.pass.adopt(&access_token, &refresh_token);
    }

    /// Forgets the session on this device.
    pub fn clear(&self) {
        self.pass.forget();
        self.keeper.refresh_token_changed(None);
    }

    pub fn refresh_token(&self) -> Option<String> {
        self.pass.refresh_token()
    }

    /// A signed-in Pass API call. Refreshes once on 401; if that's refused too, the session is forgotten.
    pub fn call(&self, method: String, path: String, body: Option<String>) -> R<String> {
        match self.pass.call::<Value>(&method, &path, body_of(body)?) {
            Ok(v) => Ok(text(v)),
            Err(Error::Api(a)) if a.status == 401 && a.code == "unauthorized" => {
                self.clear();
                Err(ApiCallError::SignedOut)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// A Pass API call without the session (sign-in, setup).
    pub fn open_call(&self, method: String, path: String, body: Option<String>) -> R<String> {
        Ok(text(self.requests.json(&method, &format!("{}{path}", self.pass_base), body_of(body)?.as_ref(), None)?))
    }

    /// A VaultSpec Cloud call, with a Cloud access token when it needs one.
    pub fn cloud_call(&self, method: String, path: String, body: Option<String>, token: Option<String>) -> R<String> {
        Ok(text(self.requests.json(&method, &format!("{}{path}", self.cloud_base), body_of(body)?.as_ref(), token.as_deref())?))
    }

    /// Encrypted bytes to a presigned storage URL, with exactly the headers the API gave.
    pub fn upload(&self, url: String, headers: std::collections::HashMap<String, String>, blob: Vec<u8>) -> R<()> {
        let headers: Vec<(String, String)> = headers.into_iter().collect();
        Ok(self.requests.put_bytes(&url, &headers, &blob)?)
    }

    /// At most `max` bytes from a URL that needs no session (storage, Have I Been Pwned).
    pub fn download(&self, url: String, headers: std::collections::HashMap<String, String>, max: u64) -> R<Vec<u8>> {
        let headers: Vec<(String, String)> = headers.into_iter().collect();
        Ok(self.requests.get_bytes(&url, &headers, max as usize)?)
    }
}
