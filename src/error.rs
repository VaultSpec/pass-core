/// Everything the core can fail with. Apps branch on the variant (and on [`ApiError::code`]) and show `Display` text.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("could not decrypt: {0}")]
    Decrypt(&'static str),
    #[error("invalid key: {0}")]
    InvalidKey(&'static str),
    #[error("invalid recovery key")]
    InvalidRecoveryKey,
    #[error("key derivation failed")]
    Kdf,
    #[error("bad JSON: {0}")]
    Json(String),
    /// No answer from the server: no network, DNS, TLS or a timeout.
    #[error("can't reach VaultSpec. Check your connection.")]
    Offline,
    /// The server answered with an error (api.md "Errors").
    #[error("{0}")]
    Api(ApiError),
    /// Not in the cache (synced away, or never there).
    #[error("this {0} isn't here any more")]
    NotFound(&'static str),
    /// Your role in the vault doesn't allow this.
    #[error("you can't change this vault")]
    Forbidden,
    /// Reading or writing the app's local files.
    #[error("local storage: {0}")]
    Storage(String),
    /// The server's answer didn't have the shape the protocol says.
    #[error("unexpected answer from the server: {0}")]
    Protocol(String),
    /// Refused on this device, with a message ready to show ("Their key changed. Compare fingerprints…").
    #[error("{0}")]
    Refused(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    pub status: u16,
    /// `invalid_credentials`, `version_conflict`, …; `server_error` or `error` when the body had none.
    pub code: String,
    pub message: String,
    /// Seconds, from `Retry-After` on 429.
    pub retry_after: Option<u64>,
    /// From `X-Current-Version` on 409 `version_conflict`.
    pub current_version: Option<u64>,
    /// From `X-Key-Epoch` on 409 `key_changed`.
    pub key_epoch: Option<u64>,
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error {
    /// The server's error code, if this is an API error.
    pub fn code(&self) -> Option<&str> {
        match self {
            Error::Api(e) => Some(&e.code),
            _ => None,
        }
    }
}
