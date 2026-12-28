//! How `vsp` talks to the app: one JSON object per line over `~/.vaultspec/control.sock`, a request and then its
//! response (a port of the Mac's ControlProtocol). Only the app's own `vsp` may connect, and nothing here goes over a
//! network. Values travel only in answers to an approved terminal, an agent's approved request, or a paired browser.

pub mod agent;
pub mod browser;
pub mod clients;
pub mod data;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod server;
pub mod signing;

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// A session as a map key: its terminal and ID, not the name shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionKey(pub Option<u64>, pub i32);

impl std::fmt::Display for SessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}-{}", self.0.map(|t| t.to_string()).unwrap_or_else(|| "none".into()), self.1)
    }
}

/// `~/.vaultspec/control.sock` (VAULTSPEC_CONTROL_SOCK overrides it, for tests). Not under XDG_RUNTIME_DIR: browsers
/// and editors start vsp with environments of their own, and they must all find the same socket.
pub fn socket_path() -> PathBuf {
    if let Some(p) = std::env::var_os("VAULTSPEC_CONTROL_SOCK").filter(|p| !p.is_empty()) {
        return PathBuf::from(p);
    }
    home().join(".vaultspec").join("control.sock")
}

/// The home folder: $HOME, else the password database's.
pub fn home() -> PathBuf {
    if let Some(h) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        return PathBuf::from(h);
    }
    #[cfg(unix)]
    {
        // SAFETY: getpwuid returns a pointer into static storage or null; the string is copied out at once.
        unsafe {
            let pw = libc::getpwuid(libc::getuid());
            if !pw.is_null() && !(*pw).pw_dir.is_null() {
                return PathBuf::from(std::ffi::CStr::from_ptr((*pw).pw_dir).to_string_lossy().into_owned());
            }
        }
    }
    PathBuf::from("/")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    /// Signed in, unlocked, and whether this terminal is approved. Needs no approval.
    Status,
    /// Asks for approval now, so later commands don't.
    Signin,
    /// Ends this terminal's approval.
    Signout,
    Vaults,
    /// Items without values.
    Items,
    /// One item with its values.
    Item,
    /// Values for secret references.
    Resolve,
    Totp,
    EnvSet,
    EnvCreate,
    ItemCreate,
    ItemEdit,
    /// Always asks, whatever the terminal's approval.
    ItemDelete,
    /// Public keys and fingerprints only.
    SshKeys,
    /// Makes `path` a .env that Pass fills when it's read (`vsp env mount`).
    EnvMount,
    EnvUnmount,
    EnvMounts,
    // For `vsp mcp`. A connection that says agent_hello may only use these from then on, and no other may.
    AgentHello,
    AgentList,
    AgentGetEnv,
    AgentResolve,
    AgentTotp,
    AgentSshKey,
    AgentSet,
    AgentGenerate,
    AgentCreate,
    AgentDeleteKey,
    // For the browser extension, with vsp as its native-messaging host. A connection that uses one of these may use
    // nothing else, and no other may.
    BrowserHello,
    BrowserPair,
    BrowserUnlock,
    BrowserStatus,
    BrowserWatch,
    BrowserUnpair,
    /// The focused tab changed (or the browser lost focus): for Quick Access suggestions.
    BrowserActiveTab,
}

impl Method {
    pub fn wire(self) -> String {
        serde_json::to_value(self).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default()
    }

    pub fn is_agent(self) -> bool {
        self.wire().starts_with("agent_")
    }

    pub fn is_browser(self) -> bool {
        self.wire().starts_with("browser_")
    }
}

/// What kind of client a connection has become: decided by its first request and fixed from then on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Terminal,
    Agent,
    Browser,
}

#[derive(Debug, Default)]
pub struct Connections {
    kinds: HashMap<u64, Kind>,
}

impl Connections {
    pub fn kind(&self, connection: u64) -> Option<Kind> {
        self.kinds.get(&connection).copied()
    }

    /// Records what `connection` is, and refuses a method that isn't allowed on it.
    pub fn admit(&mut self, method: Method, connection: u64) -> Result<(), Failure> {
        let wanted = if method.is_browser() {
            Kind::Browser
        } else if method.is_agent() {
            Kind::Agent
        } else {
            Kind::Terminal
        };
        match self.kinds.get(&connection) {
            None => {
                // Only agent_hello makes a connection an agent's.
                if wanted == Kind::Agent && method != Method::AgentHello {
                    return Err(Failure::new(Code::NotAllowed, "That isn't allowed on this connection."));
                }
                self.kinds.insert(connection, wanted);
                Ok(())
            }
            Some(Kind::Agent) if method == Method::AgentHello => Ok(()),
            Some(kind) if *kind == wanted => Ok(()),
            Some(_) => Err(Failure::new(Code::NotAllowed, if method == Method::AgentHello { "Too late to be an agent." } else { "That isn't allowed on this connection." })),
        }
    }

    pub fn remove(&mut self, connection: u64) {
        self.kinds.remove(&connection);
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Request {
    pub id: i64,
    pub method: Method,
    #[serde(default)]
    pub params: Params,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Params {
    /// A vault ID or name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    /// An item ID or title.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", rename = "type")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refs: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub variables: Option<Vec<Variable>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    /// Built-in field values by key, for item_create and item_edit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fields: Option<BTreeMap<String, String>>,
    /// Websites, replacing the item's list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub urls: Option<Vec<String>>,
    /// What the terminal ran (`vsp run -- npm start`), shown in prompts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// An absolute file path, for env_mount and env_unmount.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<agent::AgentParams>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub browser: Option<browser::BrowserParams>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Variable {
    pub key: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<bool>,
}

impl Variable {
    pub fn new(key: &str, value: &str, secret: Option<bool>) -> Variable {
        Variable { key: key.into(), value: value.into(), secret }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Response {
    pub id: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Answer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Failure>,
}

impl Response {
    pub fn ok(id: i64, result: Answer) -> Response {
        Response { id, result: Some(result), error: None }
    }

    pub fn failed(id: i64, error: Failure) -> Response {
        Response { id, result: None, error: Some(error) }
    }
}

/// A response's result.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Answer {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<Status>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vaults: Option<Vec<VaultRow>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub items: Option<Vec<ItemRow>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item: Option<ItemDetail>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved: Option<Vec<Resolved>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totp: Option<Totp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_keys: Option<Vec<SshKeyRow>>,
    /// The row of an item that was deleted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deleted: Option<ItemRow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_items: Option<Vec<agent::AgentItem>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub variables: Option<Vec<Variable>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub browser: Option<browser::BrowserResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mounts: Option<Vec<EnvMountRow>>,
}

/// A .env file Pass fills when it's read.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnvMountRow {
    pub path: String,
    pub vault_id: String,
    pub item_id: String,
    /// The Environment item's title when it was mounted (or last read).
    pub title: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Status {
    pub signed_in: bool,
    pub unlocked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// When this terminal's approval ends (ISO 8601), if it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_expires: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VaultRow {
    pub id: String,
    pub name: String,
    pub can_edit: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ItemRow {
    pub id: String,
    pub vault_id: String,
    pub vault: String,
    pub title: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub subtitle: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Field {
    /// The key: built-in key, custom label, or "notes".
    pub name: String,
    pub label: String,
    pub value: String,
    pub secret: bool,
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ItemDetail {
    pub row: ItemRow,
    pub fields: Vec<Field>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variables: Option<Vec<Variable>>,
    #[serde(default)]
    pub urls: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Resolved {
    #[serde(rename = "ref")]
    pub reference: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Failure>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SshKeyRow {
    pub row: ItemRow,
    pub public_key: String,
    pub fingerprint: String,
    /// "Ed25519", "RSA 4096".
    pub key_type: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Totp {
    pub code: String,
    pub seconds_left: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Code {
    Denied,
    Locked,
    SignedOut,
    NotFound,
    Ambiguous,
    Invalid,
    ReadOnly,
    NotAllowed,
    Failed,
    // Browser connections.
    Declined,
    Disabled,
    NotPaired,
    NotSignedIn,
    OtherAccount,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Failure {
    pub code: Code,
    pub message: String,
}

impl Failure {
    pub fn new(code: Code, message: impl Into<String>) -> Failure {
        Failure { code, message: message.into() }
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Failure {}

/// One line of JSON, ending in a newline.
pub fn encode<T: Serialize>(value: &T) -> Vec<u8> {
    let mut out = serde_json::to_vec(value).unwrap_or_default();
    out.push(b'\n');
    out
}

/// "2026-12-27T10:15:00Z" for a Unix time.
pub fn iso(unix: u64) -> String {
    let days = (unix / 86_400) as i64;
    let secs = unix % 86_400;
    // Civil from days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", secs / 3600, secs / 60 % 60, secs % 60)
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// One line for a prompt: no control or direction-changing characters, no quotes that could end ours early, at most
/// `limit` characters.
pub fn clean(text: &str, limit: usize) -> String {
    let mapped: String = text
        .chars()
        .map(|c| {
            let invisible = c.is_control() || ('\u{200b}'..='\u{200f}').contains(&c) || ('\u{202a}'..='\u{202e}').contains(&c) || ('\u{2066}'..='\u{2069}').contains(&c) || c == '\u{feff}' || c == '\u{2028}' || c == '\u{2029}' || ('\u{e000}'..='\u{f8ff}').contains(&c);
            if invisible {
                ' '
            } else if matches!(c, '“' | '”' | '"') {
                '\''
            } else {
                c
            }
        })
        .collect();
    let line = mapped.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.chars().count() > limit { line.chars().take(limit.saturating_sub(1)).collect::<String>() + "…" } else { line }
}

/// Agent access as it is saved on this device, sealed with the rest of the cache: an agent can't edit the grants that
/// limit it without the account key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Saved {
    #[serde(default)]
    pub agents: agent::AgentState,
    #[serde(default)]
    pub agent_activity: Vec<agent::AgentEvent>,
}

