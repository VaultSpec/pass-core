//! The app's end of `vsp`, coding agents and the browser extension: answers the control socket
//! (`~/.vaultspec/control.sock`). Only the vsp that comes with Pass may connect. A terminal session is approved for
//! 10 minutes; coding agents get what you've shared with them, as you approve it; the extension, once paired, can be
//! unlocked. The app shows the prompts through [`ControlDelegate`].
//!
//! The socket server runs on Linux and macOS; on Windows (named pipe) it comes next, and until then its helpers go
//! unused there.
#![cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(unused_imports, dead_code))]

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::Duration;

use pass_core::api::Role;
use pass_core::control::agent::{AgentApproval, AgentClient, AgentData, AgentEvent, AgentGrant, AgentPlan, MAX_EVENTS, Outcome};
use pass_core::control::data::{ControlData, Item, VaultInfo};
use pass_core::control::signing::GitSigning;
use pass_core::control::{self as ctl, Answer, Code, Connections, Failure, ItemDetail, Method, Params, Request, Response, Status, browser, clients, clean, now};
use pass_core::payload::Payload;
use serde::{Deserialize, Serialize};

use crate::share::ItemUse;
use crate::{PassApp, PassError, R, State, failed};

/// How long a terminal's approval lasts.
pub const SESSION_SECONDS: u64 = 10 * 60;
/// How long a browser_watch waits before answering with the same state.
const WATCH_SECONDS: u64 = 25;
const MAX_TERMINAL_EVENTS: usize = 50;

// ─── What the app shows ──────────────────────────────────────────────────────

#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlPromptKind {
    /// A terminal session, for 10 minutes.
    Terminal,
    /// A coding agent, or a program a terminal's approval doesn't cover.
    Agent,
    /// Deleting an item from the command line: asked every time.
    Delete,
    /// Unlocking the browser extension.
    BrowserUnlock,
}

/// An approval to ask for. `text` completes "VaultSpec Pass wants to …"; it may quote the requester.
#[derive(uniffi::Record, Clone, Debug)]
pub struct ControlPrompt {
    pub kind: ControlPromptKind,
    pub text: String,
}

#[uniffi::export(with_foreign)]
pub trait ControlDelegate: Send + Sync {
    /// Asks you; true to allow. Called off the main thread, and waits for your answer.
    fn approve(&self, prompt: ControlPrompt) -> bool;
    /// Connecting a browser: true if you checked the code and chose Connect.
    fn pair_browser(&self, browser: String, code: String) -> bool;
    /// Pass is locked: brings the window forward with `reason` and waits (up to a minute) for you to unlock. True
    /// once unlocked.
    fn unlock(&self, reason: String) -> bool;
    /// A program is reading a mounted .env (`vsp env mount`). Ask; when `locked`, Allow also unlocks Pass. True once
    /// allowed (and unlocked). Called off the main thread, and waits for your answer.
    fn read_env(&self, request: EnvReadRequest) -> bool;
    /// Sessions, activity or pairings changed: refresh what's shown.
    fn changed(&self);
}

/// A program wants to read a mounted .env.
#[derive(uniffi::Record, Clone, Debug)]
pub struct EnvReadRequest {
    /// The app it runs in: a coding agent, the terminal, an editor.
    pub app_name: String,
    /// "node", or "npm → node".
    pub program: String,
    /// The file, with ~ for your home folder.
    pub path: String,
    pub item_title: String,
    /// Pass is locked: allowing also means unlocking it.
    pub locked: bool,
}

/// What's at a path before you mount a .env there from the app.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct EnvMountCheck {
    /// The path as Pass shows it (~/…).
    pub path: String,
    /// Already mounted: from this item.
    pub mounted_item: Option<String>,
    /// Something that isn't Pass's is there.
    pub exists: bool,
    /// It's a .env file Pass can import (its variable count).
    pub variables: u32,
    /// Why it can't be mounted there at all.
    pub problem: Option<String>,
}

#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct EnvMountInfo {
    pub path: String,
    pub item_title: String,
    pub vault_name: String,
    /// Pass is serving it now.
    pub serving: bool,
}

#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct ControlSettings {
    /// vsp and coding agents may use the socket.
    pub vsp_enabled: bool,
    /// Browser extensions may connect (and their host manifests are installed).
    pub browser_enabled: bool,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct TerminalSession {
    pub key: String,
    pub terminal: String,
    pub until: String,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct ControlEvent {
    pub date: String,
    pub command: String,
    pub terminal: String,
    pub allowed: bool,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct BrowserPairing {
    pub public_key: String,
    pub browser: String,
    pub paired: String,
    /// The code both sides showed when pairing.
    pub code: String,
}

#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentApprovalChoice {
    /// Every request asks.
    Each,
    /// Once per agent session (its connection).
    Session,
    Hours { hours: u32 },
    /// No prompt while Pass is unlocked: development vaults only.
    WhileUnlocked,
}

impl From<AgentApprovalChoice> for AgentApproval {
    fn from(a: AgentApprovalChoice) -> Self {
        match a {
            AgentApprovalChoice::Each => AgentApproval::Each,
            AgentApprovalChoice::Session => AgentApproval::Session,
            AgentApprovalChoice::Hours { hours } => AgentApproval::Hours { hours: hours.clamp(1, 24) },
            AgentApprovalChoice::WhileUnlocked => AgentApproval::WhileUnlocked,
        }
    }
}

impl From<AgentApproval> for AgentApprovalChoice {
    fn from(a: AgentApproval) -> Self {
        match a {
            AgentApproval::Each => AgentApprovalChoice::Each,
            AgentApproval::Session => AgentApprovalChoice::Session,
            AgentApproval::Hours { hours } => AgentApprovalChoice::Hours { hours },
            AgentApproval::WhileUnlocked => AgentApprovalChoice::WhileUnlocked,
        }
    }
}

/// What agents may use: a vault, or one item in it (which then follows its own rule).
#[derive(uniffi::Record, Clone, Debug)]
pub struct AgentGrantRow {
    /// Empty for a new one.
    pub id: String,
    pub vault_id: String,
    pub item_id: Option<String>,
    /// Shown only; filled in by Pass.
    pub vault_name: String,
    pub item_title: Option<String>,
    /// Only these agents (their keys from [`AgentClientRow`]); empty for every agent.
    pub clients: Vec<String>,
    pub write: bool,
    pub approval: AgentApprovalChoice,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct AgentClientRow {
    pub key: String,
    pub name: String,
    /// A coding agent Pass recognises by name. Not a signature: Linux has none to check.
    pub recognised: bool,
    pub detail: String,
    pub connected: bool,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct AgentEventRow {
    pub date: String,
    pub client: String,
    pub action: String,
    pub item: String,
    pub fields: Vec<String>,
    pub allowed: bool,
}

#[derive(uniffi::Enum, Clone, Debug, PartialEq, Eq)]
pub enum McpClientState {
    NotInstalled,
    NotConnected,
    Connected,
    /// Its `vaultspec` entry runs something else.
    Other,
    /// It can't be edited safely; `snippet` is what to add by hand.
    Unreadable { reason: String },
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct McpClient {
    pub name: String,
    pub file: String,
    pub state: McpClientState,
    /// The entry, for adding by hand.
    pub snippet: String,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct GitSigningInfo {
    pub enabled: bool,
    pub signs_tags: bool,
    pub public_key: Option<String>,
    pub fingerprint: Option<String>,
    pub email: Option<String>,
    /// What else signs commits, when something does.
    pub other_setup: Option<String>,
    pub git_installed: bool,
}

// ─── Kept on this device ─────────────────────────────────────────────────────

/// What has to be known while Pass is locked: whether the socket runs, and the paired browsers (public keys only).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct Settings {
    #[serde(default = "yes")]
    vsp_enabled: bool,
    #[serde(default)]
    browser_enabled: bool,
    #[serde(default)]
    pairings: Vec<Pairing>,
}

fn yes() -> bool {
    true
}

impl Default for Settings {
    fn default() -> Self {
        Settings { vsp_enabled: true, browser_enabled: false, pairings: vec![] }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct Pairing {
    public_key: String,
    browser: String,
    paired: String,
}

/// A program connecting to Pass, for the app to check before it may talk (the Mac checks its code signature).
#[derive(uniffi::Record, Clone, Debug)]
pub struct ControlCaller {
    pub pid: i32,
    pub executable: String,
    /// macOS: the kernel's token for the process (audit_token_t, 32 bytes), for SecCode; empty elsewhere.
    pub audit_token: Vec<u8>,
    pub socket: ControlSocket,
}

#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlSocket {
    /// vsp and coding agents (`control_socket_path`); asked only once the program is one of `vsp_paths`.
    Vsp,
    /// The Safari extension's socket (`control_set_safari_socket`).
    Safari,
}

#[uniffi::export(with_foreign)]
pub trait ControlCallerCheck: Send + Sync {
    /// True if this program may connect. Called on the socket's thread, before anything is read from it.
    fn allows(&self, caller: ControlCaller) -> bool;
    /// The program that started `vsp mcp`, named by its code signature (the Mac: "TEAM/identifier"), or None when it
    /// isn't signed or its signature says nothing (an interpreter running a script). Pass then names it itself.
    fn signed_client(&self, pid: i32, executable: String) -> Option<SignedClient>;
}

/// A signed program, as the app's check named it.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct SignedClient {
    /// What grants name: "TEAM/identifier".
    pub key: String,
    pub name: String,
    pub detail: String,
}

/// The socket and everything it remembers while Pass runs.
#[derive(Default)]
pub(crate) struct Control {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    server: Mutex<Option<ctl::server::Server>>,
    /// The Safari extension's socket (macOS), when the app gave its path and browsers are on.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    safari: Mutex<Option<ctl::server::Server>>,
    safari_path: Mutex<Option<PathBuf>>,
    caller_check: Mutex<Option<Arc<dyn ControlCallerCheck>>>,
    /// More program names to treat as coding agents, as you listed them.
    extra_agents: Mutex<Vec<String>>,
    delegate: Mutex<Option<Arc<dyn ControlDelegate>>>,
    /// The vsp programs that may connect, and the one browsers start.
    allowed: Mutex<HashSet<PathBuf>>,
    host_path: Mutex<String>,
    app_version: Mutex<String>,
    settings: Mutex<Option<Settings>>,
    connections: Mutex<Connections>,
    /// Approved terminal sessions and when each ends.
    sessions: Mutex<HashMap<ctl::SessionKey, (String, u64)>>,
    /// One prompt per terminal session at a time; other requests from it wait, then use its answer.
    session_prompts: Mutex<HashMap<ctl::SessionKey, Arc<Mutex<()>>>>,
    /// Approved connections of coding agents and other programs a terminal's approval doesn't cover.
    approved_connections: Mutex<HashSet<u64>>,
    events: Mutex<Vec<ControlEvent>>,
    /// Goes up when Pass locks or a setting turns something off: an answer to a prompt shown before doesn't count.
    generation: AtomicU64,
    /// Agents connected now, and the programs that started them.
    agents: Mutex<HashMap<u64, AgentClient>>,
    agent_processes: Mutex<HashMap<u64, i32>>,
    agent_approvals: Mutex<pass_core::control::agent::AgentApprovals>,
    /// Agents' prompts show one at a time, whichever agent asks.
    agent_turn: Mutex<()>,
    /// Waiting browser_watch requests wake when this changes.
    browser_changes: (Mutex<u64>, Condvar),
    pairing_shown: AtomicBool,
    #[cfg(target_os = "linux")]
    pub(crate) mounts: crate::mounts::Mounts,
    /// The app, for what outlives a request (serving mounted files).
    me: Mutex<Weak<PassApp>>,
    /// The focused tab a paired browser last reported, and when.
    active_tab: Mutex<Option<(String, u64)>>,
}

pub(crate) fn take<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

pub(crate) fn fail(code: Code, message: &str) -> Failure {
    Failure::new(code, message)
}

fn from_pass(e: PassError) -> Failure {
    match e {
        PassError::Locked => fail(Code::Locked, "VaultSpec Pass is locked. Unlock it and try again."),
        PassError::NotFound { what } => fail(Code::NotFound, &format!("{what} wasn't found.")),
        other => fail(Code::Failed, &other.to_string()),
    }
}

fn shorten(command: &str) -> String {
    if command.chars().count() > 80 { command.chars().take(79).collect::<String>() + "…" } else { command.to_string() }
}

fn refused() -> Failure {
    fail(Code::Denied, "The user refused several requests, so Pass won't ask again for this connection. Tell the user what you need.")
}

impl Control {
    /// Pass locked or signed out: every approval ends, and a prompt on screen no longer counts.
    pub(crate) fn forget(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        take(&self.sessions).clear();
        take(&self.approved_connections).clear();
        take(&self.agent_approvals).end_all();
        #[cfg(target_os = "linux")]
        self.mounts.forget();
        self.wake();
    }

    /// The lock state changed: browsers watching it hear at once.
    pub(crate) fn wake(&self) {
        let (count, changed) = &self.browser_changes;
        *take(count) += 1;
        changed.notify_all();
        if let Some(d) = self.delegate() {
            d.changed();
        }
    }

    pub(crate) fn delegate(&self) -> Option<Arc<dyn ControlDelegate>> {
        take(&self.delegate).clone()
    }

    /// The focused browser tab, if a paired browser reported one and still has focus.
    pub(crate) fn active_tab(&self) -> Option<(String, u64)> {
        take(&self.active_tab).clone().filter(|(url, _)| !url.is_empty())
    }

    /// For the .env mounts (Linux).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn me(&self) -> Option<Arc<PassApp>> {
        take(&self.me).upgrade()
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    pub(crate) fn log(&self, command: &str, terminal: &str, allowed: bool) {
        let mut events = take(&self.events);
        events.insert(0, ControlEvent { date: pass_core::export::now_stamp(), command: shorten(command), terminal: terminal.into(), allowed });
        events.truncate(MAX_TERMINAL_EVENTS);
        drop(events);
        if let Some(d) = self.delegate() {
            d.changed();
        }
    }
}

pub(crate) fn data_of(s: &State) -> ControlData {
    ControlData {
        vaults: s
            .opened
            .vaults
            .iter()
            .map(|v| VaultInfo { id: v.id.clone(), name: v.metadata["name"].as_str().map(str::trim).filter(|n| !n.is_empty()).unwrap_or("Vault").into(), can_edit: v.role.rank() >= Role::Editor.rank() })
            .collect(),
        items: s.opened.items.iter().filter_map(|i| Some(Item { id: i.id.clone(), vault_id: i.vault_id.clone(), payload: Payload::from_value(i.payload.clone())? })).collect(),
    }
}

// ─── Answering ───────────────────────────────────────────────────────────────

#[cfg(any(target_os = "linux", target_os = "macos"))]
use ctl::server::Peer;

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl PassApp {
    fn settings_path(&self) -> PathBuf {
        self.store.dir().join("developer.json")
    }

    fn control_saved(&self) -> Settings {
        let mut cached = take(&self.control.settings);
        if cached.is_none() {
            *cached = Some(std::fs::read(self.settings_path()).ok().and_then(|d| serde_json::from_slice(&d).ok()).unwrap_or_default());
        }
        cached.clone().unwrap_or_default()
    }

    fn save_control(&self, settings: Settings) -> R<()> {
        let data = serde_json::to_vec_pretty(&settings).map_err(|e| failed(&e.to_string()))?;
        pass_core::control::browser::write_atomic(&self.settings_path(), &data).map_err(|e| failed(&format!("Couldn't save the developer settings: {e}")))?;
        *take(&self.control.settings) = Some(settings);
        Ok(())
    }

    fn signed_in(&self) -> bool {
        self.guard().account.is_some()
    }

    fn unlocked(&self) -> bool {
        self.guard().unlocked.is_some()
    }

    fn handle(&self, request: Request, peer: &Peer) -> Response {
        let id = request.id;
        match self.answer(request, peer) {
            Ok(a) => Response::ok(id, a),
            Err(e) => Response::failed(id, e),
        }
    }

    fn answer(&self, request: Request, peer: &Peer) -> Result<Answer, Failure> {
        take(&self.control.connections).admit(request.method, peer.connection)?;
        if request.method.is_browser() {
            return self.browser_answer(&request).map(|b| Answer { browser: Some(b), ..Default::default() });
        }
        if !self.control_saved().vsp_enabled {
            return Err(fail(Code::NotAllowed, "vsp is turned off in VaultSpec Pass ▸ Settings ▸ Developer."));
        }
        if request.method == Method::AgentHello {
            self.agent_connect(peer);
            return Ok(Answer::default());
        }
        if request.method.is_agent() {
            return self.agent_answer(&request, peer);
        }
        let params = &request.params;
        match request.method {
            Method::Status => return Ok(Answer { status: Some(self.control_status(peer)), ..Default::default() }),
            Method::Signout => {
                if self.may_reuse(peer) {
                    take(&self.control.sessions).remove(&peer.session.key());
                }
                take(&self.control.approved_connections).remove(&peer.connection);
                if let Some(d) = self.control.delegate() {
                    d.changed();
                }
                return Ok(Answer { status: Some(self.control_status(peer)), ..Default::default() });
            }
            _ => {}
        }
        let command = params.command.clone().unwrap_or_else(|| "vsp".into());
        self.approve_terminal(peer, &command)?;
        let data = data_of(&self.guard());
        let saved_detail = |id: String| -> Result<Answer, Failure> {
            let data = data_of(&self.guard());
            Ok(Answer { item: Some(data.detail(&Params { item: Some(id), ..Default::default() })?), ..Default::default() })
        };
        match request.method {
            Method::Signin => Ok(Answer { status: Some(self.control_status(peer)), ..Default::default() }),
            Method::Vaults => Ok(Answer { vaults: Some(data.vault_rows()), ..Default::default() }),
            Method::Items => Ok(Answer { items: Some(data.item_rows(params)?), ..Default::default() }),
            Method::Item | Method::Resolve | Method::Totp => {
                let answer = match request.method {
                    Method::Item => Answer { item: Some(data.detail(params)?), ..Default::default() },
                    Method::Resolve => Answer { resolved: Some(data.resolve(params.refs.as_deref().unwrap_or_default())), ..Default::default() },
                    _ => Answer { totp: Some(data.totp(params, now())?), ..Default::default() },
                };
                for item in data.handed_over(params, &answer) {
                    self.report_item_use(item, ItemUse::Copied);
                }
                Ok(answer)
            }
            Method::EnvSet => {
                let (existing, payload) = data.env_set(params)?;
                saved_detail(self.save_payload(&existing.vault_id, Some(existing.id.clone()), payload)?)
            }
            Method::EnvCreate | Method::ItemCreate => {
                let (vault_id, payload) = if request.method == Method::EnvCreate { data.env_create(params)? } else { data.item_create(params)? };
                saved_detail(self.save_payload(&vault_id, None, payload)?)
            }
            Method::ItemEdit => {
                let (existing, payload) = data.item_edit(params)?;
                saved_detail(self.save_payload(&existing.vault_id, Some(existing.id.clone()), payload)?)
            }
            Method::ItemDelete => {
                // Deleting asks every time, even in an approved session.
                let item = data.item_delete(params)?;
                let generation = self.control.generation();
                let text = format!("delete “{}” from your vault", clean(&item.payload.display_title(), 80));
                let allowed = self.control.delegate().is_some_and(|d| d.approve(ControlPrompt { kind: ControlPromptKind::Delete, text })) && generation == self.control.generation() && self.unlocked();
                self.control.log(&command, &self.terminal_name(peer), allowed);
                if !allowed {
                    return Err(fail(Code::Denied, "Not deleted."));
                }
                let row = data.row(&item);
                self.delete_item(item.id).map_err(from_pass)?;
                Ok(Answer { deleted: Some(row), ..Default::default() })
            }
            Method::SshKeys => Ok(Answer { ssh_keys: Some(data.ssh_keys()), ..Default::default() }),
            #[cfg(not(target_os = "linux"))]
            Method::EnvMount | Method::EnvUnmount | Method::EnvMounts => Err(fail(Code::Unavailable, "Mounting .env files needs Linux.")),
            #[cfg(target_os = "linux")]
            Method::EnvMount => {
                let me = self.control.me().ok_or_else(|| fail(Code::Unavailable, "VaultSpec Pass is quitting."))?;
                Ok(Answer { mounts: Some(me.mount(params)?), ..Default::default() })
            }
            #[cfg(target_os = "linux")]
            Method::EnvUnmount => {
                let path = params.path.as_deref().ok_or_else(|| fail(Code::Invalid, "Say which file: --path .env"))?;
                Ok(Answer { mounts: Some(self.unmount(std::path::Path::new(path))?), ..Default::default() })
            }
            #[cfg(target_os = "linux")]
            Method::EnvMounts => Ok(Answer { mounts: Some(self.mount_rows()), ..Default::default() }),
            _ => Err(fail(Code::NotAllowed, "That isn't allowed on this connection.")),
        }
    }

    /// Saves through the usual path (synced, and checked against your role); returns the item's ID.
    fn save_payload(&self, vault_id: &str, existing: Option<String>, payload: Payload) -> Result<String, Failure> {
        let json = serde_json::to_string(&serde_json::Value::Object(payload.0)).map_err(|e| fail(Code::Failed, &e.to_string()))?;
        let id = self.save_item(vault_id.into(), existing, json).map_err(from_pass)?;
        // The app shows the vault: it reads it again.
        if let Some(d) = self.control.delegate() {
            d.changed();
        }
        Ok(id)
    }

    fn control_status(&self, peer: &Peer) -> Status {
        let s = self.guard();
        let signed_in = s.account.is_some();
        let unlocked = s.unlocked.is_some();
        let email = s.account.as_ref().filter(|_| signed_in).map(|a| a.email.clone());
        drop(s);
        let until = if self.may_reuse(peer) { take(&self.control.sessions).get(&peer.session.key()).filter(|(_, u)| *u > now()).map(|(_, u)| ctl::iso(*u)) } else { None };
        Status { signed_in, unlocked, email, session_expires: until }
    }

    fn terminal_name(&self, peer: &Peer) -> String {
        peer.session.terminal_name.clone().unwrap_or_else(|| peer.name.clone())
    }

    /// Whether this is you at your terminal, whose approval lasts 10 minutes, rather than a coding agent.
    fn may_reuse(&self, peer: &Peer) -> bool {
        let pids: HashSet<i32> = take(&self.control.agent_processes).values().copied().collect();
        ctl::server::may_reuse_approval(peer, &peer.ancestors(), &pids, &take(&self.control.extra_agents))
    }

    /// Asks, unlocking first if Pass is locked: unlocking for this request (with its reason shown) is the approval,
    /// so there's one prompt, not two.
    fn ask(&self, kind: ControlPromptKind, text: String) -> bool {
        let Some(d) = self.control.delegate() else { return false };
        if !self.unlocked() {
            return d.unlock(text) && self.unlocked();
        }
        d.approve(ControlPrompt { kind, text })
    }

    fn approve_terminal(&self, peer: &Peer, command: &str) -> Result<(), Failure> {
        if !self.signed_in() {
            return Err(fail(Code::SignedOut, "Sign in to VaultSpec Pass on this computer first."));
        }
        if !self.may_reuse(peer) {
            if self.unlocked() && take(&self.control.approved_connections).contains(&peer.connection) {
                return Ok(());
            }
            let generation = self.control.generation();
            let ancestors = peer.ancestors();
            let who = ctl::server::agent_in(&ancestors, &take(&self.control.extra_agents)).or_else(|| self.agent_amongst(&ancestors)).unwrap_or_else(|| "a program you may not have started".into());
            let text = format!("let {} run “{}” with your vault, this once", clean(&who, 40), clean(&shorten(command), 80));
            let allowed = self.ask(ControlPromptKind::Agent, text) && self.unlocked() && generation == self.control.generation();
            self.control.log(command, &self.terminal_name(peer), allowed);
            if !allowed {
                return Err(fail(Code::Denied, "Not approved."));
            }
            take(&self.control.approved_connections).insert(peer.connection);
            return Ok(());
        }
        let key = peer.session.key();
        let valid = |c: &Control| c.sessions.lock().unwrap_or_else(|e| e.into_inner()).get(&key).is_some_and(|(_, until)| *until > now());
        if self.unlocked() && valid(&self.control) {
            return Ok(());
        }
        let one = take(&self.control.session_prompts).entry(key.clone()).or_default().clone();
        let _turn = take(&one);
        // The prompt this one waited for may have approved the session.
        if self.unlocked() && valid(&self.control) {
            return Ok(());
        }
        // Outside a terminal there's no session to remember (the "session" is the process, and its ID can come
        // round again): the approval is for this connection only.
        let in_terminal = peer.session.terminal.is_some();
        if !in_terminal && self.unlocked() && take(&self.control.approved_connections).contains(&peer.connection) {
            return Ok(());
        }
        let generation = self.control.generation();
        let terminal = peer.session.terminal_name.clone().unwrap_or_else(|| "a process outside a terminal".into());
        let text = if in_terminal {
            format!("allow “{}” in {terminal} to use your vault for 10 minutes", clean(&shorten(command), 80))
        } else {
            format!("allow “{}” in {terminal} to use your vault, this once", clean(&shorten(command), 80))
        };
        let allowed = self.ask(ControlPromptKind::Terminal, text) && generation == self.control.generation() && self.unlocked();
        self.control.log(command, &self.terminal_name(peer), allowed);
        if !allowed {
            if !self.unlocked() {
                return Err(fail(Code::Locked, "VaultSpec Pass is locked. Unlock it and try again."));
            }
            return Err(fail(Code::Denied, "Not approved."));
        }
        if !in_terminal {
            take(&self.control.approved_connections).insert(peer.connection);
            return Ok(());
        }
        take(&self.control.sessions).insert(key, (terminal, now() + SESSION_SECONDS));
        if let Some(d) = self.control.delegate() {
            d.changed();
        }
        Ok(())
    }

    // ── Agents

    /// The connected agent among these programs.
    fn agent_amongst(&self, ancestors: &[pass_core::ssh::server::Process]) -> Option<String> {
        let processes = take(&self.control.agent_processes);
        let agents = take(&self.control.agents);
        processes.iter().find(|(_, pid)| ancestors.iter().any(|a| a.pid == **pid)).and_then(|(c, _)| agents.get(c).map(|a| a.name.clone()))
    }

    /// `agent_hello`: works out who started this vsp.
    fn agent_connect(&self, peer: &Peer) {
        let ancestors = peer.ancestors();
        let check = take(&self.control.caller_check).clone();
        let signed = check.zip(ctl::server::first_program(&ancestors)).and_then(|(c, p)| c.signed_client(p.pid, p.path.clone()));
        let client = match signed {
            Some(c) => AgentClient { key: c.key, name: clean(&c.name, 40), verified: true, detail: c.detail },
            None => ctl::server::client_of(&ancestors, &take(&self.control.extra_agents)),
        };
        take(&self.control.agents).insert(peer.connection, client.clone());
        if let Some(pid) = ctl::server::agent_process(&ancestors) {
            take(&self.control.agent_processes).insert(peer.connection, pid);
        }
        self.note_agent(&client);
    }

    fn note_agent(&self, client: &AgentClient) {
        let mut s = self.guard();
        let Some(u) = s.unlocked.as_ref() else { return };
        let mut cache = s.cache.clone();
        if cache.developer.agents.note_client(client) && self.store.save_cache(u, &cache).is_ok() {
            s.cache = cache;
        }
    }

    fn agent_snapshot(&self) -> (pass_core::control::agent::AgentState, ControlData) {
        let s = self.guard();
        (s.cache.developer.agents.clone(), data_of(&s))
    }

    fn agent_answer(&self, request: &Request, peer: &Peer) -> Result<Answer, Failure> {
        let client = take(&self.control.agents).get(&peer.connection).cloned().ok_or_else(|| fail(Code::NotAllowed, "Say hello first."))?;
        if !self.signed_in() {
            return Err(fail(Code::SignedOut, "VaultSpec Pass isn't signed in on this computer."));
        }
        if !self.unlocked() {
            self.agent_unlock(peer, &client)?;
        }
        self.note_agent(&client);
        let params = &request.params;
        let (state, data) = self.agent_snapshot();
        if state.grants.is_empty() {
            return Err(fail(Code::NotFound, "Nothing is shared with agents. The user can share a vault or item in Pass ▸ Settings ▸ Developer ▸ Agent Access."));
        }
        let plan = AgentData::new(&state, &client, &data).plan(request.method, params)?;
        if !plan.free {
            self.agents_approve(&plan, &client, peer, params)?;
        }
        // The vault or the rules may have changed while you were deciding: what runs must be what you saw.
        let (state, everything) = self.agent_snapshot();
        let agent = AgentData::new(&state, &client, &everything);
        if !self.unlocked() || agent.plan(request.method, params)? != plan {
            return Err(fail(Code::Failed, "The item or its access changed meanwhile. Try again."));
        }
        match agent.perform(request.method, params, &everything)? {
            Outcome::Answer(mut answer) => {
                answer.status = None;
                for item in everything.handed_over(params, &answer) {
                    self.report_item_use(item, ItemUse::Copied);
                }
                Ok(answer)
            }
            Outcome::Save { existing, vault_id, payload, mut answer } => {
                let id = self.save_payload(&vault_id, existing.map(|e| e.id), payload)?;
                let data = data_of(&self.guard());
                let row = data.items.iter().find(|i| i.id == id).map(|i| data.row(i)).ok_or_else(|| fail(Code::Failed, "The item wasn't saved."))?;
                // Only its name: the other values weren't asked for.
                answer.item = Some(ItemDetail { row, fields: vec![], variables: None, urls: vec![] });
                Ok(answer)
            }
        }
    }

    /// Unlocking lets Pass look; it isn't an approval of what the agent asked for.
    fn agent_unlock(&self, peer: &Peer, client: &AgentClient) -> Result<(), Failure> {
        let _turn = take(&self.control.agent_turn);
        if self.unlocked() {
            return Ok(());
        }
        if take(&self.control.agent_approvals).blocked(peer.connection) {
            return Err(refused());
        }
        let reason = format!("unlock, so {} can ask for what you've shared with agents", clean(&client.name, 40));
        let unlocked = self.control.delegate().is_some_and(|d| d.unlock(reason)) && self.unlocked();
        if !unlocked {
            take(&self.control.agent_approvals).denied(peer.connection);
            return Err(fail(Code::Locked, "VaultSpec Pass is locked. Ask the user to unlock it, then try again."));
        }
        Ok(())
    }

    fn agents_approve(&self, plan: &AgentPlan, client: &AgentClient, peer: &Peer, params: &Params) -> Result<(), Failure> {
        let _turn = take(&self.control.agent_turn);
        let connection = peer.connection;
        let covered = || !plan.always_asks && plan.targets.iter().all(|t| take(&self.control.agent_approvals).covers(&t.key, plan.write, t.approval, client, connection, now()));
        if covered() {
            self.agents_log(client, plan, true);
            return Ok(());
        }
        if take(&self.control.agent_approvals).blocked(connection) {
            return Err(refused());
        }
        let generation = self.control.generation();
        let agent = params.agent.as_ref();
        let text = plan.prompt(client, agent.and_then(|a| a.reason.as_deref()), agent.and_then(|a| a.detail.as_deref()));
        let allowed = self.control.delegate().is_some_and(|d| d.approve(ControlPrompt { kind: ControlPromptKind::Agent, text }));
        // Locked, signed out or gone while the prompt was up: the answer no longer counts.
        let current = allowed && generation == self.control.generation() && self.unlocked() && take(&self.control.agents).contains_key(&connection);
        self.agents_log(client, plan, current);
        if !current {
            if !allowed {
                take(&self.control.agent_approvals).denied(connection);
            }
            return Err(fail(Code::Denied, "Not approved."));
        }
        if !plan.always_asks {
            let mut approvals = take(&self.control.agent_approvals);
            for t in &plan.targets {
                approvals.record(&t.key, plan.write, t.approval, client, connection, now());
            }
        }
        Ok(())
    }

    fn agents_log(&self, client: &AgentClient, plan: &AgentPlan, allowed: bool) {
        {
            let mut s = self.guard();
            let Some(u) = s.unlocked.as_ref() else { return };
            let mut cache = s.cache.clone();
            for t in &plan.targets {
                cache.developer.agent_activity.push(AgentEvent { date: pass_core::export::now_stamp(), client: client.name.clone(), action: plan.verb.clone(), item: format!("{} ({})", t.name, t.vault), fields: t.fields.clone(), allowed });
            }
            let over = cache.developer.agent_activity.len().saturating_sub(MAX_EVENTS);
            cache.developer.agent_activity.drain(..over);
            if self.store.save_cache(u, &cache).is_ok() {
                s.cache = cache;
            }
        }
        if let Some(d) = self.control.delegate() {
            d.changed();
        }
    }

    fn closed(&self, peer: &Peer) {
        take(&self.control.connections).remove(peer.connection);
        take(&self.control.approved_connections).remove(&peer.connection);
        take(&self.control.agents).remove(&peer.connection);
        take(&self.control.agent_processes).remove(&peer.connection);
        take(&self.control.agent_approvals).end(peer.connection);
    }

    // ── Browsers

    fn browser_state(&self) -> browser::BrowserState {
        let s = self.guard();
        let signed_in = s.account.is_some();
        browser::BrowserState { signed_in, unlocked: s.unlocked.is_some(), email: s.account.as_ref().filter(|_| signed_in).map(|a| a.email.to_lowercase()) }
    }

    fn pairing(&self, public_key: Option<&str>) -> Option<Pairing> {
        let key = public_key?;
        self.control_saved().pairings.into_iter().find(|p| p.public_key == key)
    }

    fn browser_enabled(&self) -> Result<(), Failure> {
        if self.control_saved().browser_enabled { Ok(()) } else { Err(fail(Code::Disabled, "Browser extensions are turned off in VaultSpec Pass.")) }
    }

    fn browser_answer(&self, request: &Request) -> Result<browser::BrowserResult, Failure> {
        use browser::BrowserResult;
        self.browser_enabled()?;
        let params = request.params.browser.clone().unwrap_or_default();
        let paired = self.pairing(params.public_key.as_deref()).is_some();
        match request.method {
            Method::BrowserHello => Ok(BrowserResult { app: Some("VaultSpec Pass".into()), version: Some(take(&self.control.app_version).clone()), paired: Some(paired), state: Some(self.browser_state()), ..Default::default() }),
            Method::BrowserStatus => Ok(BrowserResult { paired: Some(paired), state: Some(self.browser_state()), ..Default::default() }),
            Method::BrowserPair => self.browser_pair(&params),
            Method::BrowserUnlock => self.browser_unlock(&params),
            Method::BrowserWatch => self.browser_watch(&params),
            Method::BrowserActiveTab => {
                if !paired {
                    return Err(fail(Code::NotPaired, "Connect this browser to VaultSpec Pass first."));
                }
                let url: String = params.url.unwrap_or_default().chars().take(2048).collect();
                let url = if url.starts_with("http://") || url.starts_with("https://") { url } else { String::new() };
                *take(&self.control.active_tab) = Some((url, now()));
                Ok(BrowserResult::default())
            }
            Method::BrowserUnpair => {
                if let Some(p) = params.public_key {
                    let _ = self.remove_browser_pairing(p);
                }
                Ok(BrowserResult::default())
            }
            _ => Err(fail(Code::NotAllowed, "That isn't allowed on this connection.")),
        }
    }

    fn browser_pair(&self, params: &browser::BrowserParams) -> Result<browser::BrowserResult, Failure> {
        let (Some(key), Some(text)) = (browser::public_key(params.public_key.as_deref()), params.public_key.clone()) else {
            return Err(fail(Code::Invalid, "That isn't an extension key."));
        };
        let paired = browser::BrowserResult { paired: Some(true), ..Default::default() };
        if self.pairing(Some(&text)).is_some() {
            return Ok(paired);
        }
        if self.control.pairing_shown.swap(true, Ordering::SeqCst) {
            return Err(fail(Code::Declined, "Another browser is waiting to be connected."));
        }
        let name = clean(params.browser.as_deref().filter(|b| !b.trim().is_empty()).unwrap_or("A browser"), 40);
        let connect = self.control.delegate().is_some_and(|d| d.pair_browser(name.clone(), browser::displayed_code(&key)));
        self.control.pairing_shown.store(false, Ordering::SeqCst);
        if !connect {
            return Err(fail(Code::Declined, "Not connected."));
        }
        self.browser_enabled()?;
        let mut settings = self.control_saved();
        if !settings.pairings.iter().any(|p| p.public_key == text) {
            settings.pairings.push(Pairing { public_key: text, browser: name, paired: pass_core::export::now_stamp() });
            self.save_control(settings).map_err(from_pass)?;
        }
        self.control.wake();
        Ok(paired)
    }

    fn browser_unlock(&self, params: &browser::BrowserParams) -> Result<browser::BrowserResult, Failure> {
        let not_paired = || fail(Code::NotPaired, "This browser isn't connected to VaultSpec Pass.");
        let paired = self.pairing(params.public_key.as_deref()).ok_or_else(not_paired)?;
        let key = browser::public_key(Some(&paired.public_key)).ok_or_else(not_paired)?;
        let nonce = params.nonce.clone().filter(|n| pass_core::encoding::unb64(n).is_ok_and(|d| d.len() == 16)).ok_or_else(|| fail(Code::Invalid, "The nonce is missing."))?;
        if !self.signed_in() {
            return Err(fail(Code::NotSignedIn, "Sign in to VaultSpec Pass on this computer first."));
        }
        let email = params.email.clone().unwrap_or_default().to_lowercase();
        let same_account = |app: &PassApp| app.guard().account.as_ref().is_some_and(|a| a.email.to_lowercase() == email);
        let other = || fail(Code::OtherAccount, "VaultSpec Pass on this computer is signed in to another account.");
        if !same_account(self) {
            return Err(other());
        }
        let reason = format!("unlock VaultSpec Pass in {}", paired.browser);
        let generation = self.control.generation();
        let delegate = self.control.delegate().ok_or_else(|| fail(Code::Unavailable, "VaultSpec Pass isn't ready."))?;
        if !self.unlocked() {
            // Unlocking the app for this request is the approval: one prompt, not two.
            if !delegate.unlock(reason) {
                return Err(fail(Code::Declined, "Not unlocked."));
            }
            if !self.unlocked() {
                return Err(fail(Code::Locked, "VaultSpec Pass is locked. Unlock it and try again."));
            }
        } else {
            if !delegate.approve(ControlPrompt { kind: ControlPromptKind::BrowserUnlock, text: reason }) {
                return Err(fail(Code::Declined, "Not unlocked."));
            }
            if !self.unlocked() || generation != self.control.generation() {
                return Err(fail(Code::Locked, "VaultSpec Pass locked. Unlock it and try again."));
            }
        }
        // Still connected, and the same account, after the prompt.
        self.browser_enabled()?;
        if self.pairing(Some(&paired.public_key)).is_none() {
            return Err(not_paired());
        }
        if !same_account(self) {
            return Err(other());
        }
        let s = self.guard();
        let u = s.unlocked.as_ref().ok_or_else(|| fail(Code::Locked, "VaultSpec Pass is locked. Unlock it and try again."))?;
        let (ciphertext, sealed) = browser::seal(&*u.account_key, &key, &email, &nonce).map_err(|e| fail(Code::Failed, &e.to_string()))?;
        Ok(browser::BrowserResult { email: Some(email), ciphertext: Some(browser::b64url(&ciphertext)), sealed: Some(sealed), ..Default::default() })
    }

    /// Answers when the state differs from `since`, or after a while with the same state (vsp asks again).
    fn browser_watch(&self, params: &browser::BrowserParams) -> Result<browser::BrowserResult, Failure> {
        let not_paired = || fail(Code::NotPaired, "This browser isn't connected to VaultSpec Pass.");
        if params.public_key.is_some() && self.pairing(params.public_key.as_deref()).is_none() {
            return Err(not_paired());
        }
        if params.since.as_ref() == Some(&self.browser_state()) {
            let (count, changed) = &self.control.browser_changes;
            let start = *take(count);
            let guard = take(count);
            let _ = changed.wait_timeout_while(guard, Duration::from_secs(WATCH_SECONDS), |c| *c == start);
            self.browser_enabled()?;
            if params.public_key.is_some() && self.pairing(params.public_key.as_deref()).is_none() {
                return Err(not_paired());
            }
        }
        Ok(browser::BrowserResult { state: Some(self.browser_state()), ..Default::default() })
    }

    fn apply_manifests(&self, on: bool) -> R<Vec<String>> {
        let manifests = browser::HostManifests { home: ctl::home(), host_path: take(&self.control.host_path).clone() };
        if on {
            manifests.install().map_err(|e| failed(&format!("Couldn't set up the browsers: {e}")))
        } else {
            manifests.remove();
            Ok(vec![])
        }
    }

    fn update_server(self: &Arc<Self>) -> R<()> {
        let settings = self.control_saved();
        if settings.vsp_enabled || settings.browser_enabled { self.start_server() } else {
            self.stop_server();
            Ok(())
        }
    }

    /// Whether the app's check (if it set one) lets this program connect to `socket`.
    fn caller_allowed(&self, peer: &Peer, socket: ControlSocket) -> bool {
        let check = take(&self.control.caller_check).clone();
        match check {
            Some(c) => c.allows(ControlCaller { pid: peer.pid, executable: peer.executable.clone().unwrap_or_default(), audit_token: peer.audit_token.clone().unwrap_or_default(), socket }),
            // Without the app's check, the Safari socket has no way to know its extension.
            None => socket == ControlSocket::Vsp,
        }
    }

    fn start_server(self: &Arc<Self>) -> R<()> {
        self.update_safari()?;
        let mut running = take(&self.control.server);
        if running.is_some() {
            return Ok(());
        }
        let app: Weak<PassApp> = Arc::downgrade(self);
        let closing = app.clone();
        let handler: ctl::server::Handler = Arc::new(move |request: Request, peer: &Peer| match app.upgrade() {
            Some(app) => app.handle(request, peer),
            None => Response::failed(request.id, fail(Code::Unavailable, "VaultSpec Pass is quitting.")),
        });
        let closed: ctl::server::Closed = Arc::new(move |peer: &Peer| {
            if let Some(app) = closing.upgrade() {
                app.closed(peer);
            }
        });
        let paths = ctl::server::allowing(take(&self.control.allowed).clone());
        let checking = Arc::downgrade(self);
        let accept: ctl::server::Accept = Arc::new(move |peer: &Peer| paths(peer) && checking.upgrade().is_some_and(|app| app.caller_allowed(peer, ControlSocket::Vsp)));
        let server = ctl::server::Server::start(&ctl::socket_path(), ctl::server::Codec::Control, accept, handler, closed)
            .map_err(|e| failed(&format!("The command-line connection couldn't start: {e}")))?;
        *running = Some(server);
        Ok(())
    }

    /// The Safari extension's socket runs while browsers are on and the app gave its path. It speaks the extension's
    /// JSON lines, and answers only browser requests.
    fn update_safari(self: &Arc<Self>) -> R<()> {
        let path = take(&self.control.safari_path).clone();
        let mut running = take(&self.control.safari);
        let wanted = path.filter(|_| self.control_saved().browser_enabled);
        let Some(path) = wanted else {
            if let Some(s) = running.take() {
                s.stop();
            }
            return Ok(());
        };
        if running.as_ref().is_some_and(|s| s.path() == path) {
            return Ok(());
        }
        if let Some(s) = running.take() {
            s.stop();
        }
        let app: Weak<PassApp> = Arc::downgrade(self);
        let checking = app.clone();
        let handler: ctl::server::Handler = Arc::new(move |request: Request, peer: &Peer| match app.upgrade() {
            Some(_) if !request.method.is_browser() => Response::failed(request.id, fail(Code::NotAllowed, "That isn't allowed on this connection.")),
            Some(app) => app.handle(request, peer),
            None => Response::failed(request.id, fail(Code::Unavailable, "VaultSpec Pass is quitting.")),
        });
        let accept: ctl::server::Accept = Arc::new(move |peer: &Peer| checking.upgrade().is_some_and(|app| app.caller_allowed(peer, ControlSocket::Safari)));
        let server = ctl::server::Server::start(&path, ctl::server::Codec::Browser, accept, handler, Arc::new(|_: &Peer| {}))
            .map_err(|e| failed(&format!("Safari's connection couldn't start: {e}")))?;
        *running = Some(server);
        Ok(())
    }

    fn stop_server(&self) {
        if let Some(s) = take(&self.control.server).take() {
            s.stop();
        }
        if let Some(s) = take(&self.control.safari).take() {
            s.stop();
        }
        self.control.forget();
    }
}

/// A grant as the app sent it; its ID as given.
fn grant_of(g: &AgentGrantRow) -> AgentGrant {
    AgentGrant {
        id: g.id.clone(),
        vault_id: g.vault_id.clone(),
        item_id: g.item_id.clone(),
        clients: (!g.clients.is_empty()).then(|| g.clients.iter().cloned().collect()),
        write: g.write,
        approval: g.approval.into(),
    }
}

fn row_of(g: &AgentGrant, data: &ControlData) -> AgentGrantRow {
    AgentGrantRow {
        id: g.id.clone(),
        vault_id: g.vault_id.clone(),
        item_id: g.item_id.clone(),
        vault_name: data.vault_name(&g.vault_id),
        item_title: g.item_id.as_ref().map(|id| data.items.iter().find(|i| &i.id == id).map(|i| i.payload.display_title()).unwrap_or_else(|| "Deleted item".into())),
        clients: g.clients.iter().flatten().cloned().collect(),
        write: g.write,
        approval: g.approval.into(),
    }
}

fn mcp_state(s: clients::Status) -> McpClientState {
    match s {
        clients::Status::NotInstalled => McpClientState::NotInstalled,
        clients::Status::NotConnected => McpClientState::NotConnected,
        clients::Status::Connected => McpClientState::Connected,
        clients::Status::Other => McpClientState::Other,
        clients::Status::Unreadable(reason) => McpClientState::Unreadable { reason },
    }
}

/// Where Pass keeps the git signing script: `$XDG_DATA_HOME/vaultspec-pass`, else `~/.local/share/vaultspec-pass`
/// (the same as vsp's); on the Mac, `~/Library/Application Support/VaultSpec Pass`, where the app always kept it.
fn support_dir() -> PathBuf {
    if cfg!(target_os = "macos") {
        return ctl::home().join("Library/Application Support/VaultSpec Pass");
    }
    match std::env::var("XDG_DATA_HOME").ok().filter(|d| !d.is_empty()) {
        Some(d) => PathBuf::from(d).join("vaultspec-pass"),
        None => ctl::home().join(".local/share/vaultspec-pass"),
    }
}

fn signing() -> GitSigning {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let socket = pass_core::ssh::server::socket_path();
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let socket = PathBuf::new();
    GitSigning::new(socket, support_dir())
}

#[uniffi::export]
impl PassApp {
    /// Starts answering vsp, coding agents and browsers, as the settings allow. `vsp_paths` are the vsp programs
    /// that may connect (the packaged `/usr/bin/vsp`); `host_path` is the one browsers start.
    pub fn control_start(self: Arc<Self>, delegate: Arc<dyn ControlDelegate>, vsp_paths: Vec<String>, host_path: String, app_version: String) -> R<()> {
        *take(&self.control.delegate) = Some(delegate);
        *take(&self.control.allowed) = vsp_paths.iter().map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| PathBuf::from(p))).collect();
        *take(&self.control.host_path) = host_path;
        *take(&self.control.app_version) = app_version;
        *take(&self.control.me) = Arc::downgrade(&self);
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            // The app may have moved, or browsers been installed, since last time.
            if self.control_saved().browser_enabled {
                let _ = self.apply_manifests(true);
            }
            #[cfg(target_os = "linux")]
            self.start_mounts();
            self.update_server()
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        Err(failed("vsp isn't available on this system yet."))
    }

    /// The app's check of each program that connects (the Mac: its code signature). Without one, vsp is checked by
    /// its path only and the Safari socket accepts no one.
    pub fn control_set_caller_check(&self, check: Arc<dyn ControlCallerCheck>) {
        *take(&self.control.caller_check) = Some(check);
    }

    /// More program names to treat as coding agents (each of their commands asks, even in an approved terminal),
    /// besides the ones Pass knows.
    pub fn control_set_extra_agents(&self, names: Vec<String>) {
        *take(&self.control.extra_agents) = names.into_iter().map(|n| n.trim().to_string()).filter(|n| !n.is_empty()).take(50).collect();
    }

    /// macOS: where the Safari extension connects (`browser.sock` in the App Group container); empty for none. It
    /// runs while Settings ▸ Browser Extensions is on.
    pub fn control_set_safari_socket(self: Arc<Self>, path: String) -> R<()> {
        *take(&self.control.safari_path) = (!path.is_empty()).then(|| PathBuf::from(path));
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if take(&self.control.server).is_some() {
            return self.update_safari();
        }
        Ok(())
    }

    pub fn control_stop(&self) {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            self.stop_server();
            #[cfg(target_os = "linux")]
            self.stop_mounts();
        }
    }

    /// The .env files Pass fills when they're read (`vsp env mount`), for Settings ▸ Developer.
    pub fn env_mounts(&self) -> Vec<EnvMountInfo> {
        #[cfg(target_os = "linux")]
        return self.mount_infos();
        #[cfg(not(target_os = "linux"))]
        vec![]
    }

    /// Before mounting at `path` (a file's full path): whether it's free, already mounted, or holds a .env to import.
    pub fn check_env_mount(&self, path: String) -> EnvMountCheck {
        #[cfg(target_os = "linux")]
        return self.mount_check(&path);
        #[cfg(not(target_os = "linux"))]
        EnvMountCheck { path, mounted_item: None, exists: false, variables: 0, problem: Some("Mounting .env files needs Linux.".into()) }
    }

    /// Mounts the Environment item at `path`, the same as `vsp env mount`.
    pub fn add_env_mount(&self, path: String, item_id: String) -> R<()> {
        #[cfg(target_os = "linux")]
        return self.mount_from_app(path, item_id);
        #[cfg(not(target_os = "linux"))]
        Err(failed(&format!("Can't mount {path} {item_id} here.")))
    }

    /// Saves the .env at `path` as a new Environment item (titled from its folder) and returns its ID. The app moves the
    /// file to the Trash and mounts the item in its place.
    pub fn import_env_file(&self, path: String, vault_id: Option<String>) -> R<String> {
        #[cfg(target_os = "linux")]
        return self.import_dotenv_file(&path, vault_id);
        #[cfg(not(target_os = "linux"))]
        Err(failed(&format!("Can't import {path} {vault_id:?} here.")))
    }

    /// Stops filling one and removes it, by the path `env_mounts` shows.
    pub fn remove_env_mount(&self, path: String) -> R<()> {
        #[cfg(target_os = "linux")]
        return self.remove_mount(path);
        #[cfg(not(target_os = "linux"))]
        Err(failed(&format!("Nothing is mounted at {path}.")))
    }

    pub fn control_running(&self) -> bool {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        return take(&self.control.server).is_some();
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        false
    }

    pub fn control_socket_path(&self) -> String {
        ctl::socket_path().to_string_lossy().into_owned()
    }

    pub fn control_settings(&self) -> ControlSettings {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let s = self.control_saved();
            ControlSettings { vsp_enabled: s.vsp_enabled, browser_enabled: s.browser_enabled }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        ControlSettings { vsp_enabled: false, browser_enabled: false }
    }

    /// Turning vsp off ends every terminal's approval; turning browsers on sets up their host manifests (and returns
    /// the browsers set up), off removes them.
    pub fn set_control_settings(self: Arc<Self>, settings: ControlSettings) -> R<Vec<String>> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let mut saved = self.control_saved();
            let browsers_changed = saved.browser_enabled != settings.browser_enabled;
            saved.vsp_enabled = settings.vsp_enabled;
            saved.browser_enabled = settings.browser_enabled;
            self.save_control(saved)?;
            if !settings.vsp_enabled {
                self.control.forget();
            }
            let set_up = if browsers_changed || settings.browser_enabled { self.apply_manifests(settings.browser_enabled)? } else { vec![] };
            self.control.wake();
            self.update_server()?;
            Ok(set_up)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = settings;
            Err(failed("vsp isn't available on this system yet."))
        }
    }

    /// The browsers that have Pass's host manifest.
    pub fn browser_hosts_installed(&self) -> Vec<String> {
        browser::HostManifests { home: ctl::home(), host_path: take(&self.control.host_path).clone() }.installed()
    }

    /// Terminal sessions approved now, latest ending first.
    pub fn control_sessions(&self) -> Vec<TerminalSession> {
        let t = now();
        let mut out: Vec<(u64, TerminalSession)> = take(&self.control.sessions)
            .iter()
            .filter(|(_, (_, until))| *until > t)
            .map(|(k, (name, until))| (*until, TerminalSession { key: k.to_string(), terminal: name.clone(), until: ctl::iso(*until) }))
            .collect();
        out.sort_by(|a, b| b.0.cmp(&a.0));
        out.into_iter().map(|(_, s)| s).collect()
    }

    pub fn end_control_session(&self, key: String) {
        take(&self.control.sessions).retain(|k, _| k.to_string() != key);
        if let Some(d) = self.control.delegate() {
            d.changed();
        }
    }

    /// Ends every terminal's and agent's approval.
    pub fn end_control_sessions(&self) {
        self.control.forget();
    }

    /// What vsp asked for and whether you allowed it, newest first. Kept until Pass quits.
    pub fn control_activity(&self) -> Vec<ControlEvent> {
        take(&self.control.events).clone()
    }

    pub fn browser_pairings(&self) -> Vec<BrowserPairing> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        return self
            .control_saved()
            .pairings
            .into_iter()
            .map(|p| BrowserPairing { code: browser::public_key(Some(&p.public_key)).map(|k| browser::displayed_code(&k)).unwrap_or_default(), public_key: p.public_key, browser: p.browser, paired: p.paired })
            .collect();
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        vec![]
    }

    pub fn remove_browser_pairing(&self, public_key: String) -> R<()> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let mut s = self.control_saved();
            s.pairings.retain(|p| p.public_key != public_key);
            self.save_control(s)?;
            self.control.wake();
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = public_key;
        Ok(())
    }

    // ── Agent access

    pub fn agent_grants(&self) -> R<Vec<AgentGrantRow>> {
        let s = self.guard();
        crate::locked(&s)?;
        let data = data_of(&s);
        Ok(s.cache.developer.agents.grants.iter().map(|g| row_of(g, &data)).collect())
    }

    pub fn development_vaults(&self) -> R<Vec<String>> {
        let s = self.guard();
        crate::locked(&s)?;
        Ok(s.cache.developer.agents.development_vaults.iter().cloned().collect())
    }

    /// Adds or changes a grant. Giving agents more needs your Pass password. Approvals given so far end.
    pub fn save_agent_grant(&self, grant: AgentGrantRow, password: String) -> R<AgentGrantRow> {
        self.confirm_password(password)?;
        self.put_agent_grant(grant)
    }

    /// As `save_agent_grant`, once the app has checked it's you its own way (on the Mac, Touch ID or the Mac's
    /// password).
    pub fn save_agent_grant_confirmed(&self, grant: AgentGrantRow) -> R<AgentGrantRow> {
        self.put_agent_grant(grant)
    }

    /// As `remove_agent_grant`, once the app has checked it's you its own way.
    pub fn remove_agent_grant_confirmed(&self, id: String) -> R<()> {
        self.drop_agent_grant(id)
    }

    /// As `set_development_vault`, once the app has checked it's you its own way.
    pub fn set_development_vault_confirmed(&self, vault_id: String, on: bool) -> R<()> {
        self.mark_development(vault_id, on)
    }

    /// What earlier versions of an app kept themselves (the Mac's Keychain), brought over once: only while Pass has no
    /// grants, development vaults or known agents of its own, so it never replaces what's here.
    pub fn import_agent_access(&self, grants: Vec<AgentGrantRow>, development_vaults: Vec<String>, clients: Vec<AgentClientRow>) -> R<bool> {
        let mut s = self.guard();
        let u = s.unlocked.as_ref().ok_or(PassError::Locked)?;
        let agents = &s.cache.developer.agents;
        if !agents.grants.is_empty() || !agents.development_vaults.is_empty() || !agents.clients.is_empty() {
            return Ok(false);
        }
        let mut cache = s.cache.clone();
        let state = &mut cache.developer.agents;
        state.grants = grants.into_iter().map(|g| grant_of(&g)).collect();
        state.development_vaults = development_vaults.into_iter().collect();
        state.clients = clients.into_iter().map(|c| AgentClient { key: c.key, name: c.name, verified: c.recognised, detail: c.detail }).collect();
        self.store.save_cache(u, &cache)?;
        s.cache = cache;
        drop(s);
        self.control.forget();
        Ok(true)
    }

    /// Browsers an earlier version of the app had paired, brought over; ones already here stay as they are.
    pub fn import_browser_pairings(&self, pairings: Vec<BrowserPairing>) -> R<()> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let mut saved = self.control_saved();
            for p in pairings {
                if browser::public_key(Some(&p.public_key)).is_some() && !saved.pairings.iter().any(|q| q.public_key == p.public_key) {
                    saved.pairings.push(Pairing { public_key: p.public_key, browser: clean(&p.browser, 40), paired: p.paired });
                }
            }
            self.save_control(saved)?;
            self.control.wake();
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = pairings;
        Ok(())
    }
}

impl PassApp {
    fn put_agent_grant(&self, grant: AgentGrantRow) -> R<AgentGrantRow> {
        let mut s = self.guard();
        let u = s.unlocked.as_ref().ok_or(PassError::Locked)?;
        let data = data_of(&s);
        if !data.vaults.iter().any(|v| v.id == grant.vault_id) {
            return Err(failed("That vault isn't in your account."));
        }
        if let Some(item) = &grant.item_id
            && !data.items.iter().any(|i| &i.id == item && i.vault_id == grant.vault_id)
        {
            return Err(failed("That item isn't in the vault."));
        }
        let id = if grant.id.is_empty() { pass_core::encoding::random::<8>().iter().map(|b| format!("{b:02x}")).collect() } else { grant.id.clone() };
        let saved = AgentGrant { id: id.clone(), ..grant_of(&grant) };
        let mut cache = s.cache.clone();
        let grants = &mut cache.developer.agents.grants;
        match grants.iter_mut().find(|g| g.id == id) {
            Some(g) => *g = saved.clone(),
            None => grants.push(saved.clone()),
        }
        self.store.save_cache(u, &cache)?;
        s.cache = cache;
        drop(s);
        self.control.forget();
        Ok(row_of(&saved, &data))
    }
}

#[uniffi::export]
impl PassApp {

    /// Whether removing this grant widens access (an item's own rule, under a vault that has one): then it needs your
    /// password.
    pub fn agent_grant_removal_needs_password(&self, id: String) -> R<bool> {
        let s = self.guard();
        crate::locked(&s)?;
        let grants = &s.cache.developer.agents.grants;
        Ok(grants.iter().find(|g| g.id == id).is_some_and(|g| g.item_id.is_some() && grants.iter().any(|o| o.item_id.is_none() && o.vault_id == g.vault_id)))
    }

    pub fn remove_agent_grant(&self, id: String, password: Option<String>) -> R<()> {
        if self.agent_grant_removal_needs_password(id.clone())? {
            self.confirm_password(password.ok_or_else(|| failed("Enter your Pass password to change this."))?)?;
        }
        self.drop_agent_grant(id)
    }
}

impl PassApp {
    fn drop_agent_grant(&self, id: String) -> R<()> {
        let mut s = self.guard();
        let u = s.unlocked.as_ref().ok_or(PassError::Locked)?;
        let mut cache = s.cache.clone();
        cache.developer.agents.grants.retain(|g| g.id != id);
        self.store.save_cache(u, &cache)?;
        s.cache = cache;
        drop(s);
        self.control.forget();
        Ok(())
    }
}

#[uniffi::export]
impl PassApp {

    /// A development vault lets agents be allowed without asking while Pass is unlocked. Marking one needs your
    /// password; unmarking doesn't.
    pub fn set_development_vault(&self, vault_id: String, on: bool, password: Option<String>) -> R<()> {
        if on {
            self.confirm_password(password.ok_or_else(|| failed("Enter your Pass password to change this."))?)?;
        }
        self.mark_development(vault_id, on)
    }
}

impl PassApp {
    fn mark_development(&self, vault_id: String, on: bool) -> R<()> {
        let mut s = self.guard();
        let u = s.unlocked.as_ref().ok_or(PassError::Locked)?;
        let mut cache = s.cache.clone();
        if on {
            cache.developer.agents.development_vaults.insert(vault_id);
        } else {
            cache.developer.agents.development_vaults.remove(&vault_id);
        }
        self.store.save_cache(u, &cache)?;
        s.cache = cache;
        drop(s);
        self.control.forget();
        Ok(())
    }
}

#[uniffi::export]
impl PassApp {

    /// Agents that have connected, newest last; those connected now are marked.
    pub fn agent_clients(&self) -> R<Vec<AgentClientRow>> {
        let s = self.guard();
        crate::locked(&s)?;
        let connected: HashSet<String> = take(&self.control.agents).values().map(|a| a.key.clone()).collect();
        Ok(s.cache.developer.agents.clients.iter().map(|c| AgentClientRow { key: c.key.clone(), name: c.name.clone(), recognised: c.verified, detail: c.detail.clone(), connected: connected.contains(&c.key) }).collect())
    }

    pub fn agent_activity(&self) -> R<Vec<AgentEventRow>> {
        let s = self.guard();
        crate::locked(&s)?;
        Ok(s.cache.developer.agent_activity.iter().rev().map(|e| AgentEventRow { date: e.date.clone(), client: e.client.clone(), action: e.action.clone(), item: e.item.clone(), fields: e.fields.clone(), allowed: e.allowed }).collect())
    }

    pub fn clear_agent_activity(&self) -> R<()> {
        let mut s = self.guard();
        let u = s.unlocked.as_ref().ok_or(PassError::Locked)?;
        let mut cache = s.cache.clone();
        cache.developer.agent_activity.clear();
        self.store.save_cache(u, &cache)?;
        s.cache = cache;
        Ok(())
    }

    // ── Coding agents' setup files

    pub fn mcp_clients(&self, vsp_path: String) -> Vec<McpClient> {
        let home = ctl::home();
        clients::App::ALL
            .into_iter()
            .map(|app| McpClient { name: app.name().into(), file: clients::file(app, &home).to_string_lossy().into_owned(), state: mcp_state(clients::status(app, &home, &vsp_path)), snippet: clients::snippet(app, &vsp_path) })
            .collect()
    }

    /// What connecting would add to the app's file, to show before writing.
    pub fn mcp_client_change(&self, name: String, vsp_path: String) -> R<String> {
        let app = clients::App::from_name(&name).ok_or_else(|| failed("Unknown app."))?;
        clients::plan(app, &ctl::home(), &vsp_path).map(|c| c.added).map_err(|e| failed(&e))
    }

    /// Adds Pass to the app's MCP servers. Returns the file changed.
    pub fn connect_mcp_client(&self, name: String, vsp_path: String) -> R<String> {
        let app = clients::App::from_name(&name).ok_or_else(|| failed("Unknown app."))?;
        let change = clients::plan(app, &ctl::home(), &vsp_path).map_err(|e| failed(&e))?;
        clients::apply(&change).map_err(|e| failed(&e))?;
        Ok(change.file.to_string_lossy().into_owned())
    }

    // ── Git signing

    pub fn git_signing_status(&self) -> GitSigningInfo {
        let installed = ctl::signing::git_path().is_some();
        match signing().status() {
            Ok(s) => GitSigningInfo { enabled: s.enabled, signs_tags: s.signs_tags, fingerprint: s.public_key.as_deref().and_then(pass_core::sshkey::fingerprint), public_key: s.public_key, email: s.email, other_setup: s.other_setup, git_installed: installed },
            Err(e) => GitSigningInfo { enabled: false, signs_tags: false, public_key: None, fingerprint: None, email: None, other_setup: Some(e), git_installed: installed },
        }
    }

    /// Signs commits (and tags, if asked) with this SSH key from Pass, through Pass's SSH agent.
    pub fn enable_git_signing(&self, public_key: String, sign_tags: bool) -> R<GitSigningInfo> {
        signing().enable(public_key.trim(), sign_tags).map_err(|e| failed(&e))?;
        Ok(self.git_signing_status())
    }

    /// Stops signing with Pass and puts back any earlier signing setup.
    pub fn disable_git_signing(&self) -> R<GitSigningInfo> {
        signing().disable().map_err(|e| failed(&e))?;
        Ok(self.git_signing_status())
    }

    /// Signs a test message through the agent, as git would. A message saying what went wrong, or None.
    pub fn test_git_signing(&self, public_key: String) -> Option<String> {
        signing().test(public_key.trim()).err()
    }
}
