//! Pass as an SSH agent: the socket, which keys it offers, and asking you before a key signs (through the app's
//! SshAgentDelegate, which shows its own prompt window).
//!
//! The socket runs on Linux and macOS; the Windows named pipe comes next, and until then its helpers go unused there.
#![cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(unused_imports, dead_code))]

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Instant;

use pass_core::payload::Payload;
use pass_core::ssh::key::{self, SigningKey};
use pass_core::ssh::policy::{self, Approval, Approvals, Event, KeySetting, Settings};
use pass_core::ssh::protocol::{self, Client, Identity, SignPurpose};
use zeroize::Zeroizing;

use crate::{PassApp, PassError, R, failed};

/// How long approving a key for an app lasts.
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum SshApproval {
    EveryTime,
    Minutes { minutes: u32 },
    /// Until the app that asked quits.
    UntilAppQuits,
    UntilLocked,
}

impl From<SshApproval> for Approval {
    fn from(a: SshApproval) -> Self {
        match a {
            SshApproval::EveryTime => Approval::EveryTime,
            SshApproval::Minutes { minutes } => Approval::Minutes(minutes.clamp(1, 24 * 60)),
            SshApproval::UntilAppQuits => Approval::UntilAppQuits,
            SshApproval::UntilLocked => Approval::UntilLocked,
        }
    }
}

impl From<Approval> for SshApproval {
    fn from(a: Approval) -> Self {
        match a {
            Approval::EveryTime => SshApproval::EveryTime,
            Approval::Minutes(minutes) => SshApproval::Minutes { minutes },
            Approval::UntilAppQuits => SshApproval::UntilAppQuits,
            Approval::UntilLocked => SshApproval::UntilLocked,
        }
    }
}

/// A key asking to sign, for the prompt.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct SshApprovalRequest {
    pub item_id: String,
    /// The item's title.
    pub key_name: String,
    pub fingerprint: String,
    /// The app it's for: "konsole", "code", "claude".
    pub app_name: String,
    /// That app's process, for its icon (0 if unknown).
    pub app_pid: i32,
    /// What connected: "ssh", "git → ssh".
    pub client: String,
    /// "sign in to github.com as git", "sign a git commit or tag".
    pub purpose: String,
    /// The connection is forwarded from another computer: what's asking may not be you.
    pub forwarded: bool,
    /// The choice to start the prompt on.
    pub suggested: SshApproval,
}

/// Pass is locked and a program wants its SSH keys, for the unlock prompt.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct SshUnlockRequest {
    /// The app it's for: "konsole", "code", "claude".
    pub app_name: String,
    /// That app's process, for its icon (0 if unknown).
    pub app_pid: i32,
    /// What connected: "ssh", "git → ssh".
    pub client: String,
    /// The connection is forwarded from another computer: what's asking may not be you.
    pub forwarded: bool,
}

/// How the unlock prompt ended.
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum SshUnlock {
    /// Refused, closed, timed out, or Pass is still locked.
    Denied,
    /// You chose Allow and unlocked Pass in the prompt: the connection's next signature is allowed.
    Authorized,
    /// Pass was unlocked some other way (its main window): its keys are offered, and signing asks as usual.
    Unlocked,
}

/// The app's side of the agent. Both calls come from the agent's threads, and may wait for you (return within a
/// minute or so: ssh gives up after a while).
#[uniffi::export(with_foreign)]
pub trait SshAgentDelegate: Send + Sync {
    /// Shows the prompt; None to refuse (or when you close it or it times out).
    fn approve(&self, request: SshApprovalRequest) -> Option<SshApproval>;
    /// Pass is locked and a program wants its keys: ask whether to allow it and, if so, for the PIN, password or
    /// fingerprint (as the person unlocks Pass). Authorized also allows that connection's next signature, so it
    /// doesn't ask twice (a forwarded one still asks).
    fn unlock(&self, request: SshUnlockRequest) -> SshUnlock;
    /// The activity log has a new entry.
    fn activity_changed(&self);
}

#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct SshKeySetting {
    pub item_id: String,
    pub off: bool,
    /// None: as for every key.
    pub approval: Option<SshApproval>,
}

#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct SshSettings {
    pub approval: SshApproval,
    pub keys: Vec<SshKeySetting>,
    pub hidden_vaults: Vec<String>,
}

impl From<&Settings> for SshSettings {
    fn from(s: &Settings) -> Self {
        SshSettings {
            approval: s.approval.into(),
            keys: s.keys.iter().map(|(id, k)| SshKeySetting { item_id: id.clone(), off: k.off, approval: k.approval.map(Into::into) }).collect(),
            hidden_vaults: s.hidden_vaults.iter().cloned().collect(),
        }
    }
}

impl From<&SshSettings> for Settings {
    fn from(s: &SshSettings) -> Self {
        Settings {
            approval: s.approval.into(),
            keys: s
                .keys
                .iter()
                .filter(|k| k.off || k.approval.is_some())
                .map(|k| (k.item_id.clone(), KeySetting { off: k.off, approval: k.approval.map(Into::into) }))
                .collect(),
            hidden_vaults: s.hidden_vaults.iter().cloned().collect(),
        }
    }
}

/// An SSH key item, as the agent sees it.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct SshKeyStatus {
    pub item_id: String,
    pub vault_id: String,
    pub vault_name: String,
    pub title: String,
    /// "ssh-ed25519"; empty if it couldn't be read.
    pub key_type: String,
    pub fingerprint: String,
    pub public_key: String,
    /// Why the agent can't use it ("Keys protected by a passphrase can't be used by the agent yet.").
    pub problem: Option<String>,
    /// The agent offers it: it can be used, and it isn't turned off or in a hidden vault.
    pub offered: bool,
}

#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct SshEvent {
    /// ISO 8601, UTC.
    pub date: String,
    pub key_name: String,
    pub client: String,
    pub purpose: String,
    pub allowed: bool,
}

/// A new key's files.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct SshNewKey {
    pub private_key: String,
    pub public_key: String,
}

/// A new Ed25519 key, for a new SSH key item.
#[uniffi::export]
pub fn generate_ssh_key(comment: String) -> SshNewKey {
    let (private_key, public_key) = key::generate_ed25519(comment.trim());
    SshNewKey { private_key, public_key }
}

/// Where the agent listens (`SSH_AUTH_SOCK`).
#[uniffi::export]
pub fn ssh_socket_path() -> String {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    return pass_core::ssh::server::socket_path().to_string_lossy().into_owned();
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    String::new()
}

/// The agent while Pass runs: its socket, the approvals you've given, and keys already read.
#[derive(Default)]
pub(crate) struct Agent {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    server: Mutex<Option<pass_core::ssh::server::Server>>,
    delegate: Mutex<Option<Arc<dyn SshAgentDelegate>>>,
    approvals: Mutex<Approvals>,
    /// One prompt at a time.
    prompt: Mutex<()>,
    /// One unlock prompt at a time: others wait for it, then find Pass unlocked or not.
    unlock_prompt: Mutex<()>,
    /// Goes up when Pass locks or the settings change: an answer to a prompt shown before then doesn't count.
    generation: AtomicU64,
    keys: Mutex<HashMap<(String, u64), Arc<SigningKey>>>,
}

fn take<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Agent {
    /// Pass locked or signed out: approvals end, keys are forgotten, and a prompt on screen no longer counts.
    pub(crate) fn forget(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        take(&self.approvals).end_all();
        take(&self.keys).clear();
    }

    fn delegate(&self) -> Option<Arc<dyn SshAgentDelegate>> {
        take(&self.delegate).clone()
    }
}

fn vault_name(v: &pass_core::store::OpenVault) -> String {
    v.metadata.get("name").and_then(|n| n.as_str()).unwrap_or("Vault").to_string()
}

impl PassApp {
    /// The keys the agent offers now, unlocking first if Pass is locked.
    fn agent_identities(&self, client: &Client) -> Vec<Identity> {
        if self.guard().unlocked.is_none() {
            let Some(d) = self.ssh.delegate() else { return vec![] };
            let _one = take(&self.ssh.unlock_prompt);
            if self.guard().unlocked.is_none() {
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                let (app_name, app_pid) = {
                    let app = pass_core::ssh::server::app_of(client.pid);
                    (app.name, app.pid)
                };
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                let (app_name, app_pid) = (client.name.clone(), 0);
                let request = SshUnlockRequest { app_name: policy::clean(&app_name, 60), app_pid, client: policy::clean(&client.name, 80), forwarded: client.is_forwarded() };
                let answer = d.unlock(request);
                if answer == SshUnlock::Denied || self.guard().unlocked.is_none() {
                    return vec![];
                }
                if answer == SshUnlock::Authorized && !client.is_forwarded() {
                    client.authorize_once();
                }
            }
        }
        let s = self.guard();
        if s.unlocked.is_none() {
            return vec![];
        }
        let settings = &s.cache.ssh.settings;
        let mut known = take(&self.ssh.keys);
        let mut out = vec![];
        for item in &s.opened.items {
            if item.payload.get("type").and_then(|t| t.as_str()) != Some("ssh_key") || !settings.offers(&item.id, &item.vault_id) {
                continue;
            }
            let Some(p) = Payload::from_value(item.payload.clone()) else { continue };
            let title = p.display_title();
            let k = (item.id.clone(), item.version);
            let key = match known.get(&k) {
                Some(key) => key.clone(),
                None => {
                    let Ok(key) = SigningKey::from_text(&Zeroizing::new(p.text("private_key").to_string()), &title) else { continue };
                    let key = Arc::new(key);
                    known.insert(k, key.clone());
                    key
                }
            };
            out.push(Identity { key, name: title, item_id: item.id.clone() });
        }
        out
    }

    fn agent_log(&self, identity: &Identity, client: &Client, purpose: &str, allowed: bool) {
        {
            let mut s = self.guard();
            let Some(u) = s.unlocked.as_ref() else { return };
            let event = Event { date: pass_core::export::now_stamp(), key_name: identity.name.clone(), client: client.name.clone(), purpose: purpose.into(), allowed };
            let mut cache = s.cache.clone();
            cache.ssh.activity.push(event);
            let over = cache.ssh.activity.len().saturating_sub(policy::MAX_EVENTS);
            cache.ssh.activity.drain(..over);
            if self.store.save_cache(u, &cache).is_ok() {
                s.cache = cache;
            }
        }
        if let Some(d) = self.ssh.delegate() {
            d.activity_changed();
        }
    }

    /// Whether this key may sign this, asking you unless an approval you gave still covers it.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn agent_approve(&self, identity: &Identity, purpose: &SignPurpose, client: &Client) -> bool {
        use pass_core::ssh::server;
        let generation = self.ssh.generation.load(Ordering::SeqCst);
        let Some(settings) = ({
            let s = self.guard();
            s.unlocked.is_some().then(|| s.cache.ssh.settings.clone())
        }) else {
            return false;
        };
        let app = server::app_of(client.pid);
        let forwarded = client.is_forwarded();
        let host = client.signing_for().map(|k| {
            let known = std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".ssh/known_hosts")).and_then(|p| std::fs::read_to_string(p).ok()).unwrap_or_default();
            key::host_name(&k, &known)
        });
        let text = match purpose {
            SignPurpose::Login { user } => format!("sign in to {} as {}", host.unwrap_or_else(|| "a server that isn't verified".into()), policy::clean(user, 64)),
            other => policy::clean(&other.summary(), 120),
        };
        // You just unlocked Pass from this connection's prompt: that was the approval
        if !forwarded && client.take_authorized() {
            self.agent_log(identity, client, &text, true);
            return true;
        }
        let covered = |a: &Approvals| a.covers(&identity.item_id, &app, forwarded, Instant::now(), server::is_running);
        if covered(&take(&self.ssh.approvals)) {
            self.agent_log(identity, client, &text, true);
            return true;
        }
        let Some(delegate) = self.ssh.delegate() else { return false };
        let _one = take(&self.ssh.prompt);
        // Another prompt may have just covered it
        if covered(&take(&self.ssh.approvals)) && self.ssh.generation.load(Ordering::SeqCst) == generation {
            self.agent_log(identity, client, &text, true);
            return true;
        }
        let request = SshApprovalRequest {
            item_id: identity.item_id.clone(),
            key_name: policy::clean(&identity.name, 80),
            fingerprint: identity.key.fingerprint(),
            app_name: policy::clean(&app.name, 60),
            app_pid: app.pid,
            client: policy::clean(&client.name, 80),
            purpose: text.clone(),
            forwarded,
            suggested: settings.approval_for(&identity.item_id).into(),
        };
        let answer = delegate.approve(request);
        let allowed = answer.is_some() && self.ssh.generation.load(Ordering::SeqCst) == generation && self.guard().unlocked.is_some();
        if let (true, Some(lasting)) = (allowed, answer)
            && !forwarded
        {
            take(&self.ssh.approvals).record(&identity.item_id, &app, lasting.into(), Instant::now());
        }
        self.agent_log(identity, client, &text, allowed);
        allowed
    }

    fn agent_settings(&self) -> R<Settings> {
        let s = self.guard();
        crate::locked(&s)?;
        Ok(s.cache.ssh.settings.clone())
    }

    fn save_ssh_settings(&self, next: Settings) -> R<()> {
        let mut s = self.guard();
        let u = s.unlocked.as_ref().ok_or(PassError::Locked)?;
        let mut cache = s.cache.clone();
        cache.ssh.settings = next;
        self.store.save_cache(u, &cache)?;
        s.cache = cache;
        drop(s);
        self.ssh.generation.fetch_add(1, Ordering::SeqCst);
        take(&self.ssh.approvals).end_all();
        Ok(())
    }
}

#[uniffi::export]
impl PassApp {
    /// Starts listening at `ssh_socket_path()` (again, if it already was). The delegate is asked before keys sign.
    pub fn ssh_agent_start(self: Arc<Self>, delegate: Arc<dyn SshAgentDelegate>) -> R<String> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use pass_core::ssh::server;
            *take(&self.ssh.delegate) = Some(delegate);
            let app: Weak<PassApp> = Arc::downgrade(&self);
            let handler: server::Handler = Arc::new(move |request: &[u8], client: &Client| {
                let Some(app) = app.upgrade() else { return vec![5] };
                protocol::respond(request, client, &|| app.agent_identities(client), &|i, p, c| app.agent_approve(i, p, c))
            });
            let path = server::socket_path();
            let mut running = take(&self.ssh.server);
            if let Some(old) = running.take() {
                old.stop();
            }
            let started = server::Server::start(&path, handler).map_err(|e| failed(&format!("The SSH agent couldn't start: {e}")))?;
            *running = Some(started);
            Ok(path.to_string_lossy().into_owned())
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = delegate;
            Err(failed("The SSH agent isn't available on this system yet."))
        }
    }

    pub fn ssh_agent_stop(&self) {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(s) = take(&self.ssh.server).take() {
            s.stop();
        }
        self.ssh.forget();
    }

    pub fn ssh_agent_running(&self) -> bool {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        return take(&self.ssh.server).is_some();
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        false
    }

    /// Every SSH key item, and whether the agent can use it.
    pub fn ssh_keys(&self) -> R<Vec<SshKeyStatus>> {
        let s = self.guard();
        crate::locked(&s)?;
        let settings = &s.cache.ssh.settings;
        let mut out: Vec<SshKeyStatus> = s
            .opened
            .items
            .iter()
            .filter(|i| i.payload.get("type").and_then(|t| t.as_str()) == Some("ssh_key"))
            .filter_map(|i| {
                let p = Payload::from_value(i.payload.clone())?;
                let title = p.display_title();
                let loaded = SigningKey::from_text(&Zeroizing::new(p.text("private_key").to_string()), &title);
                let public = p.text("public_key").trim().to_string();
                let (key_type, fingerprint, public_key, problem) = match &loaded {
                    Ok(k) => (k.key_type(), k.fingerprint(), if public.is_empty() { k.public_key_line() } else { public }, None),
                    Err(e) => (
                        key::blob_of_line(&public).map(|b| key::type_of(&b)).unwrap_or_default(),
                        key::blob_of_line(&public).map(|b| key::fingerprint(&b)).unwrap_or_default(),
                        public,
                        Some(e.message()),
                    ),
                };
                Some(SshKeyStatus {
                    item_id: i.id.clone(),
                    vault_id: i.vault_id.clone(),
                    vault_name: s.opened.vaults.iter().find(|v| v.id == i.vault_id).map(vault_name).unwrap_or_default(),
                    offered: loaded.is_ok() && settings.offers(&i.id, &i.vault_id),
                    title,
                    key_type,
                    fingerprint,
                    public_key,
                    problem,
                })
            })
            .collect();
        out.sort_by(|a, b| a.title.to_lowercase().cmp(&b.title.to_lowercase()));
        Ok(out)
    }

    pub fn ssh_settings(&self) -> R<SshSettings> {
        Ok((&self.agent_settings()?).into())
    }

    /// Whether saving these settings needs your Pass password: they offer a key or let an approval last longer than
    /// now.
    pub fn ssh_settings_need_password(&self, settings: SshSettings) -> R<bool> {
        Ok(!Settings::from(&settings).no_looser_than(&self.agent_settings()?))
    }

    /// Saves the settings, with your Pass password when they're looser than before. Approvals given so far end.
    pub fn set_ssh_settings(&self, settings: SshSettings, password: Option<String>) -> R<()> {
        let next = Settings::from(&settings);
        if !next.no_looser_than(&self.agent_settings()?) {
            let Some(pw) = password else { return Err(failed("Enter your Pass password to change this.")) };
            self.confirm_password(pw)?;
        }
        self.save_ssh_settings(next)
    }

    /// Saves the settings once the app has checked it's you its own way (on the Mac, Touch ID or the Mac's password,
    /// before anything looser than now). Approvals given so far end.
    pub fn set_ssh_settings_confirmed(&self, settings: SshSettings) -> R<()> {
        self.agent_settings()?;
        self.save_ssh_settings(Settings::from(&settings))
    }

    /// What the agent signed or refused, newest first.
    pub fn ssh_activity(&self) -> R<Vec<SshEvent>> {
        let s = self.guard();
        crate::locked(&s)?;
        Ok(s.cache.ssh.activity.iter().rev().map(|e| SshEvent { date: e.date.clone(), key_name: e.key_name.clone(), client: e.client.clone(), purpose: e.purpose.clone(), allowed: e.allowed }).collect())
    }

    pub fn clear_ssh_activity(&self) -> R<()> {
        let mut s = self.guard();
        let u = s.unlocked.as_ref().ok_or(PassError::Locked)?;
        let mut cache = s.cache.clone();
        cache.ssh.activity.clear();
        self.store.save_cache(u, &cache)?;
        s.cache = cache;
        Ok(())
    }

    /// Whether ssh uses Pass's agent: ~/.ssh/config names it first.
    pub fn ssh_is_default_agent(&self) -> bool {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        return pass_core::ssh::setup::is_default(&pass_core::ssh::setup::Places::of_user(), &pass_core::ssh::server::socket_path());
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        false
    }

    /// Makes Pass's agent the one ssh and git use (~/.ssh/config, and SSH_AUTH_SOCK for the session), or stops.
    pub fn set_ssh_default_agent(&self, on: bool) -> R<()> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use pass_core::ssh::{server, setup};
            let socket = server::socket_path();
            setup::set_default(&setup::Places::of_user(), &socket, on).map_err(|e| failed(&format!("~/.ssh/config couldn't be changed: {e}")))?;
            setup::tell_session(&socket, on);
            Ok(())
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = on;
            Err(failed("The SSH agent isn't available on this system yet."))
        }
    }
}
