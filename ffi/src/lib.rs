//! VaultSpec Pass for the desktop and phone apps, through UniFFI (C# for Windows first; Swift and Kotlin later). The
//! Linux app is Rust and can use pass-core directly, or this same surface.
//!
//! One [`PassApp`] per app. Every call blocks (call it off the UI thread) and does its own HTTP. Item contents cross as
//! JSON text (`{"type": "login", "title": …}`, protocol §6) so newer fields survive older apps; lists cross as small
//! records. The app supplies its system keyring ([`Keyring`]: Secret Service on Linux, Credential Manager on Windows)
//! for the Pass session and the PIN and fingerprint seals. Everything else lives in `data_dir`, sealed.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use pass_core::api::{CloudSignIn, PassAccount, PassClient, Role, UnlockMode};
use pass_core::cloud::{CloudClient, CloudSession, LegacyStart, PhoneApproval, SignInResult, TwoFactorPending, TwoFactorState};
use pass_core::health::{self, Day, Health};
use pass_core::passwords;
use pass_core::payload::{ItemType, Payload, Totp};
use pass_core::quick::{self, FingerprintSeal, PinAttempt, PinSeal};
use pass_core::store::{Cache, Opened, Store};
use pass_core::unlock::{self, Unlocked};
use pass_core::{attachments, edit};
use serde_json::Value;
use zeroize::Zeroizing;

uniffi::setup_scaffolding!();

// ─── Errors ──────────────────────────────────────────────────────────────────

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum PassError {
    /// The server refused it; `text` is ready to show. `code` is the API's error code (`version_conflict`, …).
    #[error("{text}")]
    Server { status: u16, code: String, text: String },
    /// No connection to VaultSpec.
    #[error("Can't reach VaultSpec. Check your connection.")]
    Offline,
    /// The session ended: sign in again.
    #[error("Sign in again.")]
    SignedOut,
    #[error("That password isn't right.")]
    WrongPassword,
    /// The vault is locked, or nobody is signed in, for a call that needs it.
    #[error("Unlock first.")]
    Locked,
    #[error("Not found: {what}")]
    NotFound { what: String },
    /// Your role in that vault doesn't allow it.
    #[error("You can't change this vault.")]
    Forbidden,
    /// Something didn't open or check out; `reason` says what.
    #[error("{reason}")]
    Failed { reason: String },
}

impl From<pass_core::Error> for PassError {
    fn from(e: pass_core::Error) -> Self {
        use pass_core::Error as E;
        match e {
            E::Api(a) if a.status == 401 && a.code == "unauthorized" => PassError::SignedOut,
            E::Api(a) => PassError::Server { status: a.status, code: a.code, text: a.message },
            E::Offline => PassError::Offline,
            E::Decrypt(_) => PassError::WrongPassword,
            E::NotFound(what) => PassError::NotFound { what: what.into() },
            E::Forbidden => PassError::Forbidden,
            other => PassError::Failed { reason: other.to_string() },
        }
    }
}

type R<T> = Result<T, PassError>;

mod cloud_sign_in;
mod control;
mod pass_api;
mod protocol;
mod quick_access;
#[cfg(target_os = "linux")]
mod mounts;
mod share;
mod ssh;
pub use control::*;
pub use quick_access::*;
pub use cloud_sign_in::*;
pub use pass_api::*;
pub use share::*;
pub use ssh::*;

// ─── What the app provides ───────────────────────────────────────────────────

/// The system keyring. Values are small text; a missing entry is `None`, never an error.
#[uniffi::export(with_foreign)]
pub trait Keyring: Send + Sync {
    fn get(&self, name: String) -> Option<String>;
    fn set(&self, name: String, value: String) -> Result<(), PassError>;
    fn delete(&self, name: String) -> Result<(), PassError>;
}

struct KeyringBridge(Arc<dyn Keyring>);

impl quick::SecretStore for KeyringBridge {
    fn get(&self, name: &str) -> Result<Option<String>, pass_core::Error> {
        Ok(self.0.get(name.into()))
    }
    fn set(&self, name: &str, value: &str) -> Result<(), pass_core::Error> {
        self.0.set(name.into(), value.into()).map_err(|e| pass_core::Error::Storage(e.to_string()))
    }
    fn delete(&self, name: &str) -> Result<(), pass_core::Error> {
        self.0.delete(name.into()).map_err(|e| pass_core::Error::Storage(e.to_string()))
    }
}

const REFRESH_SECRET: &str = "pass-refresh";
/// The VaultSpec Cloud session, kept for account changes (password, two-step sign-in): `{"refresh": …, "v2": true}`.
const CLOUD_SECRET: &str = "pass-cloud";
/// The shortest new account password (version 2 accounts); version 1 accounts take 8.
pub const ACCOUNT_PASSWORD_MIN: u32 = 10;

#[derive(uniffi::Record, Clone, Debug)]
pub struct AppConfig {
    /// `https://api.vaultspec.in`
    pub cloud_api: String,
    /// `https://pass-api.vaultspec.in`
    pub pass_api: String,
    /// Labels this device in the account's list ("Linux", "Windows").
    pub device_name: String,
    /// Where the sealed cache and settings live. Empty: the platform's default.
    pub data_dir: String,
    /// Have I Been Pwned's range API, for the breach check. Empty: `https://api.pwnedpasswords.com`.
    pub breach_api: String,
}

/// Told how far an import has got.
#[uniffi::export(with_foreign)]
pub trait ImportProgress: Send + Sync {
    fn progress(&self, done: u32, total: u32, label: String);
}

/// Told how far the breach check has got.
#[uniffi::export(with_foreign)]
pub trait BreachProgress: Send + Sync {
    /// `done` is 0–1. Return false to stop.
    fn progress(&self, done: f64) -> bool;
}

// ─── What the app shows ──────────────────────────────────────────────────────

#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultRole {
    Viewer,
    Editor,
    Admin,
    Owner,
}

impl From<Role> for VaultRole {
    fn from(r: Role) -> Self {
        match r {
            Role::Viewer => VaultRole::Viewer,
            Role::Editor => VaultRole::Editor,
            Role::Admin => VaultRole::Admin,
            Role::Owner => VaultRole::Owner,
        }
    }
}

#[derive(uniffi::Enum, Clone, Debug, PartialEq, Eq)]
pub enum AppState {
    SignedOut,
    /// Signed in on this device; `pin` and `fingerprint` say which quick unlocks are ready right now.
    Locked { email: String, second_password: bool, pin: bool, fingerprint: bool },
    Unlocked { email: String },
}

#[derive(uniffi::Enum, Clone, Debug, PartialEq, Eq)]
pub enum SignInStep {
    /// Signed in and unlocked.
    Done,
    /// Wrong name or password (deliberately not saying which).
    WrongPassword,
    /// The authenticator app's code (or a recovery code): call [`PassApp::sign_in_code`].
    TwoFactor { methods: Vec<String> },
    /// A version 1 account: the code from the email, or the authenticator app's, then [`PassApp::sign_in_code`].
    EmailCode,
    AuthenticatorCode,
    /// Signed in; the vault opens with the second password: [`PassApp::unlock`].
    SecondPassword,
    /// This account hasn't set up Pass yet: set it up on the web for now.
    SetupRequired,
}

/// The user's phone was asked to approve the sign-in ([`PassApp::ask_phone`]).
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct PhoneRequest {
    /// Show it: VaultSpec Authenticator offers three numbers, and they tap this one.
    pub number: u32,
    /// How long they have, in seconds from now.
    pub expires_in: u32,
}

#[derive(uniffi::Enum, Clone, Debug, PartialEq, Eq)]
pub enum PinResult {
    Unlocked,
    Wrong { tries_left: u32 },
    /// Too many tries: the PIN no longer works until the next password unlock.
    Locked,
}

#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinMode {
    /// Only while Pass is open.
    WhileOpen,
    /// Also when Pass starts (kept in the keyring).
    AtStart,
}

#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct PinSettings {
    pub mode: PinMode,
    pub fingerprint: bool,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct Vault {
    pub id: String,
    pub name: String,
    pub icon: String,
    pub role: VaultRole,
    pub can_edit: bool,
    pub can_rename: bool,
    pub is_owner: bool,
    pub org_id: Option<String>,
    /// The organisation's name, for grouping vaults under it; None for personal vaults.
    pub org_name: Option<String>,
    pub items: u32,
    /// False when its organisation doesn't allow exports.
    pub can_export: bool,
    /// Someone lost access: [`PassApp::change_keys`] gives it a new key; `key_problem` says why it couldn't yet.
    pub needs_new_key: bool,
    pub key_problem: Option<String>,
    /// The vault key's version (1 until it's first changed).
    pub key_epoch: u64,
    /// Your own role, without teams; None when it opens only through a team.
    pub own_role: Option<VaultRole>,
    /// Who gave you access (a user ID): yours, or the first team's.
    pub added_by: Option<String>,
    /// Admins only: invited people who now have Pass and wait for the key.
    pub invites_ready: u32,
    /// Work vaults: "shared" or "private" (your private work vault).
    pub kind: Option<String>,
    /// The teams you can open it through.
    pub team_ids: Vec<String>,
}

/// An item, opened: its payload as JSON (`{"type": "login", "title": …}`).
#[derive(uniffi::Record, Clone, Debug)]
pub struct OpenedItem {
    pub id: String,
    pub vault_id: String,
    pub version: u64,
    pub updated_at: String,
    pub payload_json: String,
}

#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct StorageUsage {
    pub used: u64,
    pub limit: u64,
    pub max_file_size: u64,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct ItemSummary {
    pub id: String,
    pub vault_id: String,
    /// The wire name (`login`, `card`, …), or whatever a newer app wrote.
    pub item_type: String,
    pub title: String,
    pub subtitle: String,
    pub favorite: bool,
    pub has_totp: bool,
    pub files: u32,
    pub updated_at: String,
    /// What the item shows as its picture.
    pub logo: ItemLogo,
}

/// Password Health: a score, what to change first, and what's about to expire.
#[derive(uniffi::Record, Clone, Debug)]
pub struct HealthReport {
    /// Share of passwords that need nothing, 0–100; None with no passwords to check.
    pub score: Option<u32>,
    /// "Excellent", "Good", "Needs work" or "At risk"; empty without a score.
    pub word: String,
    /// Items with a password.
    pub checked: u32,
    pub weak: u32,
    pub reused: u32,
    /// Passwords found in breaches; None until the breach check has run since unlocking.
    pub breached: Option<u32>,
    /// Worst first: found in a breach, then reused, then weak.
    pub problems: Vec<HealthProblem>,
    /// Soonest first, including those already past.
    pub expiring: Vec<ExpiringItem>,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct HealthProblem {
    pub item: ItemSummary,
    /// How often its password was seen in breaches; 0 if it wasn't, or the check hasn't run.
    pub breached: u64,
    /// Titles of the other items with the same password.
    pub reused_with: Vec<String>,
    pub weak: bool,
    /// Why, ready to show: "Found in a data breach · Same password as Netflix and 1 more · Easy to guess".
    pub why: String,
    /// Its vault lets you change it.
    pub can_edit: bool,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct ExpiringItem {
    pub item: ItemSummary,
    /// `2026-12-31`
    pub date: String,
    /// Days from today; negative once it has passed.
    pub days_left: i64,
}

/// What Settings ▸ Account shows without asking the server.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct AccountInfo {
    pub email: String,
    /// The account's public key fingerprint, for comparing with what others see.
    pub fingerprint: String,
    /// A second password, not the account password, unlocks the vault.
    pub second_password: bool,
    /// The shortest new password this account takes.
    pub password_min: u32,
    /// Account changes need the VaultSpec sign-in this device kept; false after signing in with an older app.
    pub can_change: bool,
}

#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct TwoStep {
    /// An authenticator app is needed to sign in (instead of an emailed code).
    pub on: bool,
    /// When it was turned on (ISO 8601), if known.
    pub since: Option<String>,
    pub recovery_codes_left: u32,
    /// Phones with VaultSpec Authenticator that approve sign-ins with a tap.
    pub approvers: u32,
    /// Only right after turning it on or asking for new ones: show them once.
    pub recovery_codes: Vec<String>,
}

impl From<TwoFactorState> for TwoStep {
    fn from(t: TwoFactorState) -> Self {
        TwoStep { on: t.totp, since: t.enabled_at, recovery_codes_left: t.recovery_codes_left, approvers: t.approvers.unwrap_or(0), recovery_codes: t.recovery_codes.unwrap_or_default() }
    }
}

/// A new authenticator secret, before it's turned on.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct TwoStepSetup {
    /// For typing into an app that can't scan.
    pub secret: String,
    /// The otpauth:// link to show as a QR code.
    pub uri: String,
    /// "vaultspec" (VaultSpec Authenticator can turn it on by scanning) or "other".
    pub method: String,
}

/// A device signed in to this Pass account.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub id: String,
    pub name: String,
    pub signed_in_at: String,
    pub last_used_at: Option<String>,
    /// This device.
    pub current: bool,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct SyncSummary {
    pub vaults: u32,
    pub items: u32,
    /// Vaults and items that didn't open; the rest still show.
    pub problems: u32,
}

#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct TotpCode {
    pub code: String,
    pub seconds_left: u32,
    pub period: u32,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct FieldInfo {
    pub key: String,
    pub label: String,
    /// `text`, `concealed`, `totp`, `url`, `email`, `phone`, `date`, `month_year`, `multiline`, `number`,
    /// `concealed_multiline`.
    pub kind: String,
    pub secret: bool,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct ItemTypeInfo {
    pub wire: String,
    pub label: String,
    pub fields: Vec<FieldInfo>,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct FileInfo {
    pub id: String,
    pub name: String,
    pub mime: String,
    pub size: u64,
}

/// A card network's mark. `slug` names its bundled logo ([`brand_glyph`]); RuPay has none and is drawn as a wordmark.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct NetworkMark {
    pub name: String,
    pub short_name: String,
    pub slug: Option<String>,
    pub rgb: u32,
}

/// An Indian bank's mark: its logo in white on its colour, or its monogram.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct BankMark {
    pub name: String,
    pub monogram: String,
    pub slug: Option<String>,
    pub rgb: u32,
}

/// What an item shows as its picture, the same on every app (protocol § Website icons).
#[derive(uniffi::Enum, Clone, Debug, PartialEq, Eq)]
pub enum ItemLogo {
    /// The item type's glyph in its tile.
    Type,
    /// VaultSpec's own logo, for its websites.
    VaultSpec,
    /// A bundled brand logo ([`brand_glyph`]) in `rgb` on a disc.
    Brand { slug: String, rgb: u32 },
    /// The initial in a colour of `hue`; `site_host`'s own icon ([`PassApp::site_icon`]) replaces it if there is one.
    Initial { letter: String, hue: u32, site_host: Option<String> },
    /// A card: its bank's mark with the network in the corner, or the network alone.
    Card { network: Option<NetworkMark>, bank: Option<BankMark> },
    Bank { bank: BankMark },
}

fn network_mark(n: pass_core::logo::Network) -> NetworkMark {
    NetworkMark { name: n.name().into(), short_name: n.short_name().into(), slug: n.slug().map(String::from), rgb: n.rgb() }
}

fn bank_mark(b: pass_core::logo::Bank) -> BankMark {
    BankMark { name: b.name.into(), monogram: b.monogram.into(), slug: b.slug.map(String::from), rgb: b.rgb }
}

fn item_logo(p: &Payload) -> ItemLogo {
    use pass_core::logo::Logo;
    match pass_core::logo::logo(p) {
        Logo::Type => ItemLogo::Type,
        Logo::VaultSpec => ItemLogo::VaultSpec,
        Logo::Brand(slug) => ItemLogo::Brand { slug: slug.into(), rgb: pass_core::logo::brand(slug).map(|b| b.rgb).unwrap_or(0) },
        Logo::Initial { letter, hue, site } => ItemLogo::Initial { letter, hue, site_host: site },
        Logo::Card { network, bank } => ItemLogo::Card { network: network.map(network_mark), bank: bank.map(bank_mark) },
        Logo::Bank(b) => ItemLogo::Bank { bank: bank_mark(b) },
    }
}

// ─── Free functions ──────────────────────────────────────────────────────────

/// A bundled brand logo's SVG path, in a 24 × 24 viewport (Simple Icons, CC0).
#[uniffi::export]
pub fn brand_glyph(slug: String) -> Option<String> {
    pass_core::logo::brand(&slug).map(|b| b.path.to_string())
}

/// An SSH public key's type and size, for display.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct SshKeyInfo {
    /// "Ed25519", "RSA 4096", "ECDSA P-256".
    pub kind: String,
    /// As `ssh-keygen -l` prints it: `SHA256:…`.
    pub fingerprint: String,
}

/// What to show about an `authorized_keys` line; None if it isn't one.
#[uniffi::export]
pub fn ssh_key_info(public_key: String) -> Option<SshKeyInfo> {
    Some(SshKeyInfo { kind: pass_core::sshkey::describe(&public_key)?, fingerprint: pass_core::sshkey::fingerprint(&public_key)? })
}

/// The logo for what's being typed in an editor (a login's websites and title, a card's network, bank and number).
#[uniffi::export]
pub fn logo_for(payload_json: String) -> ItemLogo {
    serde_json::from_str(&payload_json).ok().and_then(Payload::from_value).map(|p| item_logo(&p)).unwrap_or(ItemLogo::Type)
}


/// Every item type with its fields, in the order the apps show them.
#[uniffi::export]
pub fn item_types() -> Vec<ItemTypeInfo> {
    ItemType::ALL
        .iter()
        .map(|t| ItemTypeInfo {
            wire: t.wire().into(),
            label: t.label().into(),
            fields: t
                .fields()
                .iter()
                .map(|f| FieldInfo {
                    key: f.key.into(),
                    label: f.label.into(),
                    kind: serde_json::to_value(f.kind).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default(),
                    secret: f.kind.is_secret(),
                })
                .collect(),
        })
        .collect()
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The current code for a setup key or `otpauth://` link; None if it isn't one.
#[uniffi::export]
pub fn totp_code(secret: String) -> Option<TotpCode> {
    let t = Totp::parse(&secret)?;
    let at = now();
    Some(TotpCode { code: t.code(at), seconds_left: t.seconds_left(at) as u32, period: t.period as u32 })
}

/// Why a code can't be read (an export from another app, HOTP, …), or None.
#[uniffi::export]
pub fn totp_problem(secret: String) -> Option<String> {
    pass_core::payload::totp_problem(&secret).map(String::from)
}

// ─── The app ─────────────────────────────────────────────────────────────────

struct Pending {
    name: String,
    password: Zeroizing<String>,
    two_factor: Option<TwoFactorPending>,
    /// The request on the user's phone, if it was asked.
    phone: Option<PhoneApproval>,
}

#[derive(Default)]
struct State {
    account: Option<PassAccount>,
    /// The VaultSpec account's main address, shown instead of the account's email once it has a username.
    address: Option<String>,
    /// Whether Cloud was asked for it since Pass started.
    address_checked: bool,
    pending: Option<Pending>,
    unlocked: Option<Unlocked>,
    cache: Cache,
    opened: Opened,
    pin: Option<PinSeal>,
    fingerprint: Option<FingerprintSeal>,
    /// A Cloud access token, reused for a few minutes (refresh tokens work once).
    cloud_access: Option<(String, std::time::Instant)>,
    /// The last breach check since unlocking: item ID → times seen, and each item's version then.
    breach: Option<(std::collections::HashMap<String, u64>, std::collections::HashMap<String, u64>)>,
    /// A file read for importing, until it's imported or the import screen closes.
    pending_import: Option<pass_core::import::ImportResult>,
    /// Organisations whose signed record didn't check out on the last sync, and why.
    org_problems: std::collections::HashMap<String, pass_core::share::OrgProblem>,
    /// Activity waiting to be reported to organisations; kept across locking.
    reports: pass_core::share::Reports,
    /// Items used lately, newest first, for Quick Access; forgotten on lock.
    recents: Vec<String>,
    /// Keys made for setting Pass up, while the recovery kit is shown.
    pass_setup: Option<pass_core::vsp::NewAccount>,
    /// The current account password, while the vault waits for the one from before it was reset.
    previous: Option<Zeroizing<String>>,
    /// The VaultSpec account's keys during sign-in, until Pass's key is kept in the account.
    linked: Option<cloud_sign_in::Linked>,
    /// Why a vault's key couldn't be changed yet ([`PassApp::change_keys`]), by vault.
    key_problems: std::collections::HashMap<String, String>,
}

struct KeptCloud {
    refresh: String,
    v2: bool,
}

fn failed(reason: &str) -> PassError {
    PassError::Failed { reason: reason.into() }
}

/// A wrong password, said the way the account settings say it.
fn wrong(e: PassError, what: &str) -> PassError {
    match e {
        PassError::WrongPassword => failed(&format!("Incorrect {what}.")),
        PassError::Server { code, .. } if code == "login_failed" || code == "invalid_credentials" => failed(&format!("Incorrect {what}.")),
        other => other,
    }
}

fn check_new(new: &str, min: u32) -> R<()> {
    if (new.chars().count() as u32) < min {
        return Err(failed(&format!("Use at least {min} characters.")));
    }
    Ok(())
}

#[derive(uniffi::Object)]
pub struct PassApp {
    cloud: CloudClient,
    pass: PassClient,
    store: Store,
    keyring: Arc<dyn Keyring>,
    state: Mutex<State>,
    breach_api: String,
    ssh: ssh::Agent,
    control: control::Control,
}

fn summary(i: &pass_core::store::OpenItem, p: &Payload) -> ItemSummary {
    ItemSummary {
        id: i.id.clone(),
        vault_id: i.vault_id.clone(),
        item_type: p.text("type").to_string(),
        title: p.display_title(),
        subtitle: p.subtitle(),
        favorite: p.favorite(),
        has_totp: !p.text("totp").is_empty(),
        files: p.attachments().len() as u32,
        updated_at: i.updated_at.clone(),
        logo: item_logo(p),
    }
}

fn locked<'a>(s: &'a State) -> R<(&'a Unlocked, &'a PassAccount)> {
    match (&s.unlocked, &s.account) {
        (Some(u), Some(a)) => Ok((u, a)),
        _ => Err(PassError::Locked),
    }
}

impl State {
    /// The account as its owner sees it. Only for showing: Pass itself, and the browser extension, know the account by
    /// `account.email`.
    fn shown_email(&self) -> String {
        self.address.clone().or_else(|| self.account.as_ref().map(|a| a.email.clone())).unwrap_or_default()
    }
}

impl PassApp {
    fn keep_address(&self, s: &mut State, address: Option<&str>) {
        let Some(a) = &s.account else { return };
        s.address_checked = true;
        if s.address.as_deref() != address {
            let _ = self.store.save_address(&a.user_id, address);
            s.address = address.map(String::from);
        }
    }

    /// Asks Cloud for the account's main address, once each time Pass runs. Best effort: what's known stays shown.
    fn check_address(&self, s: &mut State) {
        if s.address_checked || !self.kept_cloud().is_some_and(|k| k.v2) {
            return;
        }
        match self.cloud_access(s).and_then(|(token, _)| Ok(self.cloud.account(&token)?)) {
            Ok(account) => self.keep_address(s, account.shown_address()),
            Err(PassError::Offline) => {}
            Err(_) => s.address_checked = true,
        }
    }

    fn guard(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Opens the vault on this device with the account key: loads the sealed cache, and sets up the PIN again if one
    /// was set (the PIN itself is kept sealed under the account key).
    fn open_with(&self, s: &mut State, unlocked: Unlocked, from_password: bool) -> R<()> {
        let cache = self.store.load_cache(&unlocked).unwrap_or_default();
        s.opened = cache.open(&unlocked);
        s.cache = cache;
        if from_password {
            if let Some(saved) = self.store.load_pin_saved()? {
                let setup = quick::reseal_after_password(&saved, &unlocked.account_key, &unlocked.user_id)?;
                quick::store_in_keyring(&KeyringBridge(self.keyring.clone()), &setup, &unlocked.user_id)?;
                s.pin = Some(setup.seal);
                s.fingerprint = setup.fingerprint;
            }
        }
        s.unlocked = Some(unlocked);
        // Browsers watching the lock state hear at once.
        self.control.wake();
        Ok(())
    }

    fn after_change(&self, s: &mut State) -> R<()> {
        let u = s.unlocked.as_ref().ok_or(PassError::Locked)?;
        self.store.save_cache(u, &s.cache)?;
        let opened = s.cache.open(u);
        s.opened = opened;
        Ok(())
    }

    /// Pass sign-in with a Cloud session, then unlock with `password` when it's what unlocks the vault.
    fn finish_sign_in(&self, s: &mut State, cloud_token: &str, password: &str) -> R<SignInStep> {
        let session = match self.pass.sign_in(cloud_token)? {
            CloudSignIn::SignedIn { session, .. } => session,
            CloudSignIn::SetupRequired { .. } => return Ok(SignInStep::SetupRequired),
        };
        let account = session.account.clone();
        self.store.save_account(&account)?;
        s.account = Some(account.clone());
        s.pending = None;
        if account.unlock_mode == UnlockMode::SecondPassword {
            return Ok(SignInStep::SecondPassword);
        }
        let unlocked = unlock::with_password(&account, password)?;
        self.open_with(s, unlocked, true)?;
        Ok(SignInStep::Done)
    }

    /// `code`: from the authenticator app or an email, a recovery code, or the poll token of an approved phone request.
    fn finish_second_step(&self, s: &mut State, p: Pending, code: &str) -> R<SignInStep> {
        let Some(t) = &p.two_factor else {
            let session = self.cloud.legacy_finish(p.name.trim(), &p.password, code)?;
            self.keep_cloud(&session, false);
            return self.finish_sign_in(s, &session.access_token, &p.password);
        };
        let signed = self.cloud.complete_two_factor(t, code)?;
        self.keep_cloud(&signed.session, true);
        let step = self.finish_sign_in(s, &signed.session.access_token, &p.password)?;
        self.keep_address(s, signed.account.shown_address());
        Ok(step)
    }

    fn keep_cloud(&self, session: &CloudSession, v2: bool) {
        let json = serde_json::json!({ "refresh": session.refresh_token, "v2": v2 });
        let _ = self.keyring.set(CLOUD_SECRET.into(), json.to_string());
    }

    fn kept_cloud(&self) -> Option<KeptCloud> {
        let v: Value = serde_json::from_str(&self.keyring.get(CLOUD_SECRET.into())?).ok()?;
        Some(KeptCloud { refresh: v["refresh"].as_str()?.into(), v2: v["v2"].as_bool().unwrap_or(true) })
    }

    /// A Cloud access token for an account change, refreshing the kept session (and keeping its new refresh token).
    fn cloud_access(&self, s: &mut State) -> R<(String, bool)> {
        let kept = self.kept_cloud().ok_or_else(|| failed("Sign out and sign in again to change your account here."))?;
        if let Some((token, at)) = &s.cloud_access {
            if at.elapsed() < std::time::Duration::from_secs(600) {
                return Ok((token.clone(), kept.v2));
            }
        }
        let fresh = match self.cloud.refresh(&kept.refresh) {
            Ok(f) => f,
            Err(pass_core::Error::Api(a)) if a.status == 401 => {
                return Err(failed("Your VaultSpec sign-in has expired. Sign out and sign in again to change it."));
            }
            Err(e) => return Err(e.into()),
        };
        self.keep_cloud(&fresh, kept.v2);
        s.cloud_access = Some((fresh.access_token.clone(), std::time::Instant::now()));
        Ok((fresh.access_token, kept.v2))
    }

    /// Saves the account after its unlock password changed.
    fn replace_account(&self, s: &mut State, account: PassAccount) -> R<()> {
        self.store.save_account(&account)?;
        s.account = Some(account);
        Ok(())
    }

    fn keep_pin_in_keyring(&self, user_id: &str, seal: &PinSeal) -> R<()> {
        let json = serde_json::to_string(seal).map_err(|e| PassError::Failed { reason: e.to_string() })?;
        self.keyring.set(quick::pin_secret_name(user_id), json)
    }

    fn pin_mode(&self) -> R<Option<quick::PinMode>> {
        Ok(self.store.load_pin_saved()?.map(|p| p.mode))
    }
}

impl PassApp {
    fn build(config: AppConfig, keyring: Arc<dyn Keyring>, platform: String, shared: Option<Arc<dyn SharedSession>>) -> R<Arc<Self>> {
        let dir = if config.data_dir.trim().is_empty() {
            pass_core::store::default_dir().ok_or(PassError::Failed { reason: "no folder for app data".into() })?
        } else {
            config.data_dir.into()
        };
        let store = Store::open(dir)?;
        let hook = keyring.clone();
        let mut pass = PassClient::new(&config.pass_api, &config.device_name).on_refresh_token(move |t| {
            let _ = hook.set(REFRESH_SECRET.into(), t.into());
        });
        if let Some(shared) = shared {
            pass = pass.with_refresh_lock(Arc::new(pass_api::ForeignLock(shared)));
        }
        let account = store.load_account()?;
        if account.is_some() {
            if let Some(refresh) = keyring.get(REFRESH_SECRET.into()) {
                pass.resume(&refresh);
            }
        }
        let address = account.as_ref().and_then(|a| store.load_address(&a.user_id));
        let mut state = State { account, address, ..State::default() };
        // "Also when Pass starts": the seals from the keyring
        if let Some(a) = &state.account {
            if store.load_pin_saved()?.map(|p| p.mode) == Some(quick::PinMode::Start) {
                let (pin, fp) = quick::load_from_keyring(&KeyringBridge(keyring.clone()), &a.user_id)?;
                state.pin = pin;
                state.fingerprint = fp;
            }
        }
        Ok(Arc::new(PassApp {
            cloud: CloudClient::new(&config.cloud_api, &platform),
            pass,
            store,
            keyring,
            state: Mutex::new(state),
            breach_api: if config.breach_api.trim().is_empty() { health::PWNED_API.into() } else { config.breach_api.trim().into() },
            ssh: ssh::Agent::default(),
            control: control::Control::default(),
        }))
    }
}

#[uniffi::export]
impl PassApp {
    /// Loads what this device kept: the account (if signed in) and its Pass session from the keyring. Offline is fine.
    #[uniffi::constructor]
    pub fn new(config: AppConfig, keyring: Arc<dyn Keyring>) -> R<Arc<Self>> {
        let device = config.device_name.to_lowercase();
        let platform = if device.contains("windows") { "windows" } else { "linux" };
        Self::new_on(config, keyring, platform.into())
    }

    /// The same, naming the platform VaultSpec Cloud is told about: "android", "linux" or "windows".
    #[uniffi::constructor]
    pub fn new_on(config: AppConfig, keyring: Arc<dyn Keyring>, platform: String) -> R<Arc<Self>> {
        Self::build(config, keyring, platform, None)
    }

    /// For apps whose session is shared with another process (the iPhone app and its AutoFill extension): every
    /// refresh happens under `shared`'s lock, starting from the newest refresh token any of them saved in the keyring.
    #[uniffi::constructor]
    pub fn new_shared(config: AppConfig, keyring: Arc<dyn Keyring>, platform: String, shared: Arc<dyn SharedSession>) -> R<Arc<Self>> {
        Self::build(config, keyring, platform, Some(shared))
    }

    pub fn state(&self) -> AppState {
        let s = self.guard();
        match (&s.account, &s.unlocked) {
            (None, _) => AppState::SignedOut,
            (Some(_), Some(_)) => AppState::Unlocked { email: s.shown_email() },
            (Some(a), None) => AppState::Locked {
                email: s.shown_email(),
                second_password: a.unlock_mode == UnlockMode::SecondPassword,
                pin: s.pin.as_ref().is_some_and(|p| p.tries < quick::PIN_TRIES),
                fingerprint: s.fingerprint.is_some(),
            },
        }
    }

    // ── Signing in

    /// The VaultSpec username or email and the account password.
    pub fn sign_in(&self, name: String, password: String) -> R<SignInStep> {
        let password = Zeroizing::new(password);
        let mut s = self.guard();
        match self.cloud.sign_in(name.trim(), &password)? {
            SignInResult::SignedIn(signed) => {
                self.keep_cloud(&signed.session, true);
                let step = self.finish_sign_in(&mut s, &signed.session.access_token, &password)?;
                self.keep_address(&mut s, signed.account.shown_address());
                Ok(step)
            }
            SignInResult::TwoFactorRequired(p) => {
                let methods = p.methods.clone();
                s.pending = Some(Pending { name, password, two_factor: Some(p), phone: None });
                Ok(SignInStep::TwoFactor { methods })
            }
            SignInResult::Failed { legacy: true } => match self.cloud.legacy_start(name.trim(), &password) {
                Ok(how) => {
                    s.pending = Some(Pending { name, password, two_factor: None, phone: None });
                    Ok(if how == LegacyStart::CodeSent { SignInStep::EmailCode } else { SignInStep::AuthenticatorCode })
                }
                Err(e) if matches!(&e, pass_core::Error::Api(a) if a.status == 401) => Ok(SignInStep::WrongPassword),
                Err(e) => Err(e.into()),
            },
            SignInResult::Failed { legacy: false } => Ok(SignInStep::WrongPassword),
        }
    }

    /// The code a sign-in asked for.
    pub fn sign_in_code(&self, code: String) -> R<SignInStep> {
        let mut s = self.guard();
        let p = s.pending.take().ok_or(PassError::Failed { reason: "Start signing in again.".into() })?;
        self.finish_second_step(&mut s, p, &code)
    }

    /// After [`SignInStep::TwoFactor`]: asks the user's phone to approve, instead of a code. Show the number and poll
    /// [`PassApp::check_phone`] every couple of seconds. None: no phone is set up for it, so ask for a code. Call it
    /// again to send a new request; [`PassApp::sign_in_code`] works at any time.
    pub fn ask_phone(&self) -> R<Option<PhoneRequest>> {
        let mut s = self.guard();
        let p = s.pending.as_mut().ok_or_else(|| failed("Start signing in again."))?;
        let Some(t) = &p.two_factor else { return Ok(None) };
        p.phone = self.cloud.ask_phone(t)?;
        Ok(p.phone.as_ref().map(|a| PhoneRequest { number: a.number, expires_in: a.expires_in }))
    }

    /// Whether the phone has approved: None while it waits, what's next once it has. An error ends the wait (denied,
    /// or too late); [`PassApp::ask_phone`] and a code still work then.
    pub fn check_phone(&self) -> R<Option<SignInStep>> {
        let mut s = self.guard();
        let p = s.pending.as_ref().ok_or_else(|| failed("Start signing in again."))?;
        let (Some(t), Some(a)) = (&p.two_factor, &p.phone) else { return Err(failed("Start signing in again.")) };
        if !self.cloud.phone_approved(t, a)? {
            return Ok(None);
        }
        let token = a.poll_token.clone();
        let p = s.pending.take().ok_or_else(|| failed("Start signing in again."))?;
        self.finish_second_step(&mut s, p, &token).map(Some)
    }

    /// Signs this device out: ends the Pass session, and erases the local cache, settings and keyring entries.
    pub fn sign_out(&self) -> R<()> {
        let mut s = self.guard();
        let _ = self.pass.logout();
        if let Some(a) = &s.account {
            let _ = quick::forget_keyring(&KeyringBridge(self.keyring.clone()), &a.user_id);
        }
        let _ = self.keyring.delete(REFRESH_SECRET.into());
        let _ = self.keyring.delete(CLOUD_SECRET.into());
        #[cfg(target_os = "linux")]
        self.stop_mounts();
        self.store.erase_all()?;
        *s = State::default();
        drop(s);
        self.ssh.forget();
        self.control.forget();
        Ok(())
    }

    // ── Unlocking

    /// With the password that unlocks the vault (the account password, or the second password). Works offline.
    pub fn unlock(&self, password: String) -> R<()> {
        let password = Zeroizing::new(password);
        let mut s = self.guard();
        let account = s.account.clone().ok_or(PassError::SignedOut)?;
        let unlocked = unlock::with_password(&account, &password)?;
        self.open_with(&mut s, unlocked, true)?;
        // After a sign-in that asked for the second password
        self.link_pass_key(&mut s);
        Ok(())
    }

    /// Checks the password that unlocks the vault, to confirm it's the person before something like an export.
    /// Slow on purpose (Argon2id): call it off the UI thread. Err(WrongPassword) if it isn't right.
    pub fn confirm_password(&self, password: String) -> R<()> {
        let password = Zeroizing::new(password);
        let account = {
            let s = self.guard();
            locked(&s)?;
            s.account.clone().ok_or(PassError::SignedOut)?
        };
        unlock::with_password(&account, &password).map(|_| ()).map_err(Into::into)
    }

    pub fn unlock_with_pin(&self, pin: String) -> R<PinResult> {
        let mut s = self.guard();
        let account = s.account.clone().ok_or(PassError::SignedOut)?;
        let Some(mut seal) = s.pin.take() else { return Ok(PinResult::Locked) };
        let keyring = KeyringBridge(self.keyring.clone());
        let at_start = self.pin_mode()? == Some(quick::PinMode::Start);
        match quick::try_pin(pin.trim(), &mut seal, &account.user_id)? {
            PinAttempt::Opened(key) => {
                // The count of wrong tries went back to 0: the keyring's copy too, or earlier misses come back at start
                if at_start {
                    self.keep_pin_in_keyring(&account.user_id, &seal)?;
                }
                s.pin = Some(seal);
                let unlocked = unlock::with_account_key(&account, key)?;
                self.open_with(&mut s, unlocked, false)?;
                Ok(PinResult::Unlocked)
            }
            PinAttempt::Wrong { left } => {
                if at_start {
                    self.keep_pin_in_keyring(&account.user_id, &seal)?;
                }
                s.pin = Some(seal);
                Ok(PinResult::Wrong { tries_left: left })
            }
            PinAttempt::Locked => {
                s.fingerprint = None;
                let _ = quick::forget_keyring(&keyring, &account.user_id);
                Ok(PinResult::Locked)
            }
        }
    }

    /// Call only after the fingerprint reader said yes.
    pub fn unlock_with_fingerprint(&self) -> R<()> {
        let mut s = self.guard();
        let account = s.account.clone().ok_or(PassError::SignedOut)?;
        let seal = s.fingerprint.clone().ok_or(PassError::Locked)?;
        let key = quick::open_fingerprint_seal(&seal, &account.user_id)?;
        let unlocked = unlock::with_account_key(&account, key)?;
        self.open_with(&mut s, unlocked, false)
    }

    /// The key that opens this account's vault, while it's open, for an app that keeps it behind the device's own
    /// biometric hardware (Android Keystore: a key usable only after a fingerprint or face). Never store it anywhere
    /// else; it changes only when the account is reset.
    pub fn device_unlock_key(&self) -> R<Vec<u8>> {
        let s = self.guard();
        let u = s.unlocked.as_ref().ok_or(PassError::Locked)?;
        Ok(u.account_key.to_vec())
    }

    /// Opens the vault with the key from [`PassApp::device_unlock_key`], once the device's biometrics released it.
    /// Err(WrongPassword) when it no longer opens (the account was reset): forget it and ask for the password.
    pub fn unlock_with_device_key(&self, key: Vec<u8>) -> R<()> {
        let key: [u8; 32] = key.try_into().map_err(|_| PassError::WrongPassword)?;
        let mut s = self.guard();
        let account = s.account.clone().ok_or(PassError::SignedOut)?;
        let unlocked = unlock::with_account_key(&account, Zeroizing::new(key)).map_err(|_| PassError::WrongPassword)?;
        self.open_with(&mut s, unlocked, false)?;
        self.link_pass_key(&mut s);
        Ok(())
    }

    /// Forgets the open vault. The PIN keeps working until Pass quits (or always, with "also when Pass starts").
    pub fn lock(&self) {
        let mut s = self.guard();
        s.unlocked = None;
        s.opened = Opened::default();
        s.cache = Cache::default();
        s.cloud_access = None;
        s.breach = None;
        s.pending_import = None;
        s.recents.clear();
        s.pass_setup = None;
        s.previous = None;
        s.linked = None;
        s.key_problems.clear();
        drop(s);
        self.ssh.forget();
        self.control.forget();
    }

    // ── PIN

    pub fn pin_settings(&self) -> R<Option<PinSettings>> {
        Ok(self.store.load_pin_saved()?.map(|p| PinSettings {
            mode: if p.mode == quick::PinMode::Start { PinMode::AtStart } else { PinMode::WhileOpen },
            fingerprint: p.fingerprint,
        }))
    }

    /// Sets or changes the PIN (6 to 12 digits), with the vault open.
    pub fn set_pin(&self, pin: String, mode: PinMode, fingerprint: bool) -> R<()> {
        let pin = Zeroizing::new(pin);
        let mut s = self.guard();
        let (u, _) = locked(&s)?;
        if !quick::valid_pin(pin.trim()) {
            return Err(PassError::Failed { reason: "A PIN is 6 to 12 digits.".into() });
        }
        let mode = if mode == PinMode::AtStart { quick::PinMode::Start } else { quick::PinMode::Open };
        let setup = quick::set_up_pin(pin.trim(), mode, fingerprint, &u.account_key, &u.user_id)?;
        quick::store_in_keyring(&KeyringBridge(self.keyring.clone()), &setup, &u.user_id)?;
        self.store.save_pin_saved(&setup.saved)?;
        s.pin = Some(setup.seal);
        s.fingerprint = setup.fingerprint;
        Ok(())
    }

    pub fn remove_pin(&self) -> R<()> {
        let mut s = self.guard();
        if let Some(a) = &s.account {
            quick::forget_keyring(&KeyringBridge(self.keyring.clone()), &a.user_id)?;
        }
        self.store.delete_pin_saved()?;
        s.pin = None;
        s.fingerprint = None;
        Ok(())
    }

    // ── Syncing and reading

    pub fn sync(&self) -> R<SyncSummary> {
        let mut s = self.guard();
        locked(&s)?;
        let result = self.pass.sync(s.cache.revision)?;
        s.cache.apply(result);
        self.check_orgs(&mut s);
        self.after_change(&mut s)?;
        self.check_address(&mut s);
        let summary = SyncSummary { vaults: s.opened.vaults.len() as u32, items: s.opened.items.len() as u32, problems: s.opened.problems.len() as u32 };
        let waiting = !s.reports.is_empty();
        drop(s);
        if waiting {
            self.send_reports_now();
        }
        Ok(summary)
    }

    pub fn vaults(&self) -> R<Vec<Vault>> {
        let s = self.guard();
        locked(&s)?;
        let no_export = no_export(&s.cache.orgs);
        Ok(s.opened
            .vaults
            .iter()
            .map(|v| {
                let role = v.role;
                Vault {
                    id: v.id.clone(),
                    name: v.metadata["name"].as_str().map(str::trim).filter(|n| !n.is_empty()).unwrap_or("Vault").into(),
                    icon: v.metadata["icon"].as_str().unwrap_or("").into(),
                    role: role.into(),
                    can_edit: role.rank() >= Role::Editor.rank(),
                    can_rename: role.rank() >= Role::Admin.rank(),
                    is_owner: s.cache.vaults.get(&v.id).is_some_and(|r| r.role == Role::Owner),
                    org_id: v.org_id.clone(),
                    org_name: v.org_id.as_ref().and_then(|id| {
                        s.cache.orgs.iter().find(|o| o["id"].as_str() == Some(id)).and_then(|o| o["name"].as_str()).map(|n| n.trim().to_string()).filter(|n| !n.is_empty())
                    }),
                    items: s.opened.items.iter().filter(|i| i.vault_id == v.id).count() as u32,
                    can_export: v.org_id.as_ref().is_none_or(|id| !no_export.contains(id)),
                    needs_new_key: s.cache.vaults.get(&v.id).is_some_and(|r| r.needs_new_key),
                    key_problem: s.cache.vaults.get(&v.id).filter(|r| r.needs_new_key).and_then(|_| s.key_problems.get(&v.id).cloned()),
                    key_epoch: v.key_epoch,
                    own_role: s.cache.vaults.get(&v.id).filter(|r| r.wrapped_key.is_some()).map(|r| r.role.into()),
                    added_by: s.cache.vaults.get(&v.id).and_then(|r| if r.wrapped_key.is_none() { r.teams.first().and_then(|t| t.added_by.clone()) } else { r.added_by.clone() }),
                    invites_ready: s.cache.vaults.get(&v.id).and_then(|r| r.invites_ready).unwrap_or(0) as u32,
                    kind: s.cache.vaults.get(&v.id).and_then(|r| r.kind.clone()),
                    team_ids: s.cache.vaults.get(&v.id).map(|r| r.teams.iter().map(|t| t.team_id.clone()).collect()).unwrap_or_default(),
                }
            })
            .collect())
    }

    /// Asks VaultSpec whether two-step sign-in is on now, when an organisation holds its vaults back for it; true
    /// means sync again to get them. False when there's no VaultSpec session to ask with.
    pub fn check_two_step(&self) -> R<bool> {
        let mut s = self.guard();
        locked(&s)?;
        let Ok((token, _)) = self.cloud_access(&mut s) else { return Ok(false) };
        drop(s);
        Ok(self.pass.check_two_step(&token)?)
    }

    /// Every item that opened, with its whole payload, for an app that keeps its own list (Android).
    pub fn opened_items(&self) -> R<Vec<OpenedItem>> {
        let s = self.guard();
        locked(&s)?;
        Ok(s.opened.items.iter().map(|i| OpenedItem { id: i.id.clone(), vault_id: i.vault_id.clone(), version: i.version, updated_at: i.updated_at.clone(), payload_json: i.payload.to_string() }).collect())
    }

    /// The organisations as the last sync described them (names, policies, domains, your teams), as JSON.
    pub fn org_records_json(&self) -> R<String> {
        let s = self.guard();
        locked(&s)?;
        Ok(Value::Array(s.cache.orgs.clone()).to_string())
    }

    /// Items in one vault (or all), matching `query` (empty: everything), by title A–Z as every app lists them.
    pub fn items(&self, vault_id: Option<String>, query: String) -> R<Vec<ItemSummary>> {
        let s = self.guard();
        locked(&s)?;
        let q = query.trim();
        let mut out: Vec<ItemSummary> = s
            .opened
            .items
            .iter()
            .filter(|i| vault_id.as_deref().is_none_or(|v| v == i.vault_id))
            .filter_map(|i| {
                let p = Payload::from_value(i.payload.clone())?;
                if !q.is_empty() && !p.matches(q) {
                    return None;
                }
                Some(summary(i, &p))
            })
            .collect();
        out.sort_by(|a, b| a.title.to_lowercase().cmp(&b.title.to_lowercase()).then_with(|| a.id.cmp(&b.id)));
        Ok(out)
    }

    /// The item's whole payload as JSON text.
    pub fn item_json(&self, item_id: String) -> R<String> {
        let s = self.guard();
        locked(&s)?;
        let item = s.opened.items.iter().find(|i| i.id == item_id).ok_or(PassError::NotFound { what: "item".into() })?;
        Ok(item.payload.to_string())
    }

    /// The item's current one-time code, if it has one that reads.
    pub fn item_totp(&self, item_id: String) -> R<Option<TotpCode>> {
        let s = self.guard();
        locked(&s)?;
        let item = s.opened.items.iter().find(|i| i.id == item_id).ok_or(PassError::NotFound { what: "item".into() })?;
        Ok(item.payload.get("totp").and_then(Value::as_str).and_then(|t| totp_code(t.into())))
    }

    // ── Saving

    /// Saves an item (a new one when `item_id` is None) and returns its id. 409 `version_conflict`: someone else
    /// saved first; sync, then show both.
    /// A website's own icon (PNG, ICO, JPEG, GIF or WebP), fetched only from that site and cached on this device; None
    /// if it has none or can't be reached. Slow: call it off the UI thread, for the `site_host` of an [`ItemLogo`].
    pub fn site_icon(&self, site_host: String) -> Option<Vec<u8>> {
        pass_core::logo::site_icon(&site_host, &self.store.dir().join("site-icons"))
    }

    pub fn save_item(&self, vault_id: String, item_id: Option<String>, payload_json: String) -> R<String> {
        let payload: Value = serde_json::from_str(&payload_json).map_err(|e| PassError::Failed { reason: format!("not an item: {e}") })?;
        if !payload.is_object() {
            return Err(PassError::Failed { reason: "not an item".into() });
        }
        let mut s = self.guard();
        let u = s.unlocked.take().ok_or(PassError::Locked)?;
        let saved = edit::save_item(&self.pass, &mut s.cache, &u, &vault_id, item_id.as_deref(), &payload);
        s.unlocked = Some(u);
        let saved = saved?;
        self.after_change(&mut s)?;
        Ok(saved.id)
    }

    /// A new item with an ID chosen beforehand (a UUID), for an app that uploads its files first.
    pub fn save_new_item(&self, vault_id: String, item_id: String, payload_json: String) -> R<()> {
        let payload: Value = serde_json::from_str(&payload_json).map_err(|e| PassError::Failed { reason: format!("not an item: {e}") })?;
        if !payload.is_object() {
            return Err(PassError::Failed { reason: "not an item".into() });
        }
        let mut s = self.guard();
        let u = s.unlocked.take().ok_or(PassError::Locked)?;
        let saved = edit::create_item_with_id(&self.pass, &mut s.cache, &u, &vault_id, &item_id, &payload);
        s.unlocked = Some(u);
        saved?;
        self.after_change(&mut s)
    }

    pub fn delete_item(&self, item_id: String) -> R<()> {
        let mut s = self.guard();
        locked(&s)?;
        edit::delete_item(&self.pass, &mut s.cache, &item_id)?;
        self.after_change(&mut s)
    }

    /// Moves an item to another vault; returns its new id there.
    pub fn move_item(&self, item_id: String, to_vault_id: String) -> R<String> {
        let mut s = self.guard();
        let u = s.unlocked.take().ok_or(PassError::Locked)?;
        let moved = edit::move_item(&self.pass, &mut s.cache, &u, &item_id, &to_vault_id);
        s.unlocked = Some(u);
        let moved = moved?;
        self.after_change(&mut s)?;
        Ok(moved.id)
    }

    pub fn create_vault(&self, name: String) -> R<String> {
        let mut s = self.guard();
        let u = s.unlocked.take().ok_or(PassError::Locked)?;
        let made = edit::create_vault(&self.pass, &mut s.cache, &u, name.trim());
        s.unlocked = Some(u);
        let made = made?;
        self.after_change(&mut s)?;
        Ok(made.id)
    }

    pub fn rename_vault(&self, vault_id: String, name: String) -> R<()> {
        let mut s = self.guard();
        let u = s.unlocked.take().ok_or(PassError::Locked)?;
        let mut metadata = s.opened.vaults.iter().find(|v| v.id == vault_id).map(|v| v.metadata.clone()).unwrap_or(Value::Null);
        if !metadata.is_object() {
            metadata = serde_json::json!({});
        }
        metadata["name"] = name.trim().into();
        let done = edit::update_vault_metadata(&self.pass, &mut s.cache, &u, &vault_id, &metadata);
        s.unlocked = Some(u);
        done?;
        self.after_change(&mut s)
    }

    /// The vault's picture: a name from the shared set ("work", "home", …), or empty for the default.
    pub fn set_vault_icon(&self, vault_id: String, icon: String) -> R<()> {
        let mut s = self.guard();
        let u = s.unlocked.take().ok_or(PassError::Locked)?;
        let mut metadata = s.opened.vaults.iter().find(|v| v.id == vault_id).map(|v| v.metadata.clone()).unwrap_or(Value::Null);
        if !metadata.is_object() {
            metadata = serde_json::json!({});
        }
        if icon.trim().is_empty() {
            metadata.as_object_mut().expect("an object").remove("icon");
        } else {
            metadata["icon"] = icon.trim().into();
        }
        let done = edit::update_vault_metadata(&self.pass, &mut s.cache, &u, &vault_id, &metadata);
        s.unlocked = Some(u);
        done?;
        self.after_change(&mut s)
    }

    /// Space used by files in your vaults, your plan's limit, and the largest file allowed (bytes).
    pub fn storage_usage(&self) -> R<StorageUsage> {
        {
            let s = self.guard();
            locked(&s)?;
        }
        let u = self.pass.attachment_usage()?;
        Ok(StorageUsage { used: u.used, limit: u.limit, max_file_size: u.max_file_size })
    }

    pub fn delete_vault(&self, vault_id: String) -> R<()> {
        let mut s = self.guard();
        locked(&s)?;
        edit::delete_vault(&self.pass, &mut s.cache, &vault_id)?;
        self.after_change(&mut s)
    }

    // ── Files

    /// Encrypts and uploads the file at `path` for an item (which needn't be saved yet). Add the returned entry to
    /// the item's `attachments` and save it; if that save is cancelled, [`PassApp::delete_file`] it.
    pub fn upload_file(&self, vault_id: String, item_id: String, path: String, name: String, mime: String) -> R<String> {
        let bytes = Zeroizing::new(std::fs::read(&path).map_err(|e| PassError::Failed { reason: e.to_string() })?);
        let s = self.guard();
        locked(&s)?;
        let file = attachments::upload(&self.pass, &s.cache, &vault_id, &item_id, &name, &mime, &bytes)?;
        serde_json::to_string(&file).map_err(|e| PassError::Failed { reason: e.to_string() })
    }

    pub fn files(&self, item_id: String) -> R<Vec<FileInfo>> {
        let s = self.guard();
        locked(&s)?;
        let item = s.opened.items.iter().find(|i| i.id == item_id).ok_or(PassError::NotFound { what: "item".into() })?;
        let p = Payload::from_value(item.payload.clone()).ok_or(PassError::NotFound { what: "item".into() })?;
        Ok(p.attachments().into_iter().map(|a| FileInfo { id: a.id, name: a.name, mime: a.mime, size: a.size }).collect())
    }

    /// Downloads, checks and decrypts one of the item's files to `path`.
    pub fn save_file(&self, item_id: String, file_id: String, path: String) -> R<()> {
        let s = self.guard();
        locked(&s)?;
        let item = s.opened.items.iter().find(|i| i.id == item_id).ok_or(PassError::NotFound { what: "item".into() })?;
        let p = Payload::from_value(item.payload.clone()).ok_or(PassError::NotFound { what: "item".into() })?;
        let file = p.attachments().into_iter().find(|a| a.id == file_id).ok_or(PassError::NotFound { what: "file".into() })?;
        let bytes = attachments::download(&self.pass, &item.vault_id, &file)?;
        std::fs::write(&path, &*bytes).map_err(|e| PassError::Failed { reason: e.to_string() })
    }

    pub fn delete_file(&self, vault_id: String, file_id: String) -> R<()> {
        let s = self.guard();
        locked(&s)?;
        attachments::delete(&self.pass, &s.cache, &vault_id, &file_id).map_err(Into::into)
    }
}

// ── Generators

#[derive(uniffi::Record)]
pub struct PasswordSettings {
    pub length: u32,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub avoid_ambiguous: bool,
}

fn password_options(s: &PasswordSettings) -> pass_core::generate::PasswordOptions {
    pass_core::generate::PasswordOptions {
        length: s.length.clamp(8, 64) as usize,
        uppercase: s.uppercase,
        lowercase: true,
        digits: s.digits,
        symbols: s.symbols,
        avoid_ambiguous: s.avoid_ambiguous,
    }
}

/// A random password with at least one of each chosen kind of character.
#[uniffi::export]
pub fn generate_password(settings: PasswordSettings) -> String {
    password_options(&settings).generate()
}

/// Bits of entropy for passwords made with these settings.
#[uniffi::export]
pub fn password_entropy(settings: PasswordSettings) -> f64 {
    password_options(&settings).entropy()
}

/// 0 weak, 1 fair, 2 good, 3 strong.
#[uniffi::export]
pub fn password_strength(password: String) -> u8 {
    pass_core::generate::Strength::of(&password) as u8
}

/// A memorable username like NeonFalcon42. `words` is 2 or 3; `separator` is "", "_", "." or "-".
#[uniffi::export]
pub fn generate_username(words: u8, separator: String, capitalize: bool, digits: bool) -> String {
    let separator = if ["", "_", ".", "-"].contains(&separator.as_str()) { separator } else { String::new() };
    pass_core::generate::UsernameOptions { words, separator, capitalize, digits }.generate()
}

/// A random PIN (3 to 16 digits) that skips easy guesses like 1234.
#[uniffi::export]
pub fn generate_pin(length: u32) -> String {
    pass_core::generate::generate_pin(length as usize)
}

#[derive(uniffi::Record)]
pub struct ServiceMatch {
    pub name: String,
    pub domain: String,
    pub website: String,
}

/// Known services matching a login's name as it's typed, best first. Searched on the device.
#[uniffi::export]
pub fn suggest_services(query: String, limit: u32) -> Vec<ServiceMatch> {
    pass_core::generate::search_services(&query, limit as usize)
        .into_iter()
        .map(|s| ServiceMatch { website: s.website(), name: s.name, domain: s.domain })
        .collect()
}

/// The names a card's "card_type" or an item's "bank_name" can be picked from.
#[uniffi::export]
pub fn card_choices(key: String) -> Vec<String> {
    match key.as_str() {
        "card_type" => pass_core::logo::networks().iter().map(|n| n.name().to_string()).collect(),
        "bank_name" => pass_core::logo::banks().iter().map(|b| b.name.to_string()).collect(),
        _ => vec![],
    }
}

// ─── Account security (Mac Settings ▸ Account) ───────────────────────────────
// Every call needs the vault open. Wrong passwords come back as `Failed` with the text to show.

#[uniffi::export]
impl PassApp {
    pub fn account_info(&self) -> R<AccountInfo> {
        let s = self.guard();
        let (u, a) = locked(&s)?;
        let kept = self.kept_cloud();
        Ok(AccountInfo {
            email: s.shown_email(),
            fingerprint: u.public_keys.fingerprint(),
            second_password: a.unlock_mode == UnlockMode::SecondPassword,
            password_min: if kept.as_ref().is_some_and(|k| !k.v2) { 8 } else { ACCOUNT_PASSWORD_MIN },
            can_change: kept.is_some(),
        })
    }

    /// The VaultSpec account password (also what signs in to the other VaultSpec apps). When it unlocks the vault,
    /// the vault is sealed with the new one too; other devices are signed out of Pass.
    pub fn change_account_password(&self, current: String, new: String) -> R<()> {
        let (current, new) = (Zeroizing::new(current), Zeroizing::new(new));
        let mut s = self.guard();
        let (_, account) = locked(&s)?;
        let account = account.clone();
        let (token, v2) = self.cloud_access(&mut s)?;
        check_new(&new, if v2 { ACCOUNT_PASSWORD_MIN } else { 8 })?;
        // Checked before anything changes, so the vault is never sealed with a password it doesn't know
        if account.unlock_mode == UnlockMode::Account {
            unlock::with_password(&account, &current).map_err(|e| wrong(e.into(), "account password"))?;
        }
        let next = if v2 {
            let cloud_account = self.cloud.account(&token)?;
            self.cloud.change_password_for(&token, &cloud_account, &current, &new).map_err(|e| wrong(e.into(), "account password"))?
        } else {
            self.cloud.legacy_change_password(&token, &current, &new).map_err(|e| wrong(e.into(), "account password"))?
        };
        self.keep_cloud(&next, v2);
        s.cloud_access = Some((next.access_token.clone(), std::time::Instant::now()));
        let (u, a) = locked(&s)?;
        let updated = passwords::account_password_changed(&self.pass, a, u, &current, &new)?;
        self.replace_account(&mut s, updated)
    }

    /// Extra security: from now on a second password, not the account password, unlocks the vault.
    pub fn add_second_password(&self, account_password: String, new: String) -> R<()> {
        let (account_password, new) = (Zeroizing::new(account_password), Zeroizing::new(new));
        let mut s = self.guard();
        let (u, a) = locked(&s)?;
        if a.unlock_mode == UnlockMode::SecondPassword {
            return Err(failed("You already have a second password."));
        }
        check_new(&new, passwords::SECOND_PASSWORD_MIN as u32)?;
        if *new == *account_password {
            return Err(failed("Use a different password from your account password."));
        }
        unlock::with_password(a, &account_password).map_err(|e| wrong(e.into(), "account password"))?;
        let updated = passwords::set_second_password(&self.pass, a, u, &account_password, &new, 0)?;
        self.replace_account(&mut s, updated)
    }

    pub fn change_second_password(&self, current: String, new: String) -> R<()> {
        let (current, new) = (Zeroizing::new(current), Zeroizing::new(new));
        let mut s = self.guard();
        let (u, a) = locked(&s)?;
        if a.unlock_mode != UnlockMode::SecondPassword {
            return Err(failed("You don't have a second password."));
        }
        check_new(&new, passwords::SECOND_PASSWORD_MIN as u32)?;
        unlock::with_password(a, &current).map_err(|e| wrong(e.into(), "second password"))?;
        let updated = passwords::set_second_password(&self.pass, a, u, &current, &new, 0)?;
        self.replace_account(&mut s, updated)
    }

    /// Back to unlocking with the account password, which VaultSpec checks first.
    pub fn remove_second_password(&self, second: String, account_password: String) -> R<()> {
        let (second, account_password) = (Zeroizing::new(second), Zeroizing::new(account_password));
        let mut s = self.guard();
        let (_, a) = locked(&s)?;
        if a.unlock_mode != UnlockMode::SecondPassword {
            return Err(failed("You don't have a second password."));
        }
        unlock::with_password(a, &second).map_err(|e| wrong(e.into(), "second password"))?;
        let (token, v2) = self.cloud_access(&mut s)?;
        let proof = self.cloud.account_proof(v2, &token, &account_password).map_err(|e| wrong(e.into(), "account password"))?;
        let (u, a) = locked(&s)?;
        let updated = passwords::remove_second_password(&self.pass, a, u, &second, &account_password, &proof)?;
        self.replace_account(&mut s, updated)
    }

    /// Forgot the second password: a new one from here, where the vault is open, with the account password. There's
    /// no email reset: it never reaches VaultSpec.
    pub fn reset_second_password(&self, account_password: String, new: String) -> R<()> {
        let (account_password, new) = (Zeroizing::new(account_password), Zeroizing::new(new));
        let mut s = self.guard();
        let (_, a) = locked(&s)?;
        if a.unlock_mode != UnlockMode::SecondPassword {
            return Err(failed("You don't have a second password."));
        }
        check_new(&new, passwords::SECOND_PASSWORD_MIN as u32)?;
        if *new == *account_password {
            return Err(failed("Use a different password from your account password."));
        }
        let (token, v2) = self.cloud_access(&mut s)?;
        let proof = self.cloud.account_proof(v2, &token, &account_password).map_err(|e| wrong(e.into(), "account password"))?;
        let (u, a) = locked(&s)?;
        let updated = passwords::reset_second_password(&self.pass, a, u, &token, &proof, &new, 0).map_err(|e| wrong(e.into(), "account password"))?;
        self.replace_account(&mut s, updated)
    }

    // ── Two-step sign-in

    pub fn two_step(&self) -> R<TwoStep> {
        let mut s = self.guard();
        locked(&s)?;
        let (token, _) = self.cloud_access(&mut s)?;
        Ok(self.cloud.two_factor(&token)?.into())
    }

    /// Starts setting up an authenticator app. `vaultspec`: VaultSpec Authenticator (it can approve sign-ins and turn
    /// this on by scanning); otherwise any app, turned on with its code.
    pub fn two_step_setup(&self, account_password: String, vaultspec: bool) -> R<TwoStepSetup> {
        let account_password = Zeroizing::new(account_password);
        if account_password.is_empty() {
            return Err(failed("Enter your account password."));
        }
        let mut s = self.guard();
        locked(&s)?;
        let (token, _) = self.cloud_access(&mut s)?;
        let method = if vaultspec { "vaultspec" } else { "other" };
        let setup = self.cloud.totp_setup(&token, &account_password, method).map_err(|e| wrong(e.into(), "account password"))?;
        Ok(TwoStepSetup { secret: setup.secret, uri: setup.uri, method: setup.method.unwrap_or_else(|| method.into()) })
    }

    /// Whether VaultSpec Authenticator has scanned the setup QR code (then turn it on with no code).
    pub fn two_step_scanned(&self) -> R<bool> {
        let mut s = self.guard();
        locked(&s)?;
        let (token, _) = self.cloud_access(&mut s)?;
        Ok(self.cloud.totp_setup_claimed(&token)?)
    }

    /// Turns it on with the app's 6-digit code, or with none after VaultSpec Authenticator scanned. The answer has
    /// the recovery codes, to show once.
    pub fn two_step_enable(&self, code: Option<String>) -> R<TwoStep> {
        let mut s = self.guard();
        locked(&s)?;
        let (token, _) = self.cloud_access(&mut s)?;
        Ok(self.cloud.totp_enable(&token, code.as_deref())?.into())
    }

    /// Back to emailed codes: the account password and an authenticator or recovery code.
    pub fn two_step_disable(&self, account_password: String, code: String) -> R<TwoStep> {
        let account_password = Zeroizing::new(account_password);
        let mut s = self.guard();
        locked(&s)?;
        let (token, _) = self.cloud_access(&mut s)?;
        Ok(self.cloud.totp_disable(&token, &account_password, &code)?.into())
    }

    /// Ten new recovery codes; the old ones stop working.
    pub fn two_step_new_codes(&self, account_password: String, code: String) -> R<TwoStep> {
        let account_password = Zeroizing::new(account_password);
        let mut s = self.guard();
        locked(&s)?;
        let (token, _) = self.cloud_access(&mut s)?;
        Ok(self.cloud.new_recovery_codes(&token, &account_password, &code)?.into())
    }

    // ── Devices

    pub fn devices(&self) -> R<Vec<Device>> {
        let s = self.guard();
        locked(&s)?;
        Ok(self
            .pass
            .sessions()?
            .into_iter()
            .map(|d| Device {
                id: d.id,
                name: d.device_name.filter(|n| !n.trim().is_empty()).unwrap_or_else(|| "Unknown device".into()),
                signed_in_at: d.created_at,
                last_used_at: d.last_used_at,
                current: d.current,
            })
            .collect())
    }

    /// Signs another device out.
    pub fn sign_out_device(&self, id: String) -> R<()> {
        let s = self.guard();
        locked(&s)?;
        Ok(self.pass.end_session(&id)?)
    }

    // ── Deleting

    /// Deletes the Pass vaults and everything in them, on every device (Mac "Delete Pass Data"), with the password
    /// that unlocks the vault. The VaultSpec account and Authenticator backups stay. Then this device signs out.
    pub fn delete_pass_data(&self, password: String) -> R<()> {
        let password = Zeroizing::new(password);
        {
            let s = self.guard();
            let (_, a) = locked(&s)?;
            let what = if a.unlock_mode == UnlockMode::SecondPassword { "second password" } else { "password" };
            passwords::delete_account(&self.pass, a, &password).map_err(|e| wrong(e.into(), what))?;
        }
        self.sign_out()
    }

    // ── Password Health

    /// Weak, reused and (once checked) breached passwords, and credentials that end within `within_days`.
    pub fn password_health(&self, within_days: u32) -> R<HealthReport> {
        let s = self.guard();
        locked(&s)?;
        let opened: Vec<(&pass_core::store::OpenItem, Payload)> =
            s.opened.items.iter().filter_map(|i| Payload::from_value(i.payload.clone()).map(|p| (i, p))).collect();
        let h = Health::new(opened.iter().map(|(i, p)| (i.id.as_str(), p)), Day::today(), within_days);
        // A password changed since the check isn't the one found.
        let breached: Option<std::collections::HashMap<String, u64>> = s.breach.as_ref().map(|(found, versions)| {
            found
                .iter()
                .filter(|(id, _)| opened.iter().any(|(i, _)| &i.id == *id && versions.get(*id) == Some(&i.version)))
                .map(|(id, n)| (id.clone(), *n))
                .collect()
        });
        let problems = h.problems(breached.as_ref().unwrap_or(&Default::default()));
        let score = h.score(&problems);
        let find = |id: &str| opened.iter().find(|(i, _)| i.id == id);
        let editable = |vault: &str| s.opened.vaults.iter().any(|v| v.id == vault && v.role.rank() >= Role::Editor.rank());
        let today = Day::today().days();
        Ok(HealthReport {
            score,
            word: score.map(|n| Health::word(n).to_string()).unwrap_or_default(),
            checked: h.checked.len() as u32,
            weak: problems.iter().filter(|p| p.weak).count() as u32,
            reused: problems.iter().filter(|p| !p.reused_with.is_empty()).count() as u32,
            breached: breached.as_ref().map(|_| problems.iter().filter(|p| p.breached > 0).count() as u32),
            problems: problems
                .iter()
                .filter_map(|pr| {
                    let (i, p) = find(&pr.id)?;
                    let others: Vec<String> = pr.reused_with.iter().filter_map(|o| find(o).map(|(_, op)| op.display_title())).collect();
                    let mut why = vec![];
                    if pr.breached > 0 {
                        why.push("Found in a data breach".to_string());
                    }
                    if let Some(first) = others.first() {
                        why.push(if others.len() > 1 { format!("Same password as {first} and {} more", others.len() - 1) } else { format!("Same password as {first}") });
                    }
                    if pr.weak {
                        why.push("Easy to guess".into());
                    }
                    Some(HealthProblem {
                        item: summary(i, p),
                        breached: pr.breached,
                        reused_with: others,
                        weak: pr.weak,
                        why: why.join(" · "),
                        can_edit: editable(&i.vault_id),
                    })
                })
                .collect(),
            expiring: h
                .expiring
                .iter()
                .filter_map(|e| {
                    let (i, p) = find(&e.id)?;
                    Some(ExpiringItem { item: summary(i, p), date: e.date.iso(), days_left: e.date.days() - today })
                })
                .collect(),
        })
    }

    /// How many credentials end within `within_days` (or already have), for a reminder or a menu.
    pub fn expiring_count(&self, within_days: u32) -> R<u32> {
        let s = self.guard();
        locked(&s)?;
        let opened: Vec<(String, Payload)> = s.opened.items.iter().filter_map(|i| Payload::from_value(i.payload.clone()).map(|p| (i.id.clone(), p))).collect();
        Ok(Health::new(opened.iter().map(|(id, p)| (id.as_str(), p)), Day::today(), within_days).expiring.len() as u32)
    }

    /// Asks Have I Been Pwned about every password, for this session only. Passwords never leave the device: only the
    /// first five characters of each one's SHA-1 are sent, and the padded answer is compared here. Blocks; call it off
    /// the UI thread. Returns how many items were found.
    pub fn check_breaches(&self, progress: Arc<dyn BreachProgress>) -> R<u32> {
        let (items, versions): (Vec<(String, Payload)>, std::collections::HashMap<String, u64>) = {
            let s = self.guard();
            locked(&s)?;
            let items = s.opened.items.iter().filter_map(|i| Payload::from_value(i.payload.clone()).map(|p| (i.id.clone(), p))).collect();
            (items, s.opened.items.iter().map(|i| (i.id.clone(), i.version)).collect())
        };
        // Not holding the lock: this takes a while.
        let found = health::breach_check(items.iter().map(|(id, p)| (id.as_str(), p)), &self.breach_api, health::fetch_range, |d| progress.progress(d))
            .map_err(|e| match e {
                health::BreachError::Unavailable => failed("Have I Been Pwned couldn't be reached. Try again later."),
                health::BreachError::Stopped => failed("Stopped."),
            })?;
        let mut s = self.guard();
        locked(&s)?;
        let n = found.values().filter(|n| **n > 0).count() as u32;
        s.breach = Some((found, versions));
        Ok(n)
    }
}

// ── Import and export

#[derive(uniffi::Record, Clone, Debug)]
pub struct ImportFormatInfo {
    pub id: String,
    pub label: String,
    /// Without the dot.
    pub extensions: Vec<String>,
    /// How to get the file out of that app.
    pub steps: Vec<String>,
}

/// An app that passwords can be imported from.
#[derive(uniffi::Record, Clone, Debug)]
pub struct ImportSourceInfo {
    pub id: String,
    pub name: String,
    pub monogram: String,
    /// "#rrggbb"
    pub tint: String,
    pub formats: Vec<ImportFormatInfo>,
}

#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct ImportMatch {
    pub source: String,
    pub format: String,
}

#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct ImportGroupInfo {
    /// The source app's vault or folder; empty for items outside any.
    pub name: String,
    pub count: u32,
}

/// What was read from an export file, before anything is saved.
#[derive(uniffi::Record, Clone, Debug)]
pub struct ImportPreview {
    pub total: u32,
    /// Entries of a kind VaultSpec can't hold.
    pub skipped: u32,
    pub notes: Vec<String>,
    /// Groups that have items, named ones first in file order.
    pub groups: Vec<ImportGroupInfo>,
}

/// Where the read items go.
#[derive(uniffi::Record, Clone, Debug)]
pub struct ImportPlan {
    /// An existing vault, or None for a new one named `new_vault_name`.
    pub destination: Option<String>,
    pub new_vault_name: String,
    /// Each named group becomes a vault of its own; items outside any go to the destination.
    pub separate: bool,
    /// Group name → the vault name to use instead.
    pub renames: std::collections::HashMap<String, String>,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct ImportOutcome {
    pub imported: u32,
    pub failed: u32,
    pub vaults_created: u32,
    /// The first vault items went into, to show afterwards.
    pub first_vault: Option<String>,
}

#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportKind {
    /// Every item type and field; imports back into VaultSpec.
    Json,
    /// Logins and the rest flattened; most password managers read it.
    Csv,
}

/// Biggest export file read, as on the Mac.
const IMPORT_MAX_BYTES: usize = 200 * 1024 * 1024;

fn no_export(orgs: &[Value]) -> std::collections::HashSet<String> {
    orgs.iter()
        .filter(|o| o["status"].as_str() == Some("active") && o["policies"]["export"].as_bool() == Some(false))
        .filter_map(|o| o["id"].as_str().map(String::from))
        .collect()
}

/// Every app passwords can be imported from, in the order the import screen shows them.
#[uniffi::export]
pub fn import_sources() -> Vec<ImportSourceInfo> {
    pass_core::import::all()
        .into_iter()
        .map(|s| ImportSourceInfo {
            id: s.id.into(),
            name: s.name.into(),
            monogram: s.monogram.into(),
            tint: s.tint.into(),
            formats: s
                .formats
                .iter()
                .map(|f| ImportFormatInfo { id: f.id.into(), label: f.label.into(), extensions: f.extensions.iter().map(|e| e.to_string()).collect(), steps: f.steps.clone() })
                .collect(),
        })
        .collect()
}

/// Which app and format a file most likely came from, by its name and contents.
#[uniffi::export]
pub fn detect_import(name: String, data: Vec<u8>) -> Option<ImportMatch> {
    pass_core::import::detect(&pass_core::import::ImportFile { name: &name, data: &data }).map(|(s, f)| ImportMatch { source: s.into(), format: f.into() })
}

/// True for a password-protected VaultSpec export, which needs its password to read.
#[uniffi::export]
pub fn is_encrypted_export(data: Vec<u8>) -> bool {
    pass_core::export::is_encrypted(&data)
}

/// The shortest password a protected export takes.
#[uniffi::export]
pub fn export_password_min() -> u32 {
    pass_core::export::PASSWORD_MIN as u32
}

/// "vaultspec-pass-2026-12-27.json", "….csv" or "…-encrypted.json".
#[uniffi::export]
pub fn export_file_name(kind: ExportKind, encrypted: bool) -> String {
    pass_core::export::file_name(if kind == ExportKind::Csv { "csv" } else { "json" }, encrypted, Day::today())
}

struct Sealed {
    vault: String,
    id: String,
    data: pass_core::items::ItemData,
    epoch: u64,
}

#[uniffi::export]
impl PassApp {
    /// Reads an export file for importing and keeps what it read for [`PassApp::run_import`]. A password-protected
    /// VaultSpec export needs `password` (it takes a second or so to open: call this off the UI thread).
    pub fn read_import(&self, source: String, format: String, name: String, data: Vec<u8>, password: Option<String>) -> R<ImportPreview> {
        locked(&self.guard())?;
        if data.len() > IMPORT_MAX_BYTES {
            return Err(failed("That file is too large to be a password export."));
        }
        let result = if pass_core::export::is_encrypted(&data) {
            let password = password.filter(|p| !p.is_empty()).ok_or_else(|| failed("Enter the password this export was protected with."))?;
            let (contents, plain) = pass_core::export::open(&data, &password).map_err(|e| failed(e.message()))?;
            let file = pass_core::import::ImportFile { name: &format!("vaultspec-export.{contents}"), data: &plain };
            pass_core::import::sources::read_vaultspec(&file)
        } else {
            pass_core::import::parse(&source, &format, &pass_core::import::ImportFile { name: &name, data: &data })
        }
        .map_err(|f| failed(&f.0))?;
        if result.total() == 0 {
            return Err(failed("There’s nothing to import in this file."));
        }
        let mut groups: Vec<ImportGroupInfo> = result.named().iter().map(|g| ImportGroupInfo { name: g.name.clone(), count: g.items.len() as u32 }).collect();
        let loose: usize = result.groups.iter().filter(|g| g.name.is_empty()).map(|g| g.items.len()).sum();
        if loose > 0 {
            groups.push(ImportGroupInfo { name: String::new(), count: loose as u32 });
        }
        let preview = ImportPreview { total: result.total() as u32, skipped: result.skipped, notes: result.notes.clone(), groups };
        let mut s = self.guard();
        locked(&s)?;
        s.pending_import = Some(result);
        Ok(preview)
    }

    /// Forgets the file read for importing.
    pub fn cancel_import(&self) {
        self.guard().pending_import = None;
    }

    /// Encrypts what [`PassApp::read_import`] read into vaults as `plan` says, six items at a time. Blocks: call it off
    /// the UI thread.
    pub fn run_import(&self, plan: ImportPlan, progress: Arc<dyn ImportProgress>) -> R<ImportOutcome> {
        let (batches, created, total) = {
            let mut s = self.guard();
            locked(&s)?;
            let result = s.pending_import.clone().ok_or_else(|| failed("Choose the file to import again."))?;
            let u = s.unlocked.take().ok_or(PassError::Locked)?;
            let prepared = self.prepare_import(&mut s, &u, &result, &plan, progress.as_ref());
            s.unlocked = Some(u);
            if prepared.as_ref().is_ok_and(|p| p.1 > 0) {
                self.after_change(&mut s)?;
            }
            prepared?
        };
        let first_vault = batches.iter().find_map(|b| b.1.first().map(|x| x.vault.clone()));
        let done = std::sync::atomic::AtomicU32::new(0);
        let mut saved = vec![];
        let mut failed_count = total - batches.iter().map(|b| b.1.len() as u32).sum::<u32>();
        // Not holding the lock: this is network-bound
        for (label, items) in &batches {
            let next = std::sync::atomic::AtomicUsize::new(0);
            let out = Mutex::new(vec![]);
            std::thread::scope(|scope| {
                for _ in 0..6 {
                    scope.spawn(|| {
                        loop {
                            let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let Some(x) = items.get(i) else { break };
                            let sent = self.pass.put_item(&x.vault, &x.id, &x.data, 0, x.epoch);
                            out.lock().unwrap_or_else(|e| e.into_inner()).push(sent.ok());
                            let n = done.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                            progress.progress(n, total, format!("Encrypting into {label}…"));
                        }
                    });
                }
            });
            for r in out.into_inner().unwrap_or_else(|e| e.into_inner()) {
                match r {
                    Some(item) => saved.push(item),
                    None => failed_count += 1,
                }
            }
        }
        let mut s = self.guard();
        locked(&s)?;
        let imported = saved.len() as u32;
        for item in saved {
            s.cache.items.insert(item.id.clone(), item);
        }
        s.pending_import = None;
        self.after_change(&mut s)?;
        Ok(ImportOutcome { imported, failed: failed_count, vaults_created: created, first_vault })
    }

    /// Exports vaults as VaultSpec JSON or CSV; with a password, a protected export (a second or so: call it off the
    /// UI thread). Vaults whose organisation doesn't allow exports are left out.
    pub fn export_vaults(&self, kind: ExportKind, vault_ids: Vec<String>, password: Option<String>) -> R<Vec<u8>> {
        if let Some(p) = &password
            && p.chars().count() < pass_core::export::PASSWORD_MIN
        {
            return Err(failed(&format!("Use at least {} characters for the export password.", pass_core::export::PASSWORD_MIN)));
        }
        let plain = {
            let mut s = self.guard();
            locked(&s)?;
            let no_export = no_export(&s.cache.orgs);
            let names: Vec<(String, String, String)> = s
                .opened
                .vaults
                .iter()
                .filter(|v| vault_ids.contains(&v.id) && v.org_id.as_ref().is_none_or(|o| !no_export.contains(o)))
                .map(|v| {
                    let name = v.metadata["name"].as_str().map(str::trim).filter(|n| !n.is_empty()).unwrap_or("Vault").to_string();
                    (v.id.clone(), name, v.metadata["icon"].as_str().unwrap_or("").to_string())
                })
                .collect();
            if names.is_empty() {
                return Err(failed("Choose a vault to export."));
            }
            let ids: Vec<String> = names.iter().map(|n| n.0.clone()).collect();
            self.note_export(&mut s, &ids);
            let vaults: Vec<pass_core::export::ExportVault> = names
                .iter()
                .map(|(id, name, icon)| pass_core::export::ExportVault {
                    name,
                    icon,
                    items: s.opened.items.iter().filter(|i| &i.vault_id == id).map(|i| &i.payload).collect(),
                })
                .collect();
            Zeroizing::new(match kind {
                ExportKind::Json => pass_core::export::json(&vaults, &pass_core::export::now_stamp()),
                ExportKind::Csv => pass_core::export::csv(&vaults),
            })
        };
        Ok(match password {
            Some(p) if kind == ExportKind::Json => pass_core::export::seal(&plain, "json", &p, pass_core::vsp::DEFAULT_KDF),
            Some(_) => return Err(failed("Only VaultSpec JSON exports can be protected with a password.")),
            None => plain.to_vec(),
        })
    }
}

impl PassApp {
    /// Makes the vaults the plan needs and seals every item for its vault: (label, items) per vault, how many vaults
    /// were made, and how many items there are in all (ones that couldn't be sealed are counted as failed).
    #[allow(clippy::type_complexity)]
    fn prepare_import(
        &self,
        s: &mut State,
        u: &Unlocked,
        result: &pass_core::import::ImportResult,
        plan: &ImportPlan,
        progress: &dyn ImportProgress,
    ) -> R<(Vec<(String, Vec<Sealed>)>, u32, u32)> {
        let total = result.total() as u32;
        progress.progress(0, total, "Preparing…".into());
        let mut created = 0u32;
        let needs_target = !plan.separate || result.groups.iter().any(|g| g.name.is_empty() && !g.items.is_empty());
        let mut target = plan.destination.clone().unwrap_or_default();
        if needs_target && plan.destination.is_none() {
            let name = plan.new_vault_name.trim();
            if name.is_empty() {
                return Err(failed("Name the new vault."));
            }
            target = edit::create_vault(&self.pass, &mut s.cache, u, name)?.id;
            created += 1;
        }
        let mut steps: Vec<(String, String, &Vec<Value>)> = vec![];
        for g in result.groups.iter().filter(|g| !g.items.is_empty()) {
            if plan.separate && !g.name.is_empty() {
                let renamed = plan.renames.get(&g.name).map(|n| n.trim()).filter(|n| !n.is_empty()).unwrap_or(&g.name).to_string();
                progress.progress(0, total, format!("Creating “{renamed}”…"));
                let id = edit::create_vault(&self.pass, &mut s.cache, u, &renamed)?.id;
                created += 1;
                steps.push((id, renamed, &g.items));
            } else {
                steps.push((target.clone(), String::new(), &g.items));
            }
        }
        let teams = pass_core::org::my_teams(&s.cache.orgs);
        let mut batches = vec![];
        for (vault_id, label, items) in steps {
            let v = s.cache.vaults.get(&vault_id).cloned().ok_or_else(|| failed("Choose a vault you can edit."))?;
            if v.effective_role().rank() < Role::Editor.rank() {
                return Err(failed("Choose a vault you can edit."));
            }
            let key = pass_core::items::open_vault_key(u, &v, &teams)?;
            pass_core::rotate::check_before_writing(&mut s.cache, u, &v, &key)?;
            let label = if label.is_empty() {
                s.opened.vaults.iter().find(|o| o.id == vault_id).and_then(|o| o.metadata["name"].as_str()).map(|n| n.trim().to_string()).filter(|n| !n.is_empty()).unwrap_or_else(|| {
                    if plan.destination.is_none() { plan.new_vault_name.trim().to_string() } else { "vault".into() }
                })
            } else {
                label
            };
            let sealed: Vec<Sealed> = items
                .iter()
                .filter(|p| p.get("type").and_then(Value::as_str).is_some())
                .filter_map(|p| {
                    let id = edit::new_id();
                    let data = edit::seal_for(&s.cache, &v, &key, &id, p).ok()?;
                    Some(Sealed { vault: vault_id.clone(), id, data, epoch: v.key_epoch })
                })
                .collect();
            batches.push((label, sealed));
        }
        Ok((batches, created, total))
    }
}
