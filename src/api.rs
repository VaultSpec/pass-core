//! The Pass API (pass-FE `spec/api.md`): sessions, set-up and sync. Same rules as pass-FE `lib/api.ts` `PassClient`.

use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::Error;
use crate::http::Http;
use crate::items::ItemData;
use crate::vsp::{Credentials, Envelope, Kdf, KeysJson, Registration, Signature, WrappedKey};

/// How the VaultSpec account password is proven to Pass: sent as it is (version 1 accounts), or a reauth token from
/// OPAQUE (version 2, [`crate::cloud::CloudClient::reauth`]).
#[derive(Clone, PartialEq, Eq)]
pub enum AccountProof {
    Password(String),
    ReauthToken(String),
}

pub const PRODUCTION: &str = "https://pass-api.vaultspec.in";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnlockMode {
    /// The account password opens the vault.
    Account,
    /// A separate second password does.
    SecondPassword,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassAccount {
    pub user_id: String,
    pub email: String,
    pub kdf: Kdf,
    pub salt: String,
    pub public_keys: KeysJson,
    pub account_key_password: Envelope,
    pub private_keys: Envelope,
    pub key_version: u64,
    pub unlock_mode: UnlockMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: u64,
    pub account: PassAccount,
}

pub enum CloudSignIn {
    SignedIn { email: String, session: Session },
    /// First use of Pass for this account: make keys with `vsp::create_account`, then [`PassClient::setup`].
    SetupRequired { email: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DeviceSession {
    pub id: String,
    pub device_name: Option<String>,
    pub created_at: String,
    #[serde(default)]
    pub last_used_at: Option<String>,
    #[serde(default)]
    pub current: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Owner,
    Admin,
    Editor,
    Viewer,
}

impl Role {
    /// viewer < editor < admin < owner.
    pub fn rank(self) -> u8 {
        match self {
            Role::Viewer => 0,
            Role::Editor => 1,
            Role::Admin => 2,
            Role::Owner => 3,
        }
    }
}

impl RemoteVault {
    /// Several routes to a vault (your own membership, and teams): the highest role counts.
    pub fn effective_role(&self) -> Role {
        self.teams.iter().map(|t| t.role).fold(self.role, |a, b| if b.rank() > a.rank() { b } else { a })
    }
}

fn one() -> u64 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteVault {
    pub id: String,
    pub role: Role,
    pub metadata: Option<Envelope>,
    /// None when the vault opens only through a team.
    pub wrapped_key: Option<WrappedKey>,
    pub revision: u64,
    #[serde(default)]
    pub deleted: bool,
    /// The vault key's version (protocol §8.1); 1 until it's first changed.
    #[serde(default = "one")]
    pub key_epoch: u64,
    #[serde(default)]
    pub added_by: Option<String>,
    #[serde(default)]
    pub grant_signature: Option<Signature>,
    #[serde(default)]
    pub org_id: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    /// Routes to this vault through teams you're in; the highest role of all counts.
    #[serde(default)]
    pub teams: Vec<crate::org::TeamRoute>,
    /// Someone lost the vault: whoever can should give it a new key ([`crate::rotate`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub needs_new_key: bool,
    /// Admins only: invited people who now have Pass and are waiting for the vault key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invites_ready: Option<u64>,
}

/// What starting again would erase: show it before going on.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct StartAgain {
    /// Personal vaults you own: erased, also for the people they're shared with.
    pub personal_vaults: u64,
    /// Vaults others shared with you: you lose them until someone shares them again.
    pub shared_with_me: u64,
    /// Organisations you're in: you wait in each until someone confirms your new keys.
    #[serde(default)]
    pub orgs: Vec<String>,
    /// Organisations where you're the last owner: hand over first; starting again is refused until then.
    #[serde(default)]
    pub last_owner_of: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct UploadSlot {
    pub id: String,
    pub upload_url: String,
    #[serde(default)]
    pub upload_headers: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub expires_in: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DownloadLink {
    pub id: String,
    pub download_url: String,
    /// Encrypted bytes.
    pub size: u64,
    #[serde(default)]
    pub expires_in: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct AttachmentUsage {
    pub used: u64,
    pub limit: u64,
    pub max_file_size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct UserKeys {
    pub user_id: String,
    #[serde(default)]
    pub email: String,
    pub public_keys: KeysJson,
    pub public_keys_signature: Signature,
    #[serde(default = "one")]
    pub key_version: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct VaultMember {
    pub user_id: String,
    #[serde(default)]
    pub email: String,
    pub role: Role,
    #[serde(default)]
    pub added_by: Option<String>,
    #[serde(default)]
    pub grant_signature: Option<Signature>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct VaultTeamShare {
    pub team_id: String,
    #[serde(default)]
    pub name: String,
    pub role: Role,
    #[serde(default)]
    pub team_epoch: u64,
    #[serde(default)]
    pub added_by: Option<String>,
    #[serde(default)]
    pub grant_signature: Option<Signature>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct VaultMembers {
    pub members: Vec<VaultMember>,
    #[serde(default)]
    pub teams: Vec<VaultTeamShare>,
    /// Only admins see these.
    #[serde(default)]
    pub invites: Vec<VaultInvite>,
}

/// An invitation to a vault for someone without Pass.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct VaultInvite {
    pub id: String,
    pub email: String,
    pub role: Role,
    #[serde(default)]
    pub invited_by: String,
    #[serde(default)]
    pub expires_at: String,
    /// Set once they've set up Pass: share with them then.
    #[serde(default)]
    pub user_id: Option<String>,
}

/// One of your links to an item (api.md "Links to one item").
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RemoteLink {
    pub id: String,
    pub item_id: String,
    pub owner: Envelope,
    #[serde(default)]
    pub emails: Vec<String>,
    #[serde(default)]
    pub once: bool,
    #[serde(default)]
    pub views: u64,
    pub expires_at: String,
    pub status: String,
}

/// A vault you can open that others can too.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SharedVault {
    pub id: String,
    #[serde(default)]
    pub people: u64,
    #[serde(default)]
    pub invites: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SharedList {
    #[serde(default)]
    pub links: Vec<RemoteLink>,
    #[serde(default)]
    pub vaults: Vec<SharedVault>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NewLink {
    pub id: String,
    pub vault_id: String,
    pub item_id: String,
    pub access_hash: String,
    pub data: Envelope,
    pub owner: Envelope,
    pub once: bool,
    pub expires_at: String,
    pub emails: Vec<String>,
}

/// An invitation to join an organisation, sent to your address.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OrgInvite {
    pub id: String,
    pub org_id: String,
    pub org_name: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub invited_by: String,
    #[serde(default)]
    pub expires_at: String,
    /// The hash of the organisation's first log entry.
    pub log_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OrgPerson {
    pub user_id: String,
    pub email: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OrgLog {
    pub entries: Vec<crate::org::LogEntry>,
    #[serde(default)]
    pub keys: std::collections::BTreeMap<String, KeysJson>,
}

/// What the apps report to an organisation's activity log (api.md "Activity").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportedEvent {
    #[serde(rename = "type")]
    pub kind: String,
    pub vault_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item_id: Option<String>,
}

/// What makes a vault an organisation's (api.md "Organisation vaults").
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OrgVaultFields {
    pub org_id: String,
    /// `shared` or `private`.
    pub kind: String,
    pub grant_signature: Signature,
    pub recovery_key: RecoveryGrant,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecoveryGrant {
    pub wrapped: WrappedKey,
    pub epoch: u64,
    pub grant_signature: Signature,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct Rotated {
    pub key_epoch: u64,
    pub revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteItem {
    pub id: String,
    pub vault_id: String,
    pub data: Option<ItemData>,
    pub version: u64,
    pub revision: u64,
    #[serde(default)]
    pub deleted: bool,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncResult {
    pub revision: u64,
    pub full: bool,
    pub vaults: Vec<RemoteVault>,
    pub items: Vec<RemoteItem>,
    #[serde(default)]
    pub orgs: Vec<Value>,
    #[serde(default)]
    pub personal_key_changes: bool,
    #[serde(default)]
    pub next: Option<String>,
}

/// What `/sync?app=` says this client can do: 4 opens vaults through teams and follows policies.
pub const SYNC_APP_LEVEL: u32 = 4;
const SYNC_PAGE: u32 = 1000;

#[derive(Default)]
struct Tokens {
    access: Option<String>,
    refresh: Option<String>,
}

type TokenHook = Arc<dyn Fn(&str) + Send + Sync>;

/// For an app whose session is shared with another process (the iPhone app and its AutoFill extension): held around
/// every refresh, so only one process at a time spends the single-use refresh token, and the newest one is spent.
pub trait RefreshLock: Send + Sync {
    /// Takes the lock shared with the other processes (waiting for it), and returns the refresh token saved there,
    /// which another process may have replaced since this one last saw it.
    fn acquire(&self) -> Option<String>;
    /// Releases it. Called once for every `acquire`, whether the refresh worked or not.
    fn release(&self);
}

/// One signed-in Pass session. Clone it freely: clones share the tokens.
#[derive(Clone)]
pub struct PassClient {
    base: String,
    device_name: String,
    http: Http,
    tokens: Arc<Mutex<Tokens>>,
    /// Held while refreshing: a refresh token is single use, so two calls must never both spend it.
    refreshing: Arc<Mutex<()>>,
    on_refresh_token: Option<TokenHook>,
    refresh_lock: Option<Arc<dyn RefreshLock>>,
}

impl PassClient {
    /// `device_name` labels this session in the account's list of signed-in devices ("Linux", "Windows").
    pub fn new(base: &str, device_name: &str) -> Self {
        PassClient {
            base: base.trim_end_matches('/').into(),
            device_name: device_name.into(),
            http: Http::new(),
            tokens: Arc::default(),
            refreshing: Arc::default(),
            on_refresh_token: None,
            refresh_lock: None,
        }
    }

    /// Shares the session with other processes: see [`RefreshLock`].
    pub fn with_refresh_lock(mut self, lock: Arc<dyn RefreshLock>) -> Self {
        self.refresh_lock = Some(lock);
        self
    }

    /// Called with every new refresh token, to keep in the keyring: each is single use, so the stored one must
    /// always be the newest.
    pub fn on_refresh_token(mut self, hook: impl Fn(&str) + Send + Sync + 'static) -> Self {
        self.on_refresh_token = Some(Arc::new(hook));
        self
    }

    /// Resumes a session from a stored refresh token; the next call refreshes it.
    pub fn resume(&self, refresh_token: &str) {
        let mut t = self.tokens.lock().unwrap_or_else(|e| e.into_inner());
        t.access = None;
        t.refresh = Some(refresh_token.into());
    }

    pub fn adopt(&self, access_token: &str, refresh_token: &str) {
        {
            let mut t = self.tokens.lock().unwrap_or_else(|e| e.into_inner());
            t.access = Some(access_token.into());
            t.refresh = Some(refresh_token.into());
        }
        if let Some(hook) = &self.on_refresh_token {
            hook(refresh_token);
        }
    }

    /// Forgets the session on this device (after sign-out, or when the server ended it).
    pub fn forget(&self) {
        *self.tokens.lock().unwrap_or_else(|e| e.into_inner()) = Tokens::default();
    }

    /// The refresh token to keep, if signed in.
    pub fn refresh_token(&self) -> Option<String> {
        self.tokens.lock().unwrap_or_else(|e| e.into_inner()).refresh.clone()
    }

    /// Refreshes unless another call already did since `stale` was the access token.
    fn refresh_after(&self, stale: Option<&str>) -> Result<(), Error> {
        let _one = self.refreshing.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.tokens.lock().unwrap_or_else(|e| e.into_inner()).access.clone();
        if current.is_some() && current.as_deref() != stale {
            return Ok(());
        }
        let Some(lock) = &self.refresh_lock else { return self.refresh() };
        struct Held<'a>(&'a dyn RefreshLock);
        impl Drop for Held<'_> {
            fn drop(&mut self) {
                self.0.release();
            }
        }
        let saved = lock.acquire();
        let _held = Held(lock.as_ref());
        if let Some(saved) = saved.filter(|t| !t.is_empty()) {
            let mut t = self.tokens.lock().unwrap_or_else(|e| e.into_inner());
            if t.refresh.as_deref() != Some(saved.as_str()) {
                // Another process refreshed: its token is the one that still works
                t.refresh = Some(saved);
                t.access = None;
            }
        }
        self.refresh()
    }

    pub fn is_signed_in(&self) -> bool {
        self.tokens.lock().unwrap_or_else(|e| e.into_inner()).refresh.is_some()
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    fn open_call<T: serde::de::DeserializeOwned>(&self, method: &str, path: &str, body: Value) -> Result<T, Error> {
        self.http.json(method, &self.url(path), Some(&body), None)
    }

    /// Swaps the refresh token for a new pair. The old one stops working; using it again ends the session.
    pub fn refresh(&self) -> Result<(), Error> {
        #[derive(Deserialize)]
        struct Pair {
            access_token: String,
            refresh_token: String,
        }
        let token = self.tokens.lock().unwrap_or_else(|e| e.into_inner()).refresh.clone();
        let Some(token) = token else {
            return Err(Error::Api(crate::error::ApiError {
                status: 401,
                code: "unauthorized".into(),
                message: "Sign in again.".into(),
                retry_after: None,
                current_version: None,
                key_epoch: None,
            }));
        };
        let pair: Pair = self.open_call("POST", "/auth/refresh", json!({ "refresh_token": token }))?;
        self.adopt(&pair.access_token, &pair.refresh_token);
        Ok(())
    }

    /// A signed-in call. On 401 `unauthorized` it refreshes once and retries; if the refresh is refused too, the
    /// error comes back and the app signs out locally.
    pub fn call<T: serde::de::DeserializeOwned>(&self, method: &str, path: &str, body: Option<Value>) -> Result<T, Error> {
        let access = self.tokens.lock().unwrap_or_else(|e| e.into_inner()).access.clone();
        let access = match access {
            Some(a) => a,
            None => {
                self.refresh_after(None)?;
                self.tokens.lock().unwrap_or_else(|e| e.into_inner()).access.clone().unwrap_or_default()
            }
        };
        match self.http.json(method, &self.url(path), body.as_ref(), Some(&access)) {
            Err(e) if e.code() == Some("unauthorized") => {
                self.refresh_after(Some(&access))?;
                let access = self.tokens.lock().unwrap_or_else(|e| e.into_inner()).access.clone().unwrap_or_default();
                self.http.json(method, &self.url(path), body.as_ref(), Some(&access))
            }
            other => other,
        }
    }

    /// Step 2 of sign-in: the Cloud access token for a Pass session.
    pub fn sign_in(&self, cloud_token: &str) -> Result<CloudSignIn, Error> {
        #[derive(Deserialize)]
        struct R {
            status: String,
            email: String,
            session: Option<Session>,
        }
        let r: R = self.open_call("POST", "/auth/cloud", json!({ "cloud_token": cloud_token, "device_name": self.device_name }))?;
        match (r.status.as_str(), r.session) {
            ("signed_in", Some(session)) => {
                self.adopt(&session.access_token, &session.refresh_token);
                Ok(CloudSignIn::SignedIn { email: r.email, session })
            }
            ("setup_required", _) => Ok(CloudSignIn::SetupRequired { email: r.email }),
            (other, _) => Err(Error::Protocol(format!("sign-in status {other}"))),
        }
    }

    /// First use of Pass: registers the keys made on this device. 409 `exists` if Pass is already set up.
    pub fn setup(&self, cloud_token: &str, registration: &Registration) -> Result<Session, Error> {
        let mut body = serde_json::to_value(registration).map_err(|e| Error::Json(e.to_string()))?;
        body["cloud_token"] = json!(cloud_token);
        body["device_name"] = json!(self.device_name);
        let session: Session = self.open_call("POST", "/auth/setup", body)?;
        self.adopt(&session.access_token, &session.refresh_token);
        Ok(session)
    }

    /// Start again, step 1: what would be erased, and an emailed code (none if `last_owner_of` isn't empty).
    /// Nothing has happened yet.
    pub fn start_again(&self, cloud_token: &str) -> Result<StartAgain, Error> {
        self.open_call("POST", "/auth/start-again", json!({ "cloud_token": cloud_token }))
    }

    /// Start again, step 2: new keys in place of the old, with the emailed code. 409 `last_owner`.
    pub fn start_again_finish(&self, cloud_token: &str, code: &str, registration: &Registration) -> Result<Session, Error> {
        let mut body = serde_json::to_value(registration).map_err(|e| Error::Json(e.to_string()))?;
        body["cloud_token"] = json!(cloud_token);
        body["code"] = json!(code.trim());
        body["device_name"] = json!(self.device_name);
        let session: Session = self.open_call("POST", "/auth/start-again/finish", body)?;
        self.adopt(&session.access_token, &session.refresh_token);
        Ok(session)
    }

    /// Any unlock-password change: the same account key sealed with the new password. Other devices are signed out.
    pub fn change_password(&self, current_auth_key: &str, unlock_mode: UnlockMode, new: &Credentials) -> Result<(), Error> {
        self.call::<Value>(
            "POST",
            "/auth/password",
            Some(json!({ "current_auth_key": current_auth_key, "unlock_mode": unlock_mode, "new": new })),
        )
        .map(|_| ())
    }

    /// Recovery step 1: the recovery key proves itself; Pass emails a code and returns the recovery slot.
    pub fn recover_start(&self, email: &str, recovery_auth_key: &str) -> Result<Envelope, Error> {
        #[derive(Deserialize)]
        struct R {
            account_key_recovery: Envelope,
        }
        let r: R = self.open_call("POST", "/auth/recover/start", json!({ "email": email, "recovery_auth_key": recovery_auth_key }))?;
        Ok(r.account_key_recovery)
    }

    /// Recovery step 2: the emailed code and the new unlock password. Every other device is signed out.
    pub fn recover_finish(&self, email: &str, recovery_auth_key: &str, code: &str, new: &Credentials, unlock_mode: UnlockMode) -> Result<Session, Error> {
        let session: Session = self.open_call(
            "POST",
            "/auth/recover/finish",
            json!({
                "email": email, "recovery_auth_key": recovery_auth_key, "code": code.trim(), "new": new,
                "unlock_mode": unlock_mode, "device_name": self.device_name
            }),
        )?;
        self.adopt(&session.access_token, &session.refresh_token);
        Ok(session)
    }

    /// Forgot the second password: replaced from a device where the vault is open, signed with the account's keys.
    pub fn reset_second_password(&self, cloud_token: &str, proof: &AccountProof, new: &Credentials, signature: &Signature) -> Result<(), Error> {
        self.reset_unlock(cloud_token, proof, new, signature, UnlockMode::SecondPassword)
    }

    /// Replaces the unlock password from a device where the vault is open, signed with the account's keys. With
    /// [`UnlockMode::Account`] it re-seals the vault under an account password changed elsewhere.
    pub fn reset_unlock(&self, cloud_token: &str, proof: &AccountProof, new: &Credentials, signature: &Signature, mode: UnlockMode) -> Result<(), Error> {
        let mut body = json!({ "cloud_token": cloud_token, "new": new, "signature": signature, "unlock_mode": mode });
        match proof {
            AccountProof::Password(p) => body["account_password"] = json!(p),
            AccountProof::ReauthToken(t) => body["account_reauth_token"] = json!(t),
        }
        self.call::<Value>("POST", "/auth/second-password/reset", Some(body)).map(|_| ())
    }

    /// Deletes the Pass account (not the VaultSpec account), with authKey from the current unlock password.
    pub fn delete_account(&self, auth_key: &str) -> Result<(), Error> {
        self.call::<Value>("DELETE", "/auth/account", Some(json!({ "auth_key": auth_key }))).map(|_| ())
    }

    /// Ends this session on the server, then forgets its tokens.
    pub fn logout(&self) -> Result<(), Error> {
        let result = self.call::<Value>("POST", "/auth/logout", None).map(|_| ());
        *self.tokens.lock().unwrap_or_else(|e| e.into_inner()) = Tokens::default();
        result
    }

    pub fn sessions(&self) -> Result<Vec<DeviceSession>, Error> {
        self.call("GET", "/auth/sessions", None)
    }

    pub fn end_session(&self, id: &str) -> Result<(), Error> {
        self.call::<Value>("DELETE", &format!("/auth/sessions/{}", encode(id)), None).map(|_| ())
    }

    /// Makes a vault you own. `wrapped_key` is its key wrapped for yourself.
    pub fn create_vault(&self, id: &str, metadata: &Envelope, wrapped_key: &WrappedKey) -> Result<RemoteVault, Error> {
        self.call("POST", "/vaults", Some(json!({ "id": id, "metadata": metadata, "wrapped_key": wrapped_key })))
    }

    /// Renames a vault (admins). `key_epoch` is left out at 1, so servers from before key changes accept it.
    pub fn update_vault(&self, id: &str, metadata: &Envelope, key_epoch: u64) -> Result<RemoteVault, Error> {
        let mut body = json!({ "metadata": metadata });
        if key_epoch > 1 {
            body["key_epoch"] = json!(key_epoch);
        }
        self.call("PATCH", &format!("/vaults/{}", encode(id)), Some(body))
    }

    /// Deletes a vault and everything in it (owners).
    pub fn delete_vault(&self, id: &str) -> Result<(), Error> {
        self.call::<Value>("DELETE", &format!("/vaults/{}", encode(id)), None).map(|_| ())
    }

    /// Creates (`expected_version` 0) or replaces an item. 409 `version_conflict` carries the current version;
    /// 409 `key_changed`, the vault's new key epoch.
    pub fn put_item(&self, vault: &str, item: &str, data: &ItemData, expected_version: u64, key_epoch: u64) -> Result<RemoteItem, Error> {
        self.call(
            "PUT",
            &format!("/vaults/{}/items/{}", encode(vault), encode(item)),
            Some(json!({ "data": data, "expected_version": expected_version, "key_epoch": key_epoch })),
        )
    }

    /// Leaves a tombstone; the item's files are deleted.
    pub fn delete_item(&self, vault: &str, item: &str, expected_version: u64) -> Result<(), Error> {
        let path = format!("/vaults/{}/items/{}?expected_version={expected_version}", encode(vault), encode(item));
        self.call::<Value>("DELETE", &path, None).map(|_| ())
    }

    /// Moves an item to another vault in one call: `data` is sealed for `to_vault` under `to_item`.
    #[allow(clippy::too_many_arguments)]
    pub fn move_item(
        &self,
        vault: &str,
        item: &str,
        expected_version: u64,
        to_vault: &str,
        to_item: &str,
        data: &ItemData,
        to_key_epoch: u64,
    ) -> Result<RemoteItem, Error> {
        self.call(
            "POST",
            &format!("/vaults/{}/items/{}/move", encode(vault), encode(item)),
            Some(json!({
                "expected_version": expected_version, "to_vault_id": to_vault, "to_item_id": to_item,
                "data": data, "to_key_epoch": to_key_epoch
            })),
        )
    }

    // ─── Attachments (api.md "Attachments") ──────────────────────────────────

    /// Reserves an upload of `size` encrypted bytes.
    pub fn reserve_attachment(&self, vault: &str, item: &str, id: &str, size: usize) -> Result<UploadSlot, Error> {
        self.call("POST", &format!("/vaults/{}/items/{}/attachments", encode(vault), encode(item)), Some(json!({ "id": id, "size": size })))
    }

    /// Uploads to the reserved slot (to storage, not the API).
    pub fn upload(&self, slot: &UploadSlot, blob: &[u8]) -> Result<(), Error> {
        let headers: Vec<(String, String)> = slot.upload_headers.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        self.http.put_bytes(&slot.upload_url, &headers, blob)
    }

    /// Checks the upload. 409 `upload_missing`: retry shortly; 422 `size_mismatch`: start again.
    pub fn complete_attachment(&self, vault: &str, id: &str) -> Result<(), Error> {
        self.call::<Value>("POST", &format!("/vaults/{}/attachments/{}/complete", encode(vault), encode(id)), None).map(|_| ())
    }

    pub fn attachment_link(&self, vault: &str, id: &str) -> Result<DownloadLink, Error> {
        self.call("GET", &format!("/vaults/{}/attachments/{}", encode(vault), encode(id)), None)
    }

    pub fn download(&self, link: &DownloadLink) -> Result<Vec<u8>, Error> {
        self.http.get_bytes(&link.download_url, link.size as usize)
    }

    pub fn delete_attachment(&self, vault: &str, id: &str) -> Result<(), Error> {
        self.call::<Value>("DELETE", &format!("/vaults/{}/attachments/{}", encode(vault), encode(id)), None).map(|_| ())
    }

    pub fn attachment_usage(&self) -> Result<AttachmentUsage, Error> {
        self.call("GET", "/attachments/usage", None)
    }

    // ─── People and vault keys ───────────────────────────────────────────────

    /// Whether the VaultSpec account has two-step sign-in on now: it may have been turned on after this device signed
    /// in, and an organisation holds its vaults back until it is.
    pub fn check_two_step(&self, cloud_token: &str) -> Result<bool, Error> {
        let v: Value = self.call("POST", "/auth/two-step", Some(serde_json::json!({ "cloud_token": cloud_token })))?;
        Ok(v["two_step"].as_bool() == Some(true))
    }

    /// Someone's public keys, unverified: check them with [`crate::org::verify_user_keys`].
    pub fn user_keys(&self, user_id: &str) -> Result<UserKeys, Error> {
        self.call("GET", &format!("/auth/keys/{}", encode(user_id)), None)
    }

    pub fn members(&self, vault: &str) -> Result<VaultMembers, Error> {
        self.call("GET", &format!("/vaults/{}/members", encode(vault)), None)
    }

    /// Someone with a verified account; 404 `not_found` when nobody is (invite them then).
    pub fn lookup(&self, email: &str) -> Result<UserKeys, Error> {
        self.call("POST", "/users/lookup", Some(serde_json::json!({ "email": email })))
    }

    pub fn add_member(&self, vault: &str, user: &str, role: Role, wrapped_key: &WrappedKey, grant_signature: &Signature, key_epoch: u64) -> Result<(), Error> {
        let mut body = serde_json::json!({ "user_id": user, "role": role, "wrapped_key": wrapped_key, "grant_signature": grant_signature });
        if key_epoch > 1 {
            body["key_epoch"] = key_epoch.into();
        }
        self.call::<Value>("POST", &format!("/vaults/{}/members", encode(vault)), Some(body)).map(|_| ())
    }

    pub fn update_member(&self, vault: &str, user: &str, role: Role, grant_signature: &Signature, key_epoch: u64) -> Result<(), Error> {
        let mut body = serde_json::json!({ "role": role, "grant_signature": grant_signature });
        if key_epoch > 1 {
            body["key_epoch"] = key_epoch.into();
        }
        self.call::<Value>("PATCH", &format!("/vaults/{}/members/{}", encode(vault), encode(user)), Some(body)).map(|_| ())
    }

    /// Removes someone, or yourself to leave.
    pub fn remove_member(&self, vault: &str, user: &str) -> Result<(), Error> {
        self.call::<Value>("DELETE", &format!("/vaults/{}/members/{}", encode(vault), encode(user)), None).map(|_| ())
    }

    pub fn invite(&self, vault: &str, email: &str, role: Role) -> Result<VaultInvite, Error> {
        self.call("POST", &format!("/vaults/{}/invites", encode(vault)), Some(serde_json::json!({ "email": email, "role": role })))
    }

    pub fn cancel_invite(&self, vault: &str, id: &str) -> Result<(), Error> {
        self.call::<Value>("DELETE", &format!("/vaults/{}/invites/{}", encode(vault), encode(id)), None).map(|_| ())
    }

    pub fn create_org_vault(&self, id: &str, metadata: &Envelope, wrapped_key: &WrappedKey, org: &OrgVaultFields) -> Result<RemoteVault, Error> {
        let mut body = serde_json::json!({ "id": id, "metadata": metadata, "wrapped_key": wrapped_key });
        if let (Some(b), Ok(Value::Object(fields))) = (body.as_object_mut(), serde_json::to_value(org)) {
            b.extend(fields);
        }
        self.call("POST", "/vaults", Some(body))
    }

    // ─── Links to one item ───────────────────────────────────────────────────

    pub fn shared(&self) -> Result<SharedList, Error> {
        self.call("GET", "/shared", None)
    }

    pub fn create_link(&self, link: &NewLink) -> Result<RemoteLink, Error> {
        let body = serde_json::to_value(link).map_err(|e| Error::Json(e.to_string()))?;
        self.call("POST", "/item-links", Some(body))
    }

    pub fn update_link(&self, id: &str, once: bool, expires_at: &str) -> Result<RemoteLink, Error> {
        self.call("PATCH", &format!("/item-links/{}", encode(id)), Some(serde_json::json!({ "once": once, "expires_at": expires_at })))
    }

    pub fn revoke_link(&self, id: &str) -> Result<(), Error> {
        self.call::<Value>("DELETE", &format!("/item-links/{}", encode(id)), None).map(|_| ())
    }

    // ─── Organisations ───────────────────────────────────────────────────────

    pub fn org_invites(&self) -> Result<Vec<OrgInvite>, Error> {
        self.call("GET", "/org-invites", None)
    }

    pub fn answer_org_invite(&self, id: &str, accept: bool) -> Result<(), Error> {
        self.call::<Value>("POST", &format!("/org-invites/{}/{}", encode(id), if accept { "accept" } else { "decline" }), None).map(|_| ())
    }

    pub fn org_log(&self, org: &str, after: u64) -> Result<OrgLog, Error> {
        self.call("GET", &format!("/orgs/{}/log?after={after}", encode(org)), None)
    }

    pub fn org_people(&self, org: &str) -> Result<Vec<OrgPerson>, Error> {
        self.call("GET", &format!("/orgs/{}/people", encode(org)), None)
    }

    /// Up to 200 at once.
    pub fn report(&self, org: &str, events: &[ReportedEvent]) -> Result<(), Error> {
        self.call::<Value>("POST", &format!("/orgs/{}/events", encode(org)), Some(serde_json::json!({ "events": events }))).map(|_| ())
    }

    /// All or nothing. 409 `key_changed`, `vault_changed`, `recovery_changed`, `team_key_first`: sync and start again.
    pub fn rotate_vault_key(&self, vault: &str, body: &crate::rotate::RotateBody) -> Result<Rotated, Error> {
        let body = serde_json::to_value(body).map_err(|e| Error::Json(e.to_string()))?;
        self.call("POST", &format!("/vaults/{}/rotate-key", encode(vault)), Some(body))
    }

    /// Everything changed since `since` (0: the whole state), with every page joined. Store the new `revision`
    /// only after applying the whole result.
    pub fn sync(&self, since: u64) -> Result<SyncResult, Error> {
        let path = format!("/sync?since={since}&page={SYNC_PAGE}&app={SYNC_APP_LEVEL}");
        let mut out: SyncResult = self.call("GET", &path, None)?;
        while let Some(cursor) = out.next.take() {
            let more: SyncResult = self.call("GET", &format!("{path}&cursor={}", encode(&cursor)), None)?;
            out.items.extend(more.items);
            out.next = more.next;
        }
        Ok(out)
    }
}

/// Percent-encodes a path or query piece.
pub(crate) fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}
