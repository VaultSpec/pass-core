//! Sharing (api.md "Sharing", "Organisations", "Links to one item", "Activity"; the Mac's PassStore+Sharing,
//! +Orgs and +Links):
//!
//! - People: someone's keys are checked against their own signature, then against the hash this device remembered
//!   (or, inside an organisation, the one its signed log names). A changed key needs a fingerprint check first.
//! - Vault keys are wrapped for their checked X-Wing key and every grant is signed (protocol §6, §8.1, §8.3).
//! - Each organisation's signed log is replayed and kept, sealed with the rest of the cache; it may only grow.
//! - A link's secret stays after the "#": the server gets a hash of what proves access, never the key.
//! - Apps report what the server can't see (an item shown, copied or filled, a vault exported) to the organisation.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::api::{OrgLog, OrgVaultFields, PassClient, RecoveryGrant, RemoteVault, ReportedEvent, Role, UserKeys};
use crate::encoding::{b64, random, unb64};
use crate::error::Error;
use crate::org::{self, Binding, Grant, GrantRole, GrantStatus, LogCode, OrgState, RecipientKind};
use crate::store::Cache;
use crate::unlock::Unlocked;
use crate::vsp::{self, PublicKeys, Signature, WrappedKey};

// ─── People ──────────────────────────────────────────────────────────────────

/// How someone's key compares with what this device remembered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStatus {
    /// Never shared with from this device.
    New,
    /// The key seen before.
    Same,
    /// A different key: normal after they reset their account, but also what an attack looks like.
    Changed,
}

/// Someone to share with, or a member: their keys, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Someone {
    pub user_id: String,
    pub email: String,
    pub keys: PublicKeys,
    pub key_version: u64,
    pub key_hash: String,
    pub status: KeyStatus,
}

impl Someone {
    pub fn fingerprint(&self) -> String {
        self.keys.fingerprint()
    }
}

/// Checks the keys sign themselves, then compares them with what this device remembered.
pub fn someone(found: &UserKeys, pins: &BTreeMap<String, String>) -> Result<Someone, Error> {
    let keys = PublicKeys::from_json(&found.public_keys)?;
    if !keys.verify(&keys.bundle_message(), &found.public_keys_signature) {
        return Err(Error::Refused("Their keys aren't signed correctly. Don't share with this account, and contact VaultSpec support.".into()));
    }
    let hash = org::key_hash(&keys);
    let status = match pins.get(&found.user_id) {
        None => KeyStatus::New,
        Some(h) if *h == hash => KeyStatus::Same,
        Some(_) => KeyStatus::Changed,
    };
    Ok(Someone { user_id: found.user_id.clone(), email: found.email.clone(), keys, key_version: found.key_version.max(1), key_hash: hash, status })
}

/// Remembers this key for them: after sharing, or after comparing fingerprints.
pub fn trust(cache: &mut Cache, who: &Someone) {
    cache.key_pins.insert(who.user_id.clone(), who.key_hash.clone());
}

fn grant_role(role: Role) -> Result<GrantRole, Error> {
    match role {
        Role::Viewer => Ok(GrantRole::Viewer),
        Role::Editor => Ok(GrantRole::Editor),
        Role::Admin => Ok(GrantRole::Admin),
        Role::Owner => Err(Error::Protocol("a vault has one owner".into())),
    }
}

/// The grant that gives `who` this role on the vault's current key.
pub fn grant(vault: &RemoteVault, who_id: &str, who_key_version: u64, role: Role, signer: &str) -> Result<Grant, Error> {
    Ok(Grant {
        org_id: vault.org_id.clone(),
        vault_id: vault.id.clone(),
        epoch: vault.key_epoch,
        kind: RecipientKind::User,
        recipient_id: who_id.into(),
        recipient_epoch: who_key_version,
        role: grant_role(role)?,
        signer_id: signer.into(),
    })
}

/// The vault key, wrapped for them: §6 for a personal vault still at its first key, §8.1 otherwise.
pub fn wrap_for(vault: &RemoteVault, key: &[u8], who: &Someone) -> Result<WrappedKey, Error> {
    if vault.org_id.is_none() && vault.key_epoch == 1 {
        vsp::wrap_vault_key(&who.keys.xwing, key, &vault.id, &who.user_id)
    } else {
        org::wrap_key(&who.keys.xwing, key, &Binding::vault_for_user(&vault.id, vault.key_epoch, &who.user_id, who.key_version))
    }
}

/// Wraps the key and signs the grant: what `POST /vaults/{id}/members` takes.
pub fn share_parts(unlocked: &Unlocked, vault: &RemoteVault, key: &[u8], who: &Someone, role: Role) -> Result<(WrappedKey, Signature), Error> {
    let wrapped = wrap_for(vault, key, who)?;
    let signature = org::sign_grant(&unlocked.private_keys, &grant(vault, &who.user_id, who.key_version, role, &unlocked.user_id)?, key)?;
    Ok((wrapped, signature))
}

/// Whether whoever added a member signed this role for this vault key. Owners have no grant.
pub fn member_grant(signature: Option<&Signature>, signer: &PublicKeys, key: &[u8], vault: &RemoteVault, member: &str, member_key_version: u64, role: Role, signer_id: &str) -> GrantStatus {
    match grant(vault, member, member_key_version, role, signer_id) {
        Ok(g) => org::check_grant(signature, signer, key, &g, member_key_version),
        Err(_) => GrantStatus::Unverified,
    }
}

// ─── Organisations ───────────────────────────────────────────────────────────

/// What this device remembers about an organisation: entry 1's hash from the invitation, and the last state it
/// checked. Kept in the cache, which is sealed with the account key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgPin {
    #[serde(default)]
    pub first: Option<String>,
    #[serde(default)]
    pub state: Option<OrgState>,
}

/// Why an organisation's record can't be relied on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrgProblem {
    /// Offline or a server error: not evidence of anything.
    Unchecked,
    /// Made by a newer app.
    Unsupported,
    /// The record is wrong.
    Bad(String),
}

impl OrgProblem {
    pub fn message(&self) -> String {
        match self {
            OrgProblem::Unchecked => "Its signed record couldn't be checked. Sync to try again.".into(),
            OrgProblem::Unsupported => "Update VaultSpec Pass to use this organisation.".into(),
            OrgProblem::Bad(_) => "Its signed record doesn't check out. Don't use it until you've asked an owner and VaultSpec support.".into(),
        }
    }
}

fn bad<T>(why: &str) -> Result<T, OrgProblem> {
    Err(OrgProblem::Bad(why.into()))
}

fn log_problem(e: org::LogError) -> OrgProblem {
    if e.code == LogCode::Unsupported { OrgProblem::Unsupported } else { OrgProblem::Bad(e.to_string()) }
}

/// Brings a trusted state up to the server's log. With none, the whole log is replayed and pinned to the
/// invitation's first hash. Never skips anything.
pub fn advance(known: Option<&OrgState>, log: &OrgLog, org_id: &str, first: Option<&str>) -> Result<OrgState, OrgProblem> {
    let keys: Vec<PublicKeys> = log.keys.values().filter_map(|k| PublicKeys::from_json(k).ok()).collect();
    let state = match known {
        Some(known) => {
            let by_hash: BTreeMap<String, PublicKeys> = keys.iter().map(|k| (org::key_hash(k), k.clone())).collect();
            let mut state = known.clone();
            for e in &log.entries {
                state = org::apply_entry(Some(&state), e, &by_hash).map_err(log_problem)?;
            }
            state
        }
        None => org::verify_log(&log.entries, &keys, first.map(|h| org::LogPin { seq: 1, hash: h.into() }).as_ref()).map_err(log_problem)?,
    };
    if state.org != org_id {
        return bad("This log belongs to another organisation.");
    }
    Ok(state)
}

/// The server says where its log ends: never behind, or different from, what this device already checked.
pub fn check_head(state: &OrgState, log_seq: u64, log_head: &str) -> Result<(), OrgProblem> {
    if log_seq < state.seq || (log_seq == state.seq && log_head != state.head) {
        return bad("The organisation's record is older than the one this device already checked.");
    }
    Ok(())
}

fn num(org: &Value, k: &str) -> u64 {
    org[k].as_u64().unwrap_or(0)
}

/// Checks one organisation's record up to where sync said it ends, and keeps the new state.
pub fn check_org(pass: &PassClient, cache: &mut Cache, unlocked: &Unlocked, org: &Value) -> Result<(), OrgProblem> {
    let id = org["id"].as_str().unwrap_or_default().to_string();
    let (seq, head) = (num(org, "log_seq"), org["log_head"].as_str().unwrap_or_default().to_string());
    let pin = cache.org_pins.get(&id).cloned().unwrap_or_default();
    if let Some(state) = &pin.state {
        check_head(state, seq, &head)?;
        if state.seq == seq {
            return Ok(());
        }
    }
    let log = pass.org_log(&id, pin.state.as_ref().map_or(0, |s| s.seq)).map_err(|_| OrgProblem::Unchecked)?;
    let state = advance(pin.state.as_ref(), &log, &id, pin.first.as_deref())?;
    if let Some(mine) = state.members.get(&unlocked.user_id)
        && mine.key_hash != org::key_hash(&unlocked.public_keys)
    {
        return bad("It names other keys as yours.");
    }
    // It may have grown since the sync answered, but never be shorter than that answer said
    if state.seq < seq || (state.seq == seq && state.head != head) {
        return bad("Part of it is missing.");
    }
    cache.org_pins.entry(id).or_default().state = Some(state);
    Ok(())
}

/// The state this device checked for an active organisation, or why there's none.
pub fn checked<'a>(cache: &'a Cache, org_id: &str, problems: &HashMap<String, OrgProblem>) -> Result<(&'a Value, &'a OrgState), Error> {
    let org = cache.orgs.iter().find(|o| o["id"].as_str() == Some(org_id) && o["status"] == "active").ok_or_else(|| Error::Refused("You don't have access to this organisation.".into()))?;
    if let Some(p) = problems.get(org_id) {
        return Err(Error::Refused(p.message()));
    }
    let state = cache.org_pins.get(org_id).and_then(|p| p.state.as_ref()).ok_or_else(|| Error::Refused("Its signed record hasn't been checked yet. Sync and try again.".into()))?;
    Ok((org, state))
}

/// Inside an organisation, its signed record says which keys are someone's.
pub fn check_in_log(state: &OrgState, who: &Someone) -> Result<(), Error> {
    let entry = state.members.get(&who.user_id).ok_or_else(|| Error::Refused(format!("{} isn't confirmed in the organisation yet.", who.email)))?;
    if entry.key_hash != who.key_hash {
        return Err(Error::Refused(format!("{}'s key isn't the one the organisation confirmed. Don't share with them until an admin has checked.", who.email)));
    }
    Ok(())
}

/// The organisation's recovery key, if it's the one its signed record names.
pub fn recovery_key(org: &Value, state: &OrgState) -> Result<(Vec<u8>, u64), Error> {
    let xwing = org["recovery_public"].as_str().and_then(|k| unb64(k).ok());
    match (xwing, &state.recovery) {
        (Some(x), Some(r)) if r.epoch == num(org, "recovery_epoch") && org::xwing_key_hash(&x) == r.key_hash => Ok((x, r.epoch)),
        _ => Err(Error::Refused("The organisation's recovery key doesn't match its signed record.".into())),
    }
}

/// A new organisation vault (`shared`, or your `private` one): its key wrapped for you and for the recovery key,
/// both grants signed. Not in the cache until the next sync.
pub fn create_org_vault(pass: &PassClient, unlocked: &Unlocked, org: &Value, state: &OrgState, kind: &str, name: &str, icon: &str) -> Result<RemoteVault, Error> {
    let org_id = org["id"].as_str().unwrap_or_default();
    let (recovery, recovery_epoch) = recovery_key(org, state)?;
    let id = crate::edit::new_id();
    let key = Zeroizing::new(random::<32>());
    let me = Binding::vault_for_user(&id, 1, &unlocked.user_id, unlocked.key_version);
    let wrapped = org::wrap_key(&unlocked.public_keys.xwing, key.as_ref(), &me)?;
    let mine = Grant {
        org_id: Some(org_id.into()),
        vault_id: id.clone(),
        epoch: 1,
        kind: RecipientKind::User,
        recipient_id: unlocked.user_id.clone(),
        recipient_epoch: unlocked.key_version,
        role: GrantRole::Admin,
        signer_id: unlocked.user_id.clone(),
    };
    let to_recovery = Grant { kind: RecipientKind::Recovery, recipient_id: org_id.into(), recipient_epoch: recovery_epoch, role: GrantRole::Recovery, ..mine.clone() };
    let fields = OrgVaultFields {
        org_id: org_id.into(),
        kind: kind.into(),
        grant_signature: org::sign_grant(&unlocked.private_keys, &mine, key.as_ref())?,
        recovery_key: RecoveryGrant {
            wrapped: org::wrap_key(&recovery, key.as_ref(), &Binding::vault_for_recovery(&id, 1, org_id, recovery_epoch))?,
            epoch: recovery_epoch,
            grant_signature: org::sign_grant(&unlocked.private_keys, &to_recovery, key.as_ref())?,
        },
    };
    let mut metadata = serde_json::json!({ "name": name });
    if !icon.is_empty() {
        metadata["icon"] = icon.into();
    }
    let sealed = crate::items::seal_vault_metadata(key.as_ref(), &id, &metadata)?;
    pass.create_org_vault(&id, &sealed, &wrapped, &fields)
}

/// Active organisations where you have no private work vault yet.
pub fn needs_private_vault<'a>(cache: &'a Cache, problems: &HashMap<String, OrgProblem>) -> Vec<&'a Value> {
    cache
        .orgs
        .iter()
        .filter(|o| o["status"] == "active" && !o["frozen"].as_bool().unwrap_or(false))
        .filter(|o| o["id"].as_str().is_some_and(|id| !problems.contains_key(id) && cache.org_pins.get(id).is_some_and(|p| p.state.is_some())))
        .filter(|o| !cache.vaults.values().any(|v| !v.deleted && v.org_id.as_deref() == o["id"].as_str() && v.kind.as_deref() == Some("private")))
        .collect()
}

pub fn org_role_name(role: &str) -> &'static str {
    match role {
        "owner" => "Owner",
        "admin" => "Admin",
        "billing" => "Billing",
        "auditor" => "Auditor",
        _ => "Member",
    }
}

// ─── Links to one item (protocol §9) ─────────────────────────────────────────

pub mod link {
    use super::*;

    pub fn aad(id: &str) -> String {
        format!("vsp:v1:item-link:{id}")
    }
    pub fn owner_aad(id: &str) -> String {
        format!("vsp:v1:item-link-owner:{id}")
    }
    pub fn key(secret: &[u8]) -> Zeroizing<[u8; 32]> {
        vsp::hkdf(secret, "vsp:v1:item-link:key")
    }
    pub fn owner_key(account_key: &[u8]) -> Zeroizing<[u8; 32]> {
        vsp::hkdf(account_key, "vsp:v1:item-link:owner")
    }
    /// Shown to the server to open a link; it keeps only the hash.
    pub fn access(secret: &[u8]) -> Zeroizing<[u8; 32]> {
        vsp::hkdf(secret, "vsp:v1:item-link:access")
    }
    pub fn access_hash(secret: &[u8]) -> String {
        b64(&Sha256::digest(access(secret).as_ref()))
    }
    pub fn url(base: &str, id: &str, secret_b64: &str) -> String {
        format!("{}/s/{id}#{secret_b64}", base.trim_end_matches('/'))
    }

    /// What the sharer's own devices need to list a link and copy it again.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Owner {
        pub secret: String,
        pub title: String,
        #[serde(rename = "type")]
        pub kind: String,
    }

    /// Holds a one-time code setup key someone sharing may want to leave out. A code item is nothing without it.
    pub fn asks_about_codes(payload: &Value) -> bool {
        payload["type"] != "one_time_code"
            && (payload["totp"].as_str().is_some_and(|t| !t.trim().is_empty())
                || payload["fields"].as_array().is_some_and(|f| f.iter().any(|c| c["kind"] == "totp")))
    }

    /// The copy that goes into a link: no passkeys, files or favorite, and one-time codes only if asked.
    pub fn shared_copy(payload: &Value, codes: bool) -> Value {
        let mut out = payload.clone();
        if let Some(m) = out.as_object_mut() {
            for k in ["passkeys", "attachments", "favorite"] {
                m.remove(k);
            }
            if !codes && payload["type"] != "one_time_code" {
                m.remove("totp");
                if let Some(Value::Array(f)) = m.get_mut("fields") {
                    f.retain(|c| c["kind"] != "totp");
                }
            }
        }
        out
    }

    /// Everything `POST /item-links` takes, and the link's url. The secret never leaves this device except in it.
    pub fn new(base: &str, account_key: &[u8], vault_id: &str, item_id: &str, payload: &Value, codes: bool, once: bool, expires_at: &str, emails: Vec<String>) -> Result<(crate::api::NewLink, String), Error> {
        let id = crate::edit::new_id();
        let secret = Zeroizing::new(random::<32>());
        let copy = shared_copy(payload, codes);
        let owner = Owner { secret: b64(secret.as_ref()), title: copy["title"].as_str().unwrap_or("").into(), kind: copy["type"].as_str().unwrap_or("").into() };
        let link = crate::api::NewLink {
            id: id.clone(),
            vault_id: vault_id.into(),
            item_id: item_id.into(),
            access_hash: access_hash(secret.as_ref()),
            data: vsp::encrypt_json(key(secret.as_ref()).as_ref(), &copy, &aad(&id))?,
            owner: vsp::encrypt_json(owner_key(account_key).as_ref(), &owner, &owner_aad(&id))?,
            once,
            expires_at: expires_at.into(),
            emails,
        };
        Ok((link, url(base, &id, &owner.secret)))
    }

    /// The owner part of a link; None when it was made with an account key this one replaced.
    pub fn read_owner(account_key: &[u8], l: &crate::api::RemoteLink) -> Option<Owner> {
        vsp::decrypt_json(owner_key(account_key).as_ref(), &l.owner, &owner_aad(&l.id)).ok()
    }

    /// "a@x.com, b@y.com" as addresses; None if one of them isn't an address.
    pub fn emails(text: &str) -> Option<Vec<String>> {
        let mut all: Vec<String> = vec![];
        for part in text.to_lowercase().split(|c: char| c.is_whitespace() || c == ',' || c == ';').filter(|p| !p.is_empty()) {
            let (user, domain) = part.split_once('@')?;
            if user.is_empty() || domain.contains('@') || !domain.contains('.') || domain.starts_with('.') || domain.ends_with('.') {
                return None;
            }
            if !all.iter().any(|a| a == part) {
                all.push(part.to_string());
            }
        }
        Some(all)
    }

    pub const MAX_DAYS: u64 = 90;
    /// A "view once" link nobody opens ends after this many days.
    pub const ONCE_DAYS: u64 = 30;
}

// ─── Activity reports ────────────────────────────────────────────────────────

/// What's waiting to be reported, per organisation. The same type for the same item within five minutes counts
/// once; what couldn't be sent goes with the next report, and is dropped on a 4xx other than 429.
#[derive(Default)]
pub struct Reports {
    waiting: BTreeMap<String, Vec<ReportedEvent>>,
    last: HashMap<(String, String, String), Instant>,
}

pub const REPORT_BATCH: usize = 200;
const SAME_WITHIN: Duration = Duration::from_secs(300);

impl Reports {
    /// Never for a personal vault.
    pub fn add(&mut self, org_id: &str, kind: &str, vault_id: &str, item_id: Option<&str>, now: Instant) {
        let key = (kind.to_string(), vault_id.to_string(), item_id.unwrap_or("").to_string());
        if self.last.get(&key).is_some_and(|at| now.duration_since(*at) < SAME_WITHIN) {
            return;
        }
        self.last.insert(key, now);
        self.last.retain(|_, at| now.duration_since(*at) < SAME_WITHIN);
        self.waiting.entry(org_id.into()).or_default().push(ReportedEvent { kind: kind.into(), vault_id: vault_id.into(), item_id: item_id.map(String::from) });
    }

    pub fn is_empty(&self) -> bool {
        self.waiting.values().all(Vec::is_empty)
    }

    /// Takes what's waiting, up to a batch per organisation.
    pub fn take(&mut self) -> Vec<(String, Vec<ReportedEvent>)> {
        let mut out = vec![];
        for (org, events) in self.waiting.iter_mut() {
            if events.is_empty() {
                continue;
            }
            let n = events.len().min(REPORT_BATCH);
            out.push((org.clone(), events.drain(..n).collect()));
        }
        self.waiting.retain(|_, e| !e.is_empty());
        out
    }

    /// Puts back what couldn't be sent, ahead of anything newer.
    pub fn put_back(&mut self, org: &str, events: Vec<ReportedEvent>) {
        let list = self.waiting.entry(org.into()).or_default();
        let newer = std::mem::take(list);
        *list = events;
        list.extend(newer);
    }

    pub fn clear(&mut self) {
        self.waiting.clear();
        self.last.clear();
    }
}

/// Whether a failed report should be kept for the next one: offline, 5xx and 429 yes; other 4xx no.
pub fn keep_report(e: &Error) -> bool {
    match e {
        Error::Api(a) => a.status == 429 || a.status >= 500,
        _ => true,
    }
}
