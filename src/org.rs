//! Sharing and organisations (protocol §8): wrapped keys for people, teams and the recovery key, item key rewrapping,
//! signed grants, and the organisation's signed log. Same steps as pass-FE `crypto/org.ts` and the reference
//! `BE/shared/vaultspec_shared/orgs.py`; checked against `org-vectors.json`.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::encoding::{b64, unb64};
use crate::error::Error;
use crate::items::{self, ItemData, ItemV2, SealedKey};
use crate::vsp::{self, Envelope, PrivateKeys, PublicKeys, Signature, WrappedKey, VERSION};

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ─── Field formats ───────────────────────────────────────────────────────────
// Signed messages and AADs join fields with ":", so a field may never contain one.

pub fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        })
}

/// 1 to 999999999, decimal, no leading zero.
pub fn is_number(s: &str) -> bool {
    (1..=9).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit()) && !s.starts_with('0')
}

pub fn is_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn uuid(s: &str) -> Result<&str, Error> {
    if is_uuid(s) { Ok(s) } else { Err(Error::Protocol("not a lowercase UUID".into())) }
}

fn number(n: u64) -> Result<String, Error> {
    let s = n.to_string();
    if is_number(&s) { Ok(s) } else { Err(Error::Protocol("not a positive number".into())) }
}

// ─── Wrapped keys (§8.1) ─────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyType {
    VaultKey,
    TeamKey,
    OrgRecoveryKey,
}

impl KeyType {
    fn as_str(self) -> &'static str {
        match self {
            KeyType::VaultKey => "vault-key",
            KeyType::TeamKey => "team-key",
            KeyType::OrgRecoveryKey => "org-recovery-key",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RecipientKind {
    User,
    Team,
    Recovery,
}

impl RecipientKind {
    fn as_str(self) -> &'static str {
        match self {
            RecipientKind::User => "user",
            RecipientKind::Team => "team",
            RecipientKind::Recovery => "recovery",
        }
    }
}

/// What a wrapped key is, its version, and exactly which recipient key it was made for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub what: KeyType,
    pub key_id: String,
    pub epoch: u64,
    pub kind: RecipientKind,
    pub recipient_id: String,
    pub recipient_epoch: u64,
}

impl Binding {
    /// A vault's key for a person, at the vault's `epoch`, for their key version.
    pub fn vault_for_user(vault_id: &str, epoch: u64, user_id: &str, key_version: u64) -> Self {
        Self { what: KeyType::VaultKey, key_id: vault_id.into(), epoch, kind: RecipientKind::User, recipient_id: user_id.into(), recipient_epoch: key_version }
    }
    pub fn vault_for_team(vault_id: &str, epoch: u64, team_id: &str, team_epoch: u64) -> Self {
        Self { what: KeyType::VaultKey, key_id: vault_id.into(), epoch, kind: RecipientKind::Team, recipient_id: team_id.into(), recipient_epoch: team_epoch }
    }
    pub fn vault_for_recovery(vault_id: &str, epoch: u64, org_id: &str, recovery_epoch: u64) -> Self {
        Self { what: KeyType::VaultKey, key_id: vault_id.into(), epoch, kind: RecipientKind::Recovery, recipient_id: org_id.into(), recipient_epoch: recovery_epoch }
    }
    /// A team's seed for a person.
    pub fn team_for_user(team_id: &str, epoch: u64, user_id: &str, key_version: u64) -> Self {
        Self { what: KeyType::TeamKey, key_id: team_id.into(), epoch, kind: RecipientKind::User, recipient_id: user_id.into(), recipient_epoch: key_version }
    }
    pub fn team_for_recovery(team_id: &str, epoch: u64, org_id: &str, recovery_epoch: u64) -> Self {
        Self { what: KeyType::TeamKey, key_id: team_id.into(), epoch, kind: RecipientKind::Recovery, recipient_id: org_id.into(), recipient_epoch: recovery_epoch }
    }
    /// The organisation's recovery seed for an owner.
    pub fn recovery_for_user(org_id: &str, epoch: u64, user_id: &str, key_version: u64) -> Self {
        Self { what: KeyType::OrgRecoveryKey, key_id: org_id.into(), epoch, kind: RecipientKind::User, recipient_id: user_id.into(), recipient_epoch: key_version }
    }

    pub fn aad(&self) -> Result<String, Error> {
        let allowed = match self.what {
            KeyType::VaultKey => true,
            KeyType::TeamKey => self.kind != RecipientKind::Team,
            KeyType::OrgRecoveryKey => self.kind == RecipientKind::User,
        };
        if !allowed {
            return Err(Error::Protocol(format!("{} can't be wrapped for {}", self.what.as_str(), self.kind.as_str())));
        }
        Ok(format!(
            "vsp:v1:{}:{}:{}:{}:{}:{}",
            self.what.as_str(),
            uuid(&self.key_id)?,
            number(self.epoch)?,
            self.kind.as_str(),
            uuid(&self.recipient_id)?,
            number(self.recipient_epoch)?
        ))
    }
}

/// `recipient_xwing` is a person's, a team's or the recovery key's X-Wing public key.
pub fn wrap_key(recipient_xwing: &[u8], key: &[u8], binding: &Binding) -> Result<WrappedKey, Error> {
    let aad = binding.aad()?;
    if key.len() != 32 {
        return Err(Error::Protocol("keys are 32 bytes".into()));
    }
    let (ss, ct) = vsp::xwing_encapsulate(recipient_xwing)?;
    let ss = Zeroizing::new(ss);
    let sealed = vsp::seal(vsp::hkdf(ss.as_ref(), &format!("vsp:v1:{}", binding.what.as_str())).as_ref(), key, &aad)?;
    Ok(WrappedKey { v: VERSION, kem: b64(&ct), n: sealed.n, c: sealed.c })
}

/// `xwing_seed` is the recipient's private X-Wing seed: a person's, a team's or the recovery key's.
pub fn unwrap_key(xwing_seed: &[u8; 32], wrapped: &WrappedKey, binding: &Binding) -> Result<Zeroizing<[u8; 32]>, Error> {
    let aad = binding.aad()?;
    let ct = unb64(&wrapped.kem).map_err(|_| Error::Decrypt("could not decapsulate"))?;
    let ss = Zeroizing::new(vsp::xwing_decapsulate(xwing_seed, &ct).map_err(|_| Error::Decrypt("could not decapsulate"))?);
    let env = Envelope { v: wrapped.v, n: wrapped.n.clone(), c: wrapped.c.clone() };
    let key = vsp::open(vsp::hkdf(ss.as_ref(), &format!("vsp:v1:{}", binding.what.as_str())).as_ref(), &env, &aad)?;
    let key: [u8; 32] = key.as_slice().try_into().map_err(|_| Error::Decrypt("wrong key size"))?;
    Ok(Zeroizing::new(key))
}

fn kit_aad(org_id: &str, epoch: u64) -> Result<String, Error> {
    Ok(format!("vsp:v1:org-recovery-kit:{}:{}", uuid(org_id)?, number(epoch)?))
}

/// The printed kit holds `kit_key` (as text, like a personal recovery key), never the recovery seed itself.
pub fn seal_recovery_kit(kit_key: &[u8; 32], recovery_seed: &[u8; 32], org_id: &str, epoch: u64) -> Result<Envelope, Error> {
    vsp::seal(kit_key, recovery_seed, &kit_aad(org_id, epoch)?)
}

pub fn seal_recovery_kit_with_nonce(kit_key: &[u8; 32], recovery_seed: &[u8; 32], org_id: &str, epoch: u64, nonce: &[u8; 12]) -> Result<Envelope, Error> {
    vsp::seal_with_nonce(kit_key, recovery_seed, &kit_aad(org_id, epoch)?, nonce)
}

pub fn open_recovery_kit(kit_key: &[u8; 32], envelope: &Envelope, org_id: &str, epoch: u64) -> Result<Zeroizing<[u8; 32]>, Error> {
    let seed = vsp::open(kit_key, envelope, &kit_aad(org_id, epoch)?)?;
    Ok(Zeroizing::new(seed.as_slice().try_into().map_err(|_| Error::Decrypt("wrong key size"))?))
}

// ─── Items when a vault's key changes (§8.2) ─────────────────────────────────

/// The item under the vault's next key. Version 2 rewraps only the item key; version 1 is sealed again as 2.
pub fn rewrap_item(old_key: &[u8], old_epoch: u64, new_key: &[u8], vault: &str, item: &str, data: &ItemData) -> Result<ItemV2, Error> {
    rewrap(old_key, old_epoch, new_key, vault, item, data, None)
}

pub fn rewrap_item_with_nonce(old_key: &[u8], old_epoch: u64, new_key: &[u8], vault: &str, item: &str, data: &ItemData, nonce: &[u8; 12]) -> Result<ItemV2, Error> {
    rewrap(old_key, old_epoch, new_key, vault, item, data, Some(nonce))
}

fn rewrap(old_key: &[u8], old_epoch: u64, new_key: &[u8], vault: &str, item: &str, data: &ItemData, nonce: Option<&[u8; 12]>) -> Result<ItemV2, Error> {
    let epoch = old_epoch + 1;
    match data {
        ItemData::V1(_) => items::seal_item(new_key, epoch, vault, item, &items::open_item(old_key, old_epoch, vault, item, data)?),
        ItemData::V2(v2) => {
            let item_key = items::open_item_key(old_key, old_epoch, vault, item, v2)?;
            let aad = items::item_key_aad(vault, item, epoch)?;
            let k = match nonce {
                Some(n) => vsp::seal_with_nonce(new_key, item_key.as_ref(), &aad, n)?,
                None => vsp::seal(new_key, item_key.as_ref(), &aad)?,
            };
            Ok(ItemV2 { v: 2, e: epoch, k: SealedKey { n: k.n, c: k.c }, n: v2.n.clone(), c: v2.c.clone() })
        }
    }
}

// ─── Grants (§8.3) ───────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GrantRole {
    Viewer,
    Editor,
    Admin,
    Recovery,
}

impl GrantRole {
    fn as_str(self) -> &'static str {
        match self {
            GrantRole::Viewer => "viewer",
            GrantRole::Editor => "editor",
            GrantRole::Admin => "admin",
            GrantRole::Recovery => "recovery",
        }
    }
}

/// Reveals nothing about a random 32-byte key, but lets a recipient check they got the signed one.
pub fn key_commitment(key: &[u8]) -> String {
    hex(vsp::hkdf(key, "vsp:v1:key-commitment").as_ref())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// None for a vault that belongs to a person.
    pub org_id: Option<String>,
    pub vault_id: String,
    pub epoch: u64,
    pub kind: RecipientKind,
    pub recipient_id: String,
    pub recipient_epoch: u64,
    pub role: GrantRole,
    pub signer_id: String,
}

pub fn grant_message(g: &Grant, vault_key: &[u8]) -> Result<Vec<u8>, Error> {
    let role_fits = match g.kind {
        RecipientKind::Recovery => g.role == GrantRole::Recovery,
        _ => g.role != GrantRole::Recovery,
    };
    if !role_fits {
        return Err(Error::Protocol("bad recipient or role".into()));
    }
    let org = match &g.org_id {
        None => "personal",
        Some(o) => uuid(o)?,
    };
    Ok([
        "vsp:v1:grant",
        org,
        uuid(&g.vault_id)?,
        &number(g.epoch)?,
        g.kind.as_str(),
        uuid(&g.recipient_id)?,
        &number(g.recipient_epoch)?,
        g.role.as_str(),
        &key_commitment(vault_key),
        uuid(&g.signer_id)?,
    ]
    .join(":")
    .into_bytes())
}

pub fn sign_grant(private: &PrivateKeys, g: &Grant, vault_key: &[u8]) -> Result<Signature, Error> {
    Ok(private.sign(&grant_message(g, vault_key)?))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GrantStatus {
    /// Signed by the signer for exactly this key.
    Verified,
    /// No signature (older apps, a role change without one, or the vault's owner): show "not verified", not an error.
    Unverified,
    /// Signed, but not for this key or not by this signer: ask before trusting the vault.
    Failed,
}

/// The role a grant names: a personal vault's owner signs `admin` for themselves from epoch 2 on.
pub fn grant_role(role: crate::api::Role) -> Option<GrantRole> {
    use crate::api::Role;
    match role {
        Role::Viewer => Some(GrantRole::Viewer),
        Role::Editor => Some(GrantRole::Editor),
        Role::Admin | Role::Owner => Some(GrantRole::Admin),
    }
}

/// Checks a grant signature. The server doesn't keep the recipient's key version from when it was signed, so every
/// version up to the current one is tried.
pub fn check_grant(signature: Option<&Signature>, signer: &PublicKeys, vault_key: &[u8], grant: &Grant, recipient_key_version: u64) -> GrantStatus {
    let Some(signature) = signature else { return GrantStatus::Unverified };
    if grant.role == GrantRole::Recovery && grant.kind != RecipientKind::Recovery {
        return GrantStatus::Unverified;
    }
    for e in (1..=recipient_key_version.max(1)).rev() {
        let g = Grant { recipient_epoch: e, ..grant.clone() };
        if let Ok(message) = grant_message(&g, vault_key) {
            if signer.verify(&message, signature) {
                return GrantStatus::Verified;
            }
        }
    }
    GrantStatus::Failed
}

// ─── Organisation log (§8.4) ─────────────────────────────────────────────────

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OrgRole {
    Owner,
    Admin,
    Billing,
    Auditor,
    Member,
}

impl OrgRole {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "owner" => OrgRole::Owner,
            "admin" => OrgRole::Admin,
            "billing" => OrgRole::Billing,
            "auditor" => OrgRole::Auditor,
            "member" => OrgRole::Member,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TeamRole {
    Member,
    Manager,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub v: u32,
    pub org: String,
    pub seq: u64,
    pub prev: String,
    pub signer: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub args: Vec<String>,
    pub sig: Signature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgMember {
    pub role: OrgRole,
    pub key_version: u64,
    pub key_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgTeam {
    pub epoch: u64,
    pub key_hash: String,
    pub stale: bool,
    pub members: BTreeMap<String, TeamRole>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgRecovery {
    pub epoch: u64,
    pub key_hash: String,
    pub stale: bool,
}

/// Who belongs to an organisation, which keys are theirs, and which teams exist, after replaying its log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgState {
    pub org: String,
    pub seq: u64,
    pub head: String,
    pub members: BTreeMap<String, OrgMember>,
    pub teams: BTreeMap<String, OrgTeam>,
    pub removed_teams: Vec<String>,
    pub recovery: Option<OrgRecovery>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogCode {
    /// Made by a newer app: "update the app".
    Unsupported,
    Invalid,
    Chain,
    Signature,
    Forbidden,
    Rollback,
}

/// Apps stop at an entry they can't accept; they never skip one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogError {
    pub code: LogCode,
    pub message: &'static str,
}

impl fmt::Display for LogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)
    }
}

impl std::error::Error for LogError {}

fn fail<T>(code: LogCode, message: &'static str) -> Result<T, LogError> {
    Err(LogError { code, message })
}

/// A person's key hash: SHA-256 of their encoded public keys.
pub fn key_hash(keys: &PublicKeys) -> String {
    hex(&Sha256::digest(keys.encoded()))
}

/// The same for a team's or the recovery key, which have only an X-Wing key.
pub fn xwing_key_hash(xwing: &[u8]) -> String {
    hex(&Sha256::digest(xwing))
}

#[derive(Clone, Copy)]
enum Field {
    Uuid,
    Number,
    Hash,
    OrgRole,
    TeamRole,
}

fn entry_fields(kind: &str) -> Option<&'static [Field]> {
    use Field::*;
    Some(match kind {
        "create" => &[Number, Hash],
        "member" => &[Uuid, OrgRole, Number, Hash],
        "remove" => &[Uuid],
        "team" => &[Uuid, Number, Hash],
        "team-member" => &[Uuid, Uuid, TeamRole],
        "team-remove" => &[Uuid],
        "recovery" => &[Number, Hash],
        _ => return None,
    })
}

fn check_format(e: &LogEntry) -> Result<(), LogError> {
    let Some(fields) = entry_fields(&e.kind).filter(|_| e.v == VERSION) else { return fail(LogCode::Unsupported, "made by a newer version") };
    if e.args.len() != fields.len() || !is_uuid(&e.org) || !is_uuid(&e.signer) || !is_hash(&e.prev) || !is_number(&e.seq.to_string()) {
        return fail(LogCode::Invalid, "badly formed entry");
    }
    for (f, a) in fields.iter().zip(&e.args) {
        let ok = match f {
            Field::Uuid => is_uuid(a),
            Field::Number => is_number(a),
            Field::Hash => is_hash(a),
            _ => true,
        };
        if !ok {
            return fail(LogCode::Invalid, "badly formed field");
        }
    }
    for (f, a) in fields.iter().zip(&e.args) {
        let known = match f {
            Field::OrgRole => OrgRole::parse(a).is_some(),
            Field::TeamRole => matches!(a.as_str(), "member" | "manager" | "none"),
            _ => true,
        };
        if !known {
            return fail(LogCode::Unsupported, "unknown role");
        }
    }
    Ok(())
}

fn entry_message(e: &LogEntry) -> String {
    let mut parts = vec!["vsp:v1:org-log".to_string(), e.org.clone(), e.seq.to_string(), e.prev.clone(), e.signer.clone(), e.kind.clone()];
    parts.extend(e.args.iter().cloned());
    parts.join(":")
}

/// Leaves the signature out: ML-DSA signatures of one message differ each time.
pub fn entry_hash(e: &LogEntry) -> String {
    hex(&Sha256::digest(entry_message(e).as_bytes()))
}

/// The next signed entry after `state` (None to create the organisation).
pub fn new_entry(private: &PrivateKeys, org: &str, state: Option<&OrgState>, signer: &str, kind: &str, args: &[String]) -> Result<LogEntry, LogError> {
    let mut entry = LogEntry {
        v: VERSION,
        org: org.into(),
        seq: state.map_or(1, |s| s.seq + 1),
        prev: state.map_or(GENESIS.into(), |s| s.head.clone()),
        signer: signer.into(),
        kind: kind.into(),
        args: args.to_vec(),
        sig: Signature { v: VERSION, ed25519: String::new(), mldsa65: String::new() },
    };
    check_format(&entry)?;
    entry.sig = private.sign(entry_message(&entry).as_bytes());
    Ok(entry)
}

/// Checks one entry against the state before it and returns the state after it. `keys` maps key hash to the public
/// keys the server supplied; they're trusted only because their hash is in the log. The order of checks is part of
/// the protocol: format, chain, signer, signature, then the rules for the entry's type.
pub fn apply_entry(before: Option<&OrgState>, e: &LogEntry, keys: &BTreeMap<String, PublicKeys>) -> Result<OrgState, LogError> {
    check_format(e)?;
    let signer_hash = match before {
        None => {
            if e.kind != "create" || e.seq != 1 || e.prev != GENESIS {
                return fail(LogCode::Chain, "must start with create");
            }
            e.args[1].clone()
        }
        Some(b) => {
            if e.org != b.org || e.seq != b.seq + 1 || e.prev != b.head {
                return fail(LogCode::Chain, "doesn't follow the previous entry");
            }
            match b.members.get(&e.signer) {
                Some(m) => m.key_hash.clone(),
                None => return fail(LogCode::Forbidden, "signed by someone who isn't a member"),
            }
        }
    };
    let verified = keys.get(&signer_hash).is_some_and(|k| key_hash(k) == signer_hash && k.verify(entry_message(e).as_bytes(), &e.sig));
    if !verified {
        return fail(LogCode::Signature, "the signature doesn't verify");
    }
    let mut state = match before {
        None => OrgState {
            org: e.org.clone(),
            seq: 1,
            head: String::new(),
            members: BTreeMap::from([(
                e.signer.clone(),
                OrgMember { role: OrgRole::Owner, key_version: e.args[0].parse().unwrap_or(0), key_hash: e.args[1].clone() },
            )]),
            teams: BTreeMap::new(),
            removed_teams: Vec::new(),
            recovery: None,
        },
        Some(b) => {
            let mut s = b.clone();
            if e.kind == "create" {
                return fail(LogCode::Invalid, "already created");
            }
            apply_rules(&mut s, &e.kind, &e.args, &e.signer)?;
            s
        }
    };
    state.seq = e.seq;
    state.head = entry_hash(e);
    Ok(state)
}

fn apply_rules(state: &mut OrgState, kind: &str, args: &[String], signer: &str) -> Result<(), LogError> {
    let forbid = |when: bool, m: &'static str| if when { fail(LogCode::Forbidden, m) } else { Ok(()) };
    let invalid = |when: bool, m: &'static str| if when { fail(LogCode::Invalid, m) } else { Ok(()) };
    let signer_role = state.members[signer].role;
    let is_admin = matches!(signer_role, OrgRole::Owner | OrgRole::Admin);
    let may_manage = |role: OrgRole| {
        signer_role == OrgRole::Owner || (signer_role == OrgRole::Admin && matches!(role, OrgRole::Billing | OrgRole::Auditor | OrgRole::Member))
    };
    let last_owner = |s: &OrgState| s.members.values().filter(|m| m.role == OrgRole::Owner).count() == 1;
    let drop_from_team = |team: &mut OrgTeam, user: &str| {
        if team.members.remove(user).is_some() {
            team.stale = true;
        }
    };

    match kind {
        "member" => {
            let (user, role, version, hash) = (&args[0], OrgRole::parse(&args[1]).expect("checked"), args[2].parse::<u64>().expect("checked"), &args[3]);
            let current = state.members.get(user).cloned();
            let same_keys = current.as_ref().is_some_and(|c| &c.key_hash == hash);
            let own_new_keys = current.as_ref().is_some_and(|c| signer == user && role == c.role) && !same_keys;
            if !own_new_keys {
                forbid(!may_manage(role) || current.as_ref().is_some_and(|c| !may_manage(c.role)), "can't manage that role")?;
            }
            if let Some(c) = &current {
                invalid(same_keys && (version != c.key_version || role == c.role), "changes nothing")?;
                invalid(!same_keys && version <= c.key_version, "the key version must go up")?;
                if c.role == OrgRole::Owner && role != OrgRole::Owner {
                    forbid(last_owner(state), "the last owner")?;
                    if let Some(r) = state.recovery.as_mut() {
                        r.stale = true;
                    }
                }
            }
            state.members.insert(user.clone(), OrgMember { role, key_version: version, key_hash: hash.clone() });
        }
        "remove" => {
            let user = &args[0];
            let Some(current) = state.members.get(user).cloned() else { return fail(LogCode::Invalid, "not a member") };
            forbid(signer != user && !may_manage(current.role), "can't manage that role")?;
            if current.role == OrgRole::Owner {
                forbid(last_owner(state), "the last owner")?;
                if let Some(r) = state.recovery.as_mut() {
                    r.stale = true;
                }
            }
            state.members.remove(user);
            for team in state.teams.values_mut() {
                drop_from_team(team, user);
            }
        }
        "team" => {
            let (id, epoch, hash) = (&args[0], args[1].parse::<u64>().expect("checked"), &args[2]);
            let current = state.teams.get(id).cloned();
            let manager = current.as_ref().is_some_and(|t| t.members.get(signer) == Some(&TeamRole::Manager));
            forbid(!is_admin && !manager, "can't change this team's key")?;
            invalid(state.removed_teams.contains(id), "that team was removed")?;
            invalid(epoch != current.as_ref().map_or(1, |t| t.epoch + 1), "the key version must go up by one")?;
            invalid(current.as_ref().is_some_and(|t| &t.key_hash == hash), "the key didn't change")?;
            let members = current.map(|t| t.members).unwrap_or_default();
            state.teams.insert(id.clone(), OrgTeam { epoch, key_hash: hash.clone(), stale: false, members });
        }
        "team-member" => {
            let (id, user, role) = (&args[0], &args[1], args[2].as_str());
            if !state.teams.contains_key(id) || !state.members.contains_key(user) {
                return fail(LogCode::Invalid, "no such team or member");
            }
            let team = state.teams.get_mut(id).expect("checked");
            let current = match team.members.get(user) {
                Some(TeamRole::Member) => "member",
                Some(TeamRole::Manager) => "manager",
                None => "none",
            };
            let manages = team.members.get(signer) == Some(&TeamRole::Manager) && current != "manager" && role != "manager";
            forbid(!is_admin && !manages && !(signer == user && role == "none"), "can't change this team's members")?;
            invalid(role == current, "changes nothing")?;
            match role {
                "none" => drop_from_team(team, user),
                "manager" => {
                    team.members.insert(user.clone(), TeamRole::Manager);
                }
                _ => {
                    team.members.insert(user.clone(), TeamRole::Member);
                }
            }
        }
        "team-remove" => {
            forbid(!is_admin, "can't remove teams")?;
            invalid(!state.teams.contains_key(&args[0]), "no such team")?;
            state.teams.remove(&args[0]);
            state.removed_teams.push(args[0].clone());
            state.removed_teams.sort();
        }
        "recovery" => {
            let (epoch, hash) = (args[0].parse::<u64>().expect("checked"), &args[1]);
            forbid(signer_role != OrgRole::Owner, "only owners set the recovery key")?;
            invalid(epoch != state.recovery.as_ref().map_or(1, |r| r.epoch + 1), "the key version must go up by one")?;
            invalid(state.recovery.as_ref().is_some_and(|r| &r.key_hash == hash), "the key didn't change")?;
            state.recovery = Some(OrgRecovery { epoch, key_hash: hash.clone(), stale: false });
        }
        _ => unreachable!("checked by check_format"),
    }
    Ok(())
}

/// The last entry this device trusted: from the invite (entry 1), then the last one it saw.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogPin {
    pub seq: u64,
    pub hash: String,
}

/// Replays the whole log. A log that is shorter than `pin`, or differs there, is a rollback or a fork.
pub fn verify_log(entries: &[LogEntry], keys: &[PublicKeys], pin: Option<&LogPin>) -> Result<OrgState, LogError> {
    let by_hash: BTreeMap<String, PublicKeys> = keys.iter().map(|k| (key_hash(k), k.clone())).collect();
    let mut state: Option<OrgState> = None;
    let mut pinned = pin.is_none();
    for entry in entries {
        let next = apply_entry(state.as_ref(), entry, &by_hash)?;
        if let Some(p) = pin {
            if next.seq == p.seq {
                if next.head != p.hash {
                    return fail(LogCode::Rollback, "not the log this device trusted");
                }
                pinned = true;
            }
        }
        state = Some(next);
    }
    let Some(state) = state else { return fail(LogCode::Chain, "the log is empty") };
    if !pinned {
        return fail(LogCode::Rollback, "older than the log this device trusted");
    }
    Ok(state)
}

impl OrgState {
    pub fn pin(&self) -> LogPin {
        LogPin { seq: self.seq, hash: self.head.clone() }
    }

    /// The team's public key, if it's the one the log names; None means don't use it.
    pub fn checked_team_key(&self, team_id: &str, epoch: u64, public_b64: &str) -> Option<Vec<u8>> {
        let known = self.teams.get(team_id).filter(|t| t.epoch == epoch)?;
        let xwing = unb64(public_b64).ok()?;
        (xwing_key_hash(&xwing) == known.key_hash).then_some(xwing)
    }

    /// A person's keys, if they're the ones the log names.
    pub fn checked_member_keys(&self, user_id: &str, keys: &PublicKeys) -> Option<u64> {
        let m = self.members.get(user_id)?;
        (key_hash(keys) == m.key_hash).then_some(m.key_version)
    }
}

// ─── Opening vaults through teams (api.md "Opening a vault through a team") ──

/// One of the vault's routes through a team, from sync's `vault.teams`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamRoute {
    pub team_id: String,
    pub team_epoch: u64,
    pub role: crate::api::Role,
    pub wrapped_key: WrappedKey,
    #[serde(default)]
    pub added_by: Option<String>,
    #[serde(default)]
    pub grant_signature: Option<Signature>,
}

/// A team you're in, from sync's `orgs[].teams`: every version of its seed wrapped for you.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyTeam {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub role: Option<String>,
    pub epoch: u64,
    #[serde(default)]
    pub keys: BTreeMap<String, WrappedKey>,
}

/// The teams you're in, across every organisation in a sync result.
pub fn my_teams(orgs: &[serde_json::Value]) -> Vec<MyTeam> {
    orgs.iter()
        .filter_map(|o| o.get("teams").cloned())
        .filter_map(|t| serde_json::from_value::<Vec<MyTeam>>(t).ok())
        .flatten()
        .collect()
}

/// A version of a team's seed, opened with your own keys.
pub fn open_team_seed(private: &PrivateKeys, user_id: &str, key_version: u64, team: &MyTeam, epoch: u64) -> Result<Zeroizing<[u8; 32]>, Error> {
    let wrapped = team.keys.get(&epoch.to_string()).ok_or(Error::NotFound("team key"))?;
    unwrap_key(&private.xwing, wrapped, &Binding::team_for_user(&team.id, epoch, user_id, key_version))
}

/// The vault's key from the first of its team routes that opens.
pub fn open_through_team(private: &PrivateKeys, user_id: &str, key_version: u64, vault_id: &str, epoch: u64, routes: &[TeamRoute], teams: &[MyTeam]) -> Result<Zeroizing<[u8; 32]>, Error> {
    for r in routes {
        let Some(team) = teams.iter().find(|t| t.id == r.team_id) else { continue };
        let Ok(seed) = open_team_seed(private, user_id, key_version, team, r.team_epoch) else { continue };
        if let Ok(key) = unwrap_key(&seed, &r.wrapped_key, &Binding::vault_for_team(vault_id, epoch, &team.id, r.team_epoch)) {
            return Ok(key);
        }
    }
    Err(Error::Decrypt("no team key opens this vault"))
}
