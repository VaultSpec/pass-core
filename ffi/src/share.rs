//! Sharing: who can open a vault and how they got in, sharing with someone whose keys were checked, invitations,
//! organisations (their signed records, invitations, colleagues, private work vaults), links to one item, and the
//! activity reports organisations get.

use std::collections::HashMap;
use std::time::Instant;

use pass_core::api::{RemoteVault, Role, UserKeys};
use pass_core::items;
use pass_core::org::{self, GrantStatus};
use pass_core::share::{self, KeyStatus, Someone, link};
use serde_json::Value;

use crate::{PassApp, PassError, R, State, VaultRole, locked};

/// Where links point; the secret goes after the "#", which browsers never send.
pub const LINK_BASE: &str = "https://pass.vaultspec.me";

// ─── Records ─────────────────────────────────────────────────────────────────

/// How someone's key compares with the one this device (or their organisation's record) knows.
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum PersonKey {
    /// Not shared with from this device before.
    New,
    Same,
    /// Different: normal after they reset their account, but compare fingerprints first.
    Changed,
}

impl From<KeyStatus> for PersonKey {
    fn from(k: KeyStatus) -> Self {
        match k {
            KeyStatus::New => PersonKey::New,
            KeyStatus::Same => PersonKey::Same,
            KeyStatus::Changed => PersonKey::Changed,
        }
    }
}

#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct SharePerson {
    pub user_id: String,
    pub email: String,
    /// Read it to them, or compare it with what their app shows.
    pub fingerprint: String,
    pub key: PersonKey,
}

/// Whether whoever gave someone access signed exactly that.
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantCheck {
    /// The vault's owner needs no grant.
    Owner,
    Verified,
    /// No signature (older apps): "not verified", not an error.
    Unverified,
    /// Signed, but not for this: don't trust it until someone checks.
    Failed,
}

impl From<GrantStatus> for GrantCheck {
    fn from(g: GrantStatus) -> Self {
        match g {
            GrantStatus::Verified => GrantCheck::Verified,
            GrantStatus::Unverified => GrantCheck::Unverified,
            GrantStatus::Failed => GrantCheck::Failed,
        }
    }
}

#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct VaultMemberInfo {
    pub user_id: String,
    pub email: String,
    pub role: VaultRole,
    pub is_me: bool,
    /// Who added them, by email.
    pub added_by: Option<String>,
    pub grant: GrantCheck,
    /// None when their keys couldn't be fetched or don't sign themselves.
    pub fingerprint: Option<String>,
    pub key: Option<PersonKey>,
}

#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct VaultInviteInfo {
    pub id: String,
    pub email: String,
    pub role: VaultRole,
    pub invited_by: String,
    pub expires_at: String,
    /// They've set up Pass since: share with them to finish.
    pub has_pass: bool,
}

#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct VaultTeamInfo {
    pub team_id: String,
    pub name: String,
    pub role: VaultRole,
    /// Who shared it with the team (an email), and whether they signed exactly that.
    pub added_by: Option<String>,
    pub grant: GrantCheck,
}

/// A team a work vault can be shared with: its key is the one the signed record names.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct TeamChoice {
    pub team_id: String,
    pub name: String,
    pub members: u32,
}

/// Everything the Share window shows for one vault.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct VaultSharing {
    pub vault_id: String,
    pub name: String,
    pub org_id: Option<String>,
    pub org_name: Option<String>,
    pub my_role: VaultRole,
    /// Owners and admins share, change roles and remove people.
    pub can_share: bool,
    /// Personal vaults only: an organisation's vaults are for its people.
    pub can_invite: bool,
    pub can_leave: bool,
    /// Your private work vault: nobody else can be added.
    pub is_private: bool,
    /// How you got in, for vaults someone else shared with you.
    pub my_grant: GrantCheck,
    /// "Acme's owners can open these vaults".
    pub note: Option<String>,
    pub members: Vec<VaultMemberInfo>,
    pub invites: Vec<VaultInviteInfo>,
    pub teams: Vec<VaultTeamInfo>,
}

#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct OrgInviteInfo {
    pub id: String,
    pub org_id: String,
    pub org_name: String,
    pub role: String,
    pub invited_by: String,
    pub expires_at: String,
}

#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct OrgInfo {
    pub id: String,
    pub name: String,
    /// "Owner", "Admin", "Member"…
    pub role: String,
    /// `waiting`, `active`, `suspended`, `removed`.
    pub status: String,
    /// What to tell the person: a record that doesn't check out, vaults held back, waiting to be confirmed.
    pub problem: Option<String>,
    /// Owners and admins make shared vaults.
    pub can_create_vaults: bool,
}

#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct Colleague {
    pub user_id: String,
    pub email: String,
    pub role: String,
}

#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct ItemLinkInfo {
    pub id: String,
    pub item_id: String,
    /// None for a link made with an account key this one replaced: it can still be ended.
    pub title: Option<String>,
    pub item_type: Option<String>,
    pub url: Option<String>,
    pub emails: Vec<String>,
    pub once: bool,
    pub views: u64,
    pub expires_at: String,
    pub active: bool,
    /// "Ends in 6 days · Not opened yet".
    pub summary: String,
}

/// A vault other people can open too.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct SharedVaultInfo {
    pub vault_id: String,
    pub people: u32,
    pub invites: u32,
}

#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct ItemLinkOptions {
    pub can_link: bool,
    /// Why not, when it can't.
    pub reason: Option<String>,
    /// It has a one-time code setup key: ask whether to include codes.
    pub asks_about_codes: bool,
}

/// What happened to an item, for its organisation's activity log.
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItemUse {
    Viewed,
    Copied,
    Filled,
}

// ─── Words every app uses ────────────────────────────────────────────────────

/// The roles someone can be given, least first.
#[uniffi::export]
pub fn sharing_roles() -> Vec<VaultRole> {
    vec![VaultRole::Viewer, VaultRole::Editor, VaultRole::Admin]
}

#[uniffi::export]
pub fn vault_role_name(role: VaultRole) -> String {
    match role {
        VaultRole::Owner => "Owner",
        VaultRole::Admin => "Admin",
        VaultRole::Editor => "Can edit",
        VaultRole::Viewer => "Can view",
    }
    .into()
}

#[uniffi::export]
pub fn vault_role_hint(role: VaultRole) -> String {
    match role {
        VaultRole::Owner => "Owns the vault",
        VaultRole::Admin => "Also shares the vault and manages people",
        VaultRole::Editor => "Also adds, changes and deletes items",
        VaultRole::Viewer => "Sees and copies items",
    }
    .into()
}

/// The addresses in "a@x.com, b@y.com"; None if one isn't an address.
#[uniffi::export]
pub fn parse_link_emails(text: String) -> Option<Vec<String>> {
    link::emails(&text)
}

fn role_of(r: VaultRole) -> Role {
    match r {
        VaultRole::Viewer => Role::Viewer,
        VaultRole::Editor => Role::Editor,
        VaultRole::Admin => Role::Admin,
        VaultRole::Owner => Role::Owner,
    }
}

fn refused(text: impl Into<String>) -> PassError {
    PassError::Failed { reason: text.into() }
}

fn is_code(e: &pass_core::Error, code: &str) -> bool {
    matches!(e, pass_core::Error::Api(a) if a.code == code)
}

// ─── Time, for links ─────────────────────────────────────────────────────────

fn now_secs() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn iso_at(secs: i64) -> String {
    let r = secs.rem_euclid(86_400);
    format!("{}T{:02}:{:02}:{:02}Z", pass_core::health::Day::from_days(secs.div_euclid(86_400)).iso(), r / 3600, r % 3600 / 60, r % 60)
}

/// `2027-01-03T10:20:30Z` (fractions and offsets allowed) as seconds.
fn parse_iso(text: &str) -> Option<i64> {
    let day = pass_core::health::Day::parse(text)?;
    let rest = text.get(11..)?;
    let num = |s: Option<&str>| s.and_then(|v| v.parse::<i64>().ok());
    let (h, m, sec) = (num(rest.get(0..2))?, num(rest.get(3..5))?, num(rest.get(6..8)).unwrap_or(0));
    let mut secs = day.days() * 86_400 + h * 3600 + m * 60 + sec;
    if let Some(i) = rest.rfind(['+', '-']).filter(|i| *i >= 8) {
        let off = &rest[i + 1..];
        let (oh, om) = (num(off.get(0..2)).unwrap_or(0), num(off.get(3..5)).unwrap_or(0));
        let sign = if rest.as_bytes()[i] == b'+' { 1 } else { -1 };
        secs -= sign * (oh * 3600 + om * 60);
    }
    Some(secs)
}

/// "in 6 days", "in 5 hours", as the Mac says it.
fn left(until: i64, now: i64) -> String {
    let secs = until - now;
    let hours = secs / 3600;
    if hours < 1 {
        return "in less than an hour".into();
    }
    if hours < 24 {
        return format!("in {hours} hour{}", if hours == 1 { "" } else { "s" });
    }
    let days = ((until.div_euclid(86_400)) - now.div_euclid(86_400)).max(1);
    format!("in {days} day{}", if days == 1 { "" } else { "s" })
}

fn link_summary(status: &str, once: bool, views: u64, expires: i64, now: i64) -> String {
    if status == "opened" {
        return "Opened once, now ended".into();
    }
    if status != "active" || expires <= now {
        return "Ended".into();
    }
    let end = format!("{} {}", if once { "View once, ends" } else { "Ends" }, left(expires, now));
    if once {
        return end;
    }
    end + match views {
        0 => " · Not opened yet".to_string(),
        1 => " · Opened once".to_string(),
        n => format!(" · Opened {n} times"),
    }
    .as_str()
}

fn link_end(once: bool, days: u32) -> String {
    let days = if once { link::ONCE_DAYS } else { (days as u64).clamp(1, link::MAX_DAYS) };
    iso_at(now_secs() + days as i64 * 86_400)
}

// ─── Helpers on the app's state ──────────────────────────────────────────────

fn vault_of(s: &State, id: &str) -> R<RemoteVault> {
    s.cache.vaults.get(id).filter(|v| !v.deleted).cloned().ok_or(PassError::NotFound { what: "vault".into() })
}

fn org_value<'a>(s: &'a State, id: &str) -> Option<&'a Value> {
    s.cache.orgs.iter().find(|o| o["id"].as_str() == Some(id))
}

fn org_name(s: &State, id: &str) -> String {
    org_value(s, id).and_then(|o| o["name"].as_str()).map(|n| n.trim().to_string()).filter(|n| !n.is_empty()).unwrap_or_else(|| "The organisation".into())
}

fn vault_name(s: &State, id: &str) -> String {
    s.opened.vaults.iter().find(|v| v.id == id).and_then(|v| v.metadata["name"].as_str()).map(|n| n.trim().to_string()).filter(|n| !n.is_empty()).unwrap_or_else(|| "Vault".into())
}

fn can_share(v: &RemoteVault) -> bool {
    matches!(v.effective_role(), Role::Owner | Role::Admin)
}

fn is_private(v: &RemoteVault) -> bool {
    v.org_id.is_some() && v.kind.as_deref() == Some("private")
}

/// The vault key, open, for a vault you can share.
fn sharing_key(s: &mut State, v: &RemoteVault) -> R<zeroize::Zeroizing<Vec<u8>>> {
    if is_private(v) {
        return Err(refused("Your private work vault can't be shared."));
    }
    if !can_share(v) {
        return Err(refused("Only the vault's owner and admins can share it."));
    }
    let u = s.unlocked.as_ref().ok_or(PassError::Locked)?;
    let key = items::open_vault_key(u, v, &org::my_teams(&s.cache.orgs))?;
    pass_core::rotate::check_before_writing(&mut s.cache, u, v, &key)?;
    Ok(key)
}

impl PassApp {
    /// Checks someone found by email or id: their own signature, then the organisation's record or this device's pin.
    fn check_person(&self, s: &State, v: &RemoteVault, found: &UserKeys, compared: Option<&str>) -> R<Someone> {
        let who = share::someone(found, &s.cache.key_pins)?;
        if let Some(org_id) = &v.org_id {
            let (_, state) = share::checked(&s.cache, org_id, &s.org_problems)?;
            share::check_in_log(state, &who)?;
        } else if who.status == KeyStatus::Changed && compared != Some(who.fingerprint().as_str()) {
            return Err(refused("Their key changed. Compare fingerprints before sharing."));
        }
        Ok(who)
    }

    fn share_found(&self, vault_id: &str, found: UserKeys, role: VaultRole, compared: Option<String>) -> R<()> {
        {
            let mut s = self.guard();
            let v = vault_of(&s, vault_id)?;
            let key = sharing_key(&mut s, &v)?;
            let who = self.check_person(&s, &v, &found, compared.as_deref())?;
            let (u, _) = locked(&s)?;
            let (wrapped, signature) = share::share_parts(u, &v, &key, &who, role_of(role))?;
            match self.pass.add_member(vault_id, &who.user_id, role_of(role), &wrapped, &signature, v.key_epoch) {
                Err(e) if is_code(&e, "exists") => return Err(refused(format!("{} already has access.", who.email))),
                other => other?,
            }
            if v.org_id.is_none() {
                share::trust(&mut s.cache, &who);
                self.after_change(&mut s)?;
            }
        }
        let _ = self.sync();
        Ok(())
    }

    /// Checks each organisation's signed record after a sync, and makes the private work vaults that are missing.
    pub(crate) fn check_orgs(&self, s: &mut State) {
        let Some(u) = s.unlocked.as_ref() else { return };
        let mut problems = HashMap::new();
        let orgs: Vec<Value> = s.cache.orgs.iter().filter(|o| o["status"] == "active").cloned().collect();
        for o in &orgs {
            if let Err(p) = share::check_org(&self.pass, &mut s.cache, u, o) {
                problems.insert(o["id"].as_str().unwrap_or_default().to_string(), p);
            }
        }
        s.org_problems = problems;
        let missing: Vec<Value> = share::needs_private_vault(&s.cache, &s.org_problems).into_iter().cloned().collect();
        for o in missing {
            let Some(state) = o["id"].as_str().and_then(|id| s.cache.org_pins.get(id)).and_then(|p| p.state.clone()) else { continue };
            // 409 `exists`: another device just made it; it comes with the next sync
            if let Ok(v) = share::create_org_vault(&self.pass, u, &o, &state, "private", "Private", "work") {
                s.cache.vaults.insert(v.id.clone(), v);
            }
        }
    }

    /// Sends what's waiting for organisations' activity logs. Never in the way: failures wait for the next report.
    pub(crate) fn send_reports_now(&self) {
        let batches = self.guard().reports.take();
        for (org_id, events) in batches {
            if let Err(e) = self.pass.report(&org_id, &events) {
                if share::keep_report(&e) {
                    self.guard().reports.put_back(&org_id, events);
                }
            }
        }
    }

    pub(crate) fn note_export(&self, s: &mut State, vault_ids: &[String]) {
        let now = Instant::now();
        let orgs: Vec<(String, String)> = vault_ids.iter().filter_map(|id| s.cache.vaults.get(id).and_then(|v| v.org_id.clone()).map(|o| (o, id.clone()))).collect();
        for (org_id, vault_id) in orgs {
            s.reports.add(&org_id, "vault.exported", &vault_id, None, now);
        }
    }
}

// ─── Calls ───────────────────────────────────────────────────────────────────

#[uniffi::export]
impl PassApp {
    /// Who can open a vault, how each of them got in, and open invitations.
    pub fn vault_sharing(&self, vault_id: String) -> R<VaultSharing> {
        let (v, key, me, pins, name, org_name_, state) = {
            let s = self.guard();
            let (u, _) = locked(&s)?;
            let v = vault_of(&s, &vault_id)?;
            let key = items::open_vault_key(u, &v, &org::my_teams(&s.cache.orgs)).ok();
            let state = v.org_id.as_ref().and_then(|o| s.cache.org_pins.get(o)).and_then(|p| p.state.clone());
            (v.clone(), key, (u.user_id.clone(), u.key_version), s.cache.key_pins.clone(), vault_name(&s, &vault_id), v.org_id.as_ref().map(|o| org_name(&s, o)), state)
        };
        let list = self.pass.members(&vault_id)?;
        let mut keys: HashMap<String, Option<UserKeys>> = HashMap::new();
        let mut fetch = |id: &str| keys.entry(id.to_string()).or_insert_with(|| self.pass.user_keys(id).ok()).clone();
        let mut emails: HashMap<String, String> = list.members.iter().map(|m| (m.user_id.clone(), m.email.clone())).collect();
        let mut members = vec![];
        for m in &list.members {
            let person = fetch(&m.user_id).and_then(|k| share::someone(&k, &pins).ok());
            let key_status = person.as_ref().map(|p| match (&state, v.org_id.is_some()) {
                (Some(st), true) => {
                    if st.checked_member_keys(&p.user_id, &p.keys).is_some() { PersonKey::Same } else { PersonKey::Changed }
                }
                _ => p.status.into(),
            });
            let grant = if m.role == Role::Owner {
                GrantCheck::Owner
            } else {
                match (&key, &m.added_by, &person) {
                    (Some(key), Some(by), Some(p)) => match fetch(by).and_then(|k| share::someone(&k, &pins).ok()) {
                        Some(signer) => share::member_grant(m.grant_signature.as_ref(), &signer.keys, key, &v, &m.user_id, p.key_version, m.role, by).into(),
                        None => GrantCheck::Failed,
                    },
                    (_, _, _) if m.grant_signature.is_none() => GrantCheck::Unverified,
                    _ => GrantCheck::Failed,
                }
            };
            if let Some(p) = &person {
                emails.entry(p.user_id.clone()).or_insert_with(|| p.email.clone());
            }
            members.push(VaultMemberInfo {
                user_id: m.user_id.clone(),
                email: if m.email.is_empty() { person.as_ref().map(|p| p.email.clone()).unwrap_or_default() } else { m.email.clone() },
                role: m.role.into(),
                is_me: m.user_id == me.0,
                added_by: m.added_by.clone(),
                grant,
                fingerprint: person.as_ref().map(Someone::fingerprint),
                key: key_status,
            });
        }
        for m in members.iter_mut() {
            m.added_by = m.added_by.as_ref().map(|id| emails.get(id).cloned().filter(|e| !e.is_empty()).unwrap_or_else(|| "someone no longer here".into()));
        }
        // Owner first, then by role, then by email
        members.sort_by(|a, b| role_of(b.role).rank().cmp(&role_of(a.role).rank()).then(a.email.cmp(&b.email)));
        let through_team = v.wrapped_key.is_none().then(|| v.teams.first()).flatten();
        let my_grant = match (v.role, &key, &v.added_by) {
            _ if through_team.is_some() => match (&key, through_team.and_then(|r| r.added_by.clone())) {
                (Some(key), Some(by)) => match fetch(&by).and_then(|k| share::someone(&k, &pins).ok()) {
                    Some(signer) => {
                        let r = through_team.expect("checked");
                        pass_core::teams::check_team_grant(&r.team_id, r.team_epoch, r.role, r.grant_signature.as_ref(), &by, &signer.keys, &v, key).into()
                    }
                    None => GrantCheck::Failed,
                },
                _ => GrantCheck::Unverified,
            },
            (Role::Owner, _, _) => GrantCheck::Owner,
            (_, Some(key), Some(by)) => match fetch(by).and_then(|k| share::someone(&k, &pins).ok()) {
                Some(signer) => share::member_grant(v.grant_signature.as_ref(), &signer.keys, key, &v, &me.0, me.1, v.role, by).into(),
                None => GrantCheck::Failed,
            },
            _ => GrantCheck::Unverified,
        };
        let private = is_private(&v);
        Ok(VaultSharing {
            vault_id: v.id.clone(),
            name,
            org_id: v.org_id.clone(),
            note: org_name_.as_ref().map(|n| format!("{n}'s owners can open these vaults")),
            org_name: org_name_,
            my_role: v.effective_role().into(),
            can_share: can_share(&v) && !private,
            can_invite: can_share(&v) && v.org_id.is_none(),
            can_leave: v.role != Role::Owner && !private && v.wrapped_key.is_some(),
            is_private: private,
            my_grant,
            members,
            invites: list
                .invites
                .iter()
                .map(|i| VaultInviteInfo { id: i.id.clone(), email: i.email.clone(), role: i.role.into(), invited_by: i.invited_by.clone(), expires_at: i.expires_at.clone(), has_pass: i.user_id.is_some() })
                .collect(),
            teams: list
                .teams
                .iter()
                .map(|t| {
                    let grant = match (&key, &t.added_by, &t.grant_signature) {
                        (_, _, None) => GrantCheck::Unverified,
                        (Some(key), Some(by), Some(_)) => match fetch(by).and_then(|k| share::someone(&k, &pins).ok()) {
                            Some(signer) => pass_core::teams::check_team_grant(&t.team_id, t.team_epoch, t.role, t.grant_signature.as_ref(), by, &signer.keys, &v, key).into(),
                            None => GrantCheck::Failed,
                        },
                        _ => GrantCheck::Failed,
                    };
                    let added_by = t.added_by.as_ref().map(|id| emails.get(id).cloned().filter(|e| !e.is_empty()).unwrap_or_else(|| "someone no longer here".into()));
                    VaultTeamInfo { team_id: t.team_id.clone(), name: t.name.clone(), role: t.role.into(), added_by, grant }
                })
                .collect(),
        })
    }

    /// Someone with a VaultSpec Pass account, checked; None when nobody uses that address (invite them then).
    pub fn find_person(&self, vault_id: String, email: String) -> R<Option<SharePerson>> {
        let email = email.trim().to_lowercase();
        if link::emails(&email).is_none_or(|e| e.len() != 1) {
            return Err(refused("Enter an email address."));
        }
        let (v, mine) = {
            let s = self.guard();
            let (_, a) = locked(&s)?;
            (vault_of(&s, &vault_id)?, [a.email.to_lowercase(), s.shown_email().to_lowercase()])
        };
        if mine.contains(&email) {
            return Err(refused("That's you. Enter someone else's email."));
        }
        let found = match self.pass.lookup(&email) {
            Err(e) if is_code(&e, "not_found") => return Ok(None),
            other => other?,
        };
        let s = self.guard();
        let who = share::someone(&found, &s.cache.key_pins)?;
        if let Some(org_id) = &v.org_id {
            let (_, state) = share::checked(&s.cache, org_id, &s.org_problems)?;
            share::check_in_log(state, &who)?;
        }
        Ok(Some(SharePerson { fingerprint: who.fingerprint(), email: if who.email.is_empty() { email } else { who.email.clone() }, user_id: who.user_id.clone(), key: who.status.into() }))
    }

    /// Shares the vault. When their key changed, `compared_fingerprint` is the one you checked with them.
    pub fn share_vault(&self, vault_id: String, email: String, role: VaultRole, compared_fingerprint: Option<String>) -> R<()> {
        let email = email.trim().to_lowercase();
        let found = match self.pass.lookup(&email) {
            Err(e) if is_code(&e, "not_found") => return Err(refused(format!("{email} doesn't use VaultSpec Pass yet. Invite them instead."))),
            other => other?,
        };
        self.share_found(&vault_id, found, role, compared_fingerprint)
    }

    /// Someone invited earlier has set up Pass: share with them, and end the invitation.
    pub fn share_with_invited(&self, vault_id: String, invite_id: String, compared_fingerprint: Option<String>) -> R<()> {
        let list = self.pass.members(&vault_id)?;
        let invite = list.invites.iter().find(|i| i.id == invite_id).ok_or(PassError::NotFound { what: "invitation".into() })?;
        let Some(user) = &invite.user_id else { return Err(refused("They haven't set up VaultSpec Pass yet.")) };
        let found = self.pass.user_keys(user)?;
        self.share_found(&vault_id, found, invite.role.into(), compared_fingerprint)?;
        let _ = self.pass.cancel_invite(&vault_id, &invite_id);
        Ok(())
    }

    pub fn change_member_role(&self, vault_id: String, user_id: String, role: VaultRole) -> R<()> {
        let found = self.pass.user_keys(&user_id)?;
        {
            let mut s = self.guard();
            let v = vault_of(&s, &vault_id)?;
            let key = sharing_key(&mut s, &v)?;
            let (u, _) = locked(&s)?;
            if user_id == u.user_id {
                return Err(refused("Ask another admin to change your role."));
            }
            // Signed for the keys they have now; not a reason to refuse if they changed (they already have access)
            let who = share::someone(&found, &s.cache.key_pins)?;
            let g = share::grant(&v, &who.user_id, who.key_version, role_of(role), &u.user_id)?;
            let signature = org::sign_grant(&u.private_keys, &g, &key)?;
            self.pass.update_member(&vault_id, &user_id, role_of(role), &signature, v.key_epoch)?;
        }
        let _ = self.sync();
        Ok(())
    }

    pub fn remove_member(&self, vault_id: String, user_id: String) -> R<()> {
        {
            let s = self.guard();
            let (u, _) = locked(&s)?;
            let v = vault_of(&s, &vault_id)?;
            if !can_share(&v) {
                return Err(refused("Only the vault's owner and admins can remove people."));
            }
            if user_id == u.user_id {
                return Err(refused("Leave the vault instead."));
            }
            self.pass.remove_member(&vault_id, &user_id)?;
        }
        let _ = self.sync();
        Ok(())
    }

    /// Leaves a vault someone shared with you. Its items go from this device too.
    pub fn leave_vault(&self, vault_id: String) -> R<()> {
        let mut s = self.guard();
        let (u, _) = locked(&s)?;
        let me = u.user_id.clone();
        let v = vault_of(&s, &vault_id)?;
        if is_private(&v) {
            return Err(refused("Your private work vault stays with you while you're in the organisation."));
        }
        if v.role == Role::Owner {
            return Err(refused("You own this vault. Delete it instead."));
        }
        self.pass.remove_member(&vault_id, &me)?;
        s.cache.vaults.remove(&vault_id);
        s.cache.items.retain(|_, i| i.vault_id != vault_id);
        self.after_change(&mut s)
    }

    /// Invites someone without Pass to a personal vault: they get an email, and you share once they've set it up.
    pub fn invite_to_vault(&self, vault_id: String, email: String, role: VaultRole) -> R<()> {
        let email = email.trim().to_lowercase();
        if link::emails(&email).is_none_or(|e| e.len() != 1) {
            return Err(refused("Enter an email address."));
        }
        {
            let s = self.guard();
            locked(&s)?;
            let v = vault_of(&s, &vault_id)?;
            if let Some(o) = &v.org_id {
                return Err(refused(format!("Only people in {} can open its vaults.", org_name(&s, o))));
            }
            if !can_share(&v) {
                return Err(refused("Only the vault's owner and admins can share it."));
            }
        }
        match self.pass.invite(&vault_id, &email, role_of(role)) {
            Err(e) if is_code(&e, "exists") => Err(refused("They already use VaultSpec Pass. Share with them directly.")),
            other => other.map(|_| ()).map_err(Into::into),
        }
    }

    pub fn cancel_vault_invite(&self, vault_id: String, invite_id: String) -> R<()> {
        Ok(self.pass.cancel_invite(&vault_id, &invite_id)?)
    }

    /// After comparing fingerprints with them: remember this key as theirs.
    pub fn confirm_person(&self, user_id: String, fingerprint: String) -> R<()> {
        let found = self.pass.user_keys(&user_id)?;
        let mut s = self.guard();
        locked(&s)?;
        let who = share::someone(&found, &s.cache.key_pins)?;
        if who.fingerprint() != fingerprint {
            return Err(refused("Their key changed again. Compare fingerprints once more."));
        }
        share::trust(&mut s.cache, &who);
        self.after_change(&mut s)
    }

    // ── Organisations

    pub fn organisations(&self) -> R<Vec<OrgInfo>> {
        let s = self.guard();
        locked(&s)?;
        Ok(s.cache
            .orgs
            .iter()
            .filter_map(|o| {
                let id = o["id"].as_str()?.to_string();
                let status = o["status"].as_str().unwrap_or("active").to_string();
                let role = o["role"].as_str().unwrap_or("member");
                let name = org_name(&s, &id);
                let withheld: Vec<&str> = o["withheld"].as_array().map(|w| w.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
                let problem = match status.as_str() {
                    "waiting" => Some(format!("Waiting for someone at {name} to confirm you. Your fingerprint is in Settings → Account.")),
                    "suspended" => Some(format!("{name} has paused your access.")),
                    _ => s.org_problems.get(&id).map(|p| p.message()).or_else(|| {
                        (!withheld.is_empty()).then(|| {
                            let fix: Vec<&str> = withheld.iter().map(|w| match *w {
                                "two_step" => "turn on two-step sign-in",
                                "second_password" => "set a second password",
                                _ => "update VaultSpec Pass",
                            }).collect();
                            format!("To open {name}'s vaults, {}.", fix.join(" and "))
                        })
                    }),
                };
                let ok = status == "active" && !s.org_problems.contains_key(&id) && !o["frozen"].as_bool().unwrap_or(false);
                Some(OrgInfo { id, name, role: share::org_role_name(role).into(), status, problem, can_create_vaults: ok && matches!(role, "owner" | "admin") })
            })
            .collect())
    }

    pub fn org_invites(&self) -> R<Vec<OrgInviteInfo>> {
        locked(&self.guard())?;
        Ok(self
            .pass
            .org_invites()?
            .into_iter()
            .map(|i| OrgInviteInfo { id: i.id, org_id: i.org_id, org_name: i.org_name, role: share::org_role_name(&i.role).into(), invited_by: i.invited_by, expires_at: i.expires_at })
            .collect())
    }

    /// Joins: this device keeps the hash of the organisation's first entry, and checks its record starts there.
    pub fn accept_org_invite(&self, invite_id: String) -> R<()> {
        let invite = self.pass.org_invites()?.into_iter().find(|i| i.id == invite_id).ok_or(PassError::NotFound { what: "invitation".into() })?;
        {
            let mut s = self.guard();
            locked(&s)?;
            self.pass.answer_org_invite(&invite_id, true)?;
            let pin = s.cache.org_pins.entry(invite.org_id.clone()).or_default();
            if pin.state.is_none() {
                pin.first = Some(invite.log_hash.clone());
            }
            self.after_change(&mut s)?;
        }
        let _ = self.sync();
        Ok(())
    }

    pub fn decline_org_invite(&self, invite_id: String) -> R<()> {
        locked(&self.guard())?;
        Ok(self.pass.answer_org_invite(&invite_id, false)?)
    }

    /// People in the vault's organisation who can't open it yet.
    pub fn colleagues(&self, vault_id: String) -> R<Vec<Colleague>> {
        let (org_id, me) = {
            let s = self.guard();
            let (u, _) = locked(&s)?;
            let v = vault_of(&s, &vault_id)?;
            (v.org_id.clone().ok_or_else(|| refused("This vault isn't an organisation's."))?, u.user_id.clone())
        };
        let members: Vec<String> = self.pass.members(&vault_id)?.members.into_iter().map(|m| m.user_id).collect();
        let mut out: Vec<Colleague> = self
            .pass
            .org_people(&org_id)?
            .into_iter()
            .filter(|p| p.status == "active" && p.user_id != me && !members.contains(&p.user_id))
            .map(|p| Colleague { user_id: p.user_id, email: p.email, role: share::org_role_name(&p.role).into() })
            .collect();
        out.sort_by(|a, b| a.email.cmp(&b.email));
        Ok(out)
    }

    /// A vault for everyone you add in an organisation. Owners and admins.
    pub fn create_shared_vault(&self, org_id: String, name: String) -> R<String> {
        let name = name.trim().to_string();
        if name.is_empty() {
            return Err(refused("Give the vault a name."));
        }
        let mut s = self.guard();
        let (u, _) = locked(&s)?;
        let (o, state) = share::checked(&s.cache, &org_id, &s.org_problems)?;
        if !matches!(o["role"].as_str(), Some("owner" | "admin")) {
            return Err(refused("Only the organisation's owners and admins make shared vaults."));
        }
        let v = share::create_org_vault(&self.pass, u, o, state, "shared", &name, "")?;
        let id = v.id.clone();
        s.cache.vaults.insert(id.clone(), v);
        self.after_change(&mut s)?;
        Ok(id)
    }

    // ── Links to one item

    pub fn item_link_options(&self, item_id: String) -> R<ItemLinkOptions> {
        let s = self.guard();
        locked(&s)?;
        let item = s.opened.items.iter().find(|i| i.id == item_id).ok_or(PassError::NotFound { what: "item".into() })?;
        let reason = why_not_link(&s, &item.vault_id)?;
        Ok(ItemLinkOptions { can_link: reason.is_none(), reason, asks_about_codes: link::asks_about_codes(&item.payload) })
    }

    /// Your links, newest state from the server; for one item, or all.
    pub fn item_links(&self, item_id: Option<String>) -> R<Vec<ItemLinkInfo>> {
        let account_key = {
            let s = self.guard();
            let (u, _) = locked(&s)?;
            u.account_key.clone()
        };
        let list = match self.pass.shared() {
            Err(e) if is_code(&e, "not_found") => return Ok(vec![]),
            other => other?,
        };
        let now = now_secs();
        Ok(list
            .links
            .iter()
            .filter(|l| item_id.as_ref().is_none_or(|i| *i == l.item_id))
            .map(|l| {
                let owner = link::read_owner(account_key.as_ref(), l);
                let expires = parse_iso(&l.expires_at).unwrap_or(0);
                ItemLinkInfo {
                    id: l.id.clone(),
                    item_id: l.item_id.clone(),
                    title: owner.as_ref().map(|o| o.title.clone()),
                    item_type: owner.as_ref().map(|o| o.kind.clone()),
                    url: owner.as_ref().map(|o| link::url(LINK_BASE, &l.id, &o.secret)),
                    emails: l.emails.clone(),
                    once: l.once,
                    views: l.views,
                    expires_at: l.expires_at.clone(),
                    active: l.status == "active" && expires > now,
                    summary: link_summary(&l.status, l.once, l.views, expires, now),
                }
            })
            .collect())
    }

    /// Vaults other people can open too, with how many.
    pub fn shared_vaults(&self) -> R<Vec<SharedVaultInfo>> {
        locked(&self.guard())?;
        let list = match self.pass.shared() {
            Err(e) if is_code(&e, "not_found") => return Ok(vec![]),
            other => other?,
        };
        Ok(list.vaults.into_iter().map(|v| SharedVaultInfo { vault_id: v.id, people: v.people as u32, invites: v.invites as u32 }).collect())
    }

    /// A link anyone who has it can open: `once` ends after the first view (or 30 days), otherwise after `days`
    /// (up to 90). `emails`: only these people, who confirm a code sent to them; empty for anyone with the link.
    pub fn create_item_link(&self, item_id: String, include_codes: bool, once: bool, days: u32, emails: String) -> R<ItemLinkInfo> {
        let emails = link::emails(&emails).ok_or_else(|| refused("Check the email addresses."))?;
        let (made, url) = {
            let s = self.guard();
            let (u, _) = locked(&s)?;
            let item = s.opened.items.iter().find(|i| i.id == item_id).ok_or(PassError::NotFound { what: "item".into() })?;
            if let Some(reason) = why_not_link(&s, &item.vault_id)? {
                return Err(refused(reason));
            }
            link::new(LINK_BASE, u.account_key.as_ref(), &item.vault_id, &item.id, &item.payload, include_codes, once, &link_end(once, days), emails)?
        };
        let l = self.pass.create_link(&made)?;
        let now = now_secs();
        let expires = parse_iso(&l.expires_at).unwrap_or(0);
        let account_key = self.guard().unlocked.as_ref().map(|u| u.account_key.clone());
        let owner = account_key.and_then(|k| link::read_owner(k.as_ref(), &l));
        Ok(ItemLinkInfo {
            id: l.id.clone(),
            item_id: l.item_id.clone(),
            title: owner.as_ref().map(|o| o.title.clone()),
            item_type: owner.as_ref().map(|o| o.kind.clone()),
            url: Some(url),
            emails: l.emails.clone(),
            once: l.once,
            views: l.views,
            expires_at: l.expires_at.clone(),
            active: l.status == "active",
            summary: link_summary(&l.status, l.once, l.views, expires, now),
        })
    }

    pub fn update_item_link(&self, link_id: String, once: bool, days: u32) -> R<()> {
        locked(&self.guard())?;
        self.pass.update_link(&link_id, once, &link_end(once, days))?;
        Ok(())
    }

    /// Ends a link at once. One already gone is fine.
    pub fn revoke_item_link(&self, link_id: String) -> R<()> {
        locked(&self.guard())?;
        match self.pass.revoke_link(&link_id) {
            Err(e) if is_code(&e, "not_found") => Ok(()),
            other => Ok(other?),
        }
    }

    // ── Activity reports

    /// Notes that an item was shown, copied or filled, for its organisation; nothing for personal vaults.
    pub fn report_item_use(&self, item_id: String, how: ItemUse) {
        let mut s = self.guard();
        let Some((vault_id, org_id)) = s.cache.items.get(&item_id).and_then(|i| s.cache.vaults.get(&i.vault_id)).and_then(|v| v.org_id.clone().map(|o| (v.id.clone(), o))) else {
            return;
        };
        let kind = match how {
            ItemUse::Viewed => "item.viewed",
            ItemUse::Copied => "item.copied",
            ItemUse::Filled => "item.filled",
        };
        s.reports.add(&org_id, kind, &vault_id, Some(&item_id), Instant::now());
    }

    /// Takes in what an earlier version of an app remembered itself, so updating keeps it: people's key hashes
    /// (user ID → hash), organisations' records as last checked (org ID → `{first, state}`) and each vault's highest
    /// accepted key epoch (vault ID → epoch), as JSON `{"key_pins": …, "org_pins": …, "accepted_epochs": …}`. Only
    /// where this device has nothing yet, and an epoch only upwards. Returns how many entries were taken.
    pub fn adopt_trust(&self, json: String) -> R<u32> {
        #[derive(serde::Deserialize, Default)]
        struct Earlier {
            #[serde(default)]
            key_pins: std::collections::BTreeMap<String, String>,
            #[serde(default)]
            org_pins: std::collections::BTreeMap<String, Value>,
            #[serde(default)]
            accepted_epochs: std::collections::BTreeMap<String, u64>,
        }
        let earlier: Earlier = serde_json::from_str(&json).map_err(|e| PassError::Failed { reason: format!("trust records: {e}") })?;
        let mut s = self.guard();
        locked(&s)?;
        let mut taken = 0u32;
        for (user, hash) in earlier.key_pins {
            if !s.cache.key_pins.contains_key(&user) {
                s.cache.key_pins.insert(user, hash);
                taken += 1;
            }
        }
        for (org, pin) in earlier.org_pins {
            // One that doesn't read is left out, not the rest with it
            let Ok(pin) = serde_json::from_value::<pass_core::share::OrgPin>(pin) else { continue };
            if !s.cache.org_pins.contains_key(&org) {
                s.cache.org_pins.insert(org, pin);
                taken += 1;
            }
        }
        for (vault, epoch) in earlier.accepted_epochs {
            let known = s.cache.accepted_epochs.entry(vault).or_insert(0);
            if epoch > *known {
                *known = epoch;
                taken += 1;
            }
        }
        if taken > 0 {
            self.after_change(&mut s)?;
        }
        Ok(taken)
    }

    /// Notes that vaults were exported by the app itself (not through [`PassApp::export_vaults`], which notes its own),
    /// for their organisations; nothing for personal vaults.
    pub fn report_vaults_exported(&self, vault_ids: Vec<String>) {
        let mut s = self.guard();
        self.note_export(&mut s, &vault_ids);
    }

    /// Sends waiting reports. Call it off the main thread now and then; sync does too.
    pub fn send_reports(&self) {
        self.send_reports_now();
    }
}

/// Editors share items with links, unless their organisation keeps items in (then only its owners and admins).
fn why_not_link(s: &State, vault_id: &str) -> R<Option<String>> {
    let v = vault_of(s, vault_id)?;
    if v.effective_role().rank() < Role::Editor.rank() {
        return Ok(Some("Only people who can edit this vault can share its items.".into()));
    }
    Ok(v.org_id.as_ref().and_then(|o| org_value(s, o)).filter(|o| o["policies"]["move_out"] == "admins" && !matches!(o["role"].as_str(), Some("owner" | "admin"))).map(|o| {
        format!("{} keeps its items in: only its owners and admins can share them.", o["name"].as_str().unwrap_or("The organisation"))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_and_summaries() {
        assert_eq!(iso_at(0), "1970-01-01T00:00:00Z");
        let t = parse_iso("2027-01-03T10:20:30Z").unwrap();
        assert_eq!(iso_at(t), "2027-01-03T10:20:30Z");
        assert_eq!(parse_iso("2027-01-03T10:20:30.123+05:30").unwrap(), t - 5 * 3600 - 30 * 60);
        assert_eq!(left(t + 1800, t), "in less than an hour");
        assert_eq!(left(t + 5 * 3600, t), "in 5 hours");
        assert_eq!(left(t + 6 * 86_400, t), "in 6 days");
        assert_eq!(link_summary("active", false, 0, t + 6 * 86_400, t), "Ends in 6 days · Not opened yet");
        assert_eq!(link_summary("active", false, 3, t + 86_400, t), "Ends in 1 day · Opened 3 times");
        assert_eq!(link_summary("active", true, 0, t + 86_400 * 30, t), "View once, ends in 30 days");
        assert_eq!(link_summary("opened", true, 1, t, t), "Opened once, now ended");
        assert_eq!(link_summary("active", false, 0, t - 1, t), "Ended");
    }
}

// ─── Teams and new keys ──────────────────────────────────────────────────────

#[uniffi::export]
impl PassApp {
    /// Teams a work vault can be shared with: not already there, and only those whose key the signed record names.
    pub fn teams_for(&self, vault_id: String) -> R<Vec<TeamChoice>> {
        let (v, state) = {
            let s = self.guard();
            locked(&s)?;
            let v = vault_of(&s, &vault_id)?;
            let Some(org_id) = v.org_id.clone() else { return Ok(vec![]) };
            let state = share::checked(&s.cache, &org_id, &s.org_problems)?.1.clone();
            (v, state)
        };
        let org_id = v.org_id.clone().expect("checked");
        let present: Vec<String> = self.pass.members(&vault_id)?.teams.into_iter().map(|t| t.team_id).collect();
        let mut out: Vec<TeamChoice> = self
            .pass
            .org_teams(&org_id)?
            .into_iter()
            .filter(|t| !present.contains(&t.id) && pass_core::teams::checked_public(t, &state).is_some())
            .map(|t| TeamChoice { team_id: t.id, name: t.name, members: t.members.len() as u32 })
            .collect();
        out.sort_by_key(|t| t.name.to_lowercase());
        Ok(out)
    }

    /// Shares a work vault with a team, or changes the team's role there.
    pub fn share_with_team(&self, vault_id: String, team_id: String, role: VaultRole) -> R<()> {
        for attempt in 0..2 {
            let mut s = self.guard();
            let v = vault_of(&s, &vault_id)?;
            let Some(org_id) = v.org_id.clone() else { return Err(refused("Only a work vault can be shared with a team.")) };
            let key = sharing_key(&mut s, &v)?;
            let state = share::checked(&s.cache, &org_id, &s.org_problems)?.1.clone();
            let team = self.pass.org_teams(&org_id)?.into_iter().find(|t| t.id == team_id).ok_or_else(|| refused("That team was removed."))?;
            let xwing = pass_core::teams::checked_public(&team, &state).ok_or_else(|| refused("This team's key doesn't match the signed record. Sync and try again."))?;
            let grant_role = org::grant_role(role_of(role)).expect("every role has a grant role");
            let target = pass_core::rotate::TeamTarget { id: team.id.clone(), epoch: team.epoch, xwing, role: grant_role };
            let (u, _) = locked(&s)?;
            let sealed = pass_core::teams::for_team(u, &v, &key, &target)?;
            match self.pass.share_with_team(&vault_id, &team_id, role_of(role), &sealed, v.key_epoch) {
                Err(e) if attempt == 0 && (is_code(&e, "team_key_changed") || is_code(&e, "key_changed")) => {
                    let result = self.pass.sync(s.cache.revision)?;
                    s.cache.apply(result);
                    self.check_orgs(&mut s);
                }
                other => {
                    other?;
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    pub fn remove_team(&self, vault_id: String, team_id: String) -> R<()> {
        {
            let s = self.guard();
            locked(&s)?;
        }
        self.pass.unshare_with_team(&vault_id, &team_id)?;
        Ok(())
    }

    /// Changes every key that needs it and that you can change: teams' first (as an owner or admin of the
    /// organisation, or the team's manager), because a vault's new key is wrapped for them; then vaults someone lost.
    /// Run after a sync, in the background. Returns how many keys changed; why one couldn't shows on its vault.
    pub fn change_keys(&self) -> R<u32> {
        let mut s = self.guard();
        let u = s.unlocked.take().ok_or(PassError::Locked)?;
        let changed = self.change_keys_with(&mut s, &u);
        s.unlocked = Some(u);
        let changed = changed?;
        if changed > 0 {
            let result = self.pass.sync(s.cache.revision)?;
            s.cache.apply(result);
            self.check_orgs(&mut s);
        }
        self.after_change(&mut s)?;
        Ok(changed)
    }
}

impl PassApp {
    fn change_keys_with(&self, s: &mut State, u: &pass_core::unlock::Unlocked) -> R<u32> {
        let mut changed = 0;
        let orgs: Vec<Value> = s.cache.orgs.iter().filter(|o| o["status"] == "active" && !o["frozen"].as_bool().unwrap_or(false)).cloned().collect();
        for o in orgs {
            let Some(org_id) = o["id"].as_str().map(String::from) else { continue };
            if s.org_problems.contains_key(&org_id) {
                continue;
            }
            let manager_of_org = matches!(o["role"].as_str(), Some("owner" | "admin"));
            let stale: Vec<String> = s.cache.org_pins.get(&org_id).and_then(|p| p.state.as_ref()).map(|st| {
                st.teams.iter().filter(|(_, t)| t.stale && (manager_of_org || t.members.get(&u.user_id) == Some(&org::TeamRole::Manager))).map(|(id, _)| id.clone()).collect()
            }).unwrap_or_default();
            for team in stale {
                match pass_core::teams::change_team_key(&self.pass, &mut s.cache, u, &org_id, &team, &s.org_problems.clone()) {
                    Ok(true) => {
                        changed += 1;
                        // Its new key is in the record: check it before vaults use it
                        let result = self.pass.sync(s.cache.revision)?;
                        s.cache.apply(result);
                        if let Some(o) = s.cache.orgs.iter().find(|x| x["id"].as_str() == Some(&org_id)).cloned() {
                            if let Err(p) = share::check_org(&self.pass, &mut s.cache, u, &o) {
                                s.org_problems.insert(org_id.clone(), p);
                            }
                        }
                    }
                    Ok(false) => {}
                    Err(pass_core::Error::Offline) => return Err(PassError::Offline),
                    // The next sync tries again; its vaults say what they wait for
                    Err(_) => {}
                }
            }
        }
        let waiting: Vec<RemoteVault> = s.cache.vaults.values().filter(|v| v.needs_new_key && !v.deleted).cloned().collect();
        for v in waiting {
            let done = if v.org_id.is_some() {
                if v.effective_role().rank() < Role::Admin.rank() {
                    continue;
                }
                pass_core::rotate::rotate_org_vault(&self.pass, &mut s.cache, u, &v.id, &s.org_problems.clone())
            } else {
                if v.role != Role::Owner || !s.cache.personal_key_changes {
                    continue;
                }
                pass_core::rotate::rotate_personal_vault(&self.pass, &mut s.cache, u, &v.id)
            };
            match done {
                Ok(_) => {
                    s.key_problems.remove(&v.id);
                    changed += 1;
                }
                Err(pass_core::Error::Offline) => return Err(PassError::Offline),
                Err(e) => {
                    s.key_problems.insert(v.id.clone(), PassError::from(e).to_string());
                }
            }
        }
        Ok(changed)
    }
}
