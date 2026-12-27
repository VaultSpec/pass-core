//! Teams in an organisation (api.md "Teams", protocol §8): sharing a work vault with a team, checking the grant that
//! gave a team a vault, and giving a team a new key after someone left it. Same steps as pass-FE `lib/teams.ts` and
//! the Android app's `VaultKeys.kt`.
//!
//! A team's public key is used only when it's the one the organisation's signed record names.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::api::{PassClient, RemoteVault, Role};
use crate::encoding::{b64, random};
use crate::error::Error;
use crate::org::{self, Binding, Grant, GrantRole, GrantStatus, LogEntry, OrgState, RecipientKind};
use crate::rotate::{Person, RecoveryTarget, TeamKey, TeamTarget};
use crate::unlock::Unlocked;
use crate::vsp::{self, PublicKeys, WrappedKey};

/// A team as the organisation lists it (`GET /orgs/{id}/teams`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RemoteTeam {
    pub id: String,
    #[serde(default)]
    pub name: String,
    pub epoch: u64,
    /// Each version of its public key still in use, by epoch.
    #[serde(default)]
    pub public: BTreeMap<String, String>,
    #[serde(default)]
    pub members: Vec<RemoteTeamMember>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RemoteTeamMember {
    pub user_id: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub role: String,
}

/// The team's current public key, if it's the one the signed record names; None means don't use it.
pub fn checked_public(team: &RemoteTeam, state: &OrgState) -> Option<Vec<u8>> {
    state.checked_team_key(&team.id, team.epoch, team.public.get(&team.epoch.to_string())?)
}

fn team_grant(vault: &RemoteVault, team_id: &str, team_epoch: u64, role: GrantRole, signer: &str) -> Grant {
    Grant {
        org_id: vault.org_id.clone(),
        vault_id: vault.id.clone(),
        epoch: vault.key_epoch,
        kind: RecipientKind::Team,
        recipient_id: team_id.into(),
        recipient_epoch: team_epoch,
        role,
        signer_id: signer.into(),
    }
}

/// The vault's key wrapped for a team, with the signed grant.
pub fn for_team(me: &Unlocked, vault: &RemoteVault, key: &[u8], team: &TeamTarget) -> Result<TeamKey, Error> {
    Ok(TeamKey {
        wrapped_key: org::wrap_key(&team.xwing, key, &Binding::vault_for_team(&vault.id, vault.key_epoch, &team.id, team.epoch))?,
        team_epoch: team.epoch,
        grant_signature: org::sign_grant(&me.private_keys, &team_grant(vault, &team.id, team.epoch, team.role, &me.user_id), key)?,
    })
}

/// Whether `signer` gave the team this exact vault key, at `team_epoch` with `role`.
pub fn check_team_grant(team_id: &str, team_epoch: u64, role: Role, signature: Option<&crate::vsp::Signature>, signer_id: &str, signer: &PublicKeys, vault: &RemoteVault, key: &[u8]) -> GrantStatus {
    let (Some(signature), Some(grant_role)) = (signature, org::grant_role(role)) else { return GrantStatus::Unverified };
    if role == Role::Owner {
        return GrantStatus::Unverified;
    }
    match org::grant_message(&team_grant(vault, team_id, team_epoch, grant_role, signer_id), key) {
        Ok(message) if signer.verify(&message, signature) => GrantStatus::Verified,
        _ => GrantStatus::Failed,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TeamRecovery {
    pub wrapped: WrappedKey,
    pub epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TeamMemberKey {
    pub wrapped: WrappedKey,
    pub key_version: u64,
}

/// `POST /orgs/{org}/teams/{team}/rotate-key`: the signed record's new entry, the new public key, and the seed for
/// everyone still in the team and for the organisation's recovery key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TeamKeyChange {
    pub entry: LogEntry,
    pub public: String,
    pub recovery: TeamRecovery,
    pub members: BTreeMap<String, TeamMemberKey>,
}

/// A new key for a team whose key is stale. `people` are everyone in it now, keys checked against the record.
pub fn new_team_key(me: &Unlocked, org_id: &str, state: &OrgState, team_id: &str, people: &[Person], recovery: &RecoveryTarget) -> Result<TeamKeyChange, Error> {
    let known = state.teams.get(team_id).ok_or(Error::NotFound("team"))?;
    let seed = Zeroizing::new(random::<32>());
    let xwing = vsp::xwing_public_key(&seed);
    let epoch = known.epoch + 1;
    let entry = org::new_entry(&me.private_keys, org_id, Some(state), &me.user_id, "team", &[team_id.into(), epoch.to_string(), org::xwing_key_hash(&xwing)])
        .map_err(|e| Error::Protocol(e.message.into()))?;
    let mut members = BTreeMap::new();
    for p in people {
        members.insert(
            p.user_id.clone(),
            TeamMemberKey { wrapped: org::wrap_key(&p.keys.xwing, seed.as_ref(), &Binding::team_for_user(team_id, epoch, &p.user_id, p.key_version))?, key_version: p.key_version },
        );
    }
    Ok(TeamKeyChange {
        entry,
        public: b64(&xwing),
        recovery: TeamRecovery { wrapped: org::wrap_key(&recovery.xwing, seed.as_ref(), &Binding::team_for_recovery(team_id, epoch, org_id, recovery.epoch))?, epoch: recovery.epoch },
        members,
    })
}

/// Gives a stale team a new key, as an owner or admin of the organisation or a manager of the team. False when it
/// wasn't stale (any more). The organisation's record moving on meanwhile means sync, check it, and try once more.
pub fn change_team_key(pass: &PassClient, cache: &mut crate::store::Cache, me: &Unlocked, org_id: &str, team_id: &str, problems: &std::collections::HashMap<String, crate::share::OrgProblem>) -> Result<bool, Error> {
    for attempt in 0..2 {
        let (org, state) = crate::share::checked(cache, org_id, problems).map(|(o, s)| (o.clone(), s.clone()))?;
        let Some(known) = state.teams.get(team_id).filter(|t| t.stale) else { return Ok(false) };
        let Some(team) = pass.org_teams(org_id)?.into_iter().find(|t| t.id == team_id) else { return Ok(false) };
        let mut people = Vec::new();
        for m in &team.members {
            if !known.members.contains_key(&m.user_id) {
                return Err(Error::Refused(format!("{} isn't in {} in the signed record.", m.email, team.name)));
            }
            if m.user_id == me.user_id {
                people.push(Person { user_id: me.user_id.clone(), key_version: me.key_version, keys: me.public_keys.clone() });
                continue;
            }
            let p = crate::rotate::verify_user_keys(&pass.user_keys(&m.user_id)?)?;
            if state.checked_member_keys(&p.user_id, &p.keys).is_none() {
                return Err(Error::Refused(format!("{}'s key isn't the one the organisation confirmed.", m.email)));
            }
            people.push(p);
        }
        let (xwing, epoch) = crate::share::recovery_key(&org, &state)?;
        let body = new_team_key(me, org_id, &state, team_id, &people, &RecoveryTarget { org_id: org_id.into(), epoch, xwing })?;
        match pass.rotate_team_key(org_id, team_id, &body) {
            Ok(()) => return Ok(true),
            Err(Error::Api(e)) if e.status == 409 && attempt == 0 => {
                cache.apply(pass.sync(cache.revision)?);
                if let Some(o) = cache.orgs.iter().find(|o| o["id"].as_str() == Some(org_id)).cloned() {
                    crate::share::check_org(pass, cache, me, &o).map_err(|p| Error::Refused(p.message()))?;
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(false)
}

impl PassClient {
    pub fn org_teams(&self, org: &str) -> Result<Vec<RemoteTeam>, Error> {
        self.call("GET", &format!("/orgs/{}/teams", crate::api::encode(org)), None)
    }

    /// 409 when the record or the team moved on meanwhile: sync and try again.
    pub fn rotate_team_key(&self, org: &str, team: &str, body: &TeamKeyChange) -> Result<(), Error> {
        let body = serde_json::to_value(body).map_err(|e| Error::Json(e.to_string()))?;
        self.call::<serde_json::Value>("POST", &format!("/orgs/{}/teams/{}/rotate-key", crate::api::encode(org), crate::api::encode(team)), Some(body)).map(|_| ())
    }

    /// Shares a work vault with a team, or changes its role. 409 `team_key_changed`: fetch the team again.
    pub fn share_with_team(&self, vault: &str, team: &str, role: Role, key: &TeamKey, key_epoch: u64) -> Result<(), Error> {
        let body = serde_json::json!({ "role": role, "wrapped_key": key.wrapped_key, "team_epoch": key.team_epoch, "grant_signature": key.grant_signature, "key_epoch": key_epoch });
        self.call::<serde_json::Value>("PUT", &format!("/vaults/{}/teams/{}", crate::api::encode(vault), crate::api::encode(team)), Some(body)).map(|_| ())
    }

    pub fn unshare_with_team(&self, vault: &str, team: &str) -> Result<(), Error> {
        self.call::<serde_json::Value>("DELETE", &format!("/vaults/{}/teams/{}", crate::api::encode(vault), crate::api::encode(team)), None).map(|_| ())
    }
}
