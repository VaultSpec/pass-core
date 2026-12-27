//! Giving a vault a new key after someone lost it (api.md "Changing a vault's key", protocol §8.2). Same steps as
//! pass-FE `lib/vaultKeys.ts` `newVaultKey`.
//!
//! One request, all or nothing: an app that closes halfway changes nothing and starts again after its next sync.
//! Version 2 items keep their contents and only get their item key rewrapped; version 1 items are sealed again as 2.
//!
//! Before writing with a vault key above epoch 1 (or any organisation vault's key), apps check its grant and refuse
//! an epoch lower than one they already accepted ([`check_before_writing`]), so the server can't hand out a key it
//! knows, or an old one.

use std::collections::BTreeMap;

use serde::Serialize;
use zeroize::Zeroizing;

use crate::api::{PassClient, RemoteItem, RemoteVault, Role, UserKeys};
use crate::encoding::random;
use crate::error::Error;
use crate::items::{self, ItemData, SealedKey};
use crate::org::{self, Binding, Grant, GrantRole, GrantStatus, RecipientKind};
use crate::store::Cache;
use crate::unlock::Unlocked;
use crate::vsp::{self, aad, Envelope, PublicKeys, Signature, WrappedKey};

/// Someone's verified public keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    pub user_id: String,
    pub key_version: u64,
    pub keys: PublicKeys,
}

/// Checks the keys' own signature (both halves); a bad one is refused.
pub fn verify_user_keys(found: &UserKeys) -> Result<Person, Error> {
    let keys = PublicKeys::from_json(&found.public_keys)?;
    if !keys.verify(&keys.bundle_message(), &found.public_keys_signature) {
        return Err(Error::Protocol(format!("{}'s keys aren't signed by themselves", found.email)));
    }
    Ok(Person { user_id: found.user_id.clone(), key_version: found.key_version, keys })
}

/// Remembers each person's key hash the first time; a later change is refused until the app has asked the person
/// to compare fingerprints ([`Cache::key_pins`]: remove the entry once they have).
pub fn check_pin(cache: &mut Cache, person: &Person) -> Result<(), Error> {
    let hash = org::key_hash(&person.keys);
    match cache.key_pins.get(&person.user_id) {
        Some(known) if known != &hash => Err(Error::Protocol(format!("key_changed:{}", person.user_id))),
        Some(_) => Ok(()),
        None => {
            cache.key_pins.insert(person.user_id.clone(), hash);
            Ok(())
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemberKey {
    pub wrapped_key: WrappedKey,
    pub key_version: u64,
    pub grant_signature: Signature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TeamKey {
    pub wrapped_key: WrappedKey,
    pub team_epoch: u64,
    pub grant_signature: Signature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecoveryKey {
    pub wrapped: WrappedKey,
    pub epoch: u64,
    pub grant_signature: Signature,
}

/// Version 2: only the item key, rewrapped. Version 1: the whole item, sealed again as version 2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum ItemChange {
    Key { version: u64, k: SealedKey },
    Data { version: u64, data: items::ItemV2 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RotateBody {
    pub from_epoch: u64,
    pub metadata: Envelope,
    pub members: BTreeMap<String, MemberKey>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub teams: Option<BTreeMap<String, TeamKey>>,
    pub recovery_key: Option<RecoveryKey>,
    pub items: BTreeMap<String, ItemChange>,
}

/// A team that has the vault, with its public key checked against the organisation's log.
#[derive(Debug, Clone)]
pub struct TeamTarget {
    pub id: String,
    pub epoch: u64,
    pub xwing: Vec<u8>,
    pub role: GrantRole,
}

/// An organisation's recovery key, checked against its log.
#[derive(Debug, Clone)]
pub struct RecoveryTarget {
    pub org_id: String,
    pub epoch: u64,
    pub xwing: Vec<u8>,
}

/// The vault as it is now.
pub struct OldKey<'a> {
    pub vault_id: &'a str,
    pub org_id: Option<&'a str>,
    pub key: &'a [u8],
    pub epoch: u64,
}

/// Everything that used the vault's key, under a new one. `members` are every current member, keys already checked.
/// Fails if any item doesn't open, rather than leave something nobody can read again.
pub fn new_vault_key(
    old: &OldKey,
    metadata: &Envelope,
    vault_items: &[&RemoteItem],
    members: &[(Person, Role)],
    me: &Unlocked,
    recovery: Option<&RecoveryTarget>,
    teams: &[TeamTarget],
) -> Result<(RotateBody, Zeroizing<[u8; 32]>), Error> {
    let key = Zeroizing::new(random::<32>());
    let epoch = old.epoch + 1;
    let meta_aad = aad::vault(old.vault_id);
    let mut body = RotateBody {
        from_epoch: old.epoch,
        metadata: vsp::seal(key.as_ref(), &vsp::open(old.key, metadata, &meta_aad)?, &meta_aad)?,
        members: BTreeMap::new(),
        teams: None,
        recovery_key: None,
        items: BTreeMap::new(),
    };
    let grant = |kind, recipient_id: &str, recipient_epoch, role| Grant {
        org_id: old.org_id.map(String::from),
        vault_id: old.vault_id.into(),
        epoch,
        kind,
        recipient_id: recipient_id.into(),
        recipient_epoch,
        role,
        signer_id: me.user_id.clone(),
    };
    for (person, role) in members {
        let role = org::grant_role(*role).expect("every role has a grant role");
        body.members.insert(
            person.user_id.clone(),
            MemberKey {
                wrapped_key: org::wrap_key(&person.keys.xwing, key.as_ref(), &Binding::vault_for_user(old.vault_id, epoch, &person.user_id, person.key_version))?,
                key_version: person.key_version,
                grant_signature: org::sign_grant(&me.private_keys, &grant(RecipientKind::User, &person.user_id, person.key_version, role), key.as_ref())?,
            },
        );
    }
    if !teams.is_empty() {
        let mut out = BTreeMap::new();
        for t in teams {
            out.insert(
                t.id.clone(),
                TeamKey {
                    wrapped_key: org::wrap_key(&t.xwing, key.as_ref(), &Binding::vault_for_team(old.vault_id, epoch, &t.id, t.epoch))?,
                    team_epoch: t.epoch,
                    grant_signature: org::sign_grant(&me.private_keys, &grant(RecipientKind::Team, &t.id, t.epoch, t.role), key.as_ref())?,
                },
            );
        }
        body.teams = Some(out);
    }
    if let Some(r) = recovery {
        body.recovery_key = Some(RecoveryKey {
            wrapped: org::wrap_key(&r.xwing, key.as_ref(), &Binding::vault_for_recovery(old.vault_id, epoch, &r.org_id, r.epoch))?,
            epoch: r.epoch,
            grant_signature: org::sign_grant(&me.private_keys, &grant(RecipientKind::Recovery, &r.org_id, r.epoch, GrantRole::Recovery), key.as_ref())?,
        });
    }
    for item in vault_items {
        let Some(data) = &item.data else { continue };
        let new = org::rewrap_item(old.key, old.epoch, key.as_ref(), old.vault_id, &item.id, data)?;
        let change = match data {
            ItemData::V2(_) => ItemChange::Key { version: item.version, k: new.k },
            ItemData::V1(_) => ItemChange::Data { version: item.version, data: new },
        };
        body.items.insert(item.id.clone(), change);
    }
    Ok((body, key))
}

/// Changes a personal vault's key, as its owner: every member's keys fetched and checked, everything sent in one
/// request, then synced. Someone else being first, or a change meanwhile, means sync and try again (up to 3 times).
/// Organisation vaults need the organisation's checked log for their teams and recovery key: [`new_vault_key`].
pub fn rotate_personal_vault(pass: &PassClient, cache: &mut Cache, me: &Unlocked, vault_id: &str) -> Result<u64, Error> {
    for attempt in 0..3 {
        let vault = cache.vaults.get(vault_id).ok_or(Error::NotFound("vault"))?.clone();
        if vault.org_id.is_some() {
            return Err(Error::Protocol("an organisation vault".into()));
        }
        if vault.role != Role::Owner {
            return Err(Error::Forbidden);
        }
        if !cache.personal_key_changes {
            return Err(Error::Protocol("personal_key_changes_off".into()));
        }
        let metadata = vault.metadata.clone().ok_or(Error::NotFound("vault metadata"))?;
        let old_key = items::open_vault_key(me, &vault, &[])?;
        let mut people = Vec::new();
        for m in pass.members(vault_id)?.members {
            let person = if m.user_id == me.user_id {
                Person { user_id: me.user_id.clone(), key_version: me.key_version, keys: me.public_keys.clone() }
            } else {
                let p = verify_user_keys(&pass.user_keys(&m.user_id)?)?;
                check_pin(cache, &p)?;
                p
            };
            people.push((person, m.role));
        }
        let vault_items: Vec<&RemoteItem> = cache.items.values().filter(|i| i.vault_id == vault_id && i.data.is_some()).collect();
        let old = OldKey { vault_id, org_id: None, key: &old_key, epoch: vault.key_epoch };
        let (body, _key) = new_vault_key(&old, &metadata, &vault_items, &people, me, None, &[])?;
        match pass.rotate_vault_key(vault_id, &body) {
            Ok(done) => {
                cache.apply(pass.sync(cache.revision)?);
                cache.accepted_epochs.insert(vault_id.into(), done.key_epoch);
                return Ok(done.key_epoch);
            }
            Err(Error::Api(e)) if e.status == 409 && attempt < 2 => cache.apply(pass.sync(cache.revision)?),
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

/// Changes an organisation vault's key, as one of its admins: members' keys checked against the organisation's
/// signed record, the key wrapped for each team that has it (their keys checked too, none waiting for a new key) and
/// for the recovery key. Someone else being first, or a change meanwhile, means sync and try again (up to 3 times).
pub fn rotate_org_vault(pass: &PassClient, cache: &mut Cache, me: &Unlocked, vault_id: &str, problems: &std::collections::HashMap<String, crate::share::OrgProblem>) -> Result<u64, Error> {
    for attempt in 0..3 {
        let vault = cache.vaults.get(vault_id).ok_or(Error::NotFound("vault"))?.clone();
        let org_id = vault.org_id.clone().ok_or_else(|| Error::Protocol("a personal vault".into()))?;
        if vault.effective_role().rank() < Role::Admin.rank() {
            return Err(Error::Forbidden);
        }
        let (org, state) = crate::share::checked(cache, &org_id, problems).map(|(o, s)| (o.clone(), s.clone()))?;
        let metadata = vault.metadata.clone().ok_or(Error::NotFound("vault metadata"))?;
        let old_key = items::open_vault_key(me, &vault, &org::my_teams(&cache.orgs))?;
        let current = pass.members(vault_id)?;
        let mut people = Vec::new();
        for m in current.members {
            let person = if m.user_id == me.user_id {
                Person { user_id: me.user_id.clone(), key_version: me.key_version, keys: me.public_keys.clone() }
            } else {
                let p = verify_user_keys(&pass.user_keys(&m.user_id)?)?;
                if state.checked_member_keys(&p.user_id, &p.keys).is_none() {
                    return Err(Error::Refused(format!("{}'s key isn't the one the organisation confirmed, so this vault's key wasn't changed.", if m.email.is_empty() { "Someone" } else { &m.email })));
                }
                p
            };
            people.push((person, m.role));
        }
        let mut teams = Vec::new();
        if !current.teams.is_empty() {
            let all = pass.org_teams(&org_id)?;
            for share in &current.teams {
                let name = if share.name.is_empty() { "a team" } else { &share.name };
                let team = all.iter().find(|t| t.id == share.team_id);
                let xwing = team.and_then(|t| crate::teams::checked_public(t, &state))
                    .ok_or_else(|| Error::Refused(format!("The key of {name} doesn't match the signed record. Sync and try again.")))?;
                if state.teams.get(&share.team_id).is_none_or(|t| t.stale) {
                    return Err(Error::Refused(format!("Waiting for a new key for {name}. One of its managers, or an owner or admin, makes it by opening Pass.")));
                }
                let role = org::grant_role(share.role).expect("every role has a grant role");
                teams.push(TeamTarget { id: share.team_id.clone(), epoch: team.expect("checked").epoch, xwing, role });
            }
        }
        let (xwing, epoch) = crate::share::recovery_key(&org, &state)?;
        let recovery = RecoveryTarget { org_id: org_id.clone(), epoch, xwing };
        let vault_items: Vec<&RemoteItem> = cache.items.values().filter(|i| i.vault_id == vault_id && i.data.is_some()).collect();
        let old = OldKey { vault_id, org_id: Some(&org_id), key: &old_key, epoch: vault.key_epoch };
        let (body, _key) = new_vault_key(&old, &metadata, &vault_items, &people, me, Some(&recovery), &teams)
            .map_err(|_| Error::Refused("An item in this vault can't be opened, so its key wasn't changed. Contact VaultSpec support.".into()))?;
        match pass.rotate_vault_key(vault_id, &body) {
            Ok(done) => {
                cache.apply(pass.sync(cache.revision)?);
                cache.accepted_epochs.insert(vault_id.into(), done.key_epoch);
                return Ok(done.key_epoch);
            }
            Err(Error::Api(e)) if e.status == 409 && attempt < 2 => cache.apply(pass.sync(cache.revision)?),
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

/// Whether `signer` gave you this exact vault key (§8.3). The owner of a personal vault signs for themselves from
/// epoch 2 on.
pub fn check_vault_grant(vault: &RemoteVault, key: &[u8], signer_id: &str, signer: &PublicKeys, me: &Unlocked) -> GrantStatus {
    let role = org::grant_role(vault.role).expect("every role has a grant role");
    let g = Grant {
        org_id: vault.org_id.clone(),
        vault_id: vault.id.clone(),
        epoch: vault.key_epoch,
        kind: RecipientKind::User,
        recipient_id: me.user_id.clone(),
        recipient_epoch: me.key_version,
        role,
        signer_id: signer_id.into(),
    };
    org::check_grant(vault.grant_signature.as_ref(), signer, key, &g, me.key_version)
}

/// Run before sealing anything with this vault's key. Refuses an epoch lower than one already accepted, and, for a
/// vault you own, a key at epoch 2 or later that you didn't sign for yourself. Records the epoch once accepted.
/// (Vaults shared with you: also check [`check_vault_grant`] with the giver's checked keys and ask on `Failed`.)
pub fn check_before_writing(cache: &mut Cache, me: &Unlocked, vault: &RemoteVault, key: &[u8]) -> Result<(), Error> {
    let accepted = cache.accepted_epochs.get(&vault.id).copied().unwrap_or(1);
    if vault.key_epoch < accepted {
        return Err(Error::Protocol("this vault's key is older than one already accepted".into()));
    }
    if vault.key_epoch > 1 && vault.role == Role::Owner && vault.org_id.is_none() {
        if check_vault_grant(vault, key, &me.user_id, &me.public_keys, me) != GrantStatus::Verified {
            return Err(Error::Protocol("this vault's key isn't the one you signed".into()));
        }
    }
    if vault.key_epoch > accepted {
        cache.accepted_epochs.insert(vault.id.clone(), vault.key_epoch);
    }
    Ok(())
}
