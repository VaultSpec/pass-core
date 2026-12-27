//! Changing vaults and items: seal on the device, send, then put the server's answer into the cache. Same rules as
//! pass-FE `lib/store.ts`: version 2 items, except in personal vaults at key epoch 1 until the server says every app
//! can read them (`personal_key_changes`).

use serde_json::Value;

use crate::api::{PassClient, RemoteItem, RemoteVault, Role};
use crate::encoding::random;
use crate::error::Error;
use crate::items::{self, ItemData};
use crate::store::Cache;
use crate::unlock::Unlocked;
use crate::vsp::{self, aad};

/// A new lowercase UUID v4, for vault and item ids (they are part of the encryption AAD).
pub fn new_id() -> String {
    let mut b: [u8; 16] = random();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

fn can_edit(role: Role) -> bool {
    matches!(role, Role::Owner | Role::Admin | Role::Editor)
}

fn vault<'a>(cache: &'a Cache, id: &str) -> Result<&'a RemoteVault, Error> {
    cache.vaults.get(id).ok_or(Error::NotFound("vault"))
}

/// Seals an item payload the way this vault takes it.
pub fn seal_for(cache: &Cache, vault: &RemoteVault, vault_key: &[u8], item_id: &str, payload: &Value) -> Result<ItemData, Error> {
    if vault.key_epoch == 1 && vault.org_id.is_none() && !cache.personal_key_changes {
        return Ok(ItemData::V1(vsp::encrypt_json(vault_key, payload, &aad::item(&vault.id, item_id))?));
    }
    Ok(ItemData::V2(items::seal_item_json(vault_key, vault.key_epoch, &vault.id, item_id, payload)?))
}

/// Makes a personal vault named `name`; you become its owner.
pub fn create_vault(pass: &PassClient, cache: &mut Cache, unlocked: &Unlocked, name: &str) -> Result<RemoteVault, Error> {
    let id = new_id();
    let key = zeroize::Zeroizing::new(random::<32>());
    let metadata = items::seal_vault_metadata(key.as_ref(), &id, &serde_json::json!({ "name": name }))?;
    let wrapped = vsp::wrap_vault_key(&unlocked.public_keys.xwing, key.as_ref(), &id, &unlocked.user_id)?;
    let made = pass.create_vault(&id, &metadata, &wrapped)?;
    cache.vaults.insert(made.id.clone(), made.clone());
    Ok(made)
}

/// Replaces a vault's metadata (its name, and whatever else the owner set). Admins and owners.
pub fn update_vault_metadata(pass: &PassClient, cache: &mut Cache, unlocked: &Unlocked, vault_id: &str, metadata: &Value) -> Result<(), Error> {
    let v = vault(cache, vault_id)?.clone();
    if !matches!(v.effective_role(), Role::Owner | Role::Admin) {
        return Err(Error::Forbidden);
    }
    let key = items::open_vault_key(unlocked, &v, &crate::org::my_teams(&cache.orgs))?;
    crate::rotate::check_before_writing(cache, unlocked, &v, &key)?;
    let sealed = items::seal_vault_metadata(&key, vault_id, metadata)?;
    let updated = pass.update_vault(vault_id, &sealed, v.key_epoch)?;
    cache.vaults.insert(updated.id.clone(), updated);
    Ok(())
}

pub fn delete_vault(pass: &PassClient, cache: &mut Cache, vault_id: &str) -> Result<(), Error> {
    if vault(cache, vault_id)?.role != Role::Owner {
        return Err(Error::Forbidden);
    }
    pass.delete_vault(vault_id)?;
    cache.vaults.remove(vault_id);
    cache.items.retain(|_, i| i.vault_id != vault_id);
    Ok(())
}

/// Saves an item: a new one when `item_id` is None, otherwise the version the cache holds is the one replaced. On
/// 409 `version_conflict` someone else saved first: sync, show their version, and let the person choose.
pub fn save_item(
    pass: &PassClient,
    cache: &mut Cache,
    unlocked: &Unlocked,
    vault_id: &str,
    item_id: Option<&str>,
    payload: &Value,
) -> Result<RemoteItem, Error> {
    let v = vault(cache, vault_id)?.clone();
    if !can_edit(v.effective_role()) {
        return Err(Error::Forbidden);
    }
    let (id, expected) = match item_id {
        Some(id) => {
            let current = cache.items.get(id).filter(|i| i.vault_id == vault_id).ok_or(Error::NotFound("item"))?;
            (id.to_string(), current.version)
        }
        None => (new_id(), 0),
    };
    put(pass, cache, unlocked, &v, &id, expected, payload)
}

/// A new item with an ID chosen beforehand (files were uploaded for it first).
pub fn create_item_with_id(pass: &PassClient, cache: &mut Cache, unlocked: &Unlocked, vault_id: &str, item_id: &str, payload: &Value) -> Result<RemoteItem, Error> {
    let v = vault(cache, vault_id)?.clone();
    if !can_edit(v.effective_role()) {
        return Err(Error::Forbidden);
    }
    if cache.items.contains_key(item_id) || uuid_shape(item_id).is_none() {
        return Err(Error::Protocol("not a new item ID".into()));
    }
    put(pass, cache, unlocked, &v, item_id, 0, payload)
}

fn uuid_shape(id: &str) -> Option<()> {
    let b = id.as_bytes();
    (b.len() == 36 && [8, 13, 18, 23].iter().all(|&i| b[i] == b'-') && b.iter().enumerate().all(|(i, c)| [8, 13, 18, 23].contains(&i) || c.is_ascii_hexdigit())).then_some(())
}

fn put(pass: &PassClient, cache: &mut Cache, unlocked: &Unlocked, v: &RemoteVault, id: &str, expected: u64, payload: &Value) -> Result<RemoteItem, Error> {
    let (vault_id, id, v) = (v.id.as_str(), id.to_string(), v.clone());
    let key = items::open_vault_key(unlocked, &v, &crate::org::my_teams(&cache.orgs))?;
    crate::rotate::check_before_writing(cache, unlocked, &v, &key)?;
    let data = seal_for(cache, &v, &key, &id, payload)?;
    let saved = pass.put_item(vault_id, &id, &data, expected, v.key_epoch)?;
    cache.items.insert(saved.id.clone(), saved.clone());
    Ok(saved)
}

pub fn delete_item(pass: &PassClient, cache: &mut Cache, item_id: &str) -> Result<(), Error> {
    let item = cache.items.get(item_id).ok_or(Error::NotFound("item"))?;
    if !can_edit(vault(cache, &item.vault_id)?.effective_role()) {
        return Err(Error::Forbidden);
    }
    pass.delete_item(&item.vault_id, item_id, item.version)?;
    cache.items.remove(item_id);
    Ok(())
}

/// Moves an item to another vault: a new id there, sealed with that vault's key. The old one becomes a tombstone.
pub fn move_item(pass: &PassClient, cache: &mut Cache, unlocked: &Unlocked, item_id: &str, to_vault_id: &str) -> Result<RemoteItem, Error> {
    let item = cache.items.get(item_id).ok_or(Error::NotFound("item"))?.clone();
    let from = vault(cache, &item.vault_id)?.clone();
    let to = vault(cache, to_vault_id)?.clone();
    if !can_edit(from.effective_role()) || !can_edit(to.effective_role()) {
        return Err(Error::Forbidden);
    }
    let data = item.data.as_ref().ok_or(Error::NotFound("item"))?;
    let from_key = items::open_vault_key(unlocked, &from, &crate::org::my_teams(&cache.orgs))?;
    let payload = items::open_item_json(&from_key, from.key_epoch, &from.id, item_id, data)?;
    let to_key = items::open_vault_key(unlocked, &to, &crate::org::my_teams(&cache.orgs))?;
    crate::rotate::check_before_writing(cache, unlocked, &to, &to_key)?;
    let new_id = new_id();
    let sealed = seal_for(cache, &to, &to_key, &new_id, &payload)?;
    let moved = pass.move_item(&item.vault_id, item_id, item.version, to_vault_id, &new_id, &sealed, to.key_epoch)?;
    cache.items.remove(item_id);
    cache.items.insert(moved.id.clone(), moved.clone());
    Ok(moved)
}
