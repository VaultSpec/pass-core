//! Vault keys, vault metadata and items, in both item formats (protocol §3 and §8.2). Same steps as pass-FE
//! `crypto/org.ts` `openItem` / `sealItem`.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::api::RemoteVault;
use crate::encoding::random;
use crate::error::Error;
use crate::vsp::{self, aad, Envelope, PrivateKeys, VERSION};

/// An item key sealed under the vault key, without its own version field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedKey {
    pub n: String,
    pub c: String,
}

/// Version 2: a new item key on every save, sealed under the vault key at epoch `e`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemV2 {
    pub v: u32,
    pub e: u64,
    pub k: SealedKey,
    pub n: String,
    pub c: String,
}

/// An item as stored: version 2, or version 1 sealed directly with the vault key (only at epoch 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ItemData {
    V2(ItemV2),
    V1(Envelope),
}

fn check_uuid(s: &str) -> Result<&str, Error> {
    let ok = s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        });
    if ok { Ok(s) } else { Err(Error::Protocol("not a lowercase UUID".into())) }
}

fn check_epoch(e: u64) -> Result<u64, Error> {
    if e >= 1 { Ok(e) } else { Err(Error::Protocol("not a positive number".into())) }
}

fn item_key_aad(vault: &str, item: &str, epoch: u64) -> Result<String, Error> {
    Ok(format!("vsp:v2:item-key:{}:{}:{}", check_uuid(vault)?, check_uuid(item)?, check_epoch(epoch)?))
}

fn item_aad(vault: &str, item: &str) -> Result<String, Error> {
    Ok(format!("vsp:v2:item:{}:{}", check_uuid(vault)?, check_uuid(item)?))
}

/// The vault key for this user, from the wrapped key sync returned (the AAD names the user's own id).
pub fn open_vault_key(private: &PrivateKeys, vault: &RemoteVault, user_id: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    let wrapped = vault.wrapped_key.as_ref().ok_or(Error::Decrypt("vault opens only through a team"))?;
    let key = vsp::unwrap_vault_key(private, wrapped, &vault.id, user_id)?;
    if key.len() != 32 {
        return Err(Error::Decrypt("wrong vault key size"));
    }
    Ok(key)
}

/// The vault's name and other metadata (JSON).
pub fn open_vault_metadata(vault_key: &[u8], vault: &RemoteVault) -> Result<Option<Value>, Error> {
    vault.metadata.as_ref().map(|m| vsp::decrypt_json(vault_key, m, &aad::vault(&vault.id))).transpose()
}

pub fn seal_vault_metadata(vault_key: &[u8], vault_id: &str, metadata: &Value) -> Result<Envelope, Error> {
    vsp::encrypt_json(vault_key, metadata, &aad::vault(vault_id))
}

/// Opens either format. `epoch` is the vault's current key epoch.
pub fn open_item(vault_key: &[u8], epoch: u64, vault: &str, item: &str, data: &ItemData) -> Result<Zeroizing<Vec<u8>>, Error> {
    match data {
        ItemData::V1(env) => {
            if epoch != 1 {
                return Err(Error::Decrypt("a version 1 item after the vault key changed"));
            }
            vsp::open(vault_key, env, &aad::item(vault, item))
        }
        ItemData::V2(d) => {
            if d.v != 2 || d.e != epoch {
                return Err(Error::Decrypt("wrong item version or vault key epoch"));
            }
            let key_env = Envelope { v: VERSION, n: d.k.n.clone(), c: d.k.c.clone() };
            let key = vsp::open(vault_key, &key_env, &item_key_aad(vault, item, epoch)?)?;
            let body = Envelope { v: VERSION, n: d.n.clone(), c: d.c.clone() };
            vsp::open(&key, &body, &item_aad(vault, item)?)
        }
    }
}

/// Opens an item's JSON payload.
pub fn open_item_json(vault_key: &[u8], epoch: u64, vault: &str, item: &str, data: &ItemData) -> Result<Value, Error> {
    serde_json::from_slice(&open_item(vault_key, epoch, vault, item, data)?).map_err(|e| Error::Json(e.to_string()))
}

/// Seals an item as version 2 with a new item key.
pub fn seal_item(vault_key: &[u8], epoch: u64, vault: &str, item: &str, plaintext: &[u8]) -> Result<ItemV2, Error> {
    let item_key = Zeroizing::new(random::<32>());
    let k = vsp::seal(vault_key, item_key.as_ref(), &item_key_aad(vault, item, epoch)?)?;
    let body = vsp::seal(item_key.as_ref(), plaintext, &item_aad(vault, item)?)?;
    Ok(ItemV2 { v: 2, e: epoch, k: SealedKey { n: k.n, c: k.c }, n: body.n, c: body.c })
}

pub fn seal_item_json(vault_key: &[u8], epoch: u64, vault: &str, item: &str, value: &Value) -> Result<ItemV2, Error> {
    let json = Zeroizing::new(serde_json::to_vec(value).map_err(|e| Error::Json(e.to_string()))?);
    seal_item(vault_key, epoch, vault, item, &json)
}
