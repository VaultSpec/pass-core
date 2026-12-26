//! Files on items (protocol §6 "Attachments", api.md "Attachments"). Each file has its own key, kept only in the sealed
//! item, and goes to storage encrypted; the server sees only its encrypted size.
//!
//! Saving an item with new files: [`upload`] each, then save the item with them in its `attachments`
//! ([`crate::payload::Payload::set_attachments`]). If the save fails or is cancelled, [`delete`] what was uploaded.
//! Removing a file: save the item without it, then [`delete`] it ([`removed`] says which).

use std::fmt;
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Map;
use zeroize::Zeroizing;

use crate::api::PassClient;
use crate::edit::new_id;
use crate::encoding::{b64, random, unb64};
use crate::error::Error;
use crate::store::Cache;
use crate::vsp::{self, ATTACHMENT_MAX_BYTES, ATTACHMENT_OVERHEAD};

/// At most this many files on one item.
pub const MAX_FILES: usize = 50;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attachment {
    pub id: String,
    pub name: String,
    pub mime: String,
    /// Bytes before encryption.
    pub size: u64,
    /// The file's own key, base64url.
    pub key: String,
    /// Keys from newer apps, kept as they are.
    #[serde(flatten)]
    pub extra: Map<String, serde_json::Value>,
}

impl fmt::Debug for Attachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Attachment").field("id", &self.id).field("name", &self.name).field("mime", &self.mime).field("size", &self.size).finish_non_exhaustive()
    }
}

fn can_edit(cache: &Cache, vault_id: &str) -> Result<(), Error> {
    let v = cache.vaults.get(vault_id).ok_or(Error::NotFound("vault"))?;
    if v.effective_role().rank() < crate::api::Role::Editor.rank() {
        return Err(Error::Forbidden);
    }
    Ok(())
}

/// Encrypts and uploads one file for `item_id` (which needn't exist yet). Returns its entry for the item.
pub fn upload(pass: &PassClient, cache: &Cache, vault_id: &str, item_id: &str, name: &str, mime: &str, bytes: &[u8]) -> Result<Attachment, Error> {
    can_edit(cache, vault_id)?;
    if bytes.len() > ATTACHMENT_MAX_BYTES {
        return Err(Error::InvalidKey("files can be up to 25 MB"));
    }
    let id = new_id();
    let key = Zeroizing::new(random::<32>());
    let blob = vsp::encrypt_attachment(key.as_ref(), bytes, &id)?;
    let slot = pass.reserve_attachment(vault_id, item_id, &id, blob.len())?;
    let done = pass.upload(&slot, &blob).and_then(|_| complete(pass, vault_id, &id));
    if let Err(e) = done {
        let _ = pass.delete_attachment(vault_id, &id);
        return Err(e);
    }
    let mime = if mime.trim().is_empty() { "application/octet-stream" } else { mime.trim() };
    Ok(Attachment { id, name: name.trim().into(), mime: mime.into(), size: bytes.len() as u64, key: b64(key.as_ref()), extra: Map::new() })
}

/// Storage may take a moment to show the upload: `upload_missing` is retried a few times.
fn complete(pass: &PassClient, vault_id: &str, id: &str) -> Result<(), Error> {
    let mut wait = Duration::from_millis(500);
    for attempt in 0..4 {
        match pass.complete_attachment(vault_id, id) {
            Err(e) if e.code() == Some("upload_missing") && attempt < 3 => {
                thread::sleep(wait);
                wait *= 2;
            }
            other => return other,
        }
    }
    unreachable!()
}

/// Downloads and decrypts a file. Refuses one whose size or contents aren't what the item says.
pub fn download(pass: &PassClient, vault_id: &str, file: &Attachment) -> Result<Zeroizing<Vec<u8>>, Error> {
    let key = Zeroizing::new(unb64(&file.key).map_err(|_| Error::Decrypt("bad file key"))?);
    if key.len() != 32 {
        return Err(Error::Decrypt("bad file key"));
    }
    let link = pass.attachment_link(vault_id, &file.id)?;
    let expected = file.size as usize + ATTACHMENT_OVERHEAD;
    if link.size as usize != expected {
        return Err(Error::Decrypt("the file isn't the size the item says"));
    }
    let blob = pass.download(&link)?;
    if blob.len() != expected {
        return Err(Error::Decrypt("the file isn't the size the item says"));
    }
    vsp::decrypt_attachment(&key, &blob, &file.id)
}

pub fn delete(pass: &PassClient, cache: &Cache, vault_id: &str, id: &str) -> Result<(), Error> {
    can_edit(cache, vault_id)?;
    match pass.delete_attachment(vault_id, id) {
        Err(Error::Api(e)) if e.status == 404 => Ok(()),
        other => other,
    }
}

/// Files in `before` that `after` no longer has: delete them once the item is saved.
pub fn removed(before: &[Attachment], after: &[Attachment]) -> Vec<String> {
    before.iter().filter(|b| !after.iter().any(|a| a.id == b.id)).map(|b| b.id.clone()).collect()
}
