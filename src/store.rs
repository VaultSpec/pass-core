//! What the device keeps between runs, so it opens and unlocks offline. Same contents as the Mac app's
//! `LocalStore` (the account's key envelopes and the last sync), but desktops have no per-file data protection, so
//! the cache is sealed once more, with a key derived from the account key:
//!
//! - `account.json`: the Pass account as the server sent it (salt, KDF settings, sealed keys). Needed before
//!   unlocking, and no more revealing than what the server stores.
//! - `cache.vsp`: the last sync (vaults, items, organisations, revision), sealed under
//!   HKDF(accountKey, "vsp:v1:local-cache") with AAD `vsp:v1:local-cache:<user_id>`. Without the vault open, not even
//!   how many vaults or items there are can be read from it.
//!
//! Files are written atomically (temporary file, fsync, rename) and, on Unix, readable only by the user.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::api::{PassAccount, PassClient, RemoteItem, RemoteVault, Role, SyncResult};
use crate::error::Error;
use crate::items;
use crate::unlock::Unlocked;
use crate::vsp::{self, Envelope};

const ACCOUNT_FILE: &str = "account.json";
const CACHE_FILE: &str = "cache.vsp";
const PIN_FILE: &str = "pin.json";
/// The VaultSpec account's main address, for showing.
const ADDRESS_FILE: &str = "address.json";
/// Bumped when the cache's shape changes; an older or newer cache is dropped and synced again from 0.
const CACHE_FORMAT: u32 = 1;

/// The last sync, still encrypted item by item. Applied the way the Mac app's `LocalStore.Cache` is.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cache {
    pub revision: u64,
    pub vaults: BTreeMap<String, RemoteVault>,
    pub items: BTreeMap<String, RemoteItem>,
    #[serde(default)]
    pub orgs: Vec<Value>,
    #[serde(default)]
    pub personal_key_changes: bool,
    /// The highest key epoch accepted for each vault; a lower one is refused ([`crate::rotate::check_before_writing`]).
    #[serde(default)]
    pub accepted_epochs: BTreeMap<String, u64>,
    /// Each person's key hash, remembered the first time ([`crate::rotate::check_pin`]).
    #[serde(default)]
    pub key_pins: BTreeMap<String, String>,
    /// Each organisation's signed log as this device last checked it, and the first entry's hash from the invite.
    #[serde(default)]
    pub org_pins: BTreeMap<String, crate::share::OrgPin>,
    /// The SSH agent's settings and activity log, kept on this device only.
    #[serde(default)]
    pub ssh: crate::ssh::policy::Saved,
    /// Agent access (grants, development vaults, known agents) and its activity log, kept on this device only.
    #[serde(default)]
    pub developer: crate::control::Saved,
}

impl Cache {
    /// Applies one whole sync result (every page joined): a full result replaces everything; otherwise tombstones
    /// drop vaults (with their items) and items.
    pub fn apply(&mut self, result: SyncResult) {
        if result.full {
            self.vaults.clear();
            self.items.clear();
        }
        for vault in result.vaults {
            if vault.deleted {
                self.items.retain(|_, item| item.vault_id != vault.id);
                self.vaults.remove(&vault.id);
            } else {
                self.vaults.insert(vault.id.clone(), vault);
            }
        }
        for item in result.items {
            if item.deleted {
                self.items.remove(&item.id);
            } else {
                self.items.insert(item.id.clone(), item);
            }
        }
        self.orgs = result.orgs;
        self.personal_key_changes = result.personal_key_changes;
        self.revision = result.revision;
    }

    /// Opens every vault and item it can. One that won't open is listed in `problems`, and the rest still show.
    pub fn open(&self, unlocked: &Unlocked) -> Opened {
        let mut out = Opened::default();
        let mut keys: BTreeMap<&str, (Zeroizing<Vec<u8>>, u64)> = BTreeMap::new();
        let teams = crate::org::my_teams(&self.orgs);
        for vault in self.vaults.values() {
            let key = match items::open_vault_key(unlocked, vault, &teams) {
                Ok(k) => k,
                Err(e) => {
                    out.problems.push(Problem { vault_id: vault.id.clone(), item_id: None, error: e });
                    continue;
                }
            };
            let metadata = match items::open_vault_metadata(&key, vault) {
                Ok(m) => m.unwrap_or(Value::Null),
                Err(e) => {
                    out.problems.push(Problem { vault_id: vault.id.clone(), item_id: None, error: e });
                    Value::Null
                }
            };
            out.vaults.push(OpenVault {
                id: vault.id.clone(),
                role: vault.effective_role(),
                key_epoch: vault.key_epoch,
                org_id: vault.org_id.clone(),
                metadata,
            });
            keys.insert(vault.id.as_str(), (key, vault.key_epoch));
        }
        for item in self.items.values() {
            let (Some((key, epoch)), Some(data)) = (keys.get(item.vault_id.as_str()), item.data.as_ref()) else { continue };
            match items::open_item_json(key, *epoch, &item.vault_id, &item.id, data) {
                Ok(payload) => out.items.push(OpenItem {
                    id: item.id.clone(),
                    vault_id: item.vault_id.clone(),
                    version: item.version,
                    updated_at: item.updated_at.clone(),
                    payload,
                }),
                Err(e) => out.problems.push(Problem { vault_id: item.vault_id.clone(), item_id: Some(item.id.clone()), error: e }),
            }
        }
        out
    }
}

/// A vault opened on this device. `metadata` holds its name and the rest of what the vault's owner set.
#[derive(Debug, Clone, PartialEq)]
pub struct OpenVault {
    pub id: String,
    pub role: Role,
    pub key_epoch: u64,
    pub org_id: Option<String>,
    pub metadata: Value,
}

/// An item's payload (`{"type": "login", "title": …}`), with what's needed to save it again.
#[derive(Debug, Clone, PartialEq)]
pub struct OpenItem {
    pub id: String,
    pub vault_id: String,
    pub version: u64,
    pub updated_at: String,
    pub payload: Value,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Problem {
    pub vault_id: String,
    pub item_id: Option<String>,
    pub error: Error,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Opened {
    pub vaults: Vec<OpenVault>,
    pub items: Vec<OpenItem>,
    pub problems: Vec<Problem>,
}

#[derive(Serialize, Deserialize)]
struct SealedCache {
    format: u32,
    cache: Cache,
}

/// The app's folder of local files.
pub struct Store {
    dir: PathBuf,
}

/// `$XDG_DATA_HOME/vaultspec-pass` (or `~/.local/share/vaultspec-pass`) on Linux, `%LOCALAPPDATA%\VaultSpec\Pass`
/// on Windows.
pub fn default_dir() -> Option<PathBuf> {
    if cfg!(windows) {
        return std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("VaultSpec").join("Pass"));
    }
    let data = std::env::var_os("XDG_DATA_HOME")
        .filter(|d| !d.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("share")))?;
    Some(data.join("vaultspec-pass"))
}

fn io(e: std::io::Error) -> Error {
    Error::Storage(e.to_string())
}

fn cache_key(account_key: &[u8]) -> Zeroizing<[u8; 32]> {
    vsp::hkdf(account_key, "vsp:v1:local-cache")
}

fn cache_aad(user_id: &str) -> String {
    format!("vsp:v1:local-cache:{user_id}")
}

impl Store {
    /// Opens (and makes, if needed) the folder.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Store, Error> {
        let store = Store { dir: dir.into() };
        store.make_dir()?;
        Ok(store)
    }

    /// The folder, private to this user. Made again after signing out erased it, for the next sign-in.
    fn make_dir(&self) -> Result<(), Error> {
        fs::create_dir_all(&self.dir).map_err(io)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700)).map_err(io)?;
        }
        Ok(())
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Writes beside the target, flushes to disk, then renames over it, so a crash leaves the old file or the new.
    fn write(&self, name: &str, bytes: &[u8]) -> Result<(), Error> {
        if !self.dir.is_dir() {
            self.make_dir()?;
        }
        let path = self.dir.join(name);
        let tmp = self.dir.join(format!(".{name}.tmp"));
        {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp).map_err(io)?;
            f.write_all(bytes).map_err(io)?;
            f.sync_all().map_err(io)?;
        }
        fs::rename(&tmp, &path).map_err(io)?;
        #[cfg(unix)]
        if let Ok(d) = fs::File::open(&self.dir) {
            let _ = d.sync_all();
        }
        Ok(())
    }

    fn read(&self, name: &str) -> Result<Option<Vec<u8>>, Error> {
        match fs::read(self.dir.join(name)) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io(e)),
        }
    }

    pub fn load_account(&self) -> Result<Option<PassAccount>, Error> {
        self.read(ACCOUNT_FILE)?
            .map(|b| serde_json::from_slice(&b).map_err(|e| Error::Storage(format!("account.json: {e}"))))
            .transpose()
    }

    pub fn save_account(&self, account: &PassAccount) -> Result<(), Error> {
        self.write(ACCOUNT_FILE, &serde_json::to_vec_pretty(account).map_err(|e| Error::Json(e.to_string()))?)
    }

    /// The VaultSpec account's main address, kept for `user_id`: what the apps show instead of the account's email once
    /// it has a username. The email stays what Pass knows the account by.
    pub fn load_address(&self, user_id: &str) -> Option<String> {
        let v: serde_json::Value = serde_json::from_slice(&self.read(ADDRESS_FILE).ok()??).ok()?;
        (v["user_id"].as_str() == Some(user_id)).then(|| v["address"].as_str().map(String::from)).flatten()
    }

    pub fn save_address(&self, user_id: &str, address: Option<&str>) -> Result<(), Error> {
        let v = serde_json::json!({ "user_id": user_id, "address": address });
        self.write(ADDRESS_FILE, &serde_json::to_vec_pretty(&v).map_err(|e| Error::Json(e.to_string()))?)
    }

    /// The PIN settings ([`crate::quick::PinSaved`]): the choice, and the PIN sealed under the account key.
    pub fn load_pin_saved(&self) -> Result<Option<crate::quick::PinSaved>, Error> {
        Ok(self.read(PIN_FILE)?.and_then(|b| serde_json::from_slice::<crate::quick::PinSaved>(&b).ok()).filter(|p| p.v == 1))
    }

    pub fn save_pin_saved(&self, saved: &crate::quick::PinSaved) -> Result<(), Error> {
        self.write(PIN_FILE, &serde_json::to_vec_pretty(saved).map_err(|e| Error::Json(e.to_string()))?)
    }

    /// Turning PIN unlock off.
    pub fn delete_pin_saved(&self) -> Result<(), Error> {
        match fs::remove_file(self.dir.join(PIN_FILE)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(io(e)),
            _ => Ok(()),
        }
    }

    /// The cache for this account. Missing, from another format, or from another account: empty, so the next sync
    /// starts from 0. Altered or sealed with another key: an error, and nothing is trusted from it.
    pub fn load_cache(&self, unlocked: &Unlocked) -> Result<Cache, Error> {
        let Some(bytes) = self.read(CACHE_FILE)? else { return Ok(Cache::default()) };
        let envelope: Envelope = serde_json::from_slice(&bytes).map_err(|e| Error::Storage(format!("cache.vsp: {e}")))?;
        let plain = vsp::open(cache_key(unlocked.account_key.as_ref()).as_ref(), &envelope, &cache_aad(&unlocked.user_id))?;
        match serde_json::from_slice::<SealedCache>(&plain) {
            Ok(s) if s.format == CACHE_FORMAT => Ok(s.cache),
            _ => Ok(Cache::default()),
        }
    }

    pub fn save_cache(&self, unlocked: &Unlocked, cache: &Cache) -> Result<(), Error> {
        let json = Zeroizing::new(
            serde_json::to_vec(&SealedCache { format: CACHE_FORMAT, cache: cache.clone() })
                .map_err(|e| Error::Json(e.to_string()))?,
        );
        let envelope = vsp::seal(cache_key(unlocked.account_key.as_ref()).as_ref(), &json, &cache_aad(&unlocked.user_id))?;
        self.write(CACHE_FILE, &serde_json::to_vec(&envelope).map_err(|e| Error::Json(e.to_string()))?)
    }

    /// Fetches what changed since the cache's revision, applies it and saves the cache, in that order: the new
    /// revision is stored only with everything it covers.
    pub fn sync(&self, pass: &PassClient, unlocked: &Unlocked) -> Result<Cache, Error> {
        let mut cache = self.load_cache(unlocked).unwrap_or_default();
        let result = pass.sync(cache.revision)?;
        cache.apply(result);
        self.save_cache(unlocked, &cache)?;
        Ok(cache)
    }

    /// Signing out removes everything this device stored. (Keyring entries are the app's to remove.)
    pub fn erase_all(&self) -> Result<(), Error> {
        match fs::remove_dir_all(&self.dir) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io(e)),
        }
    }
}
