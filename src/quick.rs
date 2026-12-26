//! Unlocking with a PIN or a fingerprint in the desktop apps. Same format as pass-FE `lib/pin.ts` (the Tauri apps), so
//! someone moving to the native app keeps their PIN.
//!
//! - The account key is sealed under a key from the PIN (Argon2id, then HKDF and AES-256-GCM). The password,
//!   masterKey and encKey are never kept.
//! - Where that seal lives is the person's choice ([`PinMode`]): in memory while Pass is open, or also in the system
//!   keyring (Secret Service, Credential Manager) so the PIN opens Pass when it starts.
//! - So that a password unlock can seal the key again without asking for the PIN, the PIN is kept sealed under the
//!   account key ([`PinSaved::pin_box`]).
//! - After [`PIN_TRIES`] wrong PINs the seal is dropped and the password is needed.
//! - Fingerprint unlock sits on top of a PIN: the account key sealed under a random key kept beside it. Nothing there
//!   needs guessing; what protects it is the keyring and the app asking the fingerprint reader first.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::encoding::{b64, random, unb64};
use crate::error::Error;
use crate::vsp::{self, Envelope, Kdf, DEFAULT_KDF};

pub const PIN_MIN: usize = 6;
pub const PIN_MAX: usize = 12;
pub const PIN_TRIES: u32 = 5;

fn seal_aad(user_id: &str) -> String {
    format!("vsp:v1:pin-unlock:{user_id}")
}
fn box_aad(user_id: &str) -> String {
    format!("vsp:v1:pin:{user_id}")
}
fn fingerprint_aad(user_id: &str) -> String {
    format!("vsp:v1:fingerprint-unlock:{user_id}")
}

/// Keyring entry names, the same as the Tauri apps use.
pub fn pin_secret_name(user_id: &str) -> String {
    format!("pin:{user_id}")
}
pub fn fingerprint_secret_name(user_id: &str) -> String {
    format!("fp:{user_id}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PinMode {
    /// "While Pass is open": in memory only. Quitting forgets it; the next password unlock seals it again.
    Open,
    /// "Also when Pass starts": in the system keyring as well.
    Start,
}

/// The account key, sealed under the PIN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinSeal {
    pub v: u32,
    pub salt: String,
    pub kdf: Kdf,
    pub sealed: Envelope,
    pub tries: u32,
}

/// Kept with the app's saved settings: the choice, the PIN sealed under the account key, and fingerprint on or off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinSaved {
    pub v: u32,
    pub mode: PinMode,
    #[serde(rename = "box")]
    pub pin_box: Envelope,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fingerprint: bool,
}

/// The account key for fingerprint unlock, sealed under the random key `k` kept beside it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FingerprintSeal {
    pub v: u32,
    pub k: String,
    pub sealed: Envelope,
}

impl std::fmt::Debug for FingerprintSeal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FingerprintSeal").field("v", &self.v).finish_non_exhaustive()
    }
}

/// 6 to 12 digits.
pub fn valid_pin(pin: &str) -> bool {
    (PIN_MIN..=PIN_MAX).contains(&pin.len()) && pin.bytes().all(|b| b.is_ascii_digit())
}

fn pin_key(pin: &str, salt: &[u8], kdf: &Kdf) -> Result<Zeroizing<[u8; 32]>, Error> {
    // The PIN is digits only, so the password's NFC step changes nothing
    let stretched = vsp::derive_master_key(pin, salt, kdf)?;
    Ok(vsp::hkdf(stretched.as_ref(), "vsp:v1:pin-key"))
}

pub fn seal_with_pin(pin: &str, account_key: &[u8; 32], user_id: &str) -> Result<PinSeal, Error> {
    seal_with_pin_kdf(pin, account_key, user_id, DEFAULT_KDF)
}

pub fn seal_with_pin_kdf(pin: &str, account_key: &[u8; 32], user_id: &str, kdf: Kdf) -> Result<PinSeal, Error> {
    if !valid_pin(pin) {
        return Err(Error::InvalidKey("a PIN is 6 to 12 digits"));
    }
    let salt: [u8; 16] = random();
    let sealed = vsp::seal(pin_key(pin, &salt, &kdf)?.as_ref(), account_key, &seal_aad(user_id))?;
    Ok(PinSeal { v: 1, salt: b64(&salt), kdf, sealed, tries: 0 })
}

/// The account key, or `Error::Decrypt` for a wrong PIN. Use [`try_pin`] to count tries.
pub fn open_with_pin(pin: &str, seal: &PinSeal, user_id: &str) -> Result<Zeroizing<[u8; 32]>, Error> {
    if seal.v != 1 {
        return Err(Error::Decrypt("unsupported PIN seal"));
    }
    let salt = unb64(&seal.salt).map_err(|_| Error::Decrypt("bad PIN seal"))?;
    let key = vsp::open(pin_key(pin, &salt, &seal.kdf)?.as_ref(), &seal.sealed, &seal_aad(user_id))?;
    let key: [u8; 32] = key.as_slice().try_into().map_err(|_| Error::Decrypt("wrong key size"))?;
    Ok(Zeroizing::new(key))
}

pub enum PinAttempt {
    Opened(Zeroizing<[u8; 32]>),
    /// Wrong PIN; save the seal again (its `tries` went up).
    Wrong { left: u32 },
    /// That was the last try: delete the seal (memory and keyring) and ask for the password.
    Locked,
}

/// Opens with the PIN, counting wrong tries in the seal. A right PIN resets the count.
pub fn try_pin(pin: &str, seal: &mut PinSeal, user_id: &str) -> Result<PinAttempt, Error> {
    if seal.tries >= PIN_TRIES {
        return Ok(PinAttempt::Locked);
    }
    match open_with_pin(pin, seal, user_id) {
        Ok(key) => {
            seal.tries = 0;
            Ok(PinAttempt::Opened(key))
        }
        Err(Error::Decrypt(_)) => {
            seal.tries += 1;
            if seal.tries >= PIN_TRIES { Ok(PinAttempt::Locked) } else { Ok(PinAttempt::Wrong { left: PIN_TRIES - seal.tries }) }
        }
        Err(e) => Err(e),
    }
}

/// The PIN sealed under the account key, so a password unlock can seal the account key under it again.
pub fn box_pin(account_key: &[u8; 32], user_id: &str, pin: &str) -> Result<Envelope, Error> {
    vsp::seal(vsp::hkdf(account_key, &box_aad(user_id)).as_ref(), pin.as_bytes(), &box_aad(user_id))
}

pub fn unbox_pin(account_key: &[u8; 32], user_id: &str, pin_box: &Envelope) -> Result<Zeroizing<String>, Error> {
    let bytes = vsp::open(vsp::hkdf(account_key, &box_aad(user_id)).as_ref(), pin_box, &box_aad(user_id))?;
    String::from_utf8(bytes.to_vec()).map(Zeroizing::new).map_err(|_| Error::Decrypt("PIN isn't text"))
}

pub fn seal_for_fingerprint(account_key: &[u8; 32], user_id: &str) -> Result<FingerprintSeal, Error> {
    let k = Zeroizing::new(random::<32>());
    Ok(FingerprintSeal { v: 1, k: b64(k.as_ref()), sealed: vsp::seal(k.as_ref(), account_key, &fingerprint_aad(user_id))? })
}

/// Call only after the fingerprint reader said yes.
pub fn open_fingerprint_seal(seal: &FingerprintSeal, user_id: &str) -> Result<Zeroizing<[u8; 32]>, Error> {
    if seal.v != 1 {
        return Err(Error::Decrypt("unsupported fingerprint seal"));
    }
    let k = Zeroizing::new(unb64(&seal.k).map_err(|_| Error::Decrypt("bad fingerprint seal"))?);
    let key = vsp::open(&k, &seal.sealed, &fingerprint_aad(user_id))?;
    let key: [u8; 32] = key.as_slice().try_into().map_err(|_| Error::Decrypt("wrong key size"))?;
    Ok(Zeroizing::new(key))
}

/// The system keyring, provided by each app: Secret Service on Linux, Credential Manager on Windows.
pub trait SecretStore: Send + Sync {
    fn get(&self, name: &str) -> Result<Option<String>, Error>;
    fn set(&self, name: &str, value: &str) -> Result<(), Error>;
    fn delete(&self, name: &str) -> Result<(), Error>;
}

/// A PIN set up or changed after a password (or PIN) unlock: the seal to keep (in memory, and in the keyring with
/// [`PinMode::Start`]) and the saved settings. With `fingerprint`, a fingerprint seal is made too.
pub struct PinSetup {
    pub seal: PinSeal,
    pub saved: PinSaved,
    pub fingerprint: Option<FingerprintSeal>,
}

pub fn set_up_pin(pin: &str, mode: PinMode, fingerprint: bool, account_key: &[u8; 32], user_id: &str) -> Result<PinSetup, Error> {
    Ok(PinSetup {
        seal: seal_with_pin(pin, account_key, user_id)?,
        saved: PinSaved { v: 1, mode, pin_box: box_pin(account_key, user_id, pin)?, fingerprint },
        fingerprint: if fingerprint { Some(seal_for_fingerprint(account_key, user_id)?) } else { None },
    })
}

/// After a password unlock: seals the account key under the saved PIN again, with no PIN prompt (a quit, a reboot or
/// too many wrong tries dropped the old seal).
pub fn reseal_after_password(saved: &PinSaved, account_key: &[u8; 32], user_id: &str) -> Result<PinSetup, Error> {
    let pin = unbox_pin(account_key, user_id, &saved.pin_box)?;
    set_up_pin(&pin, saved.mode, saved.fingerprint, account_key, user_id)
}

/// Keeps the seals in the keyring ([`PinMode::Start`]) or removes them from it ([`PinMode::Open`]).
pub fn store_in_keyring(keyring: &dyn SecretStore, setup: &PinSetup, user_id: &str) -> Result<(), Error> {
    if setup.saved.mode == PinMode::Start {
        keyring.set(&pin_secret_name(user_id), &to_json(&setup.seal)?)?;
        match &setup.fingerprint {
            Some(fp) => keyring.set(&fingerprint_secret_name(user_id), &Zeroizing::new(to_json(fp)?))?,
            None => keyring.delete(&fingerprint_secret_name(user_id))?,
        }
    } else {
        forget_keyring(keyring, user_id)?;
    }
    Ok(())
}

/// Turning PIN unlock off, signing out, or too many wrong tries.
pub fn forget_keyring(keyring: &dyn SecretStore, user_id: &str) -> Result<(), Error> {
    keyring.delete(&pin_secret_name(user_id))?;
    keyring.delete(&fingerprint_secret_name(user_id))
}

/// The seals from the keyring when Pass starts. A damaged entry reads as none.
pub fn load_from_keyring(keyring: &dyn SecretStore, user_id: &str) -> Result<(Option<PinSeal>, Option<FingerprintSeal>), Error> {
    let pin = keyring.get(&pin_secret_name(user_id))?.and_then(|t| serde_json::from_str::<PinSeal>(&t).ok()).filter(|s| s.v == 1);
    let fp = keyring
        .get(&fingerprint_secret_name(user_id))?
        .map(Zeroizing::new)
        .and_then(|t| serde_json::from_str::<FingerprintSeal>(&t).ok())
        .filter(|s| s.v == 1);
    Ok((pin, fp))
}

fn to_json<T: Serialize>(value: &T) -> Result<String, Error> {
    serde_json::to_string(value).map_err(|e| Error::Json(e.to_string()))
}
