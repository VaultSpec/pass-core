//! Changing the password that unlocks the vault, the second password, recovery with the recovery key, and deleting
//! the Pass account (api.md "Password, recovery, deletion"). Same steps as pass-FE `lib/store.ts`.
//!
//! Every change seals the same account key under the new password, so vault data never changes. Other devices are
//! signed out, and a PIN set with the old password should be set again ([`crate::quick::reseal_after_password`]).

use zeroize::Zeroizing;

use crate::api::{AccountProof, PassAccount, PassClient, Session, StartAgain, UnlockMode};
use crate::encoding::b64;
use crate::error::Error;
use crate::unlock::{self, Unlocked};
use crate::vsp::{self, aad, Kdf, DEFAULT_KDF};

/// The shortest second password, unless an organisation's policy asks for more.
pub const SECOND_PASSWORD_MIN: usize = 10;

/// Checks `current` against the account, as the server would: a wrong one is `Error::Decrypt`.
fn current_auth_key(account: &PassAccount, current: &str) -> Result<String, Error> {
    unlock::with_password(account, current)?;
    vsp::auth_key_for(current, &account.salt, &account.kdf)
}

/// Seals the account key under `new_password` for `mode`, proving `current_password` (the password that unlocks the
/// vault now). Returns the account as it now is, to save.
fn reseal(
    pass: &PassClient,
    account: &PassAccount,
    unlocked: &Unlocked,
    current_password: &str,
    new_password: &str,
    mode: UnlockMode,
    kdf: Kdf,
) -> Result<PassAccount, Error> {
    let current = current_auth_key(account, current_password)?;
    let creds = vsp::new_credentials(new_password, &unlocked.account_key, kdf)?;
    pass.change_password(&current, mode, &creds)?;
    Ok(PassAccount {
        kdf: creds.kdf,
        salt: creds.salt,
        account_key_password: creds.account_key_password,
        unlock_mode: mode,
        ..account.clone()
    })
}

/// After the account password changed at VaultSpec Cloud ([`crate::cloud::CloudClient::change_password`]): if the
/// account password unlocks the vault, seal it with the new one. With a second password nothing changes here.
pub fn account_password_changed(pass: &PassClient, account: &PassAccount, unlocked: &Unlocked, old: &str, new: &str) -> Result<PassAccount, Error> {
    match account.unlock_mode {
        UnlockMode::Account => reseal(pass, account, unlocked, old, new, UnlockMode::Account, DEFAULT_KDF),
        UnlockMode::SecondPassword => Ok(account.clone()),
    }
}

/// Adds a second password, or changes it. `current` is what unlocks the vault now (the account password, or the old
/// second password).
pub fn set_second_password(pass: &PassClient, account: &PassAccount, unlocked: &Unlocked, current: &str, second: &str, min_len: usize) -> Result<PassAccount, Error> {
    if second.chars().count() < min_len.max(SECOND_PASSWORD_MIN) {
        return Err(Error::InvalidKey("the second password is too short"));
    }
    reseal(pass, account, unlocked, current, second, UnlockMode::SecondPassword, DEFAULT_KDF)
}

/// Back to the account password. `proof` must come from checking `account_password` with Cloud first
/// ([`crate::cloud::CloudClient::account_proof`]), so the vault is never sealed with a mistyped password.
pub fn remove_second_password(pass: &PassClient, account: &PassAccount, unlocked: &Unlocked, second: &str, account_password: &str, _proof: &AccountProof) -> Result<PassAccount, Error> {
    reseal(pass, account, unlocked, second, account_password, UnlockMode::Account, DEFAULT_KDF)
}

/// Forgot the second password: replaced from this device, where the vault is open, with the account password. Signed
/// with the account's keys, so only a device with the open vault can do it.
pub fn reset_second_password(pass: &PassClient, account: &PassAccount, unlocked: &Unlocked, cloud_token: &str, proof: &AccountProof, second: &str, min_len: usize) -> Result<PassAccount, Error> {
    if second.chars().count() < min_len.max(SECOND_PASSWORD_MIN) {
        return Err(Error::InvalidKey("the second password is too short"));
    }
    let creds = vsp::new_credentials(second, &unlocked.account_key, DEFAULT_KDF)?;
    let salt = crate::encoding::unb64(&creds.salt).map_err(|_| Error::Protocol("bad salt".into()))?;
    let auth = crate::encoding::unb64(&creds.auth_key).map_err(|_| Error::Protocol("bad auth key".into()))?;
    let signature = unlocked.private_keys.sign(&vsp::reset_unlock_message(&account.user_id, &salt, &auth));
    pass.reset_second_password(cloud_token, proof, &creds, &signature)?;
    Ok(PassAccount { kdf: creds.kdf, salt: creds.salt, account_key_password: creds.account_key_password, ..account.clone() })
}

/// The vault was sealed with an earlier account password, and opened here with the account key from the VaultSpec
/// account: sealed again under the current account password, which unlocks it from now on.
pub fn reseal_after_account_change(pass: &PassClient, account: &PassAccount, unlocked: &Unlocked, cloud_token: &str, proof: &AccountProof, password: &str) -> Result<PassAccount, Error> {
    let creds = vsp::new_credentials(password, &unlocked.account_key, DEFAULT_KDF)?;
    let salt = crate::encoding::unb64(&creds.salt).map_err(|_| Error::Protocol("bad salt".into()))?;
    let auth = crate::encoding::unb64(&creds.auth_key).map_err(|_| Error::Protocol("bad auth key".into()))?;
    let signature = unlocked.private_keys.sign(&vsp::reset_unlock_message(&account.user_id, &salt, &auth));
    pass.reset_unlock(cloud_token, proof, &creds, &signature, UnlockMode::Account)?;
    Ok(PassAccount { kdf: creds.kdf, salt: creds.salt, account_key_password: creds.account_key_password, unlock_mode: UnlockMode::Account, ..account.clone() })
}

/// Recovery step 1 is done: the account key from the recovery slot, waiting for the emailed code.
pub struct RecoveryStarted {
    pub email: String,
    recovery_auth_key: String,
    account_key: Zeroizing<[u8; 32]>,
}

/// Forgot the unlock password, with no device where the vault is open: the recovery key opens the recovery slot,
/// and Pass emails a code. `invalid_credentials` means the key isn't this account's.
pub fn recover_start(pass: &PassClient, email: &str, recovery_key_text: &str) -> Result<RecoveryStarted, Error> {
    let key = vsp::recovery_key_from_text(recovery_key_text)?;
    let recovery_auth_key = b64(vsp::derive_recovery_auth_key(key.as_ref()).as_ref());
    let slot = pass.recover_start(email, &recovery_auth_key)?;
    let opened = vsp::open(key.as_ref(), &slot, aad::ACCOUNT_KEY_RECOVERY)?;
    let account_key: [u8; 32] = opened.as_slice().try_into().map_err(|_| Error::Decrypt("wrong key size"))?;
    Ok(RecoveryStarted { email: email.into(), recovery_auth_key, account_key: Zeroizing::new(account_key) })
}

/// Recovery step 2: the emailed code and a new unlock password (for `UnlockMode::Account`, check it with Cloud
/// first). Every other device is signed out; the vault opens here.
pub fn recover_finish(pass: &PassClient, started: RecoveryStarted, code: &str, password: &str, mode: UnlockMode) -> Result<(Session, Unlocked), Error> {
    let creds = vsp::new_credentials(password, &started.account_key, DEFAULT_KDF)?;
    let session = pass.recover_finish(&started.email, &started.recovery_auth_key, code, &creds, mode)?;
    let unlocked = unlock::with_account_key(&session.account, started.account_key)?;
    Ok((session, unlocked))
}

/// Deletes the Pass account with the password that unlocks the vault. The VaultSpec account stays. Then erase the
/// local store and keyring entries.
pub fn delete_account(pass: &PassClient, account: &PassAccount, password: &str) -> Result<(), Error> {
    pass.delete_account(&current_auth_key(account, password)?)
}

// ─── Start again (api.md "Start again") ──────────────────────────────────────
// The last resort, when both the unlock password and the recovery key are lost. Personal vaults are erased (also for
// the people they're shared with), every device is signed out, and organisations wait for someone to confirm the new
// keys. The web app does it; the native apps may too.

/// Step 1: what would be erased. Show it, and stop if `last_owner_of` isn't empty (they must hand over first).
pub fn start_again_check(pass: &PassClient, cloud_token: &str) -> Result<StartAgain, Error> {
    pass.start_again(cloud_token)
}

/// New keys, made after the account password was checked with Cloud. Show [`StartAgainReady::recovery_kit`] as the
/// new recovery kit before asking for the emailed code.
pub struct StartAgainReady {
    new: vsp::NewAccount,
    pub recovery_kit: Zeroizing<String>,
}

/// Step 2. `proof` must come from [`crate::cloud::CloudClient::account_proof`] with the account password, which then
/// unlocks the new vault (`unlock_mode` `account`).
pub fn start_again_prepare(account_password: &str, _proof: &AccountProof) -> Result<StartAgainReady, Error> {
    let new = vsp::create_account(account_password, DEFAULT_KDF)?;
    let recovery_kit = Zeroizing::new(vsp::recovery_key_to_text(&new.recovery_key));
    Ok(StartAgainReady { new, recovery_kit })
}

/// Step 3: the emailed code. The old keys are gone after this; the vault opens here with the new ones. Then erase
/// the local cache and PIN ([`crate::store::Store::erase_all`], [`crate::quick::forget_keyring`]) and sync from 0.
pub fn start_again_finish(pass: &PassClient, cloud_token: &str, code: &str, ready: StartAgainReady) -> Result<(Session, Unlocked), Error> {
    let session = pass.start_again_finish(cloud_token, code, &ready.new.registration)?;
    let unlocked = unlock::with_account_key(&session.account, ready.new.account_key)?;
    Ok((session, unlocked))
}
