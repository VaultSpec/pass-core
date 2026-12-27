//! Signing in to Pass after the app finished the VaultSpec account sign-in itself (Android does it with the account
//! library, phone approval included): the Pass session, setting Pass up the first time, the second password, and a
//! vault sealed under an earlier account password. Version 2 accounts also keep Pass's key in the account, so their
//! recovery key and a password changed elsewhere still open the vault.

use std::time::Instant;

use pass_core::api::{CloudSignIn, UnlockMode};
use pass_core::cloud::CloudSession;
use pass_core::passwords;
use pass_core::unlock;
use pass_core::vsp::{self, DEFAULT_KDF};
use zeroize::Zeroizing;

use crate::{PassApp, PassError, R, State, failed};

/// A finished VaultSpec account sign-in.
#[derive(uniffi::Record)]
pub struct CloudSignedIn {
    pub access_token: String,
    pub refresh_token: String,
    /// Version 2 accounts: the account's ID and key, so Pass's key can be kept in it.
    pub account: Option<AccountKeys>,
}

#[derive(uniffi::Record)]
pub struct AccountKeys {
    pub account_id: String,
    pub account_key: Vec<u8>,
    /// Pass's key as the account keeps it (the "pass" product key), already opened; None if it was never stored.
    pub pass_key: Option<Vec<u8>>,
}

#[derive(uniffi::Enum, Clone, Debug, PartialEq, Eq)]
pub enum PassStep {
    /// Signed in and unlocked.
    Done,
    /// Signed in; the vault opens with the second password: [`PassApp::unlock`].
    SecondPassword,
    /// First use of Pass by an older account: keys were made on this device. Show the recovery key, then
    /// [`PassApp::finish_setup`].
    RecoveryKit { recovery_key: String },
    /// The vault was sealed with an earlier account password (it was reset): [`PassApp::unlock_previous`].
    PreviousPassword,
}

/// The account's keys during sign-in, until Pass's key is stored in the account.
pub(crate) struct Linked {
    account_id: String,
    account_key: Zeroizing<[u8; 32]>,
    pass_key: Option<Zeroizing<[u8; 32]>>,
}

fn key32(bytes: &[u8], what: &str) -> R<Zeroizing<[u8; 32]>> {
    let k: [u8; 32] = bytes.try_into().map_err(|_| failed(&format!("{what} must be 32 bytes")))?;
    Ok(Zeroizing::new(k))
}

impl PassApp {
    /// Stores Pass's key in the VaultSpec account, if this sign-in has the account's key and it isn't there yet.
    /// Best effort: tried again at the next sign-in.
    pub(crate) fn link_pass_key(&self, s: &mut State) {
        let Some(linked) = s.linked.take() else { return };
        let Some(key) = s.unlocked.as_ref().map(|u| u.account_key.clone()) else { return };
        if linked.pass_key.as_deref() == Some(&*key) {
            return;
        }
        if let Ok((token, _)) = self.cloud_access(s) {
            let _ = self.cloud.set_product_key(&token, &linked.account_id, &linked.account_key, "pass", key.as_ref());
        }
    }

    fn set_up(&self, s: &mut State, new: &vsp::NewAccount) -> R<()> {
        let (token, _) = self.cloud_access(s)?;
        let session = self.pass.setup(&token, &new.registration)?;
        let account = session.account.clone();
        self.store.save_account(&account)?;
        s.account = Some(account.clone());
        self.check_address(s);
        let unlocked = unlock::with_account_key(&account, new.account_key.clone())?;
        self.open_with(s, unlocked, true)?;
        self.link_pass_key(s);
        Ok(())
    }
}

#[uniffi::export]
impl PassApp {
    /// Pass's side of signing in, with the account password: unlocks, or says what's next.
    pub fn sign_in_cloud(&self, signed_in: CloudSignedIn, password: String) -> R<PassStep> {
        let password = Zeroizing::new(password);
        let linked = match &signed_in.account {
            Some(a) => Some(Linked {
                account_id: a.account_id.clone(),
                account_key: key32(&a.account_key, "the account key")?,
                pass_key: a.pass_key.as_deref().map(|k| key32(k, "Pass's key")).transpose()?,
            }),
            None => None,
        };
        let mut s = self.guard();
        s.pass_setup = None;
        s.previous = None;
        s.linked = None;
        s.address = None;
        s.address_checked = false;
        let version2 = linked.is_some();
        self.keep_cloud(&CloudSession { access_token: signed_in.access_token.clone(), refresh_token: signed_in.refresh_token.clone() }, version2);
        s.cloud_access = Some((signed_in.access_token.clone(), Instant::now()));

        let session = match self.pass.sign_in(&signed_in.access_token)? {
            CloudSignIn::SetupRequired { .. } => {
                let new = vsp::create_account(&password, DEFAULT_KDF)?;
                if version2 {
                    // The account's recovery key reaches the vault through the account, so there's no second kit
                    s.linked = linked;
                    self.set_up(&mut s, &new)?;
                    return Ok(PassStep::Done);
                }
                let recovery_key = vsp::recovery_key_to_text(&new.recovery_key).to_string();
                s.pass_setup = Some(new);
                return Ok(PassStep::RecoveryKit { recovery_key });
            }
            CloudSignIn::SignedIn { session, .. } => session,
        };
        let account = session.account.clone();
        self.store.save_account(&account)?;
        s.account = Some(account.clone());
        s.pending = None;
        self.check_address(&mut s);
        if account.unlock_mode == UnlockMode::SecondPassword {
            s.linked = linked;
            return Ok(PassStep::SecondPassword);
        }
        match unlock::with_password(&account, &password) {
            Ok(unlocked) => {
                self.open_with(&mut s, unlocked, true)?;
                s.linked = linked;
                self.link_pass_key(&mut s);
                Ok(PassStep::Done)
            }
            Err(pass_core::Error::Decrypt(_)) => {
                // Changed since the vault was last sealed with it: the account's copy of Pass's key opens it
                if let Some(key) = linked.as_ref().and_then(|l| l.pass_key.clone()) {
                    let unlocked = unlock::with_account_key(&account, key)?;
                    let proof = self.cloud.account_proof(true, &signed_in.access_token, &password)?;
                    let updated = passwords::reseal_after_account_change(&self.pass, &account, &unlocked, &signed_in.access_token, &proof, &password)?;
                    self.replace_account(&mut s, updated)?;
                    self.open_with(&mut s, unlocked, true)?;
                    s.linked = linked;
                    self.link_pass_key(&mut s);
                    return Ok(PassStep::Done);
                }
                s.linked = linked;
                s.previous = Some(password);
                Ok(PassStep::PreviousPassword)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// After the recovery kit: creates the Pass account and opens it. Can be called again if it failed.
    pub fn finish_setup(&self) -> R<()> {
        let mut s = self.guard();
        let new = s.pass_setup.take().ok_or_else(|| failed("Start signing in again."))?;
        if let Err(e) = self.set_up(&mut s, &new) {
            s.pass_setup = Some(new);
            return Err(e);
        }
        Ok(())
    }

    /// The account password from before it was reset: opens the vault and seals it again under the current one.
    pub fn unlock_previous(&self, previous: String) -> R<()> {
        let previous = Zeroizing::new(previous);
        let mut s = self.guard();
        let current = s.previous.clone().ok_or_else(|| failed("Start signing in again."))?;
        let account = s.account.clone().ok_or(PassError::SignedOut)?;
        let unlocked = unlock::with_password(&account, &previous)?;
        let updated = passwords::account_password_changed(&self.pass, &account, &unlocked, &previous, &current)?;
        self.replace_account(&mut s, updated)?;
        self.open_with(&mut s, unlocked, true)?;
        s.previous = None;
        self.link_pass_key(&mut s);
        Ok(())
    }

    /// Leaves a sign-in that isn't finished: nothing of it stays on this device.
    pub fn cancel_sign_in(&self) -> R<()> {
        let unlocked = {
            let mut s = self.guard();
            s.pending = None;
            s.pass_setup = None;
            s.previous = None;
            s.linked = None;
            s.unlocked.is_some()
        };
        if unlocked { Ok(()) } else { self.sign_out() }
    }
}
