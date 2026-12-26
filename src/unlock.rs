//! Opening a Pass account on this device (api.md "Sign in" step 3): the password (or a key kept in the keyring, or
//! the product key from the VaultSpec account) opens the account key, which opens the private keys.

use zeroize::Zeroizing;

use crate::api::PassAccount;
use crate::encoding::unb64;
use crate::error::Error;
use crate::vsp::{self, PrivateKeys, PublicKeys};

/// An open vault: everything needed to read and change it. Lives only in memory.
pub struct Unlocked {
    pub user_id: String,
    /// The version of this person's key pairs; wrapped keys are bound to it (protocol §8.1).
    pub key_version: u64,
    pub account_key: Zeroizing<[u8; 32]>,
    pub private_keys: PrivateKeys,
    pub public_keys: PublicKeys,
}

/// With the password `account.unlock_mode` names. A wrong password is `Error::Decrypt`.
pub fn with_password(account: &PassAccount, password: &str) -> Result<Unlocked, Error> {
    let salt = unb64(&account.salt).map_err(|_| Error::Protocol("bad salt".into()))?;
    let account_key = vsp::open_account_key(password, &salt, &account.kdf, &account.account_key_password)?;
    with_account_key(account, account_key)
}

/// With the account key itself: from the keyring after a PIN or fingerprint, or the VaultSpec account's "pass"
/// product key ([`crate::cloud::SignedIn::product_key`]).
pub fn with_account_key(account: &PassAccount, account_key: Zeroizing<[u8; 32]>) -> Result<Unlocked, Error> {
    let private_keys = vsp::open_private_keys(account_key.as_ref(), &account.private_keys)?;
    let public_keys = private_keys.public_keys();
    // The server's copy of the public keys must be ours, or vaults would be shared to keys we don't hold
    if public_keys.to_json() != account.public_keys {
        return Err(Error::InvalidKey("public keys don't match the private keys"));
    }
    Ok(Unlocked { user_id: account.user_id.clone(), key_version: account.key_version.max(1), account_key, private_keys, public_keys })
}
