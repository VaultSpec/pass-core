//! Signing in to the VaultSpec account at VaultSpec Cloud: version 2 (OPAQUE, from the `vaultspec-account` crate, so
//! the password never leaves the device) and the version 1 fallback (password and an emailed or authenticator code).
//! Same flows as pass-FE `web/src/account/client.ts` and `lib/api.ts` `cloud`.

use std::collections::BTreeMap;

use rand08::rngs::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use vaultspec_account as account;
use zeroize::Zeroizing;

use crate::error::Error;
use crate::http::Http;

pub const PRODUCTION: &str = "https://api.vaultspec.in";

/// Addresses on VaultSpec's own domains are version 2 names; any other email can only be a version 1 account.
pub const DOMAINS: [&str; 2] = ["vaultspecmail.com", "vaultspec.me"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudSession {
    pub access_token: String,
    pub refresh_token: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Address {
    pub id: String,
    pub address: String,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub main: bool,
}

/// A version 2 account, as Cloud returns it. Fields the core doesn't use are left out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Account {
    pub id: String,
    pub version: u8,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub addresses: Vec<Address>,
    #[serde(default)]
    pub password_slot: Option<account::Envelope>,
    #[serde(default)]
    pub product_keys: BTreeMap<String, account::Envelope>,
}

impl Account {
    pub fn main_address(&self) -> Option<&str> {
        self.addresses.iter().find(|a| a.main).map(|a| a.address.as_str())
    }

    /// What to show as the account: its main address once it has a username (accounts moved over before that keep
    /// showing their email).
    pub fn shown_address(&self) -> Option<&str> {
        self.username.as_ref()?;
        self.addresses.iter().find(|a| a.main && a.active).map(|a| a.address.as_str())
    }
}

/// Signed in and unlocked: the session, the account, and its account key opened on this device.
pub struct SignedIn {
    pub session: CloudSession,
    pub account: Account,
    pub account_key: Zeroizing<[u8; 32]>,
}

impl SignedIn {
    /// A product's root key sealed under the account key (Pass's account key, for "pass"), if it has one.
    pub fn product_key(&self, product: &str) -> Result<Option<Zeroizing<[u8; 32]>>, Error> {
        let Some(env) = self.account.product_keys.get(product) else { return Ok(None) };
        account::open_key(&self.account_key, env, &account::aad_product_key(product, &self.account.id))
            .map(|k| Some(Zeroizing::new(k)))
            .map_err(|_| Error::Decrypt("product key"))
    }
}

/// Waiting for the authenticator app's code (or a recovery code). Holds OPAQUE's export key until then.
pub struct TwoFactorPending {
    pub login_id: String,
    pub methods: Vec<String>,
    export_key: Zeroizing<Vec<u8>>,
}

/// A sign-in waiting for the user's phone: VaultSpec Authenticator shows three numbers, and they tap this one.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhoneApproval {
    pub request_id: String,
    pub number: u32,
    pub poll_token: String,
    /// Seconds it can be answered for, so a wrong clock here doesn't matter.
    #[serde(default = "approval_seconds")]
    pub expires_in: u32,
}

fn approval_seconds() -> u32 {
    120
}

pub enum SignInResult {
    SignedIn(SignedIn),
    TwoFactorRequired(TwoFactorPending),
    /// Wrong name or password. `legacy` is true for an outside email: try [`CloudClient::legacy_start`].
    Failed { legacy: bool },
}

/// Two-step sign-in on the VaultSpec account. With `totp` on, sign-in asks for an authenticator code instead of an
/// emailed one.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TwoFactorState {
    pub totp: bool,
    #[serde(default)]
    pub enabled_at: Option<String>,
    #[serde(default)]
    pub recovery_codes_left: u32,
    /// Phones with VaultSpec Authenticator that approve sign-ins with a tap.
    #[serde(default)]
    pub approvers: Option<u32>,
    /// Only after turning it on or asking for new ones; shown once.
    #[serde(default)]
    pub recovery_codes: Option<Vec<String>>,
}

/// A new authenticator secret, before it's turned on. `uri` is the otpauth:// link for the QR code.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct TotpSetup {
    pub secret: String,
    pub uri: String,
    #[serde(default)]
    pub method: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LegacyStart {
    CodeSent,
    TotpRequired,
}

#[derive(Clone)]
pub struct CloudClient {
    base: String,
    app: String,
    device: String,
    http: Http,
}

fn wrong_password() -> Error {
    Error::Api(crate::error::ApiError {
        status: 401,
        code: "login_failed".into(),
        message: "Wrong password.".into(),
        retry_after: None,
        current_version: None,
        key_epoch: None,
    })
}

pub fn is_outside_email(name: &str) -> bool {
    match name.rfind('@') {
        Some(at) if at > 0 => !DOMAINS.contains(&name[at + 1..].trim().to_lowercase().as_str()),
        _ => false,
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LoginStart {
    login_id: String,
    login_response: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LoginFinish {
    status: Option<String>,
    login_id: Option<String>,
    methods: Option<Vec<String>>,
    #[serde(flatten)]
    session: Option<CloudSession>,
    account: Option<Account>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SessionAndAccount {
    #[serde(flatten)]
    session: CloudSession,
    account: Account,
}

impl CloudClient {
    /// `base` is Cloud's root ([`PRODUCTION`]); `device` is "linux" or "windows".
    pub fn new(base: &str, device: &str) -> Self {
        CloudClient { base: base.trim_end_matches('/').into(), app: "pass".into(), device: device.into(), http: Http::new() }
    }

    fn call<T: serde::de::DeserializeOwned>(&self, method: &str, path: &str, body: Option<Value>, token: Option<&str>) -> Result<T, Error> {
        self.http.json(method, &format!("{}{path}", self.base), body.as_ref(), token)
    }

    /// Whether this Cloud has version 2 accounts (its /v2 routes answer).
    pub fn version2_available(&self) -> bool {
        self.call::<Value>("GET", "/v2/signup/challenge", None, None)
            .map(|v| v.get("challenge").is_some_and(Value::is_string))
            .unwrap_or(false)
    }

    fn unlock(account: &Account, export_key: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
        let slot = account.password_slot.as_ref().ok_or(Error::Protocol("account has no password slot".into()))?;
        account::open_key(&account::enc_key(export_key), slot, &account::aad_password_slot(&account.id))
            .map(Zeroizing::new)
            .map_err(|_| Error::Decrypt("password slot"))
    }

    /// Version 2 sign-in (account spec §4.2). The password never leaves the device.
    pub fn sign_in(&self, name: &str, password: &str) -> Result<SignInResult, Error> {
        let failed = || Ok(SignInResult::Failed { legacy: is_outside_email(name) });
        let start = account::opaque::client_login_start(&mut OsRng, password).map_err(|_| Error::Kdf)?;
        let s: LoginStart = self.call(
            "POST",
            "/v2/login/start",
            Some(json!({ "name": name, "startLoginRequest": start.request, "app": self.app, "device": self.device })),
            None,
        )?;
        let Ok(fin) = account::opaque::client_login_finish(&mut OsRng, &start.state, password, &s.login_response) else {
            return failed();
        };
        let export_key = Zeroizing::new(fin.export_key);
        let res: LoginFinish = match self.call(
            "POST",
            "/v2/login/finish",
            Some(json!({ "loginId": s.login_id, "finishLoginRequest": fin.finalization })),
            None,
        ) {
            Ok(r) => r,
            Err(e) if e.code() == Some("login_failed") => return failed(),
            Err(e) => return Err(e),
        };
        if res.status.as_deref() == Some("two_factor_required") {
            return Ok(SignInResult::TwoFactorRequired(TwoFactorPending {
                login_id: res.login_id.ok_or(Error::Protocol("no loginId".into()))?,
                methods: res.methods.unwrap_or_else(|| vec!["totp".into(), "recovery_code".into()]),
                export_key,
            }));
        }
        let session = res.session.ok_or(Error::Protocol("no session".into()))?;
        let account = res.account.ok_or(Error::Protocol("no account".into()))?;
        let account_key = Self::unlock(&account, &export_key)?;
        Ok(SignInResult::SignedIn(SignedIn { session, account, account_key }))
    }

    /// The authenticator app's code (or a recovery code) for a sign-in that asked for one.
    pub fn complete_two_factor(&self, pending: &TwoFactorPending, code: &str) -> Result<SignedIn, Error> {
        let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        let out: SessionAndAccount =
            self.call("POST", "/v2/login/two-factor", Some(json!({ "loginId": pending.login_id, "code": code })), None)?;
        let account_key = Self::unlock(&out.account, &pending.export_key)?;
        Ok(SignedIn { session: out.session, account: out.account, account_key })
    }

    /// Asks the user's phone (VaultSpec Authenticator) to approve instead of a code. None when no phone is set up for
    /// it, or this Cloud doesn't have it: ask for a code. Calling it again sends a new request.
    pub fn ask_phone(&self, pending: &TwoFactorPending) -> Result<Option<PhoneApproval>, Error> {
        let v: Value = match self.call("POST", "/v2/login/approval", Some(json!({ "loginId": pending.login_id })), None) {
            Ok(v) => v,
            Err(Error::Api(a)) if a.status == 404 => return Ok(None),
            Err(e) => return Err(e),
        };
        if v["status"] != "approval_pending" {
            return Ok(None);
        }
        serde_json::from_value(v).map(Some).map_err(|e| Error::Protocol(e.to_string()))
    }

    /// Whether the phone has approved: finish with [`CloudClient::complete_two_factor`] and the poll token as the code.
    /// Denied is a 401 `approval_denied`; too late, a 410 `approval_expired`.
    pub fn phone_approved(&self, pending: &TwoFactorPending, approval: &PhoneApproval) -> Result<bool, Error> {
        let v: Value = self.call(
            "POST",
            "/v2/login/approval/check",
            Some(json!({ "loginId": pending.login_id, "requestId": approval.request_id, "pollToken": approval.poll_token })),
            None,
        )?;
        Ok(v["status"] == "approved")
    }

    /// Version 1, step 1: checks the password and emails a code (or asks for the authenticator app's code).
    pub fn legacy_start(&self, email: &str, password: &str) -> Result<LegacyStart, Error> {
        #[derive(Deserialize)]
        struct R {
            status: LegacyStart,
        }
        let r: R = self.call("POST", "/v1/auth/login", Some(json!({ "email": email, "password": password, "app": self.app })), None)?;
        Ok(r.status)
    }

    /// Version 1, step 2: the code from the email or the authenticator app.
    pub fn legacy_finish(&self, email: &str, password: &str, code: &str) -> Result<CloudSession, Error> {
        // Cloud's version 1 routes know only web, ios, mac and android devices
        self.call(
            "POST",
            "/v1/auth/login/verify",
            Some(json!({ "email": email, "password": password, "code": code.trim(), "app": self.app, "device": "web" })),
            None,
        )
    }

    /// A fresh password check (account spec §4.4): a reauth token, and OPAQUE's export key, which reopens the
    /// password slot on this device.
    fn reauth_with_key(&self, access_token: &str, password: &str) -> Result<(String, Zeroizing<Vec<u8>>), Error> {
        let start = account::opaque::client_login_start(&mut OsRng, password).map_err(|_| Error::Kdf)?;
        let s: LoginStart = self.call("POST", "/v2/reauth/start", Some(json!({ "startLoginRequest": start.request })), Some(access_token))?;
        let fin = account::opaque::client_login_finish(&mut OsRng, &start.state, password, &s.login_response).map_err(|_| wrong_password())?;
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct R {
            reauth_token: String,
        }
        let r: R = self.call(
            "POST",
            "/v2/reauth/finish",
            Some(json!({ "loginId": s.login_id, "finishLoginRequest": fin.finalization })),
            Some(access_token),
        )?;
        Ok((r.reauth_token, Zeroizing::new(fin.export_key)))
    }

    /// Proves the account password again (version 2). Wrong password: 401 `login_failed`.
    pub fn reauth(&self, access_token: &str, password: &str) -> Result<String, Error> {
        Ok(self.reauth_with_key(access_token, password)?.0)
    }

    /// Keeps a product's root key in the account (Pass's account key, for "pass"), sealed under the account key, so
    /// the account's recovery key and a password changed elsewhere still reach it.
    pub fn set_product_key(&self, access_token: &str, account_id: &str, account_key: &[u8; 32], product: &str, key: &[u8]) -> Result<(), Error> {
        let envelope = account::seal(&mut OsRng, account_key, key, &account::aad_product_key(product, account_id));
        self.call::<Value>("PUT", &format!("/v2/product-keys/{product}"), Some(json!({ "envelope": envelope })), Some(access_token)).map(|_| ())
    }

    /// The account password, proven the way this account takes it, for Pass calls that need it.
    pub fn account_proof(&self, version2: bool, access_token: &str, password: &str) -> Result<crate::api::AccountProof, Error> {
        if version2 {
            return Ok(crate::api::AccountProof::ReauthToken(self.reauth(access_token, password)?));
        }
        self.call::<Value>("POST", "/v1/account/verify-password", Some(json!({ "password": password })), Some(access_token))?;
        Ok(crate::api::AccountProof::Password(password.into()))
    }

    /// New account password; the account key and everything under it stay. Signs other devices out.
    pub fn change_password(&self, signed_in: &SignedIn, current: &str, new: &str) -> Result<CloudSession, Error> {
        self.change_password_for(&signed_in.session.access_token, &signed_in.account, current, new)
    }

    /// The same, from any later session: `account` as [`CloudClient::account`] returns it.
    pub fn change_password_for(&self, access_token: &str, account: &Account, current: &str, new: &str) -> Result<CloudSession, Error> {
        let (reauth_token, export_key) = self.reauth_with_key(access_token, current)?;
        // Opened again from the current password, so it works long after sign-in too
        let account_key = Self::unlock(account, &export_key)?;
        let reg = account::opaque::client_registration_start(&mut OsRng, new).map_err(|_| Error::Kdf)?;
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Start {
            registration_response: String,
        }
        let token = Some(access_token);
        let s: Start = self.call(
            "POST",
            "/v2/password/start",
            Some(json!({ "reauthToken": reauth_token, "registrationRequest": reg.request })),
            token,
        )?;
        let fin = account::opaque::client_registration_finish(&mut OsRng, &reg.state, new, &s.registration_response).map_err(|_| Error::Kdf)?;
        let slot = account::seal(&mut OsRng, &account::enc_key(&fin.export_key), account_key.as_ref(), &account::aad_password_slot(&account.id));
        self.call(
            "POST",
            "/v2/password/finish",
            Some(json!({ "reauthToken": reauth_token, "registrationRecord": fin.record, "passwordSlot": slot })),
            token,
        )
    }

    /// Version 1 accounts: the password change at Cloud. Returns a new session pair.
    pub fn legacy_change_password(&self, access_token: &str, current: &str, new: &str) -> Result<CloudSession, Error> {
        self.call("POST", "/v1/account/password", Some(json!({ "currentPassword": current, "newPassword": new })), Some(access_token))
    }

    /// The signed-in version 2 account.
    pub fn account(&self, access_token: &str) -> Result<Account, Error> {
        self.call("GET", "/v2/account", None, Some(access_token))
    }

    // ── Two-step sign-in (same routes for version 1 and 2 accounts)

    pub fn two_factor(&self, access_token: &str) -> Result<TwoFactorState, Error> {
        self.call("GET", "/v1/account/2fa", None, Some(access_token))
    }

    /// Starts setting up an authenticator, after the account password. `method` "vaultspec" puts a claim in the QR
    /// code, so VaultSpec Authenticator signed in to the same account can approve sign-ins; "other" is any app.
    pub fn totp_setup(&self, access_token: &str, password: &str, method: &str) -> Result<TotpSetup, Error> {
        self.call("POST", "/v1/account/2fa/totp/setup", Some(json!({ "password": password, "method": method })), Some(access_token))
    }

    /// Whether VaultSpec Authenticator has scanned the setup QR code.
    pub fn totp_setup_claimed(&self, access_token: &str) -> Result<bool, Error> {
        #[derive(Deserialize)]
        struct R {
            claimed: bool,
        }
        Ok(self.call::<R>("GET", "/v1/account/2fa/totp/setup", None, Some(access_token))?.claimed)
    }

    /// Turns it on with the app's code; with none, once VaultSpec Authenticator has scanned the QR code. The answer
    /// carries the recovery codes, shown once.
    pub fn totp_enable(&self, access_token: &str, code: Option<&str>) -> Result<TwoFactorState, Error> {
        let body = match code.map(digits).filter(|c| !c.is_empty()) {
            Some(c) => json!({ "code": c }),
            None => json!({}),
        };
        self.call("POST", "/v1/account/2fa/totp/enable", Some(body), Some(access_token))
    }

    /// Back to emailed codes: the account password and an authenticator or recovery code.
    pub fn totp_disable(&self, access_token: &str, password: &str, code: &str) -> Result<TwoFactorState, Error> {
        self.call("POST", "/v1/account/2fa/totp/disable", Some(json!({ "password": password, "code": code.trim() })), Some(access_token))
    }

    /// Ten new recovery codes; the old ones stop working.
    pub fn new_recovery_codes(&self, access_token: &str, password: &str, code: &str) -> Result<TwoFactorState, Error> {
        self.call("POST", "/v1/account/2fa/recovery-codes", Some(json!({ "password": password, "code": code.trim() })), Some(access_token))
    }

    /// A new Cloud session pair. The refresh token is single use.
    pub fn refresh(&self, refresh_token: &str) -> Result<CloudSession, Error> {
        self.call("POST", "/v1/auth/refresh", Some(json!({ "refreshToken": refresh_token })), None)
    }
}

fn digits(code: &str) -> String {
    code.chars().filter(|c| !c.is_whitespace()).collect()
}
