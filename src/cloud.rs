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

pub enum SignInResult {
    SignedIn(SignedIn),
    TwoFactorRequired(TwoFactorPending),
    /// Wrong name or password. `legacy` is true for an outside email: try [`CloudClient::legacy_start`].
    Failed { legacy: bool },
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

    /// A new Cloud session pair. The refresh token is single use.
    pub fn refresh(&self, refresh_token: &str) -> Result<CloudSession, Error> {
        self.call("POST", "/v1/auth/refresh", Some(json!({ "refreshToken": refresh_token })), None)
    }
}
