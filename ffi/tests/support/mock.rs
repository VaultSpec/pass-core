//! A mock VaultSpec Cloud (real OPAQUE server side) and Pass API that keeps vaults and items and checks versions.
//! Used by the tests, and by `examples/mock_server.rs` to try the apps without a real account.

#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::thread;

use pass_core::encoding::b64;
use pass_core::vsp;
use rand08::rngs::OsRng;
use serde_json::{json, Value};
use vaultspec_account as account;

pub const PASSWORD: &str = "Correct-Horse-Battery-Stäple-🔐";
pub const SECOND: &str = "a long second password";
pub const ACCOUNT_ID: &str = "0f3c2a1b-0000-4000-8000-0000000000aa";
/// Passwords the mock breach API has "seen", and how often.
pub const BREACHED: [(&str, u64); 2] = [("demo-pass-1", 3_861_493), ("password123", 2_254_650)];

pub fn vectors() -> Value {
    serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/vectors/test-vectors.json"))).unwrap()
}

// ─── Mock servers ────────────────────────────────────────────────────────────

pub struct Mock {
    pub setup: String,
    pub record: String,
    pub cloud_account: Value,
    pub two_factor: bool,
    pub logins: HashMap<String, String>,
    pub pass_account: Value,
    pub access: String,
    pub refresh: String,
    pub refreshes: u32,
    pub logouts: u32,
    pub vaults: BTreeMap<String, Value>,
    pub items: BTreeMap<String, Value>,
    pub revision: u64,
    /// The VaultSpec account password, for the routes that take it in the clear (two-step sign-in, version 1).
    pub password: String,
    /// authKey of the password that unlocks the vault now.
    pub auth_key: String,
    pub cloud_refreshes: u32,
    pub reauth: Option<String>,
    pub registering: Option<String>,
    pub totp: bool,
    pub totp_setup: Option<String>,
    pub recovery_codes_left: u32,
    pub deleted: bool,
    pub ended_sessions: Vec<String>,
    /// Hash prefixes the breach check asked about.
    pub ranges: Vec<String>,
}

fn reply(req: tiny_http::Request, status: u16, body: Value) {
    let res = tiny_http::Response::from_string(body.to_string())
        .with_status_code(status)
        .with_header("content-type: application/json".parse::<tiny_http::Header>().unwrap());
    req.respond(res).unwrap();
}

impl Mock {
    fn bump(&mut self) -> u64 {
        self.revision += 1;
        self.revision
    }
}

fn handle(mock: &Mutex<Mock>, mut req: tiny_http::Request) {
    let mut text = String::new();
    req.as_reader().read_to_string(&mut text).unwrap();
    let body: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    let auth = req.headers().iter().find(|h| h.field.equiv("authorization")).map(|h| h.value.to_string());
    let url = req.url().to_string();
    let (path, query) = url.split_once('?').unwrap_or((&url, ""));
    let (path, query) = (path.to_string(), query.to_string());
    let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    let mut m = mock.lock().unwrap();
    // Have I Been Pwned's range API: these passwords are "breached", with padding lines as the real one sends
    if let ("GET", ["range", prefix]) = (req.method().as_str(), parts.as_slice()) {
        m.ranges.push(prefix.to_string());
        let mut body = String::from("0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n");
        for (pw, n) in BREACHED {
            let hash = pass_core::health::sha1_hex(pw);
            if hash.starts_with(prefix) {
                body.push_str(&format!("{}:{n}\r\n", &hash[5..]));
            }
        }
        drop(m);
        let _ = req.respond(tiny_http::Response::from_string(body));
        return;
    }
    // Cloud
    match (req.method().as_str(), path.as_str()) {
        ("POST", "/v2/login/start") => {
            let server = account::opaque::load_server_setup(&m.setup).unwrap();
            let record = (body["name"] == "alex").then(|| m.record.clone());
            let start = account::opaque::server_login_start(&mut OsRng, &server, record.as_deref(), ACCOUNT_ID.as_bytes(), body["startLoginRequest"].as_str().unwrap()).unwrap();
            let id = format!("login-{}", m.logins.len());
            m.logins.insert(id.clone(), start.state);
            return reply(req, 200, json!({ "loginId": id, "loginResponse": start.response }));
        }
        ("POST", "/v2/login/finish") => {
            let state = m.logins.remove(body["loginId"].as_str().unwrap()).unwrap();
            if account::opaque::server_login_finish(&state, body["finishLoginRequest"].as_str().unwrap()).is_err() {
                return reply(req, 401, json!({ "error": "login_failed", "message": "Wrong username or password." }));
            }
            if m.two_factor {
                return reply(req, 200, json!({ "status": "two_factor_required", "loginId": "2fa-1", "methods": ["totp", "recovery_code"] }));
            }
            let a = m.cloud_account.clone();
            return reply(req, 200, json!({ "accessToken": "cloud-access", "refreshToken": "cloud-refresh", "account": a }));
        }
        ("POST", "/v2/login/two-factor") => {
            if body["code"] != "123456" {
                return reply(req, 401, json!({ "error": "invalid_code", "message": "Wrong code." }));
            }
            let a = m.cloud_account.clone();
            return reply(req, 200, json!({ "accessToken": "cloud-access", "refreshToken": "cloud-refresh", "account": a }));
        }
        ("POST", "/v1/auth/refresh") => {
            if !body["refreshToken"].as_str().unwrap_or("").starts_with("cloud-refresh") {
                return reply(req, 401, json!({ "error": "unauthorized", "message": "Sign in again." }));
            }
            m.cloud_refreshes += 1;
            let n = m.cloud_refreshes;
            return reply(req, 200, json!({ "accessToken": format!("cloud-access-{n}"), "refreshToken": format!("cloud-refresh-{n}") }));
        }
        _ => {}
    }
    // Cloud, signed in
    if path.starts_with("/v1/account") || path.starts_with("/v2/") {
        if !auth.as_deref().unwrap_or("").starts_with("Bearer cloud-access") {
            return reply(req, 401, json!({ "error": "unauthorized", "message": "Expired." }));
        }
        let wrong = || json!({ "error": "invalid_credentials", "message": "Wrong password." });
        return match (req.method().as_str(), path.as_str()) {
            ("GET", "/v2/account") => {
                let a = m.cloud_account.clone();
                reply(req, 200, a)
            }
            ("POST", "/v2/reauth/start") => {
                let server = account::opaque::load_server_setup(&m.setup).unwrap();
                let start = account::opaque::server_login_start(&mut OsRng, &server, Some(&m.record), ACCOUNT_ID.as_bytes(), body["startLoginRequest"].as_str().unwrap()).unwrap();
                m.logins.insert("reauth".into(), start.state);
                reply(req, 200, json!({ "loginId": "reauth", "loginResponse": start.response }))
            }
            ("POST", "/v2/reauth/finish") => {
                let state = m.logins.remove("reauth").unwrap();
                if account::opaque::server_login_finish(&state, body["finishLoginRequest"].as_str().unwrap()).is_err() {
                    return reply(req, 401, json!({ "error": "login_failed", "message": "Wrong password." }));
                }
                m.reauth = Some("reauth-ok".into());
                reply(req, 200, json!({ "reauthToken": "reauth-ok" }))
            }
            ("POST", "/v2/password/start") => {
                assert_eq!(body["reauthToken"], "reauth-ok");
                let server = account::opaque::load_server_setup(&m.setup).unwrap();
                let response = account::opaque::server_registration_response(&server, ACCOUNT_ID.as_bytes(), body["registrationRequest"].as_str().unwrap()).unwrap();
                m.registering = Some("yes".into());
                reply(req, 200, json!({ "registrationResponse": response }))
            }
            ("POST", "/v2/password/finish") => {
                assert!(m.registering.take().is_some());
                m.record = account::opaque::server_registration_finish(body["registrationRecord"].as_str().unwrap()).unwrap();
                m.cloud_account["passwordSlot"] = body["passwordSlot"].clone();
                m.cloud_refreshes += 1;
                let n = m.cloud_refreshes;
                reply(req, 200, json!({ "accessToken": format!("cloud-access-{n}"), "refreshToken": format!("cloud-refresh-{n}") }))
            }
            ("GET", "/v1/account/2fa") => {
                let st = two_step(&m, None);
                reply(req, 200, st)
            }
            ("POST", "/v1/account/2fa/totp/setup") => {
                if body["password"] != m.password.as_str() {
                    return reply(req, 401, wrong());
                }
                let method = body["method"].as_str().unwrap_or("other").to_string();
                m.totp_setup = Some(method.clone());
                reply(req, 200, json!({ "secret": "JBSWY3DPEHPK3PXP", "uri": "otpauth://totp/VaultSpec:alex?secret=JBSWY3DPEHPK3PXP&issuer=VaultSpec", "method": method }))
            }
            ("GET", "/v1/account/2fa/totp/setup") => {
                // VaultSpec Authenticator "scans" at once
                let claimed = m.totp_setup.as_deref() == Some("vaultspec");
                reply(req, 200, json!({ "claimed": claimed }))
            }
            ("POST", "/v1/account/2fa/totp/enable") => {
                let ok = body["code"] == "123456" || (body.get("code").is_none() && m.totp_setup.as_deref() == Some("vaultspec"));
                if m.totp_setup.is_none() || !ok {
                    return reply(req, 400, json!({ "error": "invalid_code", "message": "That code isn't right." }));
                }
                m.totp_setup = None;
                m.totp = true;
                m.two_factor = true;
                m.recovery_codes_left = 10;
                let st = two_step(&m, Some(10));
                reply(req, 200, st)
            }
            ("POST", "/v1/account/2fa/totp/disable") | ("POST", "/v1/account/2fa/recovery-codes") => {
                if body["password"] != m.password.as_str() {
                    return reply(req, 401, wrong());
                }
                if body["code"] != "123456" {
                    return reply(req, 400, json!({ "error": "invalid_code", "message": "That code isn't right." }));
                }
                let disable = path.ends_with("disable");
                if disable {
                    m.totp = false;
                    m.two_factor = false;
                    m.recovery_codes_left = 0;
                } else {
                    m.recovery_codes_left = 10;
                }
                let st = two_step(&m, (!disable).then_some(10));
                reply(req, 200, st)
            }
            _ => reply(req, 404, json!({ "error": "not_found", "message": url })),
        };
    }
    match (req.method().as_str(), path.as_str()) {
        ("POST", "/auth/cloud") => {
            assert_eq!(body["cloud_token"], "cloud-access");
            let session = json!({ "access_token": "access-1", "refresh_token": "refresh-1", "expires_in": 900, "account": m.pass_account });
            m.access = "access-1".into();
            m.refresh = "refresh-1".into();
            return reply(req, 200, json!({ "status": "signed_in", "email": "alex@vaultspec.me", "session": session }));
        }
        ("POST", "/auth/refresh") => {
            if body["refresh_token"] != m.refresh.as_str() {
                return reply(req, 401, json!({ "error": "unauthorized", "message": "Sign in again." }));
            }
            m.refreshes += 1;
            m.access = format!("access-r{}", m.refreshes);
            m.refresh = format!("refresh-r{}", m.refreshes);
            return reply(req, 200, json!({ "access_token": m.access, "refresh_token": m.refresh, "expires_in": 900 }));
        }
        _ => {}
    }
    // Pass, signed in
    if auth.as_deref() != Some(format!("Bearer {}", m.access).as_str()) {
        return reply(req, 401, json!({ "error": "unauthorized", "message": "Expired." }));
    }
    match (req.method().as_str(), parts.as_slice()) {
        ("POST", ["auth", "logout"]) => {
            m.logouts += 1;
            m.access = "signed-out".into();
            reply(req, 204, Value::Null)
        }
        ("POST", ["auth", "password"]) => {
            if body["current_auth_key"] != m.auth_key.as_str() {
                return reply(req, 401, json!({ "error": "invalid_credentials", "message": "Wrong password." }));
            }
            take_credentials(&mut m, &body["new"], body["unlock_mode"].as_str().unwrap());
            reply(req, 204, Value::Null)
        }
        ("POST", ["auth", "second-password", "reset"]) => {
            let proven = body["account_reauth_token"] == "reauth-ok" || body["account_password"] == m.password.as_str();
            if !proven || !body["cloud_token"].as_str().unwrap_or("").starts_with("cloud-access") || body["signature"].is_null() {
                return reply(req, 401, json!({ "error": "invalid_credentials", "message": "Wrong password." }));
            }
            take_credentials(&mut m, &body["new"], "second_password");
            reply(req, 204, Value::Null)
        }
        ("DELETE", ["auth", "account"]) => {
            if body["auth_key"] != m.auth_key.as_str() {
                return reply(req, 401, json!({ "error": "invalid_credentials", "message": "Wrong password." }));
            }
            m.deleted = true;
            reply(req, 204, Value::Null)
        }
        ("GET", ["auth", "sessions"]) => {
            let mut list = vec![json!({ "id": "s-this", "device_name": "Linux", "created_at": "2026-12-01T09:00:00Z", "last_used_at": "2026-12-27T09:00:00Z", "current": true })];
            if !m.ended_sessions.iter().any(|e| e == "s-phone") {
                list.push(json!({ "id": "s-phone", "device_name": "iPhone", "created_at": "2026-11-20T18:30:00Z", "last_used_at": "2026-12-26T21:10:00Z", "current": false }));
            }
            reply(req, 200, json!(list))
        }
        ("DELETE", ["auth", "sessions", id]) => {
            m.ended_sessions.push(id.to_string());
            reply(req, 204, Value::Null)
        }
        ("GET", ["sync"]) => {
            let since: u64 = query.split('&').find_map(|p| p.strip_prefix("since=")).unwrap().parse().unwrap();
            let vaults: Vec<Value> = m.vaults.values().filter(|v| v["revision"].as_u64().unwrap() > since).cloned().collect();
            let items: Vec<Value> = m.items.values().filter(|i| i["revision"].as_u64().unwrap() > since).cloned().collect();
            reply(req, 200, json!({ "revision": m.revision, "full": since == 0, "vaults": vaults, "items": items, "orgs": [] }))
        }
        ("POST", ["vaults"]) => {
            let rev = m.bump();
            let v = json!({ "id": body["id"], "role": "owner", "metadata": body["metadata"], "wrapped_key": body["wrapped_key"], "revision": rev, "key_epoch": 1 });
            m.vaults.insert(body["id"].as_str().unwrap().into(), v.clone());
            reply(req, 201, v)
        }
        ("PATCH", ["vaults", id]) => {
            let rev = m.bump();
            let v = m.vaults.get_mut(*id).unwrap();
            v["metadata"] = body["metadata"].clone();
            v["revision"] = json!(rev);
            let v = v.clone();
            reply(req, 200, v)
        }
        ("PUT", ["vaults", vault, "items", item]) => {
            let current = m.items.get(*item).map(|i| i["version"].as_u64().unwrap()).unwrap_or(0);
            if body["expected_version"].as_u64() != Some(current) {
                return reply(req, 409, json!({ "error": "version_conflict", "message": "Someone else saved first." }));
            }
            let rev = m.bump();
            let i = json!({ "id": item, "vault_id": vault, "data": body["data"], "version": current + 1, "revision": rev, "updated_at": "2026-12-27T00:00:00Z" });
            m.items.insert(item.to_string(), i.clone());
            reply(req, 200, i)
        }
        ("DELETE", ["vaults", _, "items", item]) => {
            let rev = m.bump();
            let i = m.items.get_mut(*item).unwrap();
            i["deleted"] = json!(true);
            i["data"] = Value::Null;
            i["revision"] = json!(rev);
            reply(req, 204, Value::Null)
        }
        ("POST", ["vaults", _, "items", item, "move"]) => {
            let rev = m.bump();
            let old = m.items.get_mut(*item).unwrap();
            old["deleted"] = json!(true);
            old["data"] = Value::Null;
            old["revision"] = json!(rev);
            let rev = m.bump();
            let to = body["to_item_id"].as_str().unwrap().to_string();
            let i = json!({ "id": to, "vault_id": body["to_vault_id"], "data": body["data"], "version": 1, "revision": rev, "updated_at": "2026-12-27T00:00:00Z" });
            m.items.insert(to, i.clone());
            reply(req, 200, i)
        }
        _ => reply(req, 404, json!({ "error": "not_found", "message": url })),
    }
}

fn two_step(m: &Mock, codes: Option<usize>) -> Value {
    let mut v = json!({ "totp": m.totp, "enabledAt": if m.totp { json!("2026-12-27T10:00:00Z") } else { Value::Null }, "recoveryCodesLeft": m.recovery_codes_left, "approvers": 0 });
    if let Some(n) = codes {
        v["recoveryCodes"] = json!((0..n).map(|i| format!("RC{i:02}-ABCD-EFGH")).collect::<Vec<_>>());
    }
    v
}

/// A new unlock password: the account as the server now keeps it.
fn take_credentials(m: &mut Mock, new: &Value, mode: &str) {
    m.auth_key = new["auth_key"].as_str().unwrap().into();
    m.pass_account["kdf"] = new["kdf"].clone();
    m.pass_account["salt"] = new["salt"].clone();
    m.pass_account["account_key_password"] = new["account_key_password"].clone();
    m.pass_account["unlock_mode"] = json!(mode);
}

pub fn start(second_password: bool, two_factor: bool) -> (String, Arc<Mutex<Mock>>) {
    start_at("127.0.0.1:0", second_password, two_factor)
}

pub fn start_at(addr: &str, second_password: bool, two_factor: bool) -> (String, Arc<Mutex<Mock>>) {
    start_with(addr, PASSWORD, second_password, two_factor)
}

/// With another account password: the Pass account key is then sealed under it afresh.
pub fn start_with(addr: &str, password: &str, second_password: bool, two_factor: bool) -> (String, Arc<Mutex<Mock>>) {
    let v = vectors();
    let a = &v["accounts"][0];
    let vault = &a["vault"];
    let pass_key: [u8; 32] = hex::decode(a["account_key"].as_str().unwrap()).unwrap().try_into().unwrap();
    // A version 2 VaultSpec account
    let setup = account::opaque::new_server_setup(&mut OsRng);
    let server = account::opaque::load_server_setup(&setup).unwrap();
    let reg = account::opaque::client_registration_start(&mut OsRng, password).unwrap();
    let response = account::opaque::server_registration_response(&server, ACCOUNT_ID.as_bytes(), &reg.request).unwrap();
    let fin = account::opaque::client_registration_finish(&mut OsRng, &reg.state, password, &response).unwrap();
    let record = account::opaque::server_registration_finish(&fin.record).unwrap();
    let slot = account::seal(&mut OsRng, &account::enc_key(&fin.export_key), &[7u8; 32], &account::aad_password_slot(ACCOUNT_ID));
    let cloud_account = json!({ "id": ACCOUNT_ID, "version": 2, "username": "alex",
        "addresses": [{ "id": "a1", "address": "alex@vaultspec.me", "active": true, "main": true }], "passwordSlot": slot, "productKeys": {} });
    // The Pass account: unlocked by the account password, or by a second password
    let (kdf, salt, sealed) = if second_password {
        let c = vsp::new_credentials(SECOND, &pass_key, vsp::Kdf { m: 1024, t: 1, p: 1, ..vsp::DEFAULT_KDF }).unwrap();
        (serde_json::to_value(c.kdf).unwrap(), json!(c.salt), serde_json::to_value(c.account_key_password).unwrap())
    } else if password != PASSWORD {
        let c = vsp::new_credentials(password, &pass_key, vsp::Kdf { m: 1024, t: 1, p: 1, ..vsp::DEFAULT_KDF }).unwrap();
        (serde_json::to_value(c.kdf).unwrap(), json!(c.salt), serde_json::to_value(c.account_key_password).unwrap())
    } else {
        (a["kdf"].clone(), json!(b64(&hex::decode(a["salt"].as_str().unwrap()).unwrap())), a["account_key_password"].clone())
    };
    let pass_account = json!({
        "user_id": vault["user_id"], "email": "alex@vaultspec.me", "kdf": kdf, "salt": salt, "public_keys": a["public_keys"],
        "account_key_password": sealed, "private_keys": a["private_keys"], "key_version": 1,
        "unlock_mode": if second_password { "second_password" } else { "account" }
    });
    let auth_key = vsp::auth_key_for(if second_password { SECOND } else { password }, pass_account["salt"].as_str().unwrap(), &serde_json::from_value(pass_account["kdf"].clone()).unwrap()).unwrap();
    let remote_vault = json!({ "id": vault["vault_id"], "role": "owner", "metadata": null, "wrapped_key": vault["wrapped_vault_key"], "revision": 1, "key_epoch": 1 });
    let remote_item = json!({ "id": vault["item_id"], "vault_id": vault["vault_id"], "data": vault["item_envelope"], "version": 1, "revision": 2, "updated_at": "2026-12-01T00:00:00Z" });
    let mock = Mock {
        setup,
        record,
        cloud_account,
        two_factor,
        logins: HashMap::new(),
        pass_account,
        access: String::new(),
        refresh: String::new(),
        refreshes: 0,
        logouts: 0,
        vaults: BTreeMap::from([(vault["vault_id"].as_str().unwrap().into(), remote_vault)]),
        items: BTreeMap::from([(vault["item_id"].as_str().unwrap().into(), remote_item)]),
        revision: 2,
        password: password.into(),
        auth_key,
        cloud_refreshes: 0,
        reauth: None,
        registering: None,
        totp: two_factor,
        totp_setup: None,
        recovery_codes_left: if two_factor { 10 } else { 0 },
        deleted: false,
        ended_sessions: Vec::new(),
        ranges: Vec::new(),
    };
    let http = tiny_http::Server::http(addr).unwrap();
    let base = format!("http://{}", http.server_addr().to_ip().unwrap());
    let mock = Arc::new(Mutex::new(mock));
    let shared = mock.clone();
    thread::spawn(move || {
        for req in http.incoming_requests() {
            handle(&shared, req);
        }
    });
    (base, mock)
}

