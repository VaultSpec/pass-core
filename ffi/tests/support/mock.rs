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
    /// A phone set up to approve sign-ins, and what it answered ("pending", "approved", "denied").
    pub phone: Option<String>,
    pub phone_requests: u32,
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
    /// Everyone with a Pass account, by user id: what `/auth/keys/{id}` and `/users/lookup` give.
    pub people: BTreeMap<String, Value>,
    /// Who can open each vault (alex included).
    pub members: BTreeMap<String, Vec<Value>>,
    pub invites: BTreeMap<String, Vec<Value>>,
    pub links: Vec<Value>,
    pub orgs: Vec<Value>,
    /// Each organisation's `{entries, keys}`.
    pub org_logs: BTreeMap<String, Value>,
    pub org_people: BTreeMap<String, Vec<Value>>,
    pub org_invites: Vec<Value>,
    /// What joining an organisation adds: its record, and vaults alex can open there.
    pub joins: BTreeMap<String, (Value, Vec<Value>, Vec<Value>)>,
    /// Activity reports received.
    pub events: Vec<Value>,
    /// This account hasn't set up Pass yet.
    pub needs_setup: bool,
    /// Organisation teams (`GET /orgs/{id}/teams`), and the teams each vault is shared with.
    pub org_teams: BTreeMap<String, Vec<Value>>,
    pub vault_teams: BTreeMap<String, Vec<Value>>,
    /// Keys of people who sign organisation records in the tests.
    pub signers: BTreeMap<String, vsp::PrivateKeys>,
    /// Bodies of key changes: ("vault" | "team", id, body).
    pub key_changes: Vec<(String, String, Value)>,
    /// Product keys stored in the VaultSpec account, by product.
    pub product_keys: BTreeMap<String, Value>,
    /// The unlock_mode of each second-password reset.
    pub resets: Vec<String>,
}

fn reply(req: tiny_http::Request, status: u16, body: Value) {
    let res = tiny_http::Response::from_string(body.to_string())
        .with_status_code(status)
        .with_header("content-type: application/json".parse::<tiny_http::Header>().unwrap());
    req.respond(res).unwrap();
}

impl Mock {
    pub fn bump(&mut self) -> u64 {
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
        ("POST", "/v2/login/approval") => {
            assert_eq!(body["loginId"], "2fa-1");
            if m.phone.is_none() {
                return reply(req, 200, json!({ "status": "unavailable" }));
            }
            m.phone = Some("pending".into());
            m.phone_requests += 1;
            let n = m.phone_requests;
            return reply(req, 200, json!({ "status": "approval_pending", "requestId": format!("request-{n}"), "number": 40 + n, "pollToken": format!("poll-{n}"), "expiresAt": "2026-12-28T10:00:00Z", "expiresIn": 90 }));
        }
        ("POST", "/v2/login/approval/check") => {
            assert_eq!(body["pollToken"], format!("poll-{}", m.phone_requests));
            return match m.phone.as_deref() {
                Some("denied") => reply(req, 401, json!({ "error": "approval_denied", "message": "The sign-in was denied on your phone." })),
                other => reply(req, 200, json!({ "status": other })),
            };
        }
        ("POST", "/v2/login/two-factor") => {
            let approved = m.phone.as_deref() == Some("approved") && body["code"] == format!("poll-{}", m.phone_requests);
            if body["code"] != "123456" && !approved {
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
            ("PUT", p) if p.starts_with("/v2/product-keys/") => {
                let product = p.trim_start_matches("/v2/product-keys/").to_string();
                m.cloud_account["productKeys"][&product] = body["envelope"].clone();
                m.product_keys.insert(product, body["envelope"].clone());
                reply(req, 204, Value::Null)
            }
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
            if m.needs_setup {
                return reply(req, 200, json!({ "status": "setup_required", "email": "alex@vaultspec.me" }));
            }
            let session = json!({ "access_token": "access-1", "refresh_token": "refresh-1", "expires_in": 900, "account": m.pass_account });
            m.access = "access-1".into();
            m.refresh = "refresh-1".into();
            return reply(req, 200, json!({ "status": "signed_in", "email": "alex@vaultspec.me", "session": session }));
        }
        ("POST", "/auth/setup") => {
            assert!(body["cloud_token"].as_str().unwrap().starts_with("cloud-access") && m.needs_setup);
            m.needs_setup = false;
            m.auth_key = body["auth_key"].as_str().unwrap().into();
            m.pass_account = json!({
                "user_id": "7e57e57e-0000-4000-8000-000000000001", "email": "alex@vaultspec.me", "kdf": body["kdf"], "salt": body["salt"],
                "public_keys": body["public_keys"], "account_key_password": body["account_key_password"], "private_keys": body["private_keys"],
                "key_version": 1, "unlock_mode": "account"
            });
            m.vaults.clear();
            m.items.clear();
            m.access = "access-1".into();
            m.refresh = "refresh-1".into();
            return reply(req, 200, json!({ "access_token": "access-1", "refresh_token": "refresh-1", "expires_in": 900, "account": m.pass_account }));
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
        ("POST", ["auth", "two-step"]) => {
            assert!(body["cloud_token"].as_str().unwrap().starts_with("cloud-access"));
            reply(req, 200, json!({ "two_step": m.totp }))
        }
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
            let mode = body["unlock_mode"].as_str().unwrap().to_string();
            take_credentials(&mut m, &body["new"], &mode);
            m.resets.push(mode);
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
            reply(req, 200, json!({ "revision": m.revision, "full": since == 0, "vaults": vaults, "items": items, "orgs": m.orgs }))
        }
        ("POST", ["vaults"]) => {
            let org = body["org_id"].clone();
            if body["kind"] == "private" && m.vaults.values().any(|v| v["org_id"] == org && v["kind"] == "private" && v["deleted"] != true) {
                return reply(req, 409, json!({ "error": "exists", "message": "You already have one." }));
            }
            let rev = m.bump();
            let role = if org.is_null() { "owner" } else { "admin" };
            let mut v = json!({ "id": body["id"], "role": role, "metadata": body["metadata"], "wrapped_key": body["wrapped_key"], "revision": rev, "key_epoch": 1 });
            if !org.is_null() {
                v["org_id"] = org;
                v["kind"] = body["kind"].clone();
                v["grant_signature"] = body["grant_signature"].clone();
                v["added_by"] = m.pass_account["user_id"].clone();
            }
            let me = json!({ "user_id": m.pass_account["user_id"], "email": "alex@vaultspec.me", "role": role, "added_by": v["added_by"], "grant_signature": v["grant_signature"] });
            m.members.insert(body["id"].as_str().unwrap().into(), vec![me]);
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
        ("POST", ["users", "lookup"]) => {
            let email = body["email"].as_str().unwrap_or("").to_lowercase();
            match m.people.values().find(|p| p["email"] == email.as_str()) {
                Some(p) => reply(req, 200, p.clone()),
                None => reply(req, 404, json!({ "error": "not_found", "message": "No one uses that address." })),
            }
        }
        ("GET", ["auth", "keys", id]) => match m.people.get(*id) {
            Some(p) => reply(req, 200, p.clone()),
            None => reply(req, 404, json!({ "error": "not_found", "message": "No such person." })),
        },
        ("GET", ["vaults", id, "members"]) => {
            let members = m.members.get(*id).cloned().unwrap_or_default();
            let invites = m.invites.get(*id).cloned().unwrap_or_default();
            let teams = m.vault_teams.get(*id).cloned().unwrap_or_default();
            reply(req, 200, json!({ "members": members, "invites": invites, "teams": teams }))
        }
        ("POST", ["vaults", id, "members"]) => {
            let user = body["user_id"].as_str().unwrap().to_string();
            if m.members.get(*id).is_some_and(|l| l.iter().any(|x| x["user_id"] == user.as_str())) {
                return reply(req, 409, json!({ "error": "exists", "message": "Already a member." }));
            }
            let email = m.people.get(&user).map(|p| p["email"].clone()).unwrap_or(Value::Null);
            let alex = m.pass_account["user_id"].clone();
            m.members.entry(id.to_string()).or_default().push(json!({ "user_id": user, "email": email, "role": body["role"], "added_by": alex, "grant_signature": body["grant_signature"], "wrapped_key": body["wrapped_key"] }));
            reply(req, 201, json!({}))
        }
        ("PATCH", ["vaults", id, "members", user]) => {
            let alex = m.pass_account["user_id"].clone();
            let Some(x) = m.members.get_mut(*id).and_then(|l| l.iter_mut().find(|x| x["user_id"] == *user)) else {
                return reply(req, 404, json!({ "error": "not_found", "message": "Not a member." }));
            };
            x["role"] = body["role"].clone();
            x["grant_signature"] = body["grant_signature"].clone();
            x["added_by"] = alex;
            reply(req, 200, json!({}))
        }
        ("DELETE", ["vaults", id, "members", user]) => {
            if let Some(l) = m.members.get_mut(*id) {
                l.retain(|x| x["user_id"] != *user);
            }
            if m.pass_account["user_id"] == *user {
                let rev = m.bump();
                if let Some(v) = m.vaults.get_mut(*id) {
                    v["deleted"] = json!(true);
                    v["revision"] = json!(rev);
                }
            }
            reply(req, 204, Value::Null)
        }
        ("POST", ["vaults", id, "invites"]) => {
            let email = body["email"].as_str().unwrap_or("").to_lowercase();
            if m.people.values().any(|p| p["email"] == email.as_str()) {
                return reply(req, 409, json!({ "error": "exists", "message": "They already use Pass." }));
            }
            let n = m.invites.values().map(Vec::len).sum::<usize>();
            let invite = json!({ "id": format!("inv-{n}"), "email": email, "role": body["role"], "invited_by": "alex@vaultspec.me", "expires_at": "2027-01-10T00:00:00Z", "user_id": null });
            m.invites.entry(id.to_string()).or_default().push(invite.clone());
            reply(req, 201, invite)
        }
        ("DELETE", ["vaults", id, "invites", invite]) => {
            if let Some(l) = m.invites.get_mut(*id) {
                l.retain(|x| x["id"] != *invite);
            }
            reply(req, 204, Value::Null)
        }
        ("GET", ["shared"]) => {
            let vaults: Vec<Value> = m
                .members
                .iter()
                .filter(|(id, l)| l.len() > 1 && m.vaults.get(*id).is_some_and(|v| v["deleted"] != true))
                .map(|(id, l)| json!({ "id": id, "people": l.len(), "invites": m.invites.get(id).map_or(0, Vec::len) }))
                .collect();
            reply(req, 200, json!({ "links": m.links, "vaults": vaults }))
        }
        ("POST", ["item-links"]) => {
            let l = json!({ "id": body["id"], "item_id": body["item_id"], "owner": body["owner"], "emails": body["emails"], "once": body["once"],
                "views": 0, "expires_at": body["expires_at"], "status": "active", "data": body["data"], "access_hash": body["access_hash"] });
            m.links.push(l.clone());
            reply(req, 201, l)
        }
        ("PATCH", ["item-links", id]) => match m.links.iter_mut().find(|l| l["id"] == *id) {
            Some(l) => {
                l["once"] = body["once"].clone();
                l["expires_at"] = body["expires_at"].clone();
                let l = l.clone();
                reply(req, 200, l)
            }
            None => reply(req, 404, json!({ "error": "not_found", "message": "No such link." })),
        },
        ("DELETE", ["item-links", id]) => {
            let before = m.links.len();
            m.links.retain(|l| l["id"] != *id);
            if m.links.len() == before {
                return reply(req, 404, json!({ "error": "not_found", "message": "No such link." }));
            }
            reply(req, 204, Value::Null)
        }
        ("GET", ["org-invites"]) => reply(req, 200, json!(m.org_invites)),
        ("POST", ["org-invites", id, answer]) => {
            let Some(invite) = m.org_invites.iter().find(|i| i["id"] == *id).cloned() else {
                return reply(req, 404, json!({ "error": "not_found", "message": "No such invitation." }));
            };
            m.org_invites.retain(|i| i["id"] != *id);
            if *answer == "accept" {
                if let Some((org, vaults, items)) = m.joins.remove(invite["org_id"].as_str().unwrap()) {
                    m.orgs.push(org);
                    for mut v in vaults {
                        v["revision"] = json!(m.bump());
                        m.vaults.insert(v["id"].as_str().unwrap().into(), v);
                    }
                    for mut i in items {
                        i["revision"] = json!(m.bump());
                        m.items.insert(i["id"].as_str().unwrap().into(), i);
                    }
                }
            }
            reply(req, 204, Value::Null)
        }
        ("GET", ["orgs", id, "log"]) => {
            let after: u64 = query.split('&').find_map(|p| p.strip_prefix("after=")).and_then(|n| n.parse().ok()).unwrap_or(0);
            let Some(log) = m.org_logs.get(*id) else { return reply(req, 404, json!({ "error": "not_found", "message": "No such organisation." })) };
            let entries: Vec<Value> = log["entries"].as_array().unwrap().iter().filter(|e| e["seq"].as_u64().unwrap() > after).cloned().collect();
            reply(req, 200, json!({ "entries": entries, "keys": log["keys"] }))
        }
        ("GET", ["attachments", "usage"]) => reply(req, 200, json!({ "used": 1_048_576, "limit": 1_073_741_824, "max_file_size": 104_857_600 })),
        ("GET", ["orgs", id, "teams"]) => reply(req, 200, json!(m.org_teams.get(*id).cloned().unwrap_or_default())),
        ("POST", ["orgs", org, "teams", team, "rotate-key"]) => {
            let entry: pass_core::org::LogEntry = serde_json::from_value(body["entry"].clone()).unwrap();
            let (org, team) = (org.to_string(), team.to_string());
            m.org_logs.get_mut(&org).unwrap()["entries"].as_array_mut().unwrap().push(body["entry"].clone());
            set_head(&mut m, &org, &entry);
            let epoch = entry.args[1].parse::<u64>().unwrap();
            let alex = m.pass_account["user_id"].as_str().unwrap().to_string();
            for t in m.org_teams.get_mut(&org).unwrap().iter_mut().filter(|t| t["id"] == team.as_str()) {
                t["epoch"] = json!(epoch);
                t["public"][epoch.to_string()] = body["public"].clone();
                let kept: Vec<Value> = t["members"].as_array().unwrap().iter().filter(|x| body["members"].get(x["user_id"].as_str().unwrap()).is_some()).cloned().collect();
                t["members"] = json!(kept);
            }
            let record = m.orgs.iter_mut().find(|o| o["id"] == org.as_str()).unwrap();
            for t in record["teams"].as_array_mut().unwrap().iter_mut().filter(|t| t["id"] == team.as_str()) {
                t["epoch"] = json!(epoch);
                t["keys"][epoch.to_string()] = body["members"][&alex]["wrapped"].clone();
            }
            m.key_changes.push(("team".into(), team, body));
            reply(req, 200, json!({}))
        }
        ("PUT", ["vaults", vault, "teams", team]) => {
            let name = m.org_teams.values().flatten().find(|t| t["id"] == *team).map(|t| t["name"].clone()).unwrap_or(Value::Null);
            let alex = m.pass_account["user_id"].clone();
            let list = m.vault_teams.entry(vault.to_string()).or_default();
            list.retain(|t| t["team_id"] != *team);
            list.push(json!({ "team_id": team, "name": name, "role": body["role"], "team_epoch": body["team_epoch"], "added_by": alex, "grant_signature": body["grant_signature"], "wrapped_key": body["wrapped_key"] }));
            reply(req, 200, json!({}))
        }
        ("DELETE", ["vaults", vault, "teams", team]) => {
            if let Some(l) = m.vault_teams.get_mut(*vault) {
                l.retain(|t| t["team_id"] != *team);
            }
            reply(req, 204, Value::Null)
        }
        ("POST", ["vaults", id, "rotate-key"]) => {
            let id = id.to_string();
            let from = m.vaults[&id]["key_epoch"].as_u64().unwrap();
            if body["from_epoch"].as_u64() != Some(from) {
                return reply(req, 409, json!({ "error": "conflict", "message": "The key changed meanwhile." }));
            }
            let alex = m.pass_account["user_id"].as_str().unwrap().to_string();
            let rev = m.bump();
            let v = m.vaults.get_mut(&id).unwrap();
            v["key_epoch"] = json!(from + 1);
            v["metadata"] = body["metadata"].clone();
            v["wrapped_key"] = body["members"][&alex]["wrapped_key"].clone();
            v["grant_signature"] = body["members"][&alex]["grant_signature"].clone();
            v["added_by"] = json!(alex);
            v["needs_new_key"] = json!(false);
            v["revision"] = json!(rev);
            for (item, change) in body["items"].as_object().unwrap().clone() {
                let rev = m.bump();
                let i = m.items.get_mut(&item).unwrap();
                if change.get("k").is_some() {
                    // The server moves a version 2 item to the new epoch with its rewrapped key
                    i["data"]["k"] = change["k"].clone();
                    i["data"]["e"] = json!(from + 1);
                } else {
                    i["data"] = change["data"].clone();
                }
                i["version"] = json!(i["version"].as_u64().unwrap() + 1);
                i["revision"] = json!(rev);
            }
            if let (Some(list), Some(teams)) = (m.vault_teams.get_mut(&id), body["teams"].as_object()) {
                for t in list.iter_mut() {
                    if let Some(k) = teams.get(t["team_id"].as_str().unwrap()) {
                        t["wrapped_key"] = k["wrapped_key"].clone();
                        t["team_epoch"] = k["team_epoch"].clone();
                        t["grant_signature"] = k["grant_signature"].clone();
                    }
                }
            }
            m.key_changes.push(("vault".into(), id, body));
            reply(req, 200, json!({ "key_epoch": from + 1, "revision": rev }))
        }
        ("GET", ["orgs", id, "people"]) => reply(req, 200, json!(m.org_people.get(*id).cloned().unwrap_or_default())),
        ("POST", ["orgs", _, "events"]) => {
            let events = body["events"].as_array().cloned().unwrap_or_default();
            m.events.extend(events);
            reply(req, 204, Value::Null)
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
        phone: None,
        phone_requests: 0,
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
        people: BTreeMap::from([(
            vault["user_id"].as_str().unwrap().into(),
            json!({ "user_id": vault["user_id"], "email": "alex@vaultspec.me", "public_keys": a["public_keys"], "public_keys_signature": a["public_keys_signature"], "key_version": 1 }),
        )]),
        members: BTreeMap::from([(vault["vault_id"].as_str().unwrap().into(), vec![json!({ "user_id": vault["user_id"], "email": "alex@vaultspec.me", "role": "owner" })])]),
        invites: BTreeMap::new(),
        links: Vec::new(),
        orgs: Vec::new(),
        org_logs: BTreeMap::new(),
        org_people: BTreeMap::new(),
        org_invites: Vec::new(),
        joins: BTreeMap::new(),
        events: Vec::new(),
        needs_setup: false,
        org_teams: BTreeMap::new(),
        vault_teams: BTreeMap::new(),
        signers: BTreeMap::new(),
        key_changes: Vec::new(),
        product_keys: BTreeMap::new(),
        resets: Vec::new(),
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


// ─── People, shared vaults and an organisation ───────────────────────────────

pub const SAM: &str = "5a5a5a5a-0000-4000-8000-0000000000b2";
pub const PRIYA: &str = "5a5a5a5a-0000-4000-8000-0000000000b3";
pub const DANA: &str = "5a5a5a5a-0000-4000-8000-0000000000b4";
pub const ORG: &str = "7e7e7e7e-0000-4000-8000-0000000000c1";
pub const FAMILY: &str = "7e7e7e7e-0000-4000-8000-0000000000d1";
pub const ENGINEERING: &str = "7e7e7e7e-0000-4000-8000-0000000000d2";

fn person(m: &mut Mock, id: &str, email: &str) -> vsp::PrivateKeys {
    let keys = vsp::PrivateKeys::generate();
    let public = keys.public_keys();
    m.people.insert(id.into(), json!({ "user_id": id, "email": email, "public_keys": public.to_json(), "public_keys_signature": keys.sign(&public.bundle_message()), "key_version": 1 }));
    keys
}

/// Sam (sam@example.com) shares "Family" with alex; Priya invites alex to Acme, where Dana also works and alex
/// administers "Engineering". Accepting the invitation brings Acme and its vault in.
pub fn sharing_demo(mock: &Arc<Mutex<Mock>>) {
    use pass_core::org::{self, Binding, Grant, GrantRole, RecipientKind};
    let mut m = mock.lock().unwrap();
    let alex = m.pass_account["user_id"].as_str().unwrap().to_string();
    let alex_keys = vsp::PublicKeys::from_json(&serde_json::from_value(m.pass_account["public_keys"].clone()).unwrap()).unwrap();
    let sam = person(&mut m, SAM, "sam@example.com");
    let priya = person(&mut m, PRIYA, "priya@acme.example");
    let dana = person(&mut m, DANA, "dana@acme.example");

    // Family: Sam's, shared with alex as an editor
    let key = pass_core::encoding::random::<32>();
    let metadata = pass_core::items::seal_vault_metadata(&key, FAMILY, &json!({ "name": "Family" })).unwrap();
    let wrapped = vsp::wrap_vault_key(&alex_keys.xwing, &key, FAMILY, &alex).unwrap();
    let grant = |vault: &str, org: Option<&str>, role, signer: &str| Grant {
        org_id: org.map(String::from),
        vault_id: vault.into(),
        epoch: 1,
        kind: RecipientKind::User,
        recipient_id: alex.clone(),
        recipient_epoch: 1,
        role,
        signer_id: signer.into(),
    };
    let signature = org::sign_grant(&sam, &grant(FAMILY, None, GrantRole::Editor, SAM), &key).unwrap();
    let rev = m.bump();
    m.vaults.insert(FAMILY.into(), json!({ "id": FAMILY, "role": "editor", "metadata": metadata, "wrapped_key": wrapped, "revision": rev, "key_epoch": 1, "added_by": SAM, "grant_signature": signature }));
    let item = pass_core::items::seal_item_json(&key, 1, FAMILY, "7e7e7e7e-0000-4000-8000-0000000000e1", &json!({ "type": "login", "title": "Home router", "username": "admin", "password": "demo-router-1", "urls": ["http://192.168.1.1"] })).unwrap();
    let rev = m.bump();
    m.items.insert("7e7e7e7e-0000-4000-8000-0000000000e1".into(), json!({ "id": "7e7e7e7e-0000-4000-8000-0000000000e1", "vault_id": FAMILY, "data": item, "version": 1, "revision": rev, "updated_at": "2026-12-20T00:00:00Z" }));
    m.members.insert(FAMILY.into(), vec![
        json!({ "user_id": SAM, "email": "sam@example.com", "role": "owner" }),
        json!({ "user_id": alex, "email": "alex@vaultspec.me", "role": "editor", "added_by": SAM, "grant_signature": signature }),
    ]);

    // Acme's signed record: Priya made it, set its recovery key, and confirmed alex and Dana
    let hash = |k: &vsp::PrivateKeys| org::key_hash(&k.public_keys());
    let by_hash: BTreeMap<String, vsp::PublicKeys> = [&priya, &dana].iter().map(|k| (hash(k), k.public_keys())).chain([(org::key_hash(&alex_keys), alex_keys.clone())]).collect();
    let recovery_seed = pass_core::encoding::random::<32>();
    let recovery = vsp::xwing_public_key(&recovery_seed);
    let steps: [(&str, Vec<String>); 4] = [
        ("create", vec!["1".into(), hash(&priya)]),
        ("recovery", vec!["1".into(), org::xwing_key_hash(&recovery)]),
        ("member", vec![alex.clone(), "member".into(), "1".into(), org::key_hash(&alex_keys)]),
        ("member", vec![DANA.into(), "member".into(), "1".into(), hash(&dana)]),
    ];
    let (mut state, mut entries) = (None, vec![]);
    for (kind, args) in steps {
        let e = org::new_entry(&priya, ORG, state.as_ref(), PRIYA, kind, &args).unwrap();
        state = Some(org::apply_entry(state.as_ref(), &e, &by_hash).unwrap());
        entries.push(e);
    }
    let state = state.unwrap();
    let keys: BTreeMap<String, vsp::KeysJson> = by_hash.iter().map(|(h, k)| (h.clone(), k.to_json())).collect();
    m.org_logs.insert(ORG.into(), json!({ "entries": entries, "keys": keys }));
    m.org_people.insert(ORG.into(), vec![
        json!({ "user_id": PRIYA, "email": "priya@acme.example", "role": "owner", "status": "active" }),
        json!({ "user_id": alex, "email": "alex@vaultspec.me", "role": "member", "status": "active" }),
        json!({ "user_id": DANA, "email": "dana@acme.example", "role": "member", "status": "active" }),
    ]);
    m.org_invites.push(json!({ "id": "org-inv-1", "org_id": ORG, "org_name": "Acme", "role": "member", "invited_by": "priya@acme.example", "expires_at": "2027-01-10T00:00:00Z", "log_hash": org::entry_hash(&entries[0]) }));
    let record = json!({ "id": ORG, "name": "Acme", "role": "member", "status": "active", "log_seq": state.seq, "log_head": state.head,
        "recovery_public": pass_core::encoding::b64(&recovery), "recovery_epoch": 1, "policies": {}, "teams": [] });

    // Engineering: Acme's, alex an admin there
    let key = pass_core::encoding::random::<32>();
    let metadata = pass_core::items::seal_vault_metadata(&key, ENGINEERING, &json!({ "name": "Engineering" })).unwrap();
    let wrapped = org::wrap_key(&alex_keys.xwing, &key, &Binding::vault_for_user(ENGINEERING, 1, &alex, 1)).unwrap();
    let signature = org::sign_grant(&priya, &grant(ENGINEERING, Some(ORG), GrantRole::Admin, PRIYA), &key).unwrap();
    let vault = json!({ "id": ENGINEERING, "role": "admin", "metadata": metadata, "wrapped_key": wrapped, "revision": 0, "key_epoch": 1, "org_id": ORG, "kind": "shared", "added_by": PRIYA, "grant_signature": signature });
    let item_id = "7e7e7e7e-0000-4000-8000-0000000000e2";
    let data = pass_core::items::seal_item_json(&key, 1, ENGINEERING, item_id, &json!({ "type": "login", "title": "Staging database", "username": "deploy", "password": "demo-staging-1" })).unwrap();
    let item = json!({ "id": item_id, "vault_id": ENGINEERING, "data": data, "version": 1, "revision": 0, "updated_at": "2026-12-22T00:00:00Z" });
    m.members.insert(ENGINEERING.into(), vec![
        json!({ "user_id": PRIYA, "email": "priya@acme.example", "role": "admin" }),
        json!({ "user_id": alex, "email": "alex@vaultspec.me", "role": "admin", "added_by": PRIYA, "grant_signature": signature }),
    ]);
    m.joins.insert(ORG.into(), (record, vec![vault], vec![item]));
}

pub const PLATFORM: &str = "7e7e7e7e-0000-4000-8000-0000000000f1";

fn set_head(m: &mut Mock, org: &str, entry: &pass_core::org::LogEntry) {
    if let Some(record) = m.orgs.iter_mut().find(|o| o["id"] == org) {
        record["log_seq"] = json!(entry.seq);
        record["log_head"] = json!(pass_core::org::entry_hash(entry));
    }
}

/// Appends an entry to an organisation's record, signed by `signer` (in `signers`).
pub fn org_append(m: &mut Mock, org: &str, signer: &str, kind: &str, args: Vec<String>) {
    let log = m.org_logs[org].clone();
    let entries: Vec<pass_core::org::LogEntry> = serde_json::from_value(log["entries"].clone()).unwrap();
    let keys: Vec<vsp::PublicKeys> = log["keys"].as_object().unwrap().values().map(|k| vsp::PublicKeys::from_json(&serde_json::from_value(k.clone()).unwrap()).unwrap()).collect();
    let state = pass_core::org::verify_log(&entries, &keys, None).unwrap();
    let e = pass_core::org::new_entry(&m.signers[signer], org, Some(&state), signer, kind, &args).unwrap();
    m.org_logs.get_mut(org).unwrap()["entries"].as_array_mut().unwrap().push(serde_json::to_value(&e).unwrap());
    set_head(m, org, &e);
}

/// Acme, already joined: Priya owns it, alex is an admin, Dana a member. The Platform team has alex and Dana, and
/// "Engineering" is Acme's, alex and Priya its admins.
pub fn teams_demo(mock: &Arc<Mutex<Mock>>) {
    use pass_core::org::{self, Binding, Grant, GrantRole, RecipientKind};
    let mut m = mock.lock().unwrap();
    let alex = m.pass_account["user_id"].as_str().unwrap().to_string();
    let alex_keys = vsp::PublicKeys::from_json(&serde_json::from_value(m.pass_account["public_keys"].clone()).unwrap()).unwrap();
    let priya = person(&mut m, PRIYA, "priya@acme.example");
    let dana = person(&mut m, DANA, "dana@acme.example");
    let recovery = vsp::xwing_public_key(&pass_core::encoding::random::<32>());
    let team_seed = pass_core::encoding::random::<32>();
    let team_public = vsp::xwing_public_key(&team_seed);
    let keys: BTreeMap<String, vsp::KeysJson> = [priya.public_keys(), dana.public_keys(), alex_keys.clone()].iter().map(|k| (org::key_hash(k), k.to_json())).collect();
    m.org_logs.insert(ORG.into(), json!({ "entries": [], "keys": keys }));
    m.orgs.push(json!({ "id": ORG, "name": "Acme", "role": "admin", "status": "active", "log_seq": 0, "log_head": "",
        "recovery_public": b64(&recovery), "recovery_epoch": 1, "policies": {},
        "teams": [{ "id": PLATFORM, "name": "Platform", "role": "member", "epoch": 1,
                    "keys": { "1": org::wrap_key(&alex_keys.xwing, &team_seed, &Binding::team_for_user(PLATFORM, 1, &alex, 1)).unwrap() } }] }));
    m.signers.insert(PRIYA.into(), priya.clone());
    // The first entry is checked on its own
    let first = org::new_entry(&priya, ORG, None, PRIYA, "create", &["1".into(), org::key_hash(&priya.public_keys())]).unwrap();
    m.org_logs.get_mut(ORG).unwrap()["entries"].as_array_mut().unwrap().push(serde_json::to_value(&first).unwrap());
    for (kind, args) in [
        ("recovery", vec!["1".into(), org::xwing_key_hash(&recovery)]),
        ("member", vec![alex.clone(), "admin".into(), "1".into(), org::key_hash(&alex_keys)]),
        ("member", vec![DANA.into(), "member".into(), "1".into(), org::key_hash(&dana.public_keys())]),
        ("team", vec![PLATFORM.into(), "1".into(), org::xwing_key_hash(&team_public)]),
        ("team-member", vec![PLATFORM.into(), alex.clone(), "member".into()]),
        ("team-member", vec![PLATFORM.into(), DANA.into(), "member".into()]),
    ] {
        org_append(&mut m, ORG, PRIYA, kind, args);
    }
    m.org_teams.insert(ORG.into(), vec![json!({ "id": PLATFORM, "name": "Platform", "epoch": 1, "public": { "1": b64(&team_public) },
        "members": [{ "user_id": alex, "email": "alex@vaultspec.me", "role": "member" }, { "user_id": DANA, "email": "dana@acme.example", "role": "member" }] })]);

    let key = pass_core::encoding::random::<32>();
    let metadata = pass_core::items::seal_vault_metadata(&key, ENGINEERING, &json!({ "name": "Engineering" })).unwrap();
    let wrapped = org::wrap_key(&alex_keys.xwing, &key, &Binding::vault_for_user(ENGINEERING, 1, &alex, 1)).unwrap();
    let grant = Grant { org_id: Some(ORG.into()), vault_id: ENGINEERING.into(), epoch: 1, kind: RecipientKind::User, recipient_id: alex.clone(), recipient_epoch: 1, role: GrantRole::Admin, signer_id: PRIYA.into() };
    let signature = org::sign_grant(&priya, &grant, &key).unwrap();
    let rev = m.bump();
    m.vaults.insert(ENGINEERING.into(), json!({ "id": ENGINEERING, "role": "admin", "metadata": metadata, "wrapped_key": wrapped, "revision": rev, "key_epoch": 1, "org_id": ORG, "kind": "shared", "added_by": PRIYA, "grant_signature": signature }));
    for (n, v) in [(1, 1u32), (2, 2u32)] {
        let id = format!("7e7e7e7e-0000-4000-8000-0000000000e{n}");
        let fields = json!({ "type": "login", "title": format!("Server {n}"), "username": "deploy", "password": format!("demo-staging-{n}") });
        // One of each version: version 1 is sealed again as 2, version 2 only gets its item key rewrapped
        let data = if v == 1 { serde_json::to_value(vsp::seal(&key, fields.to_string().as_bytes(), &vsp::aad::item(ENGINEERING, &id)).unwrap()).unwrap() } else { serde_json::to_value(pass_core::items::seal_item_json(&key, 1, ENGINEERING, &id, &fields).unwrap()).unwrap() };
        let rev = m.bump();
        m.items.insert(id.clone(), json!({ "id": id, "vault_id": ENGINEERING, "data": data, "version": 1, "revision": rev, "updated_at": "2026-12-22T00:00:00Z" }));
    }
    m.members.insert(ENGINEERING.into(), vec![
        json!({ "user_id": PRIYA, "email": "priya@acme.example", "role": "admin" }),
        json!({ "user_id": alex, "email": "alex@vaultspec.me", "role": "admin", "added_by": PRIYA, "grant_signature": signature }),
    ]);
}
