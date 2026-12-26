//! PassApp end to end, as an app would drive it, against a mock VaultSpec Cloud (real OPAQUE server side) and a mock
//! Pass API that keeps vaults and items and checks versions.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::thread;

use pass_core::encoding::b64;
use pass_core::vsp;
use rand08::rngs::OsRng;
use serde_json::{json, Value};
use vaultspec_account as account;
use vaultspec_pass_ffi::{AppConfig, AppState, Keyring, PassApp, PassError, PinMode, PinResult, PinSettings, SignInStep, VaultRole};

const PASSWORD: &str = "Correct-Horse-Battery-Stäple-🔐";
const SECOND: &str = "a long second password";
const ACCOUNT_ID: &str = "0f3c2a1b-0000-4000-8000-0000000000aa";

fn vectors() -> Value {
    let path = format!("{}/../tests/vectors/test-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

// ─── Mock servers ────────────────────────────────────────────────────────────

struct Mock {
    setup: String,
    record: String,
    cloud_account: Value,
    two_factor: bool,
    logins: HashMap<String, String>,
    pass_account: Value,
    access: String,
    refresh: String,
    refreshes: u32,
    logouts: u32,
    vaults: BTreeMap<String, Value>,
    items: BTreeMap<String, Value>,
    revision: u64,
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

fn start(second_password: bool, two_factor: bool) -> (String, Arc<Mutex<Mock>>) {
    let v = vectors();
    let a = &v["accounts"][0];
    let vault = &a["vault"];
    let pass_key: [u8; 32] = hex::decode(a["account_key"].as_str().unwrap()).unwrap().try_into().unwrap();
    // A version 2 VaultSpec account
    let setup = account::opaque::new_server_setup(&mut OsRng);
    let server = account::opaque::load_server_setup(&setup).unwrap();
    let reg = account::opaque::client_registration_start(&mut OsRng, PASSWORD).unwrap();
    let response = account::opaque::server_registration_response(&server, ACCOUNT_ID.as_bytes(), &reg.request).unwrap();
    let fin = account::opaque::client_registration_finish(&mut OsRng, &reg.state, PASSWORD, &response).unwrap();
    let record = account::opaque::server_registration_finish(&fin.record).unwrap();
    let slot = account::seal(&mut OsRng, &account::enc_key(&fin.export_key), &[7u8; 32], &account::aad_password_slot(ACCOUNT_ID));
    let cloud_account = json!({ "id": ACCOUNT_ID, "version": 2, "username": "alex",
        "addresses": [{ "id": "a1", "address": "alex@vaultspec.me", "active": true, "main": true }], "passwordSlot": slot, "productKeys": {} });
    // The Pass account: unlocked by the account password, or by a second password
    let (kdf, salt, sealed) = if second_password {
        let c = vsp::new_credentials(SECOND, &pass_key, vsp::Kdf { m: 1024, t: 1, p: 1, ..vsp::DEFAULT_KDF }).unwrap();
        (serde_json::to_value(c.kdf).unwrap(), json!(c.salt), serde_json::to_value(c.account_key_password).unwrap())
    } else {
        (a["kdf"].clone(), json!(b64(&hex::decode(a["salt"].as_str().unwrap()).unwrap())), a["account_key_password"].clone())
    };
    let pass_account = json!({
        "user_id": vault["user_id"], "email": "alex@vaultspec.me", "kdf": kdf, "salt": salt, "public_keys": a["public_keys"],
        "account_key_password": sealed, "private_keys": a["private_keys"], "key_version": 1,
        "unlock_mode": if second_password { "second_password" } else { "account" }
    });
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
    };
    let http = tiny_http::Server::http("127.0.0.1:0").unwrap();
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

#[derive(Default)]
struct MemoryKeyring(Mutex<BTreeMap<String, String>>);

impl Keyring for MemoryKeyring {
    fn get(&self, name: String) -> Option<String> {
        self.0.lock().unwrap().get(&name).cloned()
    }
    fn set(&self, name: String, value: String) -> Result<(), PassError> {
        self.0.lock().unwrap().insert(name, value);
        Ok(())
    }
    fn delete(&self, name: String) -> Result<(), PassError> {
        self.0.lock().unwrap().remove(&name);
        Ok(())
    }
}

impl MemoryKeyring {
    fn names(&self) -> Vec<String> {
        self.0.lock().unwrap().keys().cloned().collect()
    }
}

fn app(base: &str, dir: &std::path::Path, keyring: &Arc<MemoryKeyring>) -> Arc<PassApp> {
    let config = AppConfig { cloud_api: base.into(), pass_api: base.into(), device_name: "Linux".into(), data_dir: dir.to_string_lossy().into() };
    PassApp::new(config, keyring.clone()).unwrap()
}

fn locked_state(app: &PassApp) -> (bool, bool) {
    match app.state() {
        AppState::Locked { pin, fingerprint, .. } => (pin, fingerprint),
        other => panic!("not locked: {other:?}"),
    }
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[test]
fn sign_in_sync_edit_pin_restart_and_sign_out() {
    let (base, mock) = start(false, false);
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("pass");
    let keyring = Arc::new(MemoryKeyring::default());
    let app = app(&base, &data, &keyring);
    assert_eq!(app.state(), AppState::SignedOut);

    // Signing in: a wrong password or name doesn't say which
    assert_eq!(app.sign_in("alex".into(), "wrong".into()).unwrap(), SignInStep::WrongPassword);
    assert_eq!(app.sign_in("nobody".into(), PASSWORD.into()).unwrap(), SignInStep::WrongPassword);
    assert_eq!(app.sign_in(" alex ".into(), PASSWORD.into()).unwrap(), SignInStep::Done);
    assert_eq!(app.state(), AppState::Unlocked { email: "alex@vaultspec.me".into() });
    assert_eq!(keyring.get("pass-refresh".into()).as_deref(), Some("refresh-1"), "the Pass session is kept in the keyring");

    // Sync and read
    let summary = app.sync().unwrap();
    assert_eq!((summary.vaults, summary.items, summary.problems), (1, 1, 0));
    let vaults = app.vaults().unwrap();
    assert_eq!((vaults[0].name.as_str(), vaults[0].role, vaults[0].is_owner, vaults[0].items), ("Vault", VaultRole::Owner, true, 1));
    let personal = vaults[0].id.clone();
    let first = app.items(None, String::new()).unwrap();
    let original: Value = serde_json::from_str(&app.item_json(first[0].id.clone()).unwrap()).unwrap();
    assert_eq!(original, vectors()["accounts"][0]["vault"]["item"]);

    // A new vault, a login with a one-time code, an edit, a search, a move, a rename, a delete
    let work = app.create_vault(" Work ".into()).unwrap();
    let login = json!({ "type": "login", "title": "GitHub", "username": "alex", "password": "s3cr3t", "totp": "JBSWY3DPEHPK3PXP", "urls": ["https://github.com"] });
    let id = app.save_item(personal.clone(), None, login.to_string()).unwrap();
    let listed = app.items(Some(personal.clone()), "git".into()).unwrap();
    assert_eq!(listed.len(), 2, "the reference item is a GitHub login too");
    let new = listed.iter().find(|i| i.id == id).unwrap();
    assert_eq!((new.title.as_str(), new.subtitle.as_str(), new.item_type.as_str(), new.has_totp), ("GitHub", "alex", "login", true));
    assert!(app.items(None, "s3cr3t".into()).unwrap().is_empty(), "search never matches secrets");
    assert!(app.items(None, "JBSWY3DP".into()).unwrap().is_empty(), "nor one-time code keys");
    assert_eq!(app.item_totp(id.clone()).unwrap().unwrap().code.len(), 6);
    let mut edited = login.clone();
    edited["favorite"] = json!(true);
    assert_eq!(app.save_item(personal.clone(), Some(id.clone()), edited.to_string()).unwrap(), id);
    assert!(app.items(None, String::new()).unwrap()[0].favorite, "favourites first");
    assert!(app.save_item(personal.clone(), None, "[1, 2]".into()).is_err(), "not an item");

    // Someone else saved first
    mock.lock().unwrap().items.get_mut(&id).unwrap()["version"] = json!(9);
    match app.save_item(personal.clone(), Some(id.clone()), login.to_string()) {
        Err(PassError::Server { status: 409, code, .. }) => assert_eq!(code, "version_conflict"),
        other => panic!("{other:?}"),
    }
    mock.lock().unwrap().items.get_mut(&id).unwrap()["version"] = json!(2);

    let moved = app.move_item(id.clone(), work.clone()).unwrap();
    assert_ne!(moved, id);
    assert_eq!(app.items(Some(work.clone()), String::new()).unwrap()[0].title, "GitHub");
    app.rename_vault(work.clone(), "Work stuff".into()).unwrap();
    assert!(app.vaults().unwrap().iter().any(|v| v.name == "Work stuff"));
    app.delete_item(first[0].id.clone()).unwrap();
    assert_eq!(app.items(Some(personal.clone()), String::new()).unwrap().len(), 0);
    // What was saved here and what the server has agree after a sync
    assert_eq!(app.sync().unwrap().items, 1);

    // PIN with fingerprint, kept for when Pass starts
    assert!(app.set_pin("12ab".into(), PinMode::AtStart, true).is_err());
    app.set_pin("246810".into(), PinMode::AtStart, true).unwrap();
    assert_eq!(app.pin_settings().unwrap(), Some(PinSettings { mode: PinMode::AtStart, fingerprint: true }));
    let user = mock.lock().unwrap().pass_account["user_id"].as_str().unwrap().to_string();
    assert!(keyring.names().contains(&format!("pin:{user}")) && keyring.names().contains(&format!("fp:{user}")));
    app.lock();
    assert_eq!(locked_state(&app), (true, true));
    assert!(matches!(app.vaults(), Err(PassError::Locked)));
    assert_eq!(app.unlock_with_pin("111111".into()).unwrap(), PinResult::Wrong { tries_left: 4 });
    assert_eq!(app.unlock_with_pin("246810".into()).unwrap(), PinResult::Unlocked);
    assert_eq!(app.items(None, String::new()).unwrap().len(), 1);
    app.lock();
    drop(app);

    // A right PIN clears earlier misses, in the keyring as well as here
    let kept: Value = serde_json::from_str(&keyring.get(format!("pin:{user}")).unwrap()).unwrap();
    assert_eq!(kept["tries"], 0);

    // Restart with no connection: the PIN and fingerprint come from the keyring, the vault from the sealed cache
    let app = self::app("http://127.0.0.1:9", &data, &keyring);
    assert_eq!(locked_state(&app), (true, true));
    app.unlock_with_fingerprint().unwrap();
    assert_eq!(app.items(None, String::new()).unwrap()[0].title, "GitHub");
    assert!(matches!(app.sync(), Err(PassError::Offline)));
    app.lock();

    // Five wrong PINs: the PIN and fingerprint stop working until the password is used
    for left in (1..5).rev() {
        assert_eq!(app.unlock_with_pin("000000".into()).unwrap(), PinResult::Wrong { tries_left: left });
    }
    assert_eq!(app.unlock_with_pin("000000".into()).unwrap(), PinResult::Locked);
    assert_eq!(locked_state(&app), (false, false));
    assert!(!keyring.names().iter().any(|n| n.starts_with("pin:") || n.starts_with("fp:")));
    assert!(matches!(app.unlock("wrong".into()), Err(PassError::WrongPassword)));
    app.unlock(PASSWORD.into()).unwrap();
    app.lock();
    assert_eq!(locked_state(&app), (true, true), "a password unlock sets the PIN up again");

    // Restart online: the session resumes from the keyring's refresh token
    drop(app);
    let app = self::app(&base, &data, &keyring);
    assert_eq!(locked_state(&app), (true, true));
    assert_eq!(app.unlock_with_pin("246810".into()).unwrap(), PinResult::Unlocked);
    assert_eq!(app.sync().unwrap().items, 1);
    assert_eq!(mock.lock().unwrap().refreshes, 1);
    assert_eq!(keyring.get("pass-refresh".into()).as_deref(), Some("refresh-r1"));

    // Turning the PIN off, then signing out
    app.remove_pin().unwrap();
    assert_eq!(app.pin_settings().unwrap(), None);
    app.sign_out().unwrap();
    assert_eq!(app.state(), AppState::SignedOut);
    assert!(keyring.names().is_empty(), "{:?}", keyring.names());
    assert!(!data.exists());
    assert_eq!(mock.lock().unwrap().logouts, 1);
}

#[test]
fn two_step_code_and_second_password() {
    let (base, _mock) = start(true, true);
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyring::default());
    let app = app(&base, dir.path(), &keyring);

    assert_eq!(app.sign_in("alex".into(), PASSWORD.into()).unwrap(), SignInStep::TwoFactor { methods: vec!["totp".into(), "recovery_code".into()] });
    assert!(app.sign_in_code("000000".into()).is_err());
    // A failed code ends that attempt: start again
    assert!(matches!(app.sign_in_code("123456".into()), Err(PassError::Failed { .. })));
    app.sign_in("alex".into(), PASSWORD.into()).unwrap();
    assert_eq!(app.sign_in_code(" 123 456 ".into()).unwrap(), SignInStep::SecondPassword);
    assert!(matches!(app.state(), AppState::Locked { second_password: true, pin: false, .. }));
    assert!(matches!(app.unlock(PASSWORD.into()), Err(PassError::WrongPassword)), "the account password doesn't open it");
    app.unlock(SECOND.into()).unwrap();
    assert_eq!(app.sync().unwrap().items, 1);
}

#[test]
fn free_functions() {
    let types = vaultspec_pass_ffi::item_types();
    assert_eq!(types.len(), 21);
    assert!(types.iter().all(|t| t.fields.iter().all(|f| !f.kind.is_empty())));
    assert!(types.iter().find(|t| t.wire == "note").unwrap().fields.is_empty(), "a note is just its title and notes");
    assert_eq!(vaultspec_pass_ffi::totp_code("JBSWY3DPEHPK3PXP".into()).unwrap().period, 30);
    assert!(vaultspec_pass_ffi::totp_code("nope!".into()).is_none());
}
