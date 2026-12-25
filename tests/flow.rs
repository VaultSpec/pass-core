//! Sign-in to sync against a mock VaultSpec Cloud (real OPAQUE server side, from `vaultspec-account`) and a mock Pass
//! API that serves the shared vector account.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::thread;

use pass_core::api::{CloudSignIn, PassClient};
use pass_core::cloud::{CloudClient, SignInResult};
use pass_core::encoding::{b64, unb64};
use pass_core::items::{self, ItemData};
use pass_core::{unlock, vsp};
use rand08::rngs::OsRng;
use serde_json::{json, Value};
use vaultspec_account as account;

const PASSWORD: &str = "Correct-Horse-Battery-Stäple-🔐";
const ACCOUNT_ID: &str = "0f3c2a1b-0000-4000-8000-0000000000aa";

fn vectors() -> Value {
    let path = format!("{}/tests/vectors/test-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

struct Mock {
    setup: String,
    record: String,
    account: Value,
    logins: HashMap<String, String>,
    pass_session: Value,
    sync_pages: Vec<Value>,
    access: String,
    refresh: String,
    refreshes: u32,
}

/// A VaultSpec account (v2) whose "pass" product key is the vector account's Pass account key.
fn make_cloud_account(pass_account_key: &[u8; 32]) -> (String, String, Value) {
    let setup = account::opaque::new_server_setup(&mut OsRng);
    let server = account::opaque::load_server_setup(&setup).unwrap();
    let reg = account::opaque::client_registration_start(&mut OsRng, PASSWORD).unwrap();
    let response = account::opaque::server_registration_response(&server, ACCOUNT_ID.as_bytes(), &reg.request).unwrap();
    let fin = account::opaque::client_registration_finish(&mut OsRng, &reg.state, PASSWORD, &response).unwrap();
    let record = account::opaque::server_registration_finish(&fin.record).unwrap();
    let account_key = [7u8; 32];
    let slot = account::seal(&mut OsRng, &account::enc_key(&fin.export_key), &account_key, &account::aad_password_slot(ACCOUNT_ID));
    let pass_key = account::seal(&mut OsRng, &account_key, pass_account_key, &account::aad_product_key("pass", ACCOUNT_ID));
    let acct = json!({
        "id": ACCOUNT_ID, "version": 2, "username": "alex",
        "addresses": [{ "id": "a1", "address": "alex@vaultspec.me", "active": true, "main": true }],
        "passwordSlot": slot, "productKeys": { "pass": pass_key },
        "twoFactor": { "totp": false, "recoveryCodesLeft": 0, "approvers": 0 }
    });
    (setup, record, acct)
}

fn reply(req: tiny_http::Request, status: u16, body: Value) {
    let res = tiny_http::Response::from_string(body.to_string())
        .with_status_code(status)
        .with_header("content-type: application/json".parse::<tiny_http::Header>().unwrap());
    req.respond(res).unwrap();
}

fn handle(mock: &Mutex<Mock>, mut req: tiny_http::Request) {
    let mut text = String::new();
    req.as_reader().read_to_string(&mut text).unwrap();
    let body: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    let auth = req.headers().iter().find(|h| h.field.equiv("authorization")).map(|h| h.value.to_string());
    let url = req.url().to_string();
    let mut m = mock.lock().unwrap();
    let path = url.split('?').next().unwrap().to_string();
    match (req.method().as_str(), path.as_str()) {
        ("POST", "/v2/login/start") => {
            let server = account::opaque::load_server_setup(&m.setup).unwrap();
            let known = body["name"] == "alex";
            let record = known.then(|| m.record.clone());
            let start = account::opaque::server_login_start(
                &mut OsRng, &server, record.as_deref(), ACCOUNT_ID.as_bytes(), body["startLoginRequest"].as_str().unwrap(),
            ).unwrap();
            let id = format!("login-{}", m.logins.len());
            m.logins.insert(id.clone(), start.state);
            reply(req, 200, json!({ "loginId": id, "loginResponse": start.response }));
        }
        ("POST", "/v2/login/finish") => {
            let state = m.logins.remove(body["loginId"].as_str().unwrap()).unwrap();
            match account::opaque::server_login_finish(&state, body["finishLoginRequest"].as_str().unwrap()) {
                Ok(_) => reply(req, 200, json!({ "accessToken": "cloud-access", "refreshToken": "cloud-refresh", "account": m.account })),
                Err(_) => reply(req, 401, json!({ "error": "login_failed", "message": "Wrong username or password." })),
            }
        }
        ("POST", "/auth/cloud") => {
            assert_eq!(body["cloud_token"], "cloud-access");
            assert_eq!(body["device_name"], "Linux");
            reply(req, 200, json!({ "status": "signed_in", "email": "alex@vaultspec.me", "session": m.pass_session }));
        }
        ("POST", "/auth/refresh") => {
            if body["refresh_token"] != m.refresh.as_str() {
                return reply(req, 401, json!({ "error": "unauthorized", "message": "Sign in again." }));
            }
            m.refreshes += 1;
            m.access = format!("access-{}", m.refreshes + 1);
            m.refresh = format!("refresh-{}", m.refreshes + 1);
            reply(req, 200, json!({ "access_token": m.access, "refresh_token": m.refresh, "expires_in": 900 }));
        }
        ("GET", "/sync") => {
            if auth.as_deref() != Some(format!("Bearer {}", m.access).as_str()) {
                return reply(req, 401, json!({ "error": "unauthorized", "message": "Expired." }));
            }
            assert!(url.contains("since=0") && url.contains("app=4") && url.contains("page=1000"));
            let page = if url.contains("cursor=p%2F2") { m.sync_pages[1].clone() } else { m.sync_pages[0].clone() };
            reply(req, 200, page);
        }
        _ => reply(req, 404, json!({ "error": "not_found", "message": "Not found." })),
    }
}

fn start_mock(mock: Mock) -> (String, Arc<Mutex<Mock>>) {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let base = format!("http://{}", server.server_addr().to_ip().unwrap());
    let mock = Arc::new(Mutex::new(mock));
    let shared = mock.clone();
    thread::spawn(move || {
        for req in server.incoming_requests() {
            handle(&shared, req);
        }
    });
    (base, mock)
}

fn fixture() -> Mock {
    let v = vectors();
    let a = &v["accounts"][0];
    let vault = &a["vault"];
    let pass_key: [u8; 32] = hex::decode(a["account_key"].as_str().unwrap()).unwrap().try_into().unwrap();
    let (setup, record, account) = make_cloud_account(&pass_key);
    let pass_session = json!({
        "access_token": "access-1", "refresh_token": "refresh-1", "expires_in": 900,
        "account": {
            "user_id": vault["user_id"], "email": "alex@vaultspec.me", "kdf": a["kdf"],
            "salt": b64(&hex::decode(a["salt"].as_str().unwrap()).unwrap()),
            "public_keys": a["public_keys"], "account_key_password": a["account_key_password"],
            "private_keys": a["private_keys"], "key_version": 1, "unlock_mode": "account"
        }
    });
    let remote_vault = json!({
        "id": vault["vault_id"], "role": "owner", "metadata": null, "wrapped_key": vault["wrapped_vault_key"],
        "revision": 3, "deleted": false, "key_epoch": 1, "teams": []
    });
    let remote_item = json!({
        "id": vault["item_id"], "vault_id": vault["vault_id"], "data": vault["item_envelope"],
        "version": 1, "revision": 4, "deleted": false, "updated_at": "2026-12-01T00:00:00Z"
    });
    let tombstone = json!({
        "id": "11111111-0000-4000-8000-000000000009", "vault_id": vault["vault_id"], "data": null,
        "version": 2, "revision": 5, "deleted": true, "updated_at": "2026-12-02T00:00:00Z"
    });
    let page1 = json!({ "revision": 5, "full": true, "vaults": [remote_vault], "items": [remote_item], "orgs": [], "next": "p/2" });
    let page2 = json!({ "revision": 5, "full": true, "vaults": [], "items": [tombstone], "next": null });
    Mock {
        setup, record, account, logins: HashMap::new(), pass_session, sync_pages: vec![page1, page2],
        access: "access-1".into(), refresh: "refresh-1".into(), refreshes: 0,
    }
}

#[test]
fn sign_in_unlock_sync_and_open_items() {
    let v = vectors();
    let a = &v["accounts"][0];
    let (base, mock) = start_mock(fixture());

    // VaultSpec account, version 2
    let cloud = CloudClient::new(&base, "linux");
    let SignInResult::SignedIn(signed_in) = cloud.sign_in("alex", PASSWORD).unwrap() else { panic!("not signed in") };
    assert_eq!(signed_in.account.main_address(), Some("alex@vaultspec.me"));
    let product = signed_in.product_key("pass").unwrap().unwrap();
    assert_eq!(hex::encode(product.as_ref()), a["account_key"].as_str().unwrap());

    // Pass session
    let stored = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = stored.clone();
    let pass = PassClient::new(&base, "Linux").on_refresh_token(move |t| seen.lock().unwrap().push(t.into()));
    let CloudSignIn::SignedIn { session, .. } = pass.sign_in(&signed_in.session.access_token).unwrap() else {
        panic!("setup required")
    };

    // Unlock both ways
    let open = unlock::with_password(&session.account, PASSWORD).unwrap();
    assert!(unlock::with_password(&session.account, "wrong").is_err());
    let by_product = unlock::with_account_key(&session.account, product).unwrap();
    assert!(by_product.private_keys == open.private_keys);

    // Sync: the access token is refused once (expired), refreshed, then both pages are joined
    mock.lock().unwrap().access = "access-expired".into();
    let sync = pass.sync(0).unwrap();
    assert_eq!(sync.revision, 5);
    assert_eq!(sync.items.len(), 2);
    assert_eq!(mock.lock().unwrap().refreshes, 1);
    assert_eq!(*stored.lock().unwrap(), vec!["refresh-1".to_string(), "refresh-2".to_string()]);

    // Open the vault and its item
    let vault = &sync.vaults[0];
    let vault_key = items::open_vault_key(&open.private_keys, vault, &open.user_id).unwrap();
    let item = sync.items.iter().find(|i| !i.deleted).unwrap();
    let data = item.data.as_ref().unwrap();
    assert!(matches!(data, ItemData::V1(_)));
    let json = items::open_item_json(&vault_key, vault.key_epoch, &vault.id, &item.id, data).unwrap();
    assert_eq!(json, a["vault"]["item"]);
    assert!(sync.items.iter().any(|i| i.deleted && i.data.is_none()));

    // Through the local store: synced, saved, and opened again from disk
    let dir = tempfile::tempdir().unwrap();
    let store = pass_core::store::Store::open(dir.path()).unwrap();
    store.save_account(&session.account).unwrap();
    let cache = store.sync(&pass, &open).unwrap();
    assert_eq!((cache.revision, cache.vaults.len(), cache.items.len()), (5, 1, 1));
    let reloaded = store.load_cache(&open).unwrap();
    assert_eq!(reloaded, cache);
    let opened = reloaded.open(&open);
    assert_eq!(opened.items[0].payload, a["vault"]["item"]);
}

#[test]
fn wrong_password_and_unknown_names_fail_the_same_way() {
    let (base, _mock) = start_mock(fixture());
    let cloud = CloudClient::new(&base, "linux");
    assert!(matches!(cloud.sign_in("alex", "not it").unwrap(), SignInResult::Failed { legacy: false }));
    assert!(matches!(cloud.sign_in("nobody", PASSWORD).unwrap(), SignInResult::Failed { legacy: false }));
    assert!(matches!(cloud.sign_in("old@example.com", PASSWORD).unwrap(), SignInResult::Failed { legacy: true }));
}

#[test]
fn api_errors_carry_the_code() {
    let (base, _mock) = start_mock(fixture());
    let pass = PassClient::new(&base, "Linux");
    pass.resume("stale");
    let err = pass.sync(0).unwrap_err();
    assert_eq!(err.code(), Some("unauthorized"));
    assert!(matches!(PassClient::new("http://127.0.0.1:1", "Linux").sign_in("x"), Err(pass_core::Error::Offline)));
}

#[test]
fn version_2_items_round_trip_and_are_bound_to_their_place() {
    let key = [9u8; 32];
    let (vault, item) = ("3f2a1c9e-0000-4000-8000-000000000001", "7b1d2e3f-0000-4000-8000-000000000002");
    let value = json!({ "type": "login", "title": "Example", "password": "pw" });
    let sealed = ItemData::V2(items::seal_item_json(&key, 2, vault, item, &value).unwrap());
    assert_eq!(items::open_item_json(&key, 2, vault, item, &sealed).unwrap(), value);
    assert!(items::open_item(&key, 3, vault, item, &sealed).is_err());
    assert!(items::open_item(&key, 2, vault, "7b1d2e3f-0000-4000-8000-000000000003", &sealed).is_err());
    assert!(items::open_item(&key, 2, "NOT-A-UUID", item, &sealed).is_err());
    // A version 2 item reads back as version 2 from JSON, a version 1 envelope as version 1
    let back: ItemData = serde_json::from_value(serde_json::to_value(&sealed).unwrap()).unwrap();
    assert_eq!(back, sealed);
    let v1: ItemData = serde_json::from_value(json!({ "v": 1, "n": "AAAA", "c": "BBBB" })).unwrap();
    assert!(matches!(v1, ItemData::V1(_)));
    let _ = unb64("AAAA").unwrap();
    let _ = vsp::VERSION;
}
