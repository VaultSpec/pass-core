//! Saving vaults and items against a mock Pass API that checks versions the way the server does.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::thread;

use pass_core::api::{PassAccount, PassClient, RemoteVault, Role};
use pass_core::encoding::b64;
use pass_core::items::{self, ItemData};
use pass_core::store::Cache;
use pass_core::{edit, unlock};
use serde_json::{json, Value};

const PASSWORD: &str = "Correct-Horse-Battery-Stäple-🔐";

#[derive(Default)]
struct Server {
    vaults: HashMap<String, Value>,
    items: HashMap<String, (String, u64, Value)>,
    revision: u64,
}

fn reply(req: tiny_http::Request, status: u16, body: Value) {
    let res = tiny_http::Response::from_string(body.to_string())
        .with_status_code(status)
        .with_header("content-type: application/json".parse::<tiny_http::Header>().unwrap());
    let res = if status == 409 && body["error"] == "version_conflict" {
        res.with_header(format!("x-current-version: {}", body["current"]).parse::<tiny_http::Header>().unwrap())
    } else {
        res
    };
    req.respond(res).unwrap();
}

fn remote_item(s: &mut Server, id: &str, vault: &str, version: u64, data: Value, deleted: bool) -> Value {
    s.revision += 1;
    json!({ "id": id, "vault_id": vault, "data": data, "version": version, "revision": s.revision,
            "deleted": deleted, "updated_at": "2026-12-27T00:00:00Z" })
}

fn handle(server: &Mutex<Server>, mut req: tiny_http::Request) {
    let mut text = String::new();
    req.as_reader().read_to_string(&mut text).unwrap();
    let body: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    assert_eq!(req.headers().iter().find(|h| h.field.equiv("authorization")).unwrap().value.as_str(), "Bearer access-1");
    let url = req.url().to_string();
    let (path, q) = url.split_once('?').unwrap_or((&url, ""));
    let parts: Vec<String> = path.trim_matches('/').split('/').map(String::from).collect();
    let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
    let mut s = server.lock().unwrap();
    match (req.method().as_str(), parts.as_slice()) {
        ("POST", ["vaults"]) => {
            let v = json!({ "id": body["id"], "role": "owner", "metadata": body["metadata"], "wrapped_key": body["wrapped_key"],
                            "revision": 1, "deleted": false, "key_epoch": 1 });
            s.vaults.insert(body["id"].as_str().unwrap().into(), v.clone());
            reply(req, 201, v);
        }
        ("PATCH", ["vaults", id]) => {
            let v = s.vaults.get_mut(*id).unwrap();
            v["metadata"] = body["metadata"].clone();
            assert!(body.get("key_epoch").is_none(), "key_epoch is left out at 1");
            let v = v.clone();
            reply(req, 200, v);
        }
        ("DELETE", ["vaults", id]) => {
            s.vaults.remove(*id);
            reply(req, 204, Value::Null);
        }
        ("PUT", ["vaults", vault, "items", item]) => {
            let expected = body["expected_version"].as_u64().unwrap();
            let current = s.items.get(*item).map(|i| i.1).unwrap_or(0);
            if expected != current {
                return reply(req, 409, json!({ "error": "version_conflict", "message": "Changed elsewhere.", "current": current }));
            }
            assert_eq!(body["key_epoch"], 1);
            s.items.insert(item.to_string(), (vault.to_string(), current + 1, body["data"].clone()));
            let r = remote_item(&mut s, item, vault, current + 1, body["data"].clone(), false);
            reply(req, 200, r);
        }
        ("DELETE", ["vaults", _vault, "items", item]) => {
            let expected: u64 = q.trim_start_matches("expected_version=").parse().unwrap();
            assert_eq!(s.items.get(*item).unwrap().1, expected);
            s.items.remove(*item);
            reply(req, 204, Value::Null);
        }
        ("POST", ["vaults", _vault, "items", item, "move"]) => {
            let old = s.items.remove(*item).unwrap();
            assert_eq!(old.1, body["expected_version"].as_u64().unwrap());
            let to_vault = body["to_vault_id"].as_str().unwrap().to_string();
            let to_item = body["to_item_id"].as_str().unwrap().to_string();
            s.items.insert(to_item.clone(), (to_vault.clone(), 1, body["data"].clone()));
            let r = remote_item(&mut s, &to_item, &to_vault, 1, body["data"].clone(), false);
            reply(req, 200, r);
        }
        _ => reply(req, 404, json!({ "error": "not_found", "message": "Not found." })),
    }
}

fn start() -> (PassClient, Arc<Mutex<Server>>) {
    let http = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let base = format!("http://{}", http.server_addr().to_ip().unwrap());
    let server = Arc::new(Mutex::new(Server::default()));
    let shared = server.clone();
    thread::spawn(move || {
        for req in http.incoming_requests() {
            handle(&shared, req);
        }
    });
    let pass = PassClient::new(&base, "Linux");
    pass.adopt("access-1", "refresh-1");
    (pass, server)
}

fn account() -> (Value, PassAccount) {
    let path = format!("{}/tests/vectors/test-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let a = v["accounts"][0].clone();
    let account = serde_json::from_value(json!({
        "user_id": a["vault"]["user_id"], "email": "alex@vaultspec.me", "kdf": a["kdf"],
        "salt": b64(&hex::decode(a["salt"].as_str().unwrap()).unwrap()),
        "public_keys": a["public_keys"], "account_key_password": a["account_key_password"],
        "private_keys": a["private_keys"], "key_version": 1, "unlock_mode": "account"
    }))
    .unwrap();
    (a, account)
}

#[test]
fn create_save_conflict_move_and_delete() {
    let (pass, server) = start();
    let (_, account) = account();
    let unlocked = unlock::with_password(&account, PASSWORD).unwrap();
    let mut cache = Cache::default();

    // A new vault, its name sealed on the device and readable with our own key
    let personal = edit::create_vault(&pass, &mut cache, &unlocked, "Personal").unwrap();
    let key = items::open_vault_key(&unlocked.private_keys, &personal, &unlocked.user_id).unwrap();
    assert_eq!(items::open_vault_metadata(&key, &personal).unwrap().unwrap()["name"], "Personal");
    assert!(server.lock().unwrap().vaults[&personal.id]["metadata"].to_string().find("Personal").is_none());
    edit::update_vault_metadata(&pass, &mut cache, &unlocked, &personal.id, &json!({ "name": "Home" })).unwrap();
    let opened = cache.open(&unlocked);
    assert_eq!(opened.vaults[0].metadata["name"], "Home");

    // A new item: version 1 format in a personal vault until the server allows version 2
    let login = json!({ "type": "login", "title": "GitHub", "username": "alex", "password": "s3cr3t" });
    let saved = edit::save_item(&pass, &mut cache, &unlocked, &personal.id, None, &login).unwrap();
    assert_eq!(saved.version, 1);
    assert!(matches!(saved.data, Some(ItemData::V1(_))));
    assert_eq!(cache.open(&unlocked).items[0].payload, login);

    // Edited, then someone else saves first: the conflict says which version is current
    let edited = json!({ "type": "login", "title": "GitHub", "username": "alex", "password": "n3w" });
    assert_eq!(edit::save_item(&pass, &mut cache, &unlocked, &personal.id, Some(&saved.id), &edited).unwrap().version, 2);
    server.lock().unwrap().items.get_mut(&saved.id).unwrap().1 = 3;
    let err = edit::save_item(&pass, &mut cache, &unlocked, &personal.id, Some(&saved.id), &login).unwrap_err();
    assert_eq!(err.code(), Some("version_conflict"));
    let pass_core::Error::Api(api) = err else { unreachable!() };
    assert_eq!(api.current_version, Some(3));
    server.lock().unwrap().items.get_mut(&saved.id).unwrap().1 = 2;

    // With version 2 allowed, new saves use it
    cache.personal_key_changes = true;
    let note = json!({ "type": "note", "title": "Wi-Fi at the office", "notes": "ask Sam" });
    let second = edit::save_item(&pass, &mut cache, &unlocked, &personal.id, None, &note).unwrap();
    assert!(matches!(second.data, Some(ItemData::V2(_))));

    // Moved to another vault: a new id there, sealed for that vault, and still readable
    let work = edit::create_vault(&pass, &mut cache, &unlocked, "Work").unwrap();
    let moved = edit::move_item(&pass, &mut cache, &unlocked, &saved.id, &work.id).unwrap();
    assert_ne!(moved.id, saved.id);
    assert!(!cache.items.contains_key(&saved.id));
    let opened = cache.open(&unlocked);
    assert!(opened.problems.is_empty(), "{:?}", opened.problems);
    assert_eq!(opened.items.iter().find(|i| i.id == moved.id).unwrap().payload, edited);

    // Deleted
    edit::delete_item(&pass, &mut cache, &second.id).unwrap();
    assert!(!server.lock().unwrap().items.contains_key(&second.id));
    edit::delete_vault(&pass, &mut cache, &work.id).unwrap();
    assert!(!cache.vaults.contains_key(&work.id) && !cache.items.contains_key(&moved.id));
}

#[test]
fn roles_are_checked_before_anything_is_sent() {
    let (pass, _server) = start();
    let (a, account) = account();
    let unlocked = unlock::with_password(&account, PASSWORD).unwrap();
    let mut cache = Cache::default();
    let mut viewer: RemoteVault = serde_json::from_value(json!({
        "id": a["vault"]["vault_id"], "role": "viewer", "metadata": null, "wrapped_key": a["vault"]["wrapped_vault_key"],
        "revision": 1, "deleted": false
    }))
    .unwrap();
    cache.vaults.insert(viewer.id.clone(), viewer.clone());
    let id = viewer.id.clone();
    assert_eq!(edit::save_item(&pass, &mut cache, &unlocked, &id, None, &json!({ "type": "note" })), Err(pass_core::Error::Forbidden));
    assert_eq!(edit::delete_vault(&pass, &mut cache, &id), Err(pass_core::Error::Forbidden));
    viewer.role = Role::Editor;
    cache.vaults.insert(id.clone(), viewer);
    assert_eq!(edit::update_vault_metadata(&pass, &mut cache, &unlocked, &id, &json!({})), Err(pass_core::Error::Forbidden));
    assert_eq!(edit::save_item(&pass, &mut cache, &unlocked, &id, Some("7b1d2e3f-0000-4000-8000-0000000000aa"), &json!({})), Err(pass_core::Error::NotFound("item")));
}

#[test]
fn new_ids_are_uuid_v4() {
    let id = edit::new_id();
    assert_eq!(id.len(), 36);
    assert_eq!(&id[14..15], "4");
    assert!(matches!(&id[19..20], "8" | "9" | "a" | "b"));
    assert_eq!(id, id.to_lowercase());
    assert_ne!(id, edit::new_id());
}
