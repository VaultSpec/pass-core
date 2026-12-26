//! Changing a personal vault's key, and files on items, against a mock Pass API and storage bucket.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::thread;

use pass_core::api::{PassClient, RemoteVault, Role};
use pass_core::items::{self, ItemData};
use pass_core::org::{self, Binding, Grant, GrantRole, GrantStatus, RecipientKind};
use pass_core::store::Cache;
use pass_core::unlock::Unlocked;
use pass_core::vsp::{self, PrivateKeys, WrappedKey};
use pass_core::{attachments, rotate, Error};
use serde_json::{json, Value};
use zeroize::Zeroizing;

const ME: &str = "0a1b2c3d-0000-4000-8000-0000000000a1";
const BOB: &str = "0a1b2c3d-0000-4000-8000-0000000000a2";
const VAULT: &str = "0a1b2c3d-0000-4000-8000-0000000000d1";
const ITEM1: &str = "0a1b2c3d-0000-4000-8000-0000000000e1";
const ITEM2: &str = "0a1b2c3d-0000-4000-8000-0000000000e2";

#[derive(Default)]
struct Server {
    base: String,
    vault: Value,
    items: BTreeMap<String, Value>,
    bob_keys: Value,
    revision: u64,
    rotations: u32,
    conflict_first: bool,
    files: BTreeMap<String, Vec<u8>>,
    reserved: BTreeMap<String, u64>,
    completes: u32,
}

fn reply(req: tiny_http::Request, status: u16, body: Value) {
    let res = tiny_http::Response::from_string(body.to_string())
        .with_status_code(status)
        .with_header("content-type: application/json".parse::<tiny_http::Header>().unwrap());
    req.respond(res).unwrap();
}

fn auth(req: &tiny_http::Request) -> Option<String> {
    req.headers().iter().find(|h| h.field.equiv("authorization")).map(|h| h.value.to_string())
}

fn handle(server: &Mutex<Server>, mut req: tiny_http::Request) {
    let mut raw = Vec::new();
    req.as_reader().read_to_end(&mut raw).unwrap();
    let body: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    let url = req.url().to_string();
    let path = url.split('?').next().unwrap().to_string();
    let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    let mut s = server.lock().unwrap();
    // Storage: presigned, so no Authorization header may arrive
    if parts[0] == "storage" {
        assert!(auth(&req).is_none(), "storage must not get the API token");
        let id = parts[1].to_string();
        return match req.method().as_str() {
            "PUT" => {
                let ct = req.headers().iter().find(|h| h.field.equiv("content-type")).unwrap().value.to_string();
                assert_eq!(ct, "application/octet-stream");
                s.files.insert(id, raw);
                req.respond(tiny_http::Response::empty(200)).unwrap();
            }
            _ => {
                let bytes = s.files.get(&id).cloned().unwrap_or_default();
                req.respond(tiny_http::Response::from_data(bytes)).unwrap();
            }
        };
    }
    assert_eq!(auth(&req).as_deref(), Some("Bearer access-1"));
    match (req.method().as_str(), parts.as_slice()) {
        ("GET", ["vaults", _, "members"]) => reply(req, 200, json!({ "members": [
            { "user_id": ME, "email": "me@vaultspec.me", "role": "owner" },
            { "user_id": BOB, "email": "bob@vaultspec.me", "role": "editor" } ] })),
        ("GET", ["auth", "keys", id]) if *id == BOB => {
            let k = s.bob_keys.clone();
            reply(req, 200, k)
        }
        ("POST", ["vaults", _, "rotate-key"]) => {
            if s.conflict_first {
                s.conflict_first = false;
                return reply(req, 409, json!({ "error": "vault_changed", "message": "Changed." }));
            }
            assert_eq!(body["from_epoch"], s.vault["key_epoch"]);
            assert!(body.get("teams").is_none(), "no teams key for a vault without teams");
            assert_eq!(body["recovery_key"], Value::Null);
            assert_eq!(body["items"].as_object().unwrap().len(), s.items.len(), "every live item");
            let epoch = s.vault["key_epoch"].as_u64().unwrap() + 1;
            s.revision += 1;
            let rev = s.revision;
            s.vault["key_epoch"] = json!(epoch);
            s.vault["metadata"] = body["metadata"].clone();
            s.vault["wrapped_key"] = body["members"][ME]["wrapped_key"].clone();
            s.vault["grant_signature"] = body["members"][ME]["grant_signature"].clone();
            s.vault["needs_new_key"] = json!(false);
            s.vault["revision"] = json!(rev);
            s.vault["bob"] = body["members"][BOB].clone();
            for (id, change) in body["items"].as_object().unwrap() {
                let item = s.items.get_mut(id).unwrap();
                assert_eq!(item["version"], change["version"]);
                if let Some(k) = change.get("k") {
                    item["data"]["k"] = k.clone();
                    item["data"]["e"] = json!(epoch);
                } else {
                    item["data"] = change["data"].clone();
                }
                item["revision"] = json!(rev);
            }
            s.rotations += 1;
            reply(req, 200, json!({ "key_epoch": epoch, "revision": rev }))
        }
        ("GET", ["sync"]) => {
            let mut vault = s.vault.clone();
            vault.as_object_mut().unwrap().remove("bob");
            let items: Vec<Value> = s.items.values().cloned().collect();
            reply(req, 200, json!({ "revision": s.revision, "full": true, "vaults": [vault], "items": items, "personal_key_changes": true }))
        }
        ("POST", ["vaults", _, "items", _, "attachments"]) => {
            let id = body["id"].as_str().unwrap().to_string();
            s.reserved.insert(id.clone(), body["size"].as_u64().unwrap());
            let url = format!("{}/storage/{id}", s.base);
            reply(req, 200, json!({ "id": id, "upload_url": url, "upload_headers": { "Content-Type": "application/octet-stream" }, "expires_in": 900 }))
        }
        ("POST", ["vaults", _, "attachments", id, "complete"]) => {
            s.completes += 1;
            if s.completes == 1 {
                return reply(req, 409, json!({ "error": "upload_missing", "message": "Not yet." }));
            }
            let ok = s.files.get(*id).map(|f| f.len() as u64) == s.reserved.get(*id).copied();
            if ok { reply(req, 200, json!({})) } else { reply(req, 422, json!({ "error": "size_mismatch", "message": "No." })) }
        }
        ("GET", ["vaults", _, "attachments", id]) => {
            let size = s.files.get(*id).map(|f| f.len()).unwrap_or(0);
            let url = format!("{}/storage/{id}", s.base);
            reply(req, 200, json!({ "id": id, "download_url": url, "size": size, "expires_in": 300 }))
        }
        ("DELETE", ["vaults", _, "attachments", id]) => {
            if s.files.remove(*id).is_some() { reply(req, 204, Value::Null) } else { reply(req, 404, json!({ "error": "not_found", "message": "Gone." })) }
        }
        _ => reply(req, 404, json!({ "error": "not_found", "message": url })),
    }
}

struct World {
    pass: PassClient,
    server: Arc<Mutex<Server>>,
    me: Unlocked,
    bob: PrivateKeys,
    vault_key: [u8; 32],
}

fn world() -> World {
    let http = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let base = format!("http://{}", http.server_addr().to_ip().unwrap());
    let mine = PrivateKeys::generate();
    let me = Unlocked { user_id: ME.into(), key_version: 1, account_key: Zeroizing::new([1; 32]), public_keys: mine.public_keys(), private_keys: mine };
    let bob = PrivateKeys::generate();
    let bob_pub = bob.public_keys();
    let vault_key = [4u8; 32];
    let metadata = items::seal_vault_metadata(&vault_key, VAULT, &json!({ "name": "Family" })).unwrap();
    let wrapped = vsp::wrap_vault_key(&me.public_keys.xwing, &vault_key, VAULT, ME).unwrap();
    let v1 = vsp::encrypt_json(&vault_key, &json!({ "type": "login", "title": "Bank" }), &vsp::aad::item(VAULT, ITEM1)).unwrap();
    let v2 = items::seal_item_json(&vault_key, 1, VAULT, ITEM2, &json!({ "type": "note", "title": "Wi-Fi" })).unwrap();
    let item = |id: &str, data: Value| json!({ "id": id, "vault_id": VAULT, "data": data, "version": 3, "revision": 1, "updated_at": "2026-12-27T00:00:00Z" });
    let server = Server {
        base: base.clone(),
        vault: json!({ "id": VAULT, "role": "owner", "metadata": metadata, "wrapped_key": wrapped, "revision": 1, "key_epoch": 1, "needs_new_key": true }),
        items: BTreeMap::from([(ITEM1.to_string(), item(ITEM1, json!(v1))), (ITEM2.to_string(), item(ITEM2, json!(v2)))]),
        bob_keys: json!({ "user_id": BOB, "email": "bob@vaultspec.me", "public_keys": bob_pub.to_json(),
                          "public_keys_signature": bob.sign(&bob_pub.bundle_message()), "key_version": 2 }),
        revision: 1,
        ..Server::default()
    };
    let server = Arc::new(Mutex::new(server));
    let shared = server.clone();
    thread::spawn(move || {
        for req in http.incoming_requests() {
            handle(&shared, req);
        }
    });
    let pass = PassClient::new(&base, "Linux");
    pass.adopt("access-1", "refresh-1");
    World { pass, server, me, bob, vault_key }
}

fn synced(w: &World) -> Cache {
    let mut cache = Cache::default();
    cache.apply(w.pass.sync(0).unwrap());
    cache
}

#[test]
fn a_new_key_for_a_personal_vault() {
    let w = world();
    let mut cache = synced(&w);
    assert!(cache.vaults[VAULT].needs_new_key);

    // Off until the server allows personal key changes
    let mut off = cache.clone();
    off.personal_key_changes = false;
    assert!(rotate::rotate_personal_vault(&w.pass, &mut off, &w.me, VAULT).is_err());

    // Someone else changed something first: synced and tried again
    w.server.lock().unwrap().conflict_first = true;
    assert_eq!(rotate::rotate_personal_vault(&w.pass, &mut cache, &w.me, VAULT).unwrap(), 2);
    assert_eq!(w.server.lock().unwrap().rotations, 1);

    // Everything opens under the new key; the version 1 item became version 2, the other kept its contents
    let v = &cache.vaults[VAULT];
    assert_eq!((v.key_epoch, v.needs_new_key), (2, false));
    let opened = cache.open(&w.me);
    assert!(opened.problems.is_empty(), "{:?}", opened.problems);
    assert_eq!(opened.vaults[0].metadata["name"], "Family");
    assert_eq!(opened.items.len(), 2);
    assert!(cache.items.values().all(|i| matches!(i.data, Some(ItemData::V2(ref d)) if d.e == 2)));
    let new_key = items::open_vault_key(&w.me, v, &[]).unwrap();
    assert_ne!(new_key.as_slice(), w.vault_key.as_slice());

    // Bob's copy: bound to epoch 2 and his key version 2, with a grant I signed for exactly that key
    let bob_entry = w.server.lock().unwrap().vault["bob"].clone();
    let wrapped: WrappedKey = serde_json::from_value(bob_entry["wrapped_key"].clone()).unwrap();
    let bobs = org::unwrap_key(&w.bob.xwing, &wrapped, &Binding::vault_for_user(VAULT, 2, BOB, 2)).unwrap();
    assert_eq!(bobs.as_slice(), new_key.as_slice());
    let g = Grant { org_id: None, vault_id: VAULT.into(), epoch: 2, kind: RecipientKind::User, recipient_id: BOB.into(), recipient_epoch: 2, role: GrantRole::Editor, signer_id: ME.into() };
    let sig = serde_json::from_value(bob_entry["grant_signature"].clone()).unwrap();
    assert_eq!(org::check_grant(Some(&sig), &w.me.public_keys, &new_key, &g, 2), GrantStatus::Verified);

    // My own grant: admin, signed by myself. Saving checks it and records the epoch
    assert_eq!(rotate::check_vault_grant(v, &new_key, ME, &w.me.public_keys, &w.me), GrantStatus::Verified);
    assert_eq!(cache.accepted_epochs[VAULT], 2);
    assert_eq!(cache.key_pins[BOB], org::key_hash(&w.bob.public_keys()));
}

#[test]
fn old_or_unsigned_keys_are_refused_before_writing() {
    let w = world();
    let mut cache = synced(&w);
    let v1: RemoteVault = cache.vaults[VAULT].clone();
    rotate::check_before_writing(&mut cache, &w.me, &v1, &w.vault_key).unwrap();

    // The server hands back epoch 1 after we accepted 2
    cache.accepted_epochs.insert(VAULT.into(), 2);
    assert!(rotate::check_before_writing(&mut cache, &w.me, &v1, &w.vault_key).is_err());
    let err = pass_core::edit::save_item(&w.pass, &mut cache, &w.me, VAULT, None, &json!({ "type": "note" })).unwrap_err();
    assert!(matches!(err, Error::Protocol(_)));

    // A key at epoch 2 I never signed (the server's own) is refused for my vault
    let theirs = [9u8; 32];
    let wrapped = org::wrap_key(&w.me.public_keys.xwing, &theirs, &Binding::vault_for_user(VAULT, 2, ME, 1)).unwrap();
    let forged = RemoteVault { key_epoch: 2, wrapped_key: Some(wrapped), grant_signature: None, ..v1.clone() };
    assert!(rotate::check_before_writing(&mut Cache::default(), &w.me, &forged, &theirs).is_err());
}

#[test]
fn a_changed_key_is_not_trusted_silently() {
    let w = world();
    let mut cache = synced(&w);
    cache.key_pins.insert(BOB.into(), "ab".repeat(32));
    let err = rotate::rotate_personal_vault(&w.pass, &mut cache, &w.me, VAULT).unwrap_err();
    assert_eq!(err, Error::Protocol(format!("key_changed:{BOB}")));

    // Keys not signed by themselves
    w.server.lock().unwrap().bob_keys["public_keys_signature"] = serde_json::to_value(PrivateKeys::generate().sign(b"x")).unwrap();
    cache.key_pins.clear();
    assert!(rotate::rotate_personal_vault(&w.pass, &mut cache, &w.me, VAULT).is_err());
    assert_eq!(w.server.lock().unwrap().rotations, 0);
}

#[test]
fn files_upload_download_and_delete() {
    let w = world();
    let cache = synced(&w);
    let bytes: Vec<u8> = (0..70_000u32).map(|i| (i * 7) as u8).collect();
    let file = attachments::upload(&w.pass, &cache, VAULT, ITEM2, " scan.pdf ", "", &bytes).unwrap();
    assert_eq!((file.name.as_str(), file.mime.as_str(), file.size), ("scan.pdf", "application/octet-stream", 70_000));
    assert_eq!(w.server.lock().unwrap().completes, 2, "upload_missing was retried");
    // Storage holds only the encrypted file, 29 bytes longer
    let stored = w.server.lock().unwrap().files[&file.id].clone();
    assert_eq!(stored.len(), bytes.len() + 29);
    assert!(!stored.windows(32).any(|w| w == &bytes[1000..1032]));
    assert!(!format!("{file:?}").contains(&file.key));

    assert_eq!(*attachments::download(&w.pass, VAULT, &file).unwrap(), bytes);

    // On the item, kept with keys from newer apps
    let mut p = pass_core::payload::Payload::from_value(json!({ "type": "note", "title": "Docs" })).unwrap();
    p.set_attachments(&[file.clone()]);
    assert_eq!(p.attachments(), vec![file.clone()]);
    assert_eq!(attachments::removed(&[file.clone()], &[]), vec![file.id.clone()]);

    // Changed in storage, or a size that doesn't match the item: refused
    w.server.lock().unwrap().files.get_mut(&file.id).unwrap()[40] ^= 1;
    assert!(attachments::download(&w.pass, VAULT, &file).is_err());
    let wrong = attachments::Attachment { size: 5, ..file.clone() };
    assert!(attachments::download(&w.pass, VAULT, &wrong).is_err());

    attachments::delete(&w.pass, &cache, VAULT, &file.id).unwrap();
    attachments::delete(&w.pass, &cache, VAULT, &file.id).unwrap();
    assert!(w.server.lock().unwrap().files.is_empty());

    // Too big, or a viewer
    assert!(attachments::upload(&w.pass, &cache, VAULT, ITEM2, "big", "", &vec![0; 25 * 1024 * 1024 + 1]).is_err());
    let mut viewer = cache.clone();
    viewer.vaults.get_mut(VAULT).unwrap().role = Role::Viewer;
    assert_eq!(attachments::upload(&w.pass, &viewer, VAULT, ITEM2, "a", "", b"x").unwrap_err(), Error::Forbidden);
}
