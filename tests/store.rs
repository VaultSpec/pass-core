//! The local store: applying sync results, sealing the cache, and what happens when the files are wrong.

use pass_core::api::{PassAccount, RemoteItem, RemoteVault, SyncResult};
use pass_core::encoding::b64;
use pass_core::store::{Cache, Store};
use pass_core::{unlock, Error};
use serde_json::{json, Value};

const PASSWORD: &str = "Correct-Horse-Battery-Stäple-🔐";

fn vector_account() -> Value {
    let path = format!("{}/tests/vectors/test-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    v["accounts"][0].clone()
}

fn pass_account(a: &Value) -> PassAccount {
    serde_json::from_value(json!({
        "user_id": a["vault"]["user_id"], "email": "alex@vaultspec.me", "kdf": a["kdf"],
        "salt": b64(&hex::decode(a["salt"].as_str().unwrap()).unwrap()),
        "public_keys": a["public_keys"], "account_key_password": a["account_key_password"],
        "private_keys": a["private_keys"], "key_version": 1, "unlock_mode": "account"
    }))
    .unwrap()
}

fn vault(a: &Value, id: &str, deleted: bool) -> RemoteVault {
    serde_json::from_value(json!({
        "id": id, "role": "owner", "metadata": null, "wrapped_key": a["vault"]["wrapped_vault_key"],
        "revision": 1, "deleted": deleted
    }))
    .unwrap()
}

fn item(a: &Value, id: &str, vault_id: &str, deleted: bool) -> RemoteItem {
    serde_json::from_value(json!({
        "id": id, "vault_id": vault_id, "data": if deleted { Value::Null } else { a["vault"]["item_envelope"].clone() },
        "version": 1, "revision": 1, "deleted": deleted, "updated_at": "2026-12-01T00:00:00Z"
    }))
    .unwrap()
}

fn result(revision: u64, full: bool, vaults: Vec<RemoteVault>, items: Vec<RemoteItem>) -> SyncResult {
    SyncResult { revision, full, vaults, items, orgs: vec![], personal_key_changes: false, next: None }
}

#[test]
fn applying_sync_results() {
    let a = vector_account();
    let (v1, v2) = ("3f2a1c9e-0000-4000-8000-000000000001", "3f2a1c9e-0000-4000-8000-000000000002");
    let mut cache = Cache::default();
    cache.apply(result(1, true, vec![vault(&a, v1, false), vault(&a, v2, false)], vec![
        item(&a, "i1", v1, false),
        item(&a, "i2", v2, false),
        item(&a, "i3", v2, false),
    ]));
    assert_eq!((cache.vaults.len(), cache.items.len(), cache.revision), (2, 3, 1));

    // An item tombstone, and a deleted vault taking its items with it
    cache.apply(result(2, false, vec![vault(&a, v2, true)], vec![item(&a, "i1", v1, true)]));
    assert_eq!((cache.vaults.len(), cache.items.len(), cache.revision), (1, 0, 2));

    // A full result replaces everything
    cache.apply(result(3, false, vec![], vec![item(&a, "i4", v1, false)]));
    cache.apply(result(9, true, vec![vault(&a, v2, false)], vec![]));
    assert_eq!((cache.vaults.len(), cache.items.len(), cache.revision), (1, 0, 9));
    assert!(cache.vaults.contains_key(v2));
}

#[test]
fn the_cache_is_sealed_to_the_account_and_opens_offline() {
    let a = vector_account();
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("pass")).unwrap();
    let account = pass_account(&a);
    store.save_account(&account).unwrap();

    let unlocked = unlock::with_password(&account, PASSWORD).unwrap();
    assert_eq!(store.load_cache(&unlocked).unwrap(), Cache::default());
    let vault_id = a["vault"]["vault_id"].as_str().unwrap();
    let item_id = a["vault"]["item_id"].as_str().unwrap();
    let mut cache = Cache::default();
    cache.apply(result(7, true, vec![vault(&a, vault_id, false)], vec![item(&a, item_id, vault_id, false)]));
    store.save_cache(&unlocked, &cache).unwrap();

    // Next run, offline: the account file unlocks, the cache opens, the item decrypts
    let again = Store::open(dir.path().join("pass")).unwrap();
    let account = again.load_account().unwrap().unwrap();
    let unlocked = unlock::with_password(&account, PASSWORD).unwrap();
    let loaded = again.load_cache(&unlocked).unwrap();
    assert_eq!(loaded, cache);
    let opened = loaded.open(&unlocked);
    assert!(opened.problems.is_empty(), "{:?}", opened.problems);
    assert_eq!(opened.vaults.len(), 1);
    assert_eq!(opened.items[0].payload, a["vault"]["item"]);

    // Nothing in the file gives the contents away
    let raw = std::fs::read_to_string(dir.path().join("pass/cache.vsp")).unwrap();
    assert!(!raw.contains(vault_id) && !raw.contains(item_id) && !raw.contains("\"revision\""));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &str| std::fs::metadata(dir.path().join(p)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode("pass"), 0o700);
        assert_eq!(mode("pass/cache.vsp"), 0o600);
        assert_eq!(mode("pass/account.json"), 0o600);
    }

    // An altered cache is refused, not read
    let mut env: Value = serde_json::from_str(&raw).unwrap();
    let c = env["c"].as_str().unwrap().to_string();
    let flipped = if c.ends_with('A') { "B" } else { "A" };
    env["c"] = json!(format!("{}{flipped}", &c[..c.len() - 1]));
    std::fs::write(dir.path().join("pass/cache.vsp"), env.to_string()).unwrap();
    assert!(matches!(again.load_cache(&unlocked), Err(Error::Decrypt(_))));

    // Signing out removes it all
    again.erase_all().unwrap();
    assert!(!dir.path().join("pass").exists());
    again.erase_all().unwrap();
}

#[test]
fn a_vault_that_wont_open_does_not_hide_the_rest() {
    let a = vector_account();
    let account = pass_account(&a);
    let unlocked = unlock::with_password(&account, PASSWORD).unwrap();
    let good = a["vault"]["vault_id"].as_str().unwrap();
    // The same wrapped key under another vault id: its AAD won't match
    let bad = "3f2a1c9e-0000-4000-8000-0000000000ff";
    let item_id = a["vault"]["item_id"].as_str().unwrap();
    let mut cache = Cache::default();
    cache.apply(result(1, true, vec![vault(&a, good, false), vault(&a, bad, false)], vec![
        item(&a, item_id, good, false),
        item(&a, "7b1d2e3f-0000-4000-8000-0000000000ee", good, false),
    ]));
    let opened = cache.open(&unlocked);
    assert_eq!(opened.vaults.len(), 1);
    assert_eq!(opened.items.len(), 1);
    assert_eq!(opened.problems.len(), 2);
    assert!(opened.problems.iter().any(|p| p.vault_id == bad && p.item_id.is_none()));
    assert!(opened.problems.iter().any(|p| p.item_id.as_deref() == Some("7b1d2e3f-0000-4000-8000-0000000000ee")));
}
