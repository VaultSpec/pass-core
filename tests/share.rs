//! Sharing: people's keys and pins, wrapped keys and grants, organisation logs, links to one item and reports.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use pass_core::api::{OrgLog, RemoteLink, RemoteVault, Role, UserKeys};
use pass_core::encoding::{b64, unb64};
use pass_core::org::{self, GrantStatus, LogEntry, OrgState};
use pass_core::share::{self, KeyStatus, OrgProblem, Reports, link};
use pass_core::store::Cache;
use pass_core::unlock::Unlocked;
use pass_core::vsp::{self, PrivateKeys};
use serde_json::{Value, json};
use zeroize::Zeroizing;

const VAULT: &str = "0a1b2c3d-0000-4000-8000-0000000000d1";
const ME: &str = "0a1b2c3d-0000-4000-8000-0000000000a1";
const SAM: &str = "0a1b2c3d-0000-4000-8000-0000000000a2";

fn user_keys(id: &str, email: &str, keys: &PrivateKeys, version: u64) -> UserKeys {
    let public = keys.public_keys();
    UserKeys { user_id: id.into(), email: email.into(), public_keys: public.to_json(), public_keys_signature: keys.sign(&public.bundle_message()), key_version: version }
}

fn me(keys: &PrivateKeys) -> Unlocked {
    Unlocked { user_id: ME.into(), key_version: 1, account_key: Zeroizing::new([3; 32]), public_keys: keys.public_keys(), private_keys: keys.clone() }
}

fn vault(epoch: u64, org: Option<&str>) -> RemoteVault {
    serde_json::from_value(json!({ "id": VAULT, "role": "owner", "metadata": null, "wrapped_key": null, "revision": 1, "key_epoch": epoch, "org_id": org })).unwrap()
}

#[test]
fn people_are_checked_and_remembered() {
    let sam = PrivateKeys::generate();
    let found = user_keys(SAM, "sam@example.com", &sam, 2);
    let mut cache = Cache::default();
    let who = share::someone(&found, &cache.key_pins).unwrap();
    assert_eq!((who.status, who.key_version, who.fingerprint()), (KeyStatus::New, 2, sam.public_keys().fingerprint()));
    share::trust(&mut cache, &who);
    assert_eq!(share::someone(&found, &cache.key_pins).unwrap().status, KeyStatus::Same);
    // They reset their account: a new key
    let again = user_keys(SAM, "sam@example.com", &PrivateKeys::generate(), 3);
    assert_eq!(share::someone(&again, &cache.key_pins).unwrap().status, KeyStatus::Changed);
    // Keys someone else signed are refused
    let forged = UserKeys { public_keys_signature: PrivateKeys::generate().sign(&sam.public_keys().bundle_message()), ..found };
    assert!(share::someone(&forged, &cache.key_pins).unwrap_err().to_string().contains("aren't signed correctly"));
}

#[test]
fn vault_keys_are_wrapped_for_them_and_grants_signed() {
    let (mine, sam) = (PrivateKeys::generate(), PrivateKeys::generate());
    let unlocked = me(&mine);
    let who = share::someone(&user_keys(SAM, "sam@example.com", &sam, 1), &BTreeMap::new()).unwrap();
    let key = [9u8; 32];

    // A personal vault at its first key: §6, which Sam opens the usual way
    let v1 = vault(1, None);
    let (wrapped, signature) = share::share_parts(&unlocked, &v1, &key, &who, Role::Editor).unwrap();
    assert_eq!(*vsp::unwrap_vault_key(&sam, &wrapped, VAULT, SAM).unwrap(), key);
    let check = |v: &RemoteVault, role: Role, sig: &vsp::Signature| share::member_grant(Some(sig), &mine.public_keys(), &key, v, SAM, 1, role, ME);
    assert_eq!(check(&v1, Role::Editor, &signature), GrantStatus::Verified);
    assert_eq!(check(&v1, Role::Admin, &signature), GrantStatus::Failed, "signed for another role");
    assert_eq!(share::member_grant(None, &mine.public_keys(), &key, &v1, SAM, 1, Role::Editor, ME), GrantStatus::Unverified);
    assert!(share::share_parts(&unlocked, &v1, &key, &who, Role::Owner).is_err(), "nobody is made owner");

    // After a key change, or in an organisation: §8.1, bound to the epoch and their key version
    let v2 = vault(2, None);
    let (wrapped, signature) = share::share_parts(&unlocked, &v2, &key, &who, Role::Viewer).unwrap();
    assert!(vsp::unwrap_vault_key(&sam, &wrapped, VAULT, SAM).is_err());
    assert_eq!(*org::unwrap_key(&sam.xwing, &wrapped, &org::Binding::vault_for_user(VAULT, 2, SAM, 1)).unwrap(), key);
    assert_eq!(check(&v2, Role::Viewer, &signature), GrantStatus::Verified);
    assert_eq!(check(&v1, Role::Viewer, &signature), GrantStatus::Failed, "signed for epoch 2");
    let in_org = vault(1, Some("0a1b2c3d-0000-4000-8000-0000000000b1"));
    let (_, signature) = share::share_parts(&unlocked, &in_org, &key, &who, Role::Viewer).unwrap();
    assert_eq!(check(&in_org, Role::Viewer, &signature), GrantStatus::Verified);
    assert_eq!(check(&v1, Role::Viewer, &signature), GrantStatus::Failed, "a grant names its organisation");
}

fn org_data() -> Value {
    serde_json::from_str(include_str!("vectors/org-vectors.json")).unwrap()
}

fn log_of(d: &Value, from: usize, to: usize) -> OrgLog {
    let entries: Vec<LogEntry> = serde_json::from_value(d["log"]["entries"].clone()).unwrap();
    let keys = d["log"]["people"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            let seeds = &p["seeds"];
            let h = |k: &str| hex::decode(seeds[k].as_str().unwrap()).unwrap().try_into().unwrap();
            let private = PrivateKeys { xwing: Zeroizing::new(h("xwing")), ed25519: Zeroizing::new(h("ed25519")), mldsa65: Zeroizing::new(h("mldsa65")) };
            (p["key_hash"].as_str().unwrap().to_string(), private.public_keys().to_json())
        })
        .collect();
    OrgLog { entries: entries[from..to].to_vec(), keys }
}

#[test]
fn organisation_logs_only_grow() {
    let d = org_data();
    let states: Vec<OrgState> = serde_json::from_value(d["log"]["states"].clone()).unwrap();
    let org_id = states[0].org.clone();
    let first = states[0].head.clone();
    let n = states.len();

    // From the invitation's first hash, the whole log; then only what's new
    let early = share::advance(None, &log_of(&d, 0, 9), &org_id, Some(&first)).unwrap();
    assert_eq!(early, states[8]);
    let later = share::advance(Some(&early), &log_of(&d, 9, n), &org_id, None).unwrap();
    assert_eq!(later, states[n - 1]);
    assert!(share::check_head(&later, later.seq, &later.head).is_ok());
    assert!(share::check_head(&later, later.seq + 2, "00").is_ok(), "it grew since");

    // Another first entry than the invitation named, another organisation, a log that went back or forked
    assert!(matches!(share::advance(None, &log_of(&d, 0, n), &org_id, Some(&"ab".repeat(32))), Err(OrgProblem::Bad(_))));
    assert!(matches!(share::advance(None, &log_of(&d, 0, n), "0a1b2c3d-0000-4000-8000-0000000000ff", Some(&first)), Err(OrgProblem::Bad(_))));
    assert!(matches!(share::check_head(&later, later.seq - 1, &later.head), Err(OrgProblem::Bad(_))));
    assert!(matches!(share::check_head(&later, later.seq, &"cd".repeat(32)), Err(OrgProblem::Bad(_))));
    // Skipping entries isn't possible
    assert!(share::advance(Some(&early), &log_of(&d, 10, n), &org_id, None).is_err());
    assert!(OrgProblem::Unsupported.message().contains("Update"));

    // Whose keys it names
    let member_id = later.members.keys().next().unwrap().clone();
    let hash = later.members[&member_id].key_hash.clone();
    let who = |h: &str| share::Someone { user_id: member_id.clone(), email: "a@example.com".into(), keys: PrivateKeys::generate().public_keys(), key_version: 1, key_hash: h.into(), status: KeyStatus::New };
    assert!(share::check_in_log(&later, &who(&hash)).is_ok());
    assert!(share::check_in_log(&later, &who(&"ef".repeat(32))).unwrap_err().to_string().contains("isn't the one the organisation confirmed"));
    let stranger = share::Someone { user_id: SAM.into(), ..who(&hash) };
    assert!(share::check_in_log(&later, &stranger).unwrap_err().to_string().contains("isn't confirmed"));
}

#[test]
fn links_keep_their_secret_after_the_hash() {
    let account_key = [5u8; 32];
    let payload = json!({ "type": "login", "title": "Bank", "password": "pw", "totp": "JBSWY3DPEHPK3PXP", "favorite": true,
        "attachments": [{ "id": "f" }], "passkeys": [{}], "fields": [{ "label": "PIN", "value": "1", "kind": "text" }, { "label": "2FA", "value": "x", "kind": "totp" }] });
    assert!(link::asks_about_codes(&payload));
    assert!(!link::asks_about_codes(&json!({ "type": "one_time_code", "totp": "x" })));
    let (made, url) = link::new("https://pass.vaultspec.me/", &account_key, VAULT, "item-1", &payload, false, true, "2027-01-03T00:00:00Z", vec!["a@b.co".into()]).unwrap();
    let (base, secret) = url.split_once('#').unwrap();
    assert_eq!(base, format!("https://pass.vaultspec.me/s/{}", made.id));
    let secret = unb64(secret).unwrap();
    assert_eq!(made.access_hash, link::access_hash(&secret));
    assert_ne!(made.access_hash, b64(&secret), "the server never sees the secret");
    // Whoever has the link opens the copy, without codes, files, passkeys or favorite
    let opened: Value = vsp::decrypt_json(link::key(&secret).as_ref(), &made.data, &link::aad(&made.id)).unwrap();
    assert_eq!(opened["password"], "pw");
    for gone in ["totp", "attachments", "passkeys", "favorite"] {
        assert!(opened.get(gone).is_none(), "{gone}");
    }
    assert_eq!(opened["fields"].as_array().unwrap().len(), 1);
    assert_eq!(link::shared_copy(&payload, true)["totp"], "JBSWY3DPEHPK3PXP");
    // Your own devices read it back; another account key doesn't
    let remote = RemoteLink { id: made.id.clone(), item_id: "item-1".into(), owner: made.owner.clone(), emails: vec![], once: true, views: 0, expires_at: made.expires_at.clone(), status: "active".into() };
    let owner = link::read_owner(&account_key, &remote).unwrap();
    assert_eq!((owner.title.as_str(), owner.kind.as_str(), unb64(&owner.secret).unwrap()), ("Bank", "login", secret));
    assert!(link::read_owner(&[6u8; 32], &remote).is_none());

    assert_eq!(link::emails("A@x.com, b@y.org;a@x.com\nc@z.io"), Some(vec!["a@x.com".into(), "b@y.org".into(), "c@z.io".into()]));
    assert_eq!(link::emails(""), Some(vec![]));
    assert_eq!(link::emails("a@x.com, nope"), None);
    assert_eq!(link::emails("a@@x.com"), None);
}

#[test]
fn reports_count_once_and_wait_when_they_must() {
    let org = "0a1b2c3d-0000-4000-8000-0000000000b1";
    let mut r = Reports::default();
    let t = Instant::now();
    r.add(org, "item.copied", VAULT, Some("i1"), t);
    r.add(org, "item.copied", VAULT, Some("i1"), t + Duration::from_secs(60));
    r.add(org, "item.viewed", VAULT, Some("i1"), t);
    r.add(org, "vault.exported", VAULT, None, t);
    r.add(org, "item.copied", VAULT, Some("i1"), t + Duration::from_secs(301));
    let batch = r.take();
    assert_eq!(batch.len(), 1);
    let kinds: Vec<&str> = batch[0].1.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kinds, ["item.copied", "item.viewed", "vault.exported", "item.copied"]);
    assert!(r.is_empty());
    assert_eq!(serde_json::to_value(&batch[0].1[2]).unwrap(), json!({ "type": "vault.exported", "vault_id": VAULT }));

    // What couldn't be sent goes first next time
    r.add(org, "item.filled", VAULT, Some("i2"), t);
    r.put_back(org, batch[0].1.clone());
    let again = r.take();
    assert_eq!(again[0].1.len(), 5);
    assert_eq!(again[0].1[4].kind, "item.filled");
    // At most 200 at once
    for i in 0..250 {
        r.add(org, "item.viewed", VAULT, Some(&format!("x{i}")), t);
    }
    assert_eq!(r.take()[0].1.len(), 200);
    assert_eq!(r.take()[0].1.len(), 50);
    assert!(r.take().is_empty());
    let api = |status: u16| pass_core::Error::Api(pass_core::error::ApiError { status, code: "x".into(), message: String::new(), retry_after: None, current_version: None, key_epoch: None });
    assert!(share::keep_report(&pass_core::Error::Offline) && share::keep_report(&api(429)) && share::keep_report(&api(503)));
    assert!(!share::keep_report(&api(400)) && !share::keep_report(&api(403)));
}
