//! Protocol §8 against `org-vectors.json` (made by the reference, `BE/scripts/gen-org-vectors.py`), and opening a
//! vault through a team end to end.

use std::collections::BTreeMap;

use pass_core::api::{RemoteVault, Role};
use pass_core::items::{self, ItemData};
use pass_core::org::{self, Binding, Grant, GrantRole, GrantStatus, KeyType, LogCode, LogEntry, LogPin, OrgState, RecipientKind};
use pass_core::store::Cache;
use pass_core::unlock::Unlocked;
use pass_core::vsp::{self, Envelope, KeysJson, PrivateKeys, PublicKeys, Signature, WrappedKey};
use serde_json::{json, Value};
use zeroize::Zeroizing;

fn data() -> Value {
    let path = format!("{}/tests/vectors/org-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn h(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn h32(v: &Value) -> [u8; 32] {
    h(v).try_into().unwrap()
}

fn h12(v: &Value) -> [u8; 12] {
    h(v).try_into().unwrap()
}

fn s(v: &Value) -> String {
    v.as_str().unwrap().to_string()
}

fn from<T: serde::de::DeserializeOwned>(v: &Value) -> T {
    serde_json::from_value(v.clone()).unwrap()
}

fn private(seeds: &Value) -> PrivateKeys {
    PrivateKeys { xwing: Zeroizing::new(h32(&seeds["xwing"])), ed25519: Zeroizing::new(h32(&seeds["ed25519"])), mldsa65: Zeroizing::new(h32(&seeds["mldsa65"])) }
}

fn people(d: &Value) -> Vec<PublicKeys> {
    d["log"]["people"].as_array().unwrap().iter().map(|p| private(&p["seeds"]).public_keys()).collect()
}

fn kind(s: &str) -> RecipientKind {
    serde_json::from_value(json!(s)).unwrap()
}

#[test]
fn wrapped_keys() {
    let d = data();
    for v in d["wrapped_keys"].as_array().unwrap() {
        let what: KeyType = from(&v["what"]);
        let b = Binding {
            what,
            key_id: s(&v["key_id"]),
            epoch: v["epoch"].as_u64().unwrap(),
            kind: kind(v["kind"].as_str().unwrap()),
            recipient_id: s(&v["recipient_id"]),
            recipient_epoch: v["recipient_epoch"].as_u64().unwrap(),
        };
        let seed = h32(&v["recipient_seed"]);
        let wrapped: WrappedKey = from(&v["wrapped"]);
        assert_eq!(b.aad().unwrap(), s(&v["aad"]));
        assert_eq!(org::unwrap_key(&seed, &wrapped, &b).unwrap().to_vec(), h(&v["key"]));
        let again = org::wrap_key(&vsp::xwing_public_key(&seed), &h(&v["key"]), &b).unwrap();
        assert_eq!(org::unwrap_key(&seed, &again, &b).unwrap().to_vec(), h(&v["key"]));
        assert!(org::unwrap_key(&seed, &wrapped, &Binding { epoch: b.epoch + 1, ..b.clone() }).is_err());
        assert!(org::unwrap_key(&seed, &wrapped, &Binding { recipient_epoch: b.recipient_epoch + 1, ..b.clone() }).is_err());
    }
    let id = s(&d["item"]["vault_id"]);
    let bad = Binding { what: KeyType::OrgRecoveryKey, key_id: id.clone(), epoch: 1, kind: RecipientKind::Team, recipient_id: id.clone(), recipient_epoch: 1 };
    assert!(bad.aad().is_err());
    assert!(Binding { epoch: 0, ..Binding::vault_for_user(&id, 1, &id, 1) }.aad().is_err());
    assert!(Binding::vault_for_user("NOT-A-UUID", 1, &id, 1).aad().is_err());
}

#[test]
fn recovery_kit() {
    let v = &data()["recovery_kit"];
    let kit = vsp::recovery_key_from_text(v["kit_text"].as_str().unwrap()).unwrap();
    assert_eq!(kit.to_vec(), h(&v["kit_key"]));
    let (org_id, epoch, seed) = (s(&v["org_id"]), v["epoch"].as_u64().unwrap(), h32(&v["recovery_seed"]));
    let env = org::seal_recovery_kit_with_nonce(&kit, &seed, &org_id, epoch, &h12(&v["nonce"])).unwrap();
    assert_eq!(env, from::<Envelope>(&v["envelope"]));
    assert_eq!(*org::open_recovery_kit(&kit, &env, &org_id, epoch).unwrap(), seed);
    assert!(org::open_recovery_kit(&kit, &env, &org_id, epoch + 1).is_err());
}

#[test]
fn items_and_rewrapping() {
    let v = &data()["item"];
    let (vault, item, key, next) = (s(&v["vault_id"]), s(&v["item_id"]), h(&v["vault_key"]), h(&v["next_vault_key"]));
    let open = |k: &[u8], e: u64, d: &ItemData| items::open_item(k, e, &vault, &item, d).map(|p| hex::encode(&*p));
    let v1 = ItemData::V1(from(&v["version_1"]));
    let v2: ItemData = ItemData::V2(from(&v["version_2"]));
    assert_eq!(open(&key, 1, &v1).unwrap(), s(&v["plaintext"]));
    let sealed = items::seal_item_with(&key, 1, &vault, &item, &h(&v["plaintext"]), &h32(&v["item_key"]), Some((&h12(&v["key_nonce"]), &h12(&v["nonce"])))).unwrap();
    assert_eq!(ItemData::V2(sealed), v2);
    assert_eq!(open(&key, 1, &v2).unwrap(), s(&v["plaintext"]));
    let rewrapped = org::rewrap_item_with_nonce(&key, 1, &next, &vault, &item, &v2, &h12(&v["rewrap_nonce"])).unwrap();
    assert_eq!(serde_json::to_value(&rewrapped).unwrap(), v["rewrapped"]);
    for d in [ItemData::V2(rewrapped), ItemData::V2(org::rewrap_item(&key, 1, &next, &vault, &item, &v1).unwrap())] {
        assert_eq!(open(&next, 2, &d).unwrap(), s(&v["plaintext"]));
        assert!(open(&key, 1, &d).is_err());
    }
    assert!(open(&key, 2, &v1).is_err());
}

fn grant_of(v: &Value) -> Grant {
    Grant {
        org_id: v["org_id"].as_str().map(String::from),
        vault_id: s(&v["vault_id"]),
        epoch: v["epoch"].as_u64().unwrap(),
        kind: kind(v["kind"].as_str().unwrap()),
        recipient_id: s(&v["recipient_id"]),
        recipient_epoch: v["recipient_epoch"].as_u64().unwrap(),
        role: from(&v["role"]),
        signer_id: s(&v["signer_id"]),
    }
}

#[test]
fn grants() {
    for v in data()["grants"].as_array().unwrap() {
        let g = grant_of(v);
        let key = h(&v["vault_key"]);
        let keys = PublicKeys::from_json(&from::<KeysJson>(&v["public_keys"])).unwrap();
        let sig: Signature = from(&v["signature"]);
        assert_eq!(org::key_commitment(&key), s(&v["commitment"]));
        let message = org::grant_message(&g, &key).unwrap();
        assert_eq!(String::from_utf8(message.clone()).unwrap(), s(&v["message"]));
        assert!(keys.verify(&message, &sig));

        // Checked against the recipient's current key version, which may have gone up since it was signed
        assert_eq!(org::check_grant(Some(&sig), &keys, &key, &g, g.recipient_epoch + 2), GrantStatus::Verified);
        assert_eq!(org::check_grant(None, &keys, &key, &g, 1), GrantStatus::Unverified);
        assert_eq!(org::check_grant(Some(&sig), &keys, &[9u8; 32], &g, 3), GrantStatus::Failed);
        let other = PrivateKeys::generate().public_keys();
        assert_eq!(org::check_grant(Some(&sig), &other, &key, &g, 3), GrantStatus::Failed);
        let promoted = Grant { role: if g.role == GrantRole::Admin { GrantRole::Viewer } else { GrantRole::Admin }, ..g.clone() };
        if g.kind != RecipientKind::Recovery {
            assert_eq!(org::check_grant(Some(&sig), &keys, &key, &promoted, 3), GrantStatus::Failed);
        }
    }
    let g = grant_of(&data()["grants"][0]);
    assert!(org::grant_message(&Grant { role: GrantRole::Recovery, ..g.clone() }, &[0; 32]).is_err());
    assert!(org::grant_message(&Grant { kind: RecipientKind::Recovery, ..g }, &[0; 32]).is_err());
    assert_eq!(org::grant_role(Role::Owner), Some(GrantRole::Admin));
}

#[test]
fn log_every_state() {
    let d = data();
    let keys = people(&d);
    let by_hash: BTreeMap<String, PublicKeys> = keys.iter().map(|k| (org::key_hash(k), k.clone())).collect();
    for (i, p) in d["log"]["people"].as_array().unwrap().iter().enumerate() {
        assert_eq!(org::key_hash(&keys[i]), s(&p["key_hash"]));
    }
    let entries: Vec<LogEntry> = from(&d["log"]["entries"]);
    let mut state: Option<OrgState> = None;
    for (i, e) in entries.iter().enumerate() {
        let next = org::apply_entry(state.as_ref(), e, &by_hash).unwrap_or_else(|err| panic!("entry {}: {err}", i + 1));
        assert_eq!(serde_json::to_value(&next).unwrap(), d["log"]["states"][i], "state after entry {}", i + 1);
        state = Some(next);
    }
    let last = state.unwrap();
    for seq in [1usize, 9, entries.len()] {
        let pin = LogPin { seq: seq as u64, hash: s(&d["log"]["states"][seq - 1]["head"]) };
        assert_eq!(org::verify_log(&entries, &keys, Some(&pin)).unwrap(), last);
    }
    assert_eq!(org::verify_log(&entries, &keys, None).unwrap().pin(), LogPin { seq: 16, hash: last.head.clone() });
}

#[test]
fn log_rejects_what_the_reference_rejects() {
    let d = data();
    let keys = people(&d);
    let by_hash: BTreeMap<String, PublicKeys> = keys.iter().map(|k| (org::key_hash(k), k.clone())).collect();
    let after = d["log"]["invalid_after"].as_u64().unwrap() as usize;
    let base: OrgState = from(&d["log"]["states"][after - 1]);
    let cases = d["log"]["invalid"].as_array().unwrap();
    assert_eq!(cases.len(), 37);
    for v in cases {
        let entry: LogEntry = from(&v["entry"]);
        let code = match org::apply_entry(Some(&base), &entry, &by_hash) {
            Ok(_) => "accepted".to_string(),
            Err(e) => serde_json::to_value(e.code).unwrap().as_str().unwrap().to_string(),
        };
        assert_eq!((v["name"].as_str().unwrap(), code.as_str()), (v["name"].as_str().unwrap(), v["code"].as_str().unwrap()));
    }
}

#[test]
fn log_rollback_forks_and_missing_keys() {
    let d = data();
    let keys = people(&d);
    let entries: Vec<LogEntry> = from(&d["log"]["entries"]);
    let pin9 = LogPin { seq: 9, hash: s(&d["log"]["states"][8]["head"]) };
    let code = |r: Result<OrgState, org::LogError>| r.unwrap_err().code;
    assert_eq!(code(org::verify_log(&entries[..5], &keys, Some(&pin9))), LogCode::Rollback);
    assert_eq!(code(org::verify_log(&entries, &keys, Some(&LogPin { seq: 9, hash: "ab".repeat(32) }))), LogCode::Rollback);
    assert_eq!(code(org::verify_log(&[], &keys, None)), LogCode::Chain);
    assert_eq!(code(org::verify_log(&entries, &keys[1..], None)), LogCode::Signature);
}

#[test]
fn writes_entries_the_rules_accept() {
    let d = data();
    let keys = people(&d);
    let by_hash: BTreeMap<String, PublicKeys> = keys.iter().map(|k| (org::key_hash(k), k.clone())).collect();
    let first = &d["log"]["entries"][0];
    let p = private(&d["log"]["people"][0]["seeds"]);
    let entry = org::new_entry(&p, first["org"].as_str().unwrap(), None, first["signer"].as_str().unwrap(), "create", &["1".into(), s(&d["log"]["people"][0]["key_hash"])]).unwrap();
    assert_eq!(org::entry_hash(&entry), s(&d["log"]["states"][0]["head"]));
    let state = org::apply_entry(None, &entry, &by_hash).unwrap();
    assert_eq!(serde_json::to_value(&state).unwrap(), d["log"]["states"][0]);
    assert_eq!(org::new_entry(&p, "x", None, "y", "merge", &[]).unwrap_err().code, LogCode::Unsupported);
}

/// A vault shared with a team: no key of its own for me, only the team's route. Also a vault whose key changed.
#[test]
fn opening_vaults_through_teams_and_after_a_key_change() {
    let me = PrivateKeys::generate();
    let unlocked = Unlocked {
        user_id: "0a1b2c3d-0000-4000-8000-0000000000a1".into(),
        key_version: 2,
        account_key: Zeroizing::new([1; 32]),
        public_keys: me.public_keys(),
        private_keys: me.clone(),
    };
    let (org_id, team_id, vault_id, item_id) = (
        "0a1b2c3d-0000-4000-8000-0000000000b1",
        "0a1b2c3d-0000-4000-8000-0000000000c1",
        "0a1b2c3d-0000-4000-8000-0000000000d1",
        "0a1b2c3d-0000-4000-8000-0000000000e1",
    );
    // The team's key (epoch 3), wrapped for me at my key version 2; the vault's key (epoch 2) wrapped for the team
    let team_seed = [7u8; 32];
    let vault_key = [8u8; 32];
    let seed_for_me = org::wrap_key(&me.public_keys().xwing, &team_seed, &Binding::team_for_user(team_id, 3, &unlocked.user_id, 2)).unwrap();
    let for_team = org::wrap_key(&vsp::xwing_public_key(&team_seed), &vault_key, &Binding::vault_for_team(vault_id, 2, team_id, 3)).unwrap();
    let metadata = items::seal_vault_metadata(&vault_key, vault_id, &json!({ "name": "Platform" })).unwrap();
    let item = items::seal_item_json(&vault_key, 2, vault_id, item_id, &json!({ "type": "note", "title": "Runbook" })).unwrap();

    let mut cache = Cache::default();
    cache.orgs = vec![json!({ "id": org_id, "teams": [{ "id": team_id, "name": "Platform", "role": "member", "epoch": 3, "keys": { "3": seed_for_me } }] })];
    let vault: RemoteVault = from(&json!({
        "id": vault_id, "role": "viewer", "metadata": metadata, "wrapped_key": null, "revision": 1, "key_epoch": 2, "org_id": org_id, "kind": "shared",
        "teams": [{ "team_id": team_id, "team_epoch": 3, "role": "editor", "wrapped_key": for_team }]
    }));
    cache.vaults.insert(vault_id.into(), vault.clone());
    cache.items.insert(item_id.into(), from(&json!({ "id": item_id, "vault_id": vault_id, "data": item, "version": 1, "revision": 1, "updated_at": "2026-12-27T00:00:00Z" })));
    let opened = cache.open(&unlocked);
    assert!(opened.problems.is_empty(), "{:?}", opened.problems);
    assert_eq!(opened.vaults[0].metadata["name"], "Platform");
    assert_eq!(opened.vaults[0].role, Role::Editor, "the team's role is higher than my own");
    assert_eq!(opened.items[0].payload["title"], "Runbook");

    // Without the team's key, it doesn't open (and the rest would still show)
    let mut no_team = cache.clone();
    no_team.orgs = vec![];
    assert_eq!(no_team.open(&unlocked).problems.len(), 1);

    // My own key for a vault at epoch 2: bound to the epoch and my key version, not the §6 way
    let own = org::wrap_key(&me.public_keys().xwing, &vault_key, &Binding::vault_for_user(vault_id, 2, &unlocked.user_id, 2)).unwrap();
    let mine = RemoteVault { wrapped_key: Some(own), teams: vec![], org_id: None, ..vault.clone() };
    assert_eq!(*items::open_vault_key(&unlocked, &mine, &[]).unwrap(), vault_key);
    let old_way = vsp::wrap_vault_key(&me.public_keys().xwing, &vault_key, vault_id, &unlocked.user_id).unwrap();
    assert!(items::open_vault_key(&unlocked, &RemoteVault { wrapped_key: Some(old_way), ..mine.clone() }, &[]).is_err());

    // The grant on that route, signed by an admin whose keys we checked, for exactly this key
    let admin = PrivateKeys::generate();
    let g = Grant {
        org_id: Some(org_id.into()),
        vault_id: vault_id.into(),
        epoch: 2,
        kind: RecipientKind::Team,
        recipient_id: team_id.into(),
        recipient_epoch: 3,
        role: GrantRole::Editor,
        signer_id: "0a1b2c3d-0000-4000-8000-0000000000f1".into(),
    };
    let sig = org::sign_grant(&admin, &g, &vault_key).unwrap();
    assert_eq!(org::check_grant(Some(&sig), &admin.public_keys(), &vault_key, &g, 3), GrantStatus::Verified);
}
