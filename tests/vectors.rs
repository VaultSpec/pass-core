//! The shared protocol vectors every VaultSpec Pass client must pass (pass-FE `spec/`).

use pass_core::encoding::{b64, unb64};
use pass_core::vsp::{self, aad, Envelope, Kdf, KeysJson, PublicKeys, Signature, WrappedKey};
use serde_json::Value;

fn spec(name: &str) -> Value {
    let path = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn h(v: &Value) -> Vec<u8> { hex::decode(v.as_str().unwrap()).unwrap() }
fn h32(v: &Value) -> [u8; 32] { h(v).try_into().unwrap() }
fn s(v: &Value) -> &str { v.as_str().unwrap() }
fn de<T: serde::de::DeserializeOwned>(v: &Value) -> T { serde_json::from_value(v.clone()).unwrap() }

#[test]
fn kdf() {
    for v in spec("test-vectors.json")["kdf"].as_array().unwrap() {
        let kdf: Kdf = de(&v["kdf"]);
        let master = vsp::derive_master_key(s(&v["password"]), &h(&v["salt"]), &kdf).unwrap();
        assert_eq!(hex::encode(master.as_ref()), s(&v["master_key"]));
        assert_eq!(hex::encode(vsp::derive_auth_key(master.as_ref()).as_ref()), s(&v["auth_key"]));
        assert_eq!(hex::encode(vsp::derive_enc_key(master.as_ref()).as_ref()), s(&v["enc_key"]));
        // The NFD spelling normalizes to the same key.
        let nfd = vsp::derive_master_key(s(&v["password_nfd"]), &h(&v["salt"]), &kdf).unwrap();
        assert_eq!(master, nfd);
    }
}

#[test]
fn envelopes() {
    for v in spec("test-vectors.json")["envelopes"].as_array().unwrap() {
        let want: Envelope = de(&v["envelope"]);
        let nonce: [u8; 12] = unb64(&want.n).unwrap().try_into().unwrap();
        let aad = s(&v["aad"]);
        assert_eq!(vsp::seal_with_nonce(&h(&v["key"]), &h(&v["plaintext"]), aad, &nonce).unwrap(), want);
        assert_eq!(hex::encode(vsp::open(&h(&v["key"]), &want, aad).unwrap().as_slice()), s(&v["plaintext"]));
        assert!(vsp::open(&h(&v["key"]), &want, &format!("{aad}x")).is_err());
    }
}

#[test]
fn accounts_and_vaults() {
    for a in spec("test-vectors.json")["accounts"].as_array().unwrap() {
        let kdf: Kdf = de(&a["kdf"]);
        let account_key = vsp::open_account_key(s(&a["password"]), &h(&a["salt"]), &kdf, &de(&a["account_key_password"])).unwrap();
        assert_eq!(hex::encode(account_key.as_ref()), s(&a["account_key"]));
        let recovery = h32(&a["recovery_key"]);
        let by_recovery = vsp::open(&recovery, &de(&a["account_key_recovery"]), aad::ACCOUNT_KEY_RECOVERY).unwrap();
        assert_eq!(hex::encode(by_recovery.as_slice()), s(&a["account_key"]));
        assert_eq!(vsp::recovery_key_to_text(&recovery), s(&a["recovery_key_text"]));
        assert_eq!(hex::encode(vsp::derive_recovery_auth_key(&recovery).as_ref()), s(&a["recovery_auth_key"]));

        let private = vsp::open_private_keys(account_key.as_ref(), &de(&a["private_keys"])).unwrap();
        let want = &a["expected_private_keys"];
        assert_eq!(hex::encode(private.xwing.as_ref()), s(&want["xwing"]));
        assert_eq!(hex::encode(private.ed25519.as_ref()), s(&want["ed25519"]));
        assert_eq!(hex::encode(private.mldsa65.as_ref()), s(&want["mldsa65"]));

        let public = private.public_keys();
        let want_public: KeysJson = de(&a["public_keys"]);
        assert_eq!(public.to_json(), want_public);
        assert_eq!(PublicKeys::from_json(&want_public).unwrap(), public);
        assert_eq!(public.fingerprint(), s(&a["fingerprint"]));
        let sig: Signature = de(&a["public_keys_signature"]);
        assert!(public.verify(&public.bundle_message(), &sig));
        assert!(!public.verify(b"something else", &sig));
        assert!(public.verify(&public.bundle_message(), &private.sign(&public.bundle_message())));

        let vault = &a["vault"];
        let (vault_id, user_id) = (s(&vault["vault_id"]), s(&vault["user_id"]));
        let wrapped: WrappedKey = de(&vault["wrapped_vault_key"]);
        let vault_key = vsp::unwrap_vault_key(&private, &wrapped, vault_id, user_id).unwrap();
        assert_eq!(hex::encode(vault_key.as_slice()), s(&vault["vault_key"]));
        let item: Value = vsp::decrypt_json(&vault_key, &de(&vault["item_envelope"]), &aad::item(vault_id, s(&vault["item_id"]))).unwrap();
        assert_eq!(item, vault["item"]);
        let rewrapped = vsp::wrap_vault_key(&public.xwing, &vault_key, vault_id, user_id).unwrap();
        assert_eq!(vsp::unwrap_vault_key(&private, &rewrapped, vault_id, user_id).unwrap(), vault_key);
        assert!(vsp::unwrap_vault_key(&private, &rewrapped, vault_id, "someone-else").is_err());
    }
}

#[test]
fn ed25519() {
    use ed25519_dalek::Signer;
    let e = &spec("test-vectors.json")["ed25519"];
    let key = ed25519_dalek::SigningKey::from_bytes(&h32(&e["seed"]));
    assert_eq!(hex::encode(key.verifying_key().to_bytes()), s(&e["public_key"]));
    assert_eq!(hex::encode(key.sign(&h(&e["message"])).to_bytes()), s(&e["signature"]));
}

#[test]
fn recovery_keys() {
    let v = spec("test-vectors.json");
    for r in v["recovery_keys"].as_array().unwrap() {
        assert_eq!(vsp::recovery_key_to_text(&h32(&r["key"])), s(&r["text"]));
        assert_eq!(hex::encode(vsp::recovery_key_from_text(&s(&r["text"]).to_lowercase()).unwrap().as_ref()), s(&r["key"]));
    }
    for bad in v["recovery_key_invalid"].as_array().unwrap() {
        assert!(vsp::recovery_key_from_text(s(bad)).is_err(), "accepted {bad}");
    }
}

#[test]
fn attachments() {
    for a in spec("test-vectors.json")["attachments"].as_array().unwrap() {
        let nonce: [u8; 12] = h(&a["nonce"]).try_into().unwrap();
        let id = s(&a["attachment_id"]);
        let blob = vsp::encrypt_attachment_with_nonce(&h(&a["file_key"]), &h(&a["plaintext"]), id, &nonce).unwrap();
        assert_eq!(hex::encode(&blob), s(&a["blob"]));
        assert_eq!(hex::encode(vsp::decrypt_attachment(&h(&a["file_key"]), &blob, id).unwrap().as_slice()), s(&a["plaintext"]));
    }
}

#[test]
fn xwing() {
    for v in spec("xwing-vectors.json")["vectors"].as_array().unwrap() {
        let sk = h32(&v["sk"]);
        assert_eq!(hex::encode(vsp::xwing_public_key(&sk)), s(&v["pk"]));
        let eseed: [u8; 64] = h(&v["eseed"]).try_into().unwrap();
        let (ss, ct) = vsp::xwing_encapsulate_derand(&h(&v["pk"]), &eseed).unwrap();
        assert_eq!(hex::encode(&ct), s(&v["ct"]));
        assert_eq!(hex::encode(ss), s(&v["ss"]));
        assert_eq!(hex::encode(vsp::xwing_decapsulate(&sk, &h(&v["ct"])).unwrap()), s(&v["ss"]));
    }
}

#[test]
fn reset_unlock_message_matches_the_server() {
    let salt: Vec<u8> = (0..16).collect();
    let auth: Vec<u8> = (0..32).collect();
    let msg = vsp::reset_unlock_message("5d0c2f1e-0000-4000-8000-000000000001", &salt, &auth);
    assert_eq!(b64(&msg), "dnNwOnYxOnJlc2V0LXVubG9jazo1ZDBjMmYxZS0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDE6AAECAwQFBgcICQoLDA0ODwABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f");
}

#[test]
fn new_account_round_trip() {
    let fast = Kdf { m: 1024, t: 1, p: 1, ..vsp::DEFAULT_KDF };
    let acct = vsp::create_account("pässword", fast).unwrap();
    let r = &acct.registration;
    let salt = unb64(&r.salt).unwrap();
    assert_eq!(vsp::open_account_key("pa\u{0308}ssword", &salt, &fast, &r.account_key_password).unwrap(), acct.account_key);
    assert!(vsp::open_account_key("wrong", &salt, &fast, &r.account_key_password).is_err());
    let private = vsp::open_private_keys(acct.account_key.as_ref(), &r.private_keys).unwrap();
    assert!(private == acct.private_keys);
    let public = PublicKeys::from_json(&r.public_keys).unwrap();
    assert!(public.verify(&public.bundle_message(), &r.public_keys_signature));
    let text = vsp::recovery_key_to_text(&acct.recovery_key);
    assert_eq!(vsp::recovery_key_from_text(&text).unwrap(), acct.recovery_key);
}

#[test]
fn passkeys() {
    use pass_core::passkey;
    use p256::pkcs8::EncodePublicKey;
    let all = &spec("test-vectors.json")["passkeys"];
    assert_eq!(hex::encode(passkey::AAGUID), s(&all["aaguid"]));
    let list = all["vectors"].as_array().unwrap();
    assert_eq!(list.len(), 2);
    for v in list {
        let der = unb64(s(&v["private_key"])).unwrap();
        let credential_id = unb64(s(&v["credential_id"])).unwrap();
        let rp_id = s(&v["rp_id"]);
        let key = passkey::private_key(&der).unwrap();
        let public = key.verifying_key();
        let point = public.to_encoded_point(false);
        assert_eq!(point.x().unwrap().as_slice(), h(&v["public_x"]));
        assert_eq!(point.y().unwrap().as_slice(), h(&v["public_y"]));
        assert_eq!(hex::encode(passkey::cose_public_key(public)), s(&v["cose_public_key"]));
        assert_eq!(hex::encode(public.to_public_key_der().unwrap().as_bytes()), s(&v["spki_public_key"]));
        let reg = passkey::registration_auth_data(rp_id, &credential_id, public);
        assert_eq!(hex::encode(&reg), s(&v["registration_auth_data"]));
        assert_eq!(hex::encode(passkey::attestation(&der, rp_id, &credential_id).unwrap()), s(&v["attestation_object"]));
        let cdh = h(&v["client_data_hash"]);
        assert_eq!(hex::encode(passkey::assertion_auth_data(rp_id)), s(&v["assertion_auth_data"]));
        // ECDSA is randomized elsewhere: the vector's signature verifies, and ours does too
        assert!(passkey::verify(public, &passkey::assertion_auth_data(rp_id), &cdh, &h(&v["signature"])));
        let mine = passkey::assert(&der, rp_id, &cdh).unwrap();
        assert!(passkey::verify(public, &mine.authenticator_data, &cdh, &mine.signature));
        assert!(!passkey::verify(public, &mine.authenticator_data, &[0; 32], &mine.signature));
    }
}

#[test]
fn new_passkeys_keep_the_stored_key_shape() {
    use pass_core::passkey;
    let made = passkey::create("example.com");
    assert_eq!(made.credential_id.len(), 16);
    // PKCS#8 with the public key inside, the same shape as CryptoKit's derRepresentation and the vectors' keys
    let vector = unb64(s(&spec("test-vectors.json")["passkeys"]["vectors"][0]["private_key"])).unwrap();
    assert_eq!(made.private_key.len(), vector.len());
    assert_eq!(made.private_key[..36], vector[..36]);
    assert_eq!(passkey::attestation(&made.private_key, "example.com", &made.credential_id).unwrap(), made.attestation_object);
    let signed = passkey::assert(&made.private_key, "example.com", &[7; 32]).unwrap();
    let key = passkey::private_key(&made.private_key).unwrap();
    assert!(passkey::verify(key.verifying_key(), &signed.authenticator_data, &[7; 32], &signed.signature));
    assert!(passkey::assert(b"not a key", "example.com", &[0; 32]).is_err());
}
