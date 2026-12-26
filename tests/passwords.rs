//! Password changes, the second password, recovery and deletion against mock servers that check what the real ones
//! check: the current authKey, the recovery key, the emailed code, signatures, and OPAQUE at Cloud.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::thread;

use pass_core::api::{AccountProof, PassAccount, PassClient, UnlockMode};
use pass_core::cloud::{CloudClient, SignInResult};
use pass_core::encoding::{b64, unb64};
use pass_core::vsp::{self, PublicKeys, Signature};
use pass_core::{passwords, unlock, Error};
use rand08::rngs::OsRng;
use serde_json::{json, Value};
use vaultspec_account as account;

const PASSWORD: &str = "Correct-Horse-Battery-Stäple-🔐";
const ACCOUNT_ID: &str = "0f3c2a1b-0000-4000-8000-0000000000aa";

struct Mock {
    // Pass
    account: Value,
    auth_key: String,
    recovery_auth_key: String,
    account_key_recovery: Value,
    deleted: bool,
    // Cloud
    setup: String,
    record: String,
    cloud_account: Value,
    logins: HashMap<String, String>,
    reauth: Option<String>,
}

fn vectors() -> Value {
    let path = format!("{}/tests/vectors/test-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    v["accounts"][0].clone()
}

fn reply(req: tiny_http::Request, status: u16, body: Value) {
    let res = tiny_http::Response::from_string(body.to_string())
        .with_status_code(status)
        .with_header("content-type: application/json".parse::<tiny_http::Header>().unwrap());
    req.respond(res).unwrap();
}

fn denied(req: tiny_http::Request) {
    reply(req, 401, json!({ "error": "invalid_credentials", "message": "No." }))
}

fn handle(mock: &Mutex<Mock>, mut req: tiny_http::Request) {
    let mut text = String::new();
    req.as_reader().read_to_string(&mut text).unwrap();
    let body: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    let mut m = mock.lock().unwrap();
    let url = req.url().to_string();
    match (req.method().as_str(), url.as_str()) {
        ("POST", "/auth/password") => {
            if body["current_auth_key"] != m.auth_key.as_str() {
                return denied(req);
            }
            m.auth_key = body["new"]["auth_key"].as_str().unwrap().into();
            for k in ["kdf", "salt", "account_key_password"] {
                m.account[k] = body["new"][k].clone();
            }
            m.account["unlock_mode"] = body["unlock_mode"].clone();
            reply(req, 200, json!({}));
        }
        ("POST", "/auth/recover/start") => {
            if body["recovery_auth_key"] != m.recovery_auth_key.as_str() {
                return denied(req);
            }
            let slot = m.account_key_recovery.clone();
            reply(req, 200, json!({ "account_key_recovery": slot }));
        }
        ("POST", "/auth/recover/finish") => {
            if body["recovery_auth_key"] != m.recovery_auth_key.as_str() || body["code"] != "482915" {
                return reply(req, 401, json!({ "error": "invalid_code", "message": "Wrong code." }));
            }
            m.auth_key = body["new"]["auth_key"].as_str().unwrap().into();
            for k in ["kdf", "salt", "account_key_password"] {
                m.account[k] = body["new"][k].clone();
            }
            m.account["unlock_mode"] = body["unlock_mode"].clone();
            let account = m.account.clone();
            reply(req, 200, json!({ "access_token": "access-r", "refresh_token": "refresh-r", "expires_in": 900, "account": account }));
        }
        ("POST", "/auth/second-password/reset") => {
            assert_eq!(body["account_reauth_token"], "reauth-ok");
            let public = PublicKeys::from_json(&serde_json::from_value(m.account["public_keys"].clone()).unwrap()).unwrap();
            let msg = vsp::reset_unlock_message(
                m.account["user_id"].as_str().unwrap(),
                &unb64(body["new"]["salt"].as_str().unwrap()).unwrap(),
                &unb64(body["new"]["auth_key"].as_str().unwrap()).unwrap(),
            );
            let sig: Signature = serde_json::from_value(body["signature"].clone()).unwrap();
            if !public.verify(&msg, &sig) {
                return reply(req, 403, json!({ "error": "invalid_signature", "message": "Bad signature." }));
            }
            m.auth_key = body["new"]["auth_key"].as_str().unwrap().into();
            for k in ["kdf", "salt", "account_key_password"] {
                m.account[k] = body["new"][k].clone();
            }
            reply(req, 200, json!({}));
        }
        ("DELETE", "/auth/account") => {
            if body["auth_key"] != m.auth_key.as_str() {
                return denied(req);
            }
            m.deleted = true;
            reply(req, 204, Value::Null);
        }
        // ----- Cloud, version 2
        ("POST", "/v2/login/start") | ("POST", "/v2/reauth/start") => {
            let server = account::opaque::load_server_setup(&m.setup).unwrap();
            let start = account::opaque::server_login_start(
                &mut OsRng, &server, Some(&m.record), ACCOUNT_ID.as_bytes(), body["startLoginRequest"].as_str().unwrap(),
            )
            .unwrap();
            let id = format!("login-{}", m.logins.len());
            m.logins.insert(id.clone(), start.state);
            reply(req, 200, json!({ "loginId": id, "loginResponse": start.response }));
        }
        ("POST", "/v2/login/finish") | ("POST", "/v2/reauth/finish") => {
            let state = m.logins.remove(body["loginId"].as_str().unwrap()).unwrap();
            if account::opaque::server_login_finish(&state, body["finishLoginRequest"].as_str().unwrap()).is_err() {
                return reply(req, 401, json!({ "error": "login_failed", "message": "Wrong password." }));
            }
            if url.starts_with("/v2/reauth") {
                m.reauth = Some("reauth-ok".into());
                return reply(req, 200, json!({ "reauthToken": "reauth-ok" }));
            }
            let account = m.cloud_account.clone();
            reply(req, 200, json!({ "accessToken": "cloud-access", "refreshToken": "cloud-refresh", "account": account }));
        }
        ("POST", "/v2/password/start") => {
            assert_eq!(body["reauthToken"], "reauth-ok");
            let server = account::opaque::load_server_setup(&m.setup).unwrap();
            let response = account::opaque::server_registration_response(&server, ACCOUNT_ID.as_bytes(), body["registrationRequest"].as_str().unwrap()).unwrap();
            reply(req, 200, json!({ "registrationResponse": response }));
        }
        ("POST", "/v2/password/finish") => {
            assert_eq!(body["reauthToken"], "reauth-ok");
            m.record = account::opaque::server_registration_finish(body["registrationRecord"].as_str().unwrap()).unwrap();
            m.cloud_account["passwordSlot"] = body["passwordSlot"].clone();
            reply(req, 200, json!({ "accessToken": "cloud-access-2", "refreshToken": "cloud-refresh-2" }));
        }
        _ => reply(req, 404, json!({ "error": "not_found", "message": url })),
    }
}

fn start() -> (String, Arc<Mutex<Mock>>, Value) {
    let a = vectors();
    let salt = b64(&hex::decode(a["salt"].as_str().unwrap()).unwrap());
    let kdf = serde_json::from_value(a["kdf"].clone()).unwrap();
    let auth_key = vsp::auth_key_for(PASSWORD, &salt, &kdf).unwrap();
    let recovery: [u8; 32] = hex::decode(a["recovery_key"].as_str().unwrap()).unwrap().try_into().unwrap();
    // A version 2 VaultSpec account for the same person
    let setup = account::opaque::new_server_setup(&mut OsRng);
    let server = account::opaque::load_server_setup(&setup).unwrap();
    let reg = account::opaque::client_registration_start(&mut OsRng, PASSWORD).unwrap();
    let resp = account::opaque::server_registration_response(&server, ACCOUNT_ID.as_bytes(), &reg.request).unwrap();
    let fin = account::opaque::client_registration_finish(&mut OsRng, &reg.state, PASSWORD, &resp).unwrap();
    let record = account::opaque::server_registration_finish(&fin.record).unwrap();
    let slot = account::seal(&mut OsRng, &account::enc_key(&fin.export_key), &[7u8; 32], &account::aad_password_slot(ACCOUNT_ID));
    let mock = Mock {
        account: json!({
            "user_id": a["vault"]["user_id"], "email": "alex@vaultspec.me", "kdf": a["kdf"], "salt": salt,
            "public_keys": a["public_keys"], "account_key_password": a["account_key_password"],
            "private_keys": a["private_keys"], "key_version": 1, "unlock_mode": "account"
        }),
        auth_key,
        recovery_auth_key: b64(vsp::derive_recovery_auth_key(&recovery).as_ref()),
        account_key_recovery: a["account_key_recovery"].clone(),
        deleted: false,
        setup,
        record,
        cloud_account: json!({ "id": ACCOUNT_ID, "version": 2, "addresses": [], "passwordSlot": slot, "productKeys": {} }),
        logins: HashMap::new(),
        reauth: None,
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
    (base, mock, a)
}

fn pass(base: &str) -> PassClient {
    let p = PassClient::new(base, "Linux");
    p.adopt("access-1", "refresh-1");
    p
}

fn current(mock: &Mutex<Mock>) -> PassAccount {
    serde_json::from_value(mock.lock().unwrap().account.clone()).unwrap()
}

#[test]
fn second_password_add_change_reset_and_remove() {
    let (base, mock, _) = start();
    let pass = pass(&base);
    let account = current(&mock);
    let unlocked = unlock::with_password(&account, PASSWORD).unwrap();

    // Too short, or a wrong current password: nothing is sent
    assert!(passwords::set_second_password(&pass, &account, &unlocked, PASSWORD, "short", 0).is_err());
    assert!(matches!(passwords::set_second_password(&pass, &account, &unlocked, "wrong", "a long second one", 0), Err(Error::Decrypt(_))));

    // Added: the second password opens the vault now, the account password doesn't
    let account = passwords::set_second_password(&pass, &account, &unlocked, PASSWORD, "orange-violin-42", 0).unwrap();
    assert_eq!(account.unlock_mode, UnlockMode::SecondPassword);
    assert_eq!(account, current(&mock));
    assert!(unlock::with_password(&account, PASSWORD).is_err());
    assert_eq!(unlock::with_password(&account, "orange-violin-42").unwrap().account_key, unlocked.account_key);

    // An organisation asking for longer ones
    assert!(passwords::set_second_password(&pass, &account, &unlocked, "orange-violin-42", "only-14-chars", 16).is_err());

    // Changed
    let account = passwords::set_second_password(&pass, &account, &unlocked, "orange-violin-42", "purple-tuba-77", 0).unwrap();
    assert!(unlock::with_password(&account, "purple-tuba-77").is_ok());

    // Forgotten, and reset from this open vault: signed, so the server accepts it
    let proof = AccountProof::ReauthToken("reauth-ok".into());
    let account = passwords::reset_second_password(&pass, &account, &unlocked, "cloud-access", &proof, "green-cello-19", 0).unwrap();
    assert_eq!(account, current(&mock));
    assert!(unlock::with_password(&account, "green-cello-19").is_ok());

    // Removed: back to the account password
    let account = passwords::remove_second_password(&pass, &account, &unlocked, "green-cello-19", PASSWORD, &proof).unwrap();
    assert_eq!(account.unlock_mode, UnlockMode::Account);
    assert_eq!(unlock::with_password(&account, PASSWORD).unwrap().account_key, unlocked.account_key);
}

#[test]
fn account_password_change_at_cloud_then_pass() {
    let (base, mock, _) = start();
    let cloud = CloudClient::new(&base, "linux");
    let SignInResult::SignedIn(signed_in) = cloud.sign_in("alex", PASSWORD).unwrap() else { panic!() };
    assert!(matches!(cloud.change_password(&signed_in, "wrong", "new password 2027"), Err(e) if e.code() == Some("login_failed")));
    let session = cloud.change_password(&signed_in, PASSWORD, "new password 2027").unwrap();
    assert_eq!(session.access_token, "cloud-access-2");

    // Cloud: the old password no longer signs in, the new one does, and opens the same account key
    assert!(matches!(cloud.sign_in("alex", PASSWORD).unwrap(), SignInResult::Failed { .. }));
    let SignInResult::SignedIn(again) = cloud.sign_in("alex", "new password 2027").unwrap() else { panic!() };
    assert_eq!(again.account_key, signed_in.account_key);

    // Pass: the vault is sealed with the new account password too
    let pass = pass(&base);
    let account = current(&mock);
    let unlocked = unlock::with_password(&account, PASSWORD).unwrap();
    let account = passwords::account_password_changed(&pass, &account, &unlocked, PASSWORD, "new password 2027").unwrap();
    assert_eq!(unlock::with_password(&account, "new password 2027").unwrap().account_key, unlocked.account_key);
    assert_eq!(account, current(&mock));
    assert!(matches!(cloud.account_proof(true, "cloud-access-2", "new password 2027").unwrap(), AccountProof::ReauthToken(_)));
}

#[test]
fn recovery_with_the_recovery_key() {
    let (base, mock, a) = start();
    let pass = PassClient::new(&base, "Linux");
    let text = a["recovery_key_text"].as_str().unwrap();

    assert_eq!(passwords::recover_start(&pass, "alex@vaultspec.me", "not a key").err(), Some(Error::InvalidRecoveryKey));
    let other = vsp::recovery_key_to_text(&[3u8; 32]);
    assert_eq!(passwords::recover_start(&pass, "alex@vaultspec.me", &other).err().and_then(|e| e.code().map(String::from)).as_deref(), Some("invalid_credentials"));

    let started = passwords::recover_start(&pass, "alex@vaultspec.me", &text.to_lowercase()).unwrap();
    let (session, unlocked) = passwords::recover_finish(&pass, started, "482915", "a brand new one 99", UnlockMode::SecondPassword).unwrap();
    assert_eq!(hex::encode(unlocked.account_key.as_ref()), a["account_key"].as_str().unwrap());
    assert_eq!(session.account.unlock_mode, UnlockMode::SecondPassword);
    assert!(pass.is_signed_in());
    assert!(unlock::with_password(&current(&mock), "a brand new one 99").is_ok());
}

#[test]
fn deleting_the_account_needs_the_unlock_password() {
    let (base, mock, _) = start();
    let pass = pass(&base);
    let account = current(&mock);
    assert!(passwords::delete_account(&pass, &account, "wrong").is_err());
    assert!(!mock.lock().unwrap().deleted);
    passwords::delete_account(&pass, &account, PASSWORD).unwrap();
    assert!(mock.lock().unwrap().deleted);
}
