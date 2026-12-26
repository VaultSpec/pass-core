//! Start again, when both the unlock password and the recovery key are lost, against a mock Pass API.

use std::sync::{Arc, Mutex};
use std::thread;

use pass_core::api::{AccountProof, PassClient, UnlockMode};
use pass_core::vsp::{self, PublicKeys};
use pass_core::{passwords, unlock};
use serde_json::{json, Value};

const PASSWORD: &str = "my account password 2027";

#[derive(Default)]
struct Server {
    last_owner_of: Vec<String>,
    account: Option<Value>,
    finished: u32,
}

fn reply(req: tiny_http::Request, status: u16, body: Value) {
    let res = tiny_http::Response::from_string(body.to_string())
        .with_status_code(status)
        .with_header("content-type: application/json".parse::<tiny_http::Header>().unwrap());
    req.respond(res).unwrap();
}

fn handle(server: &Mutex<Server>, mut req: tiny_http::Request) {
    let mut text = String::new();
    req.as_reader().read_to_string(&mut text).unwrap();
    let body: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    assert_eq!(body["cloud_token"], "cloud-access");
    let mut s = server.lock().unwrap();
    let url = req.url().to_string();
    match url.as_str() {
        "/auth/start-again" => {
            let last = s.last_owner_of.clone();
            reply(req, 200, json!({ "personal_vaults": 3, "shared_with_me": 1, "orgs": ["Acme"], "last_owner_of": last }))
        }
        "/auth/start-again/finish" => {
            if !s.last_owner_of.is_empty() {
                return reply(req, 409, json!({ "error": "last_owner", "message": "Hand over first." }));
            }
            if body["code"] != "731904" {
                return reply(req, 401, json!({ "error": "invalid_code", "message": "Wrong code." }));
            }
            // The server checks the new keys are signed by themselves, as at setup
            let keys = PublicKeys::from_json(&serde_json::from_value(body["public_keys"].clone()).unwrap()).unwrap();
            assert!(keys.verify(&keys.bundle_message(), &serde_json::from_value(body["public_keys_signature"].clone()).unwrap()));
            assert_eq!(body["device_name"], "Linux");
            let account = json!({
                "user_id": "0a1b2c3d-0000-4000-8000-0000000000a1", "email": "alex@vaultspec.me", "kdf": body["kdf"], "salt": body["salt"],
                "public_keys": body["public_keys"], "account_key_password": body["account_key_password"],
                "private_keys": body["private_keys"], "key_version": 2, "unlock_mode": "account"
            });
            let mut kept = account.clone();
            kept["account_key_recovery"] = body["account_key_recovery"].clone();
            s.account = Some(kept);
            s.finished += 1;
            reply(req, 200, json!({ "access_token": "access-new", "refresh_token": "refresh-new", "expires_in": 900, "account": account }))
        }
        other => reply(req, 404, json!({ "error": "not_found", "message": other })),
    }
}

fn start(last_owner_of: Vec<String>) -> (PassClient, Arc<Mutex<Server>>) {
    let http = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let base = format!("http://{}", http.server_addr().to_ip().unwrap());
    let server = Arc::new(Mutex::new(Server { last_owner_of, ..Server::default() }));
    let shared = server.clone();
    thread::spawn(move || {
        for req in http.incoming_requests() {
            handle(&shared, req);
        }
    });
    (PassClient::new(&base, "Linux"), server)
}

#[test]
fn start_again_with_new_keys() {
    let (pass, server) = start(vec![]);
    let check = passwords::start_again_check(&pass, "cloud-access").unwrap();
    assert_eq!((check.personal_vaults, check.shared_with_me, check.orgs.clone()), (3, 1, vec!["Acme".to_string()]));
    assert!(check.last_owner_of.is_empty());

    let proof = AccountProof::ReauthToken("reauth-ok".into());
    let ready = passwords::start_again_prepare(PASSWORD, &proof).unwrap();
    let kit = ready.recovery_kit.to_string();
    assert_eq!(vsp::recovery_key_from_text(&kit).unwrap().len(), 32);

    // A wrong code changes nothing, and the same keys can be sent again
    let wrong = passwords::start_again_finish(&pass, "cloud-access", "000000", ready).err().unwrap();
    assert_eq!(wrong.code(), Some("invalid_code"));
    assert_eq!(server.lock().unwrap().finished, 0);

    let ready = passwords::start_again_prepare(PASSWORD, &proof).unwrap();
    let kit = ready.recovery_kit.to_string();
    let (session, unlocked) = passwords::start_again_finish(&pass, "cloud-access", " 731904 ", ready).unwrap();
    assert!(pass.is_signed_in());
    assert_eq!((session.account.unlock_mode, session.account.key_version), (UnlockMode::Account, 2));
    assert_eq!(unlocked.key_version, 2);

    // The account password opens the new vault; so does the new recovery kit
    let account = session.account.clone();
    assert_eq!(unlock::with_password(&account, PASSWORD).unwrap().account_key, unlocked.account_key);
    let stored = server.lock().unwrap().account.clone().unwrap();
    assert_eq!(stored["public_keys"], serde_json::to_value(unlocked.public_keys.to_json()).unwrap());
    let recovery = vsp::recovery_key_from_text(&kit).unwrap();
    let slot = serde_json::from_value(stored["account_key_recovery"].clone()).unwrap();
    assert_eq!(*vsp::open(recovery.as_ref(), &slot, vsp::aad::ACCOUNT_KEY_RECOVERY).unwrap(), unlocked.account_key.to_vec());
}

#[test]
fn the_last_owner_must_hand_over_first() {
    let (pass, _server) = start(vec!["Acme".into()]);
    let check = passwords::start_again_check(&pass, "cloud-access").unwrap();
    assert_eq!(check.last_owner_of, vec!["Acme".to_string()]);
    let ready = passwords::start_again_prepare(PASSWORD, &AccountProof::Password(PASSWORD.into())).unwrap();
    assert_eq!(passwords::start_again_finish(&pass, "cloud-access", "731904", ready).err().unwrap().code(), Some("last_owner"));
    assert!(!pass.is_signed_in());
}
