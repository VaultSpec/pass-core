//! PassApp end to end, as an app would drive it, against the mock servers in `support/mock.rs`.

mod support;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use support::mock::{start, vectors, PASSWORD, SECOND};
use vaultspec_pass_ffi::{AppConfig, AppState, Keyring, PassApp, PassError, PinMode, PinResult, PinSettings, SignInStep, VaultRole};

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
    let listed = app.items(None, String::new()).unwrap();
    assert!(listed.iter().any(|i| i.favorite), "the favourite is saved");
    assert!(listed.windows(2).all(|w| w[0].title.to_lowercase() <= w[1].title.to_lowercase()), "A to Z");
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

    // Signing in again without restarting makes the folder again
    assert_eq!(app.sign_in("alex".into(), PASSWORD.into()).unwrap(), SignInStep::Done);
    assert_eq!(app.sync().unwrap().items, 1);
    assert!(data.join("account.json").exists() || std::fs::read_dir(&data).unwrap().next().is_some());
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

fn failed(r: Result<impl std::fmt::Debug, PassError>) -> String {
    match r {
        Err(PassError::Failed { reason }) => reason,
        other => panic!("expected Failed, got {other:?}"),
    }
}

#[test]
fn account_password_second_password_and_deleting() {
    let (base, mock) = start(false, false);
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyring::default());
    let app = app(&base, dir.path(), &keyring);
    assert!(matches!(app.account_info(), Err(PassError::Locked)));
    app.sign_in("alex".into(), PASSWORD.into()).unwrap();
    assert!(keyring.names().contains(&"pass-cloud".to_string()), "the Cloud session is kept for account changes");
    let info = app.account_info().unwrap();
    assert_eq!((info.email.as_str(), info.second_password, info.password_min, info.can_change), ("alex@vaultspec.me", false, 10, true));
    assert_eq!(info.fingerprint.split(' ').count(), 8);

    // The account password: checked first, too short refused, then the vault is sealed with the new one as well
    assert_eq!(failed(app.change_account_password("wrong".into(), "new password 2027".into())), "Incorrect account password.");
    assert_eq!(failed(app.change_account_password(PASSWORD.into(), "short".into())), "Use at least 10 characters.");
    app.change_account_password(PASSWORD.into(), "new password 2027".into()).unwrap();
    mock.lock().unwrap().password = "new password 2027".into();
    app.lock();
    assert!(matches!(app.unlock(PASSWORD.into()), Err(PassError::WrongPassword)));
    app.unlock("new password 2027".into()).unwrap();
    // …and it signs in at Cloud with the new one
    let other = tempfile::tempdir().unwrap();
    let second_device = self::app(&base, other.path(), &Arc::new(MemoryKeyring::default()));
    assert_eq!(second_device.sign_in("alex".into(), "new password 2027".into()).unwrap(), SignInStep::Done);

    // A second password
    assert_eq!(failed(app.add_second_password("new password 2027".into(), "new password 2027".into())), "Use a different password from your account password.");
    assert_eq!(failed(app.add_second_password("nope".into(), "second one 2027".into())), "Incorrect account password.");
    app.add_second_password("new password 2027".into(), "second one 2027".into()).unwrap();
    assert!(app.account_info().unwrap().second_password);
    app.lock();
    assert!(matches!(app.state(), AppState::Locked { second_password: true, .. }));
    app.unlock("second one 2027".into()).unwrap();
    assert_eq!(failed(app.change_second_password("wrong".into(), "second two 2027".into())), "Incorrect second password.");
    app.change_second_password("second one 2027".into(), "second two 2027".into()).unwrap();
    // Forgot it: a new one from here, with the account password
    assert_eq!(failed(app.reset_second_password("wrong".into(), "second three 2027".into())), "Incorrect account password.");
    app.reset_second_password("new password 2027".into(), "second three 2027".into()).unwrap();
    app.lock();
    app.unlock("second three 2027".into()).unwrap();
    // Back to the account password
    assert_eq!(failed(app.remove_second_password("second three 2027".into(), "wrong".into())), "Incorrect account password.");
    app.remove_second_password("second three 2027".into(), "new password 2027".into()).unwrap();
    app.lock();
    app.unlock("new password 2027".into()).unwrap();
    assert!(!app.account_info().unwrap().second_password);

    // Devices
    let devices = app.devices().unwrap();
    assert_eq!(devices.len(), 2);
    assert!(devices[0].current && devices[1].name == "iPhone");
    app.sign_out_device("s-phone".into()).unwrap();
    assert_eq!(app.devices().unwrap().len(), 1);

    // Deleting the Pass data signs this device out
    assert_eq!(failed(app.delete_pass_data("wrong".into())), "Incorrect password.");
    app.delete_pass_data("new password 2027".into()).unwrap();
    assert!(mock.lock().unwrap().deleted);
    assert_eq!(app.state(), AppState::SignedOut);
    assert!(!keyring.names().contains(&"pass-cloud".to_string()));
}

#[test]
fn two_step_sign_in_on_and_off() {
    let (base, mock) = start(false, false);
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyring::default());
    let app = app(&base, dir.path(), &keyring);
    app.sign_in("alex".into(), PASSWORD.into()).unwrap();
    assert!(!app.two_step().unwrap().on);

    // Another app: turned on with its code
    assert_eq!(failed(app.two_step_setup("wrong".into(), false)), "Incorrect account password.");
    let setup = app.two_step_setup(PASSWORD.into(), false).unwrap();
    assert!(setup.uri.starts_with("otpauth://") && setup.method == "other");
    assert!(!app.two_step_scanned().unwrap());
    assert!(app.two_step_enable(Some("000000".into())).is_err());
    let on = app.two_step_enable(Some("123 456".into())).unwrap();
    assert!(on.on && on.recovery_codes.len() == 10 && on.recovery_codes_left == 10);
    assert!(app.two_step().unwrap().recovery_codes.is_empty(), "recovery codes are shown once");

    // Signing in now asks for the code
    let other = tempfile::tempdir().unwrap();
    let second_device = self::app(&base, other.path(), &Arc::new(MemoryKeyring::default()));
    assert!(matches!(second_device.sign_in("alex".into(), PASSWORD.into()).unwrap(), SignInStep::TwoFactor { .. }));

    // New codes, then off
    assert_eq!(app.two_step_new_codes(PASSWORD.into(), "123456".into()).unwrap().recovery_codes.len(), 10);
    assert!(!app.two_step_disable(PASSWORD.into(), "123456".into()).unwrap().on);

    // VaultSpec Authenticator: turned on by scanning, no code
    app.two_step_setup(PASSWORD.into(), true).unwrap();
    assert!(app.two_step_scanned().unwrap());
    assert!(app.two_step_enable(None).unwrap().on);
    // Refresh tokens work once: each fresh Cloud token came from the last refresh
    assert!(mock.lock().unwrap().cloud_refreshes >= 1);
}

#[test]
fn account_changes_need_the_kept_cloud_session() {
    let (base, _mock) = start(false, false);
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyring::default());
    let app = app(&base, dir.path(), &keyring);
    app.sign_in("alex".into(), PASSWORD.into()).unwrap();
    // As after signing in with an older app, which didn't keep it
    keyring.delete("pass-cloud".into()).unwrap();
    assert!(!app.account_info().unwrap().can_change);
    assert_eq!(failed(app.two_step()), "Sign out and sign in again to change your account here.");
    // An expired one
    keyring.set("pass-cloud".into(), r#"{"refresh":"stale","v2":true}"#.into()).unwrap();
    assert_eq!(failed(app.two_step()), "Your VaultSpec sign-in has expired. Sign out and sign in again to change it.");
}
