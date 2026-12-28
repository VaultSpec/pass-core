//! PassApp end to end, as an app would drive it, against the mock servers in `support/mock.rs`.

mod support;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use support::mock::{start, vectors, PASSWORD, SECOND};
use vaultspec_pass_ffi::{AppConfig, AppState, BreachProgress, ExportKind, HealthReport, ImportPlan, ImportProgress, Keyring, PassApp, PassError, PinMode, PinResult, PinSettings, SignInStep, VaultRole};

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
    let config = AppConfig { cloud_api: base.into(), pass_api: base.into(), device_name: "Linux".into(), data_dir: dir.to_string_lossy().into(), breach_api: base.into() };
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
fn the_phone_approves_instead_of_a_code() {
    let (base, mock) = start(false, true);
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyring::default());
    let app = app(&base, dir.path(), &keyring);
    assert!(app.ask_phone().is_err(), "nobody is signing in");

    // No phone set up for it: a code
    assert!(matches!(app.sign_in("alex".into(), PASSWORD.into()).unwrap(), SignInStep::TwoFactor { .. }));
    assert_eq!(app.ask_phone().unwrap(), None);

    mock.lock().unwrap().phone = Some(String::new());
    let asked = app.ask_phone().unwrap().unwrap();
    assert_eq!((asked.number, asked.expires_in), (41, 90));
    assert_eq!(app.check_phone().unwrap(), None);
    mock.lock().unwrap().phone = Some("denied".into());
    assert!(matches!(app.check_phone(), Err(PassError::Server { code, .. }) if code == "approval_denied"));

    // The same sign-in can ask again
    assert_eq!(app.ask_phone().unwrap().unwrap().number, 42);
    mock.lock().unwrap().phone = Some("approved".into());
    assert_eq!(app.check_phone().unwrap(), Some(SignInStep::Done));
    assert!(matches!(app.state(), AppState::Unlocked { .. }));
    assert!(app.check_phone().is_err(), "that sign-in is over");
}

#[test]
fn a_moved_account_shows_its_vaultspec_address() {
    let (base, mock) = start(false, false);
    let old = "alex@example.com";
    mock.lock().unwrap().pass_account["email"] = old.into();
    let shown = |app: &PassApp| match app.state() {
        AppState::Unlocked { email } | AppState::Locked { email, .. } => email,
        AppState::SignedOut => String::new(),
    };
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyring::default());
    {
        let app = app(&base, dir.path(), &keyring);
        app.sign_in("alex".into(), PASSWORD.into()).unwrap();
        assert_eq!(shown(&app), "alex@vaultspec.me");
        assert_eq!(app.account_info().unwrap().email, "alex@vaultspec.me");
    }
    // Kept for the next start, locked and offline too
    assert_eq!(shown(&app(&base, dir.path(), &keyring)), "alex@vaultspec.me");

    // Signed in with an app that didn't keep it: the next sync finds it, and a changed main address
    std::fs::remove_file(dir.path().join("address.json")).unwrap();
    mock.lock().unwrap().cloud_account["addresses"][0]["address"] = "alex@vaultspecmail.com".into();
    let restarted = app(&base, dir.path(), &keyring);
    assert_eq!(shown(&restarted), old);
    restarted.unlock(PASSWORD.into()).unwrap();
    restarted.sync().unwrap();
    assert_eq!(shown(&restarted), "alex@vaultspecmail.com");

    // Not moved yet: no username, so the email stays
    mock.lock().unwrap().cloud_account["username"] = serde_json::Value::Null;
    let again = app(&base, dir.path(), &keyring);
    again.unlock(PASSWORD.into()).unwrap();
    again.sync().unwrap();
    assert_eq!(shown(&again), old);
    again.sign_out().unwrap();
    assert!(!dir.path().join("address.json").exists());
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

struct Steps(std::sync::Mutex<Vec<f64>>, bool);

impl BreachProgress for Steps {
    fn progress(&self, done: f64) -> bool {
        self.0.lock().unwrap().push(done);
        self.1
    }
}

#[test]
fn password_health_and_the_breach_check() {
    let (base, mock) = start(false, false);
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyring::default());
    let app = app(&base, dir.path(), &keyring);
    assert!(app.password_health(30).is_err(), "signed out");
    app.sign_in("alex".into(), PASSWORD.into()).unwrap();
    app.sync().unwrap();
    let vault = app.vaults().unwrap()[0].id.clone();
    let save = |v: serde_json::Value| app.save_item(vault.clone(), None, v.to_string()).unwrap();
    let strong = "kT9#vQ2!mZ7@xL4$w-river";
    let netflix = save(serde_json::json!({"type": "login", "title": "Netflix", "password": "demo-pass-1"}));
    let a = save(serde_json::json!({"type": "login", "title": "Alpha", "password": strong}));
    let b = save(serde_json::json!({"type": "wifi", "title": "Home Wi-Fi", "password": strong}));
    let weak = save(serde_json::json!({"type": "login", "title": "Old Forum", "password": "abc"}));
    let soon = save(serde_json::json!({"type": "api_credential", "title": "Deploy token", "credential": "abc", "expires": "2000-01-01"}));
    save(serde_json::json!({"type": "api_credential", "title": "Far off", "expires": "2999-01-01"}));

    let r = app.password_health(30).unwrap();
    let ids = |r: &HealthReport| r.problems.iter().map(|p| p.item.id.clone()).collect::<Vec<_>>();
    assert_eq!(r.breached, None, "not checked yet");
    assert!(r.checked >= 5, "the sample item counts too: {}", r.checked);
    assert_eq!(r.reused, 2);
    let pa = r.problems.iter().find(|p| p.item.id == a).unwrap();
    assert_eq!((pa.reused_with.clone(), pa.why.as_str(), pa.can_edit), (vec!["Home Wi-Fi".to_string()], "Same password as Home Wi-Fi", true));
    let pw = r.problems.iter().find(|p| p.item.id == weak).unwrap();
    assert!(pw.weak && pw.why == "Easy to guess");
    assert!(ids(&r).iter().position(|i| *i == a) < ids(&r).iter().position(|i| *i == weak), "reused before weak");
    assert!(!ids(&r).contains(&soon), "keys aren't judged");
    assert_eq!(r.expiring.len(), 1);
    assert_eq!((r.expiring[0].item.id.as_str(), r.expiring[0].date.as_str()), (soon.as_str(), "2000-01-01"));
    assert!(r.expiring[0].days_left < 0);
    assert_eq!(app.expiring_count(30).unwrap(), 1);
    assert!(r.score.is_some() && !r.word.is_empty());

    // Stopping keeps nothing
    assert_eq!(failed(app.check_breaches(Arc::new(Steps(Default::default(), false)))), "Stopped.");
    assert_eq!(app.password_health(30).unwrap().breached, None);

    let steps = Arc::new(Steps(Default::default(), true));
    assert_eq!(app.check_breaches(steps.clone()).unwrap(), 1);
    assert_eq!(*steps.0.lock().unwrap().last().unwrap(), 1.0);
    for prefix in &mock.lock().unwrap().ranges {
        assert_eq!(prefix.len(), 5, "only five characters of a hash leave");
    }
    let r = app.password_health(30).unwrap();
    assert_eq!(r.breached, Some(1));
    assert_eq!(r.problems[0].item.id, netflix, "breaches first");
    assert_eq!(r.problems[0].breached, 3_861_493);
    assert!(r.problems[0].why.starts_with("Found in a data breach"));

    // A changed password isn't the one found
    app.save_item(vault.clone(), Some(netflix.clone()), serde_json::json!({"type": "login", "title": "Netflix", "password": "a fresh, long passphrase 2027"}).to_string()).unwrap();
    let r = app.password_health(30).unwrap();
    assert_eq!(r.breached, Some(0));
    assert!(!ids(&r).contains(&netflix));

    // Locking forgets the check
    app.lock();
    app.unlock(PASSWORD.into()).unwrap();
    assert_eq!(app.password_health(30).unwrap().breached, None);
    let _ = b;
}

#[derive(Default)]
struct Counted(Mutex<Vec<(u32, u32, String)>>);

impl ImportProgress for Counted {
    fn progress(&self, done: u32, total: u32, label: String) {
        self.0.lock().unwrap().push((done, total, label));
    }
}

#[test]
fn importing_and_exporting() {
    let (base, _mock) = start(false, false);
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyring::default());
    let app = app(&base, dir.path(), &keyring);
    assert_eq!(vaultspec_pass_ffi::import_sources().len(), 18);
    let csv = b"folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nSocial,1,login,X,,,0,https://x.com,me,pw,\nWork,,login,Jira,,,0,https://jira.com,a,b,\n,,note,Loose,body,,,,,,\n".to_vec();
    let found = vaultspec_pass_ffi::detect_import("bitwarden_export.csv".into(), csv.clone()).unwrap();
    assert_eq!((found.source.as_str(), found.format.as_str()), ("bitwarden", "csv"));
    assert!(app.read_import("bitwarden".into(), "csv".into(), "b.csv".into(), csv.clone(), None).is_err(), "signed out");

    app.sign_in("alex".into(), PASSWORD.into()).unwrap();
    app.sync().unwrap();
    let before = app.vaults().unwrap();
    assert!(before.iter().all(|v| v.can_export));
    assert!(failed(app.read_import("chrome".into(), "".into(), "b.csv".into(), b"foo\n1\n".to_vec(), None)).contains("doesn’t look like"));

    // Separate vaults, one renamed; the loose note goes into a new vault
    let preview = app.read_import(found.source, found.format, "b.csv".into(), csv, None).unwrap();
    assert_eq!(preview.total, 3);
    assert_eq!(preview.groups.iter().map(|g| (g.name.as_str(), g.count)).collect::<Vec<_>>(), [("Social", 1), ("Work", 1), ("", 1)]);
    let progress = Arc::new(Counted::default());
    let plan = ImportPlan {
        destination: None,
        new_vault_name: "Bitwarden Import".into(),
        separate: true,
        renames: [("Work".to_string(), "Office".to_string())].into(),
    };
    let done = app.run_import(plan.clone(), progress.clone()).unwrap();
    assert_eq!((done.imported, done.failed, done.vaults_created), (3, 0, 3));
    let after = app.vaults().unwrap();
    let names: Vec<&str> = after.iter().map(|v| v.name.as_str()).collect();
    assert!(names.contains(&"Social") && names.contains(&"Office") && names.contains(&"Bitwarden Import"), "{names:?}");
    let office = after.iter().find(|v| v.name == "Office").unwrap();
    assert_eq!(office.items, 1);
    assert_eq!(app.items(Some(office.id.clone()), "".into()).unwrap()[0].title, "Jira");
    let steps = progress.0.lock().unwrap().clone();
    assert_eq!(steps.last().unwrap().0, 3);
    assert!(steps.iter().any(|s| s.2 == "Encrypting into Office…"), "{steps:?}");
    assert!(failed(app.run_import(plan, progress.clone())).contains("again"), "used up");

    // Everything into one existing vault
    let personal = before[0].id.clone();
    let count = |id: &str| app.vaults().unwrap().iter().find(|v| v.id == id).unwrap().items;
    let had = count(&personal);
    app.read_import("other".into(), "csv".into(), "g.csv".into(), b"Title,Username,Password,Folder\nA,u,p,F1\nB,u,p,F2\n".to_vec(), None).unwrap();
    let one = ImportPlan { destination: Some(personal.clone()), new_vault_name: String::new(), separate: false, renames: Default::default() };
    let done = app.run_import(one, progress.clone()).unwrap();
    assert_eq!((done.imported, done.vaults_created, done.first_vault.as_deref()), (2, 0, Some(personal.as_str())));
    assert_eq!(count(&personal), had + 2);

    app.confirm_password(PASSWORD.into()).unwrap();
    assert!(matches!(app.confirm_password("not it".into()), Err(PassError::WrongPassword)));

    // Export, then import the export back; a protected one needs its password
    let json = app.export_vaults(ExportKind::Json, vec![office.id.clone()], None).unwrap();
    let text = String::from_utf8(json.clone()).unwrap();
    assert!(text.contains("vaultspec-pass-export") && text.contains("Jira") && !text.contains("Netflix"));
    let csv = String::from_utf8(app.export_vaults(ExportKind::Csv, vec![office.id.clone()], None).unwrap()).unwrap();
    assert!(csv.starts_with("folder,type,name,url,username,password") && csv.contains("Office,login,Jira,https://jira.com,a,b"));
    assert!(failed(app.export_vaults(ExportKind::Json, vec![office.id.clone()], Some("short".into()))).contains("at least 10"));
    assert!(failed(app.export_vaults(ExportKind::Json, vec![], None)).contains("Choose a vault"));
    let sealed = app.export_vaults(ExportKind::Json, vec![office.id.clone()], Some("correct horse battery".into())).unwrap();
    assert!(vaultspec_pass_ffi::is_encrypted_export(sealed.clone()) && !String::from_utf8_lossy(&sealed).contains("Jira"));
    assert!(failed(app.read_import("vaultspec".into(), "json".into(), "x.json".into(), sealed.clone(), None)).contains("Enter the password"));
    assert_eq!(failed(app.read_import("vaultspec".into(), "json".into(), "x.json".into(), sealed.clone(), Some("wrong password!".into()))), "That password doesn’t open this export.");
    let back = app.read_import("vaultspec".into(), "json".into(), "x.json".into(), sealed, Some("correct horse battery".into())).unwrap();
    assert_eq!((back.total, back.groups[0].name.as_str()), (1, "Office"));
    app.cancel_import();
    assert!(vaultspec_pass_ffi::export_file_name(ExportKind::Json, true).ends_with("-encrypted.json"));
    assert!(vaultspec_pass_ffi::export_file_name(ExportKind::Csv, false).ends_with(".csv"));
}

#[derive(Default)]
struct Prompts {
    answers: Mutex<Vec<Option<vaultspec_pass_ffi::SshApproval>>>,
    seen: Mutex<Vec<vaultspec_pass_ffi::SshApprovalRequest>>,
    unlocks: Mutex<Vec<vaultspec_pass_ffi::SshUnlockRequest>>,
    /// What the unlock prompt does: unlock this app with the password and answer this.
    unlock_with: Mutex<Option<(std::sync::Weak<PassApp>, vaultspec_pass_ffi::SshUnlock)>>,
}

impl vaultspec_pass_ffi::SshAgentDelegate for Prompts {
    fn approve(&self, request: vaultspec_pass_ffi::SshApprovalRequest) -> Option<vaultspec_pass_ffi::SshApproval> {
        self.seen.lock().unwrap().push(request);
        self.answers.lock().unwrap().pop().flatten()
    }
    fn unlock(&self, request: vaultspec_pass_ffi::SshUnlockRequest) -> vaultspec_pass_ffi::SshUnlock {
        self.unlocks.lock().unwrap().push(request);
        match self.unlock_with.lock().unwrap().clone() {
            Some((app, answer)) => {
                app.upgrade().unwrap().unlock(PASSWORD.into()).unwrap();
                answer
            }
            None => vaultspec_pass_ffi::SshUnlock::Denied,
        }
    }
    fn activity_changed(&self) {}
}

fn agent_call(path: &str, request: &[u8]) -> Vec<u8> {
    use std::io::{Read, Write};
    let mut c = std::os::unix::net::UnixStream::connect(path).unwrap();
    c.write_all(&(request.len() as u32).to_be_bytes()).unwrap();
    c.write_all(request).unwrap();
    let mut len = [0u8; 4];
    c.read_exact(&mut len).unwrap();
    let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
    c.read_exact(&mut body).unwrap();
    body
}

/// Several requests over one connection, as ssh and ssh-keygen send them.
fn agent_session(path: &str, requests: &[&[u8]]) -> Vec<Vec<u8>> {
    use std::io::{Read, Write};
    let mut c = std::os::unix::net::UnixStream::connect(path).unwrap();
    requests
        .iter()
        .map(|request| {
            c.write_all(&(request.len() as u32).to_be_bytes()).unwrap();
            c.write_all(request).unwrap();
            let mut len = [0u8; 4];
            c.read_exact(&mut len).unwrap();
            let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
            c.read_exact(&mut body).unwrap();
            body
        })
        .collect()
}

fn ssh_string(b: &[u8]) -> Vec<u8> {
    [(b.len() as u32).to_be_bytes().to_vec(), b.to_vec()].concat()
}

#[test]
fn the_ssh_agent_asks_before_signing() {
    use vaultspec_pass_ffi::{SshApproval, SshKeySetting};
    let (base, _mock) = start(false, false);
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("agent/ssh-agent.sock");
    // SAFETY: only this test reads the variable.
    unsafe { std::env::set_var("VAULTSPEC_SSH_SOCK", &sock) };
    let keyring = Arc::new(MemoryKeyring::default());
    let app = app(&base, dir.path(), &keyring);
    app.sign_in("alex".into(), PASSWORD.into()).unwrap();
    app.sync().unwrap();
    let vault = app.vaults().unwrap()[0].id.clone();
    let made = vaultspec_pass_ffi::generate_ssh_key("alex@test".into());
    let item = app.save_item(vault.clone(), None, json!({"type": "ssh_key", "title": "GitHub", "private_key": made.private_key, "public_key": made.public_key}).to_string()).unwrap();
    app.save_item(vault.clone(), None, json!({"type": "ssh_key", "title": "Locked key", "private_key": "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----"}).to_string()).unwrap();
    let keys = app.ssh_keys().unwrap();
    let github = keys.iter().find(|k| k.title == "GitHub").unwrap();
    assert!(github.offered && github.problem.is_none() && github.public_key == made.public_key && github.key_type == "ssh-ed25519");
    let bad = keys.iter().find(|k| k.title == "Locked key").unwrap();
    assert!(!bad.offered && bad.problem.as_deref().unwrap().contains("passphrase"));

    let prompts = Arc::new(Prompts::default());
    let path = app.clone().ssh_agent_start(prompts.clone()).unwrap();
    assert_eq!(path, sock.to_string_lossy());
    assert!(app.ssh_agent_running());
    let list = agent_call(&path, &[11]);
    assert_eq!((list[0], u32::from_be_bytes(list[1..5].try_into().unwrap())), (12, 1), "only the key the agent can use");
    let blob = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, made.public_key.split(' ').nth(1).unwrap()).unwrap();
    let sign = [vec![13], ssh_string(&blob), ssh_string(&[b"SSHSIG".to_vec(), ssh_string(b"git")].concat()), vec![0, 0, 0, 0]].concat();

    // Refused, then allowed until locked: the second request doesn't ask
    prompts.answers.lock().unwrap().push(None);
    assert_eq!(agent_call(&path, &sign), [5]);
    prompts.answers.lock().unwrap().push(Some(SshApproval::UntilLocked));
    assert_eq!(agent_call(&path, &sign)[0], 14);
    assert_eq!(agent_call(&path, &sign)[0], 14);
    let seen = prompts.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert_eq!((seen[0].key_name.as_str(), seen[0].purpose.as_str(), seen[0].forwarded), ("GitHub", "sign a git commit or tag", false));
    assert_eq!(seen[0].suggested, SshApproval::UntilLocked);
    let activity = app.ssh_activity().unwrap();
    assert_eq!(activity.iter().map(|e| e.allowed).collect::<Vec<_>>(), [true, true, false], "newest first");

    // Stricter settings need no password, and end approvals; looser ones do
    let mut settings = app.ssh_settings().unwrap();
    settings.approval = SshApproval::EveryTime;
    assert!(!app.ssh_settings_need_password(settings.clone()).unwrap());
    app.set_ssh_settings(settings.clone(), None).unwrap();
    prompts.answers.lock().unwrap().push(Some(SshApproval::EveryTime));
    assert_eq!(agent_call(&path, &sign)[0], 14);
    assert_eq!(prompts.seen.lock().unwrap().len(), 3);
    settings.keys.push(SshKeySetting { item_id: item.clone(), off: true, approval: None });
    app.set_ssh_settings(settings.clone(), None).unwrap();
    assert_eq!(u32::from_be_bytes(agent_call(&path, &[11])[1..5].try_into().unwrap()), 0, "turned off");
    settings.keys.clear();
    settings.approval = SshApproval::UntilLocked;
    assert!(app.ssh_settings_need_password(settings.clone()).unwrap());
    assert!(app.set_ssh_settings(settings.clone(), None).is_err());
    assert!(matches!(app.set_ssh_settings(settings.clone(), Some("wrong".into())), Err(PassError::WrongPassword)));
    app.set_ssh_settings(settings.clone(), Some(PASSWORD.into())).unwrap();
    assert_eq!(app.ssh_settings().unwrap().approval, SshApproval::UntilLocked);
    // Confirmed by the app itself (Touch ID on the Mac): no password
    settings.approval = SshApproval::Minutes { minutes: 30 };
    app.set_ssh_settings_confirmed(settings.clone()).unwrap();
    assert_eq!(app.ssh_settings().unwrap().approval, SshApproval::Minutes { minutes: 30 });
    settings.approval = SshApproval::UntilLocked;
    app.set_ssh_settings_confirmed(settings).unwrap();

    // Locked: ssh asks Pass to unlock; nothing is offered while it stays locked
    use vaultspec_pass_ffi::SshUnlock;
    let count = |r: &[u8]| u32::from_be_bytes(r[1..5].try_into().unwrap());
    app.lock();
    assert_eq!(count(&agent_call(&path, &[11])), 0);
    let unlocks = prompts.unlocks.lock().unwrap().clone();
    assert_eq!(unlocks.len(), 1);
    assert!(!unlocks[0].client.is_empty() && !unlocks[0].app_name.is_empty() && !unlocks[0].forwarded);
    assert!(unlocks[0].app_pid > 0);

    // Allowed and unlocked in the prompt: the keys are offered and that connection signs without asking again,
    // once; another connection asks as usual
    let asked = prompts.seen.lock().unwrap().len();
    *prompts.unlock_with.lock().unwrap() = Some((Arc::downgrade(&app), SshUnlock::Authorized));
    let replies = agent_session(&path, &[&[11], &sign, &sign]);
    assert_eq!(count(&replies[0]), 1);
    assert_eq!(replies[1][0], 14, "signed after unlocking in the prompt");
    assert_eq!(prompts.seen.lock().unwrap().len(), asked + 1, "the second signature on that connection asked");
    assert_eq!(replies[2], [5], "and was refused");

    // Unlocked in the main window instead: the keys are offered, but signing still asks
    app.lock();
    *prompts.unlock_with.lock().unwrap() = Some((Arc::downgrade(&app), SshUnlock::Unlocked));
    prompts.answers.lock().unwrap().push(None);
    let replies = agent_session(&path, &[&[11], &sign]);
    assert_eq!((count(&replies[0]), replies[1].as_slice()), (1, &[5u8][..]));
    assert_eq!(prompts.seen.lock().unwrap().len(), asked + 2);
    assert_eq!(prompts.unlocks.lock().unwrap().len(), 3);
    app.clear_ssh_activity().unwrap();
    assert!(app.ssh_activity().unwrap().is_empty());
    app.ssh_agent_stop();
    assert!(!app.ssh_agent_running() && !sock.exists());
}

#[test]
fn sharing_vaults_organisations_links_and_reports() {
    use support::mock::{sharing_demo, DANA, ENGINEERING, FAMILY, ORG, SAM};
    use vaultspec_pass_ffi::{GrantCheck, ItemUse, PersonKey};
    let (base, mock) = start(false, false);
    sharing_demo(&mock);
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyring::default());
    let app = app(&base, dir.path(), &keyring);
    app.sign_in("alex".into(), PASSWORD.into()).unwrap();
    app.sync().unwrap();
    let mine = app.vaults().unwrap().into_iter().find(|v| v.is_owner).unwrap().id;

    // Finding people: by address, never yourself; nobody there means invite
    assert!(failed(app.find_person(mine.clone(), "alex@vaultspec.me".into())).contains("That's you"));
    assert_eq!(app.find_person(mine.clone(), "new@example.com".into()).unwrap(), None);
    let sam = app.find_person(mine.clone(), "Sam@Example.com".into()).unwrap().unwrap();
    assert_eq!((sam.user_id.as_str(), sam.key), (SAM, PersonKey::New));

    // Sharing: wrapped for Sam, signed by alex, and Sam's key is remembered
    app.share_vault(mine.clone(), "sam@example.com".into(), VaultRole::Editor, None).unwrap();
    assert!(failed(app.share_vault(mine.clone(), "sam@example.com".into(), VaultRole::Viewer, None)).contains("already has access"));
    let sharing = app.vault_sharing(mine.clone()).unwrap();
    assert!(sharing.can_share && sharing.can_invite && !sharing.can_leave);
    let sam_row = sharing.members.iter().find(|m| m.user_id == SAM).unwrap();
    assert_eq!((sam_row.role.clone(), sam_row.grant, sam_row.key), (VaultRole::Editor, GrantCheck::Verified, Some(PersonKey::Same)));
    assert_eq!(sam_row.added_by.as_deref(), Some("alex@vaultspec.me"));
    assert_eq!(sharing.members[0].grant, GrantCheck::Owner);
    app.change_member_role(mine.clone(), SAM.into(), VaultRole::Viewer).unwrap();
    let sam_row = app.vault_sharing(mine.clone()).unwrap().members.into_iter().find(|m| m.user_id == SAM).unwrap();
    assert_eq!((sam_row.role, sam_row.grant), (VaultRole::Viewer, GrantCheck::Verified));

    // A vault Sam shared: Sam signed alex's access
    assert_eq!(app.vault_sharing(FAMILY.into()).unwrap().my_grant, GrantCheck::Verified);

    // Sam starts again with new keys: comparing fingerprints comes first
    let new_keys = pass_core::vsp::PrivateKeys::generate();
    {
        let mut m = mock.lock().unwrap();
        let public = new_keys.public_keys();
        let p = m.people.get_mut(SAM).unwrap();
        p["public_keys"] = serde_json::to_value(public.to_json()).unwrap();
        p["public_keys_signature"] = serde_json::to_value(new_keys.sign(&public.bundle_message())).unwrap();
        m.members.get_mut(&mine).unwrap().retain(|x| x["user_id"] != SAM);
    }
    let changed = app.find_person(mine.clone(), "sam@example.com".into()).unwrap().unwrap();
    assert_eq!(changed.key, PersonKey::Changed);
    assert!(failed(app.share_vault(mine.clone(), "sam@example.com".into(), VaultRole::Viewer, None)).contains("Compare fingerprints"));
    assert!(failed(app.share_vault(mine.clone(), "sam@example.com".into(), VaultRole::Viewer, Some(sam.fingerprint.clone()))).contains("Compare fingerprints"));
    app.share_vault(mine.clone(), "sam@example.com".into(), VaultRole::Viewer, Some(changed.fingerprint.clone())).unwrap();
    app.remove_member(mine.clone(), SAM.into()).unwrap();
    assert_eq!(app.vault_sharing(mine.clone()).unwrap().members.len(), 1);

    // Inviting someone without Pass; sharing once they've set it up
    assert!(failed(app.invite_to_vault(mine.clone(), "sam@example.com".into(), VaultRole::Viewer)).contains("Share with them directly"));
    app.invite_to_vault(mine.clone(), "new@example.com".into(), VaultRole::Editor).unwrap();
    let invite = app.vault_sharing(mine.clone()).unwrap().invites.remove(0);
    assert_eq!((invite.email.as_str(), invite.role.clone(), invite.has_pass), ("new@example.com", VaultRole::Editor, false));
    assert!(failed(app.share_with_invited(mine.clone(), invite.id.clone(), None)).contains("haven't set up"));
    {
        let mut m = mock.lock().unwrap();
        m.invites.get_mut(&mine).unwrap()[0]["user_id"] = json!(DANA);
    }
    app.share_with_invited(mine.clone(), invite.id.clone(), None).unwrap();
    let after = app.vault_sharing(mine.clone()).unwrap();
    assert!(after.invites.is_empty() && after.members.iter().any(|m| m.user_id == DANA && m.role == VaultRole::Editor));
    app.invite_to_vault(mine.clone(), "later@example.com".into(), VaultRole::Viewer).unwrap();
    let id = app.vault_sharing(mine.clone()).unwrap().invites[0].id.clone();
    app.cancel_vault_invite(mine.clone(), id).unwrap();
    assert!(app.vault_sharing(mine.clone()).unwrap().invites.is_empty());

    // A vault Sam shared: alex's grant checks out; leaving takes it off this device
    let family = app.vault_sharing(FAMILY.into()).unwrap();
    assert!(family.can_leave && !family.can_share);
    assert_eq!(family.my_grant, GrantCheck::Failed, "Sam signed it with the keys Sam has since replaced");
    assert!(failed(app.leave_vault(mine.clone())).contains("Delete it instead"));
    app.leave_vault(FAMILY.into()).unwrap();
    assert!(app.vaults().unwrap().iter().all(|v| v.id != FAMILY));
    app.sync().unwrap();
    assert!(app.vaults().unwrap().iter().all(|v| v.id != FAMILY));

    // Joining Acme: its record is checked from the invitation's first hash, and a private work vault is made
    let invites = app.org_invites().unwrap();
    assert_eq!((invites[0].org_name.as_str(), invites[0].role.as_str()), ("Acme", "Member"));
    app.accept_org_invite(invites[0].id.clone()).unwrap();
    let orgs = app.organisations().unwrap();
    assert_eq!((orgs[0].id.as_str(), orgs[0].problem.clone(), orgs[0].can_create_vaults), (ORG, None, false));
    let vaults = app.vaults().unwrap();
    let private = vaults.iter().find(|v| v.org_id.as_deref() == Some(ORG) && v.name == "Private").expect("private vault");
    assert_eq!(private.org_name.as_deref(), Some("Acme"));
    let p = app.vault_sharing(private.id.clone()).unwrap();
    assert!(p.is_private && !p.can_share && !p.can_leave);
    assert_eq!(p.note.as_deref(), Some("Acme's owners can open these vaults"));
    assert!(failed(app.leave_vault(private.id.clone())).contains("stays with you"));
    app.sync().unwrap();
    assert_eq!(app.vaults().unwrap().iter().filter(|v| v.name == "Private").count(), 1, "only one");

    // In Acme's vaults: colleagues the record confirms; no invitations
    let eng = app.vault_sharing(ENGINEERING.into()).unwrap();
    assert!(eng.can_share && !eng.can_invite);
    assert_eq!(eng.my_grant, GrantCheck::Verified);
    let colleagues = app.colleagues(ENGINEERING.into()).unwrap();
    assert_eq!(colleagues.iter().map(|c| c.email.as_str()).collect::<Vec<_>>(), ["dana@acme.example"]);
    assert!(failed(app.find_person(ENGINEERING.into(), "sam@example.com".into())).contains("isn't confirmed"));
    assert!(failed(app.invite_to_vault(ENGINEERING.into(), "x@example.com".into(), VaultRole::Viewer)).contains("Only people in Acme"));
    app.share_vault(ENGINEERING.into(), "dana@acme.example".into(), VaultRole::Viewer, None).unwrap();
    let dana = app.vault_sharing(ENGINEERING.into()).unwrap().members.into_iter().find(|m| m.user_id == DANA).unwrap();
    assert_eq!((dana.grant, dana.key), (GrantCheck::Verified, Some(PersonKey::Same)));

    // An organisation whose record changes under this device stops being trusted
    {
        let mut m = mock.lock().unwrap();
        m.orgs[0]["log_head"] = json!("ab".repeat(32));
    }
    app.sync().unwrap();
    assert!(app.organisations().unwrap()[0].problem.as_deref().unwrap().contains("doesn't check out"));
    assert!(failed(app.share_vault(ENGINEERING.into(), "dana@acme.example".into(), VaultRole::Editor, None)).contains("doesn't check out"));

    // Links to one item: the secret stays in the link
    let item = app.items(Some(mine.clone()), String::new()).unwrap()[0].id.clone();
    assert!(app.item_link_options(item.clone()).unwrap().can_link);
    assert!(failed(app.create_item_link(item.clone(), false, false, 7, "nope".into())).contains("email"));
    let made = app.create_item_link(item.clone(), false, false, 7, "a@b.co".into()).unwrap();
    let url = made.url.clone().unwrap();
    assert!(url.starts_with(&format!("https://pass.vaultspec.me/s/{}#", made.id)));
    assert_eq!(made.summary, "Ends in 7 days · Not opened yet");
    {
        let m = mock.lock().unwrap();
        let stored = m.links[0].to_string();
        assert!(!stored.contains(url.split('#').nth(1).unwrap()), "the server never gets the secret");
    }
    assert!(app.shared_vaults().unwrap().iter().any(|v| v.vault_id == ENGINEERING && v.people == 3));
    let listed = app.item_links(Some(item.clone())).unwrap();
    assert_eq!((listed[0].url.clone(), listed[0].emails.clone(), listed[0].active), (Some(url), vec!["a@b.co".to_string()], true));
    app.update_item_link(made.id.clone(), true, 0).unwrap();
    assert_eq!(app.item_links(None).unwrap()[0].summary, "View once, ends in 30 days");
    app.revoke_item_link(made.id.clone()).unwrap();
    app.revoke_item_link(made.id).unwrap();
    assert!(app.item_links(None).unwrap().is_empty());

    // Reports: only for an organisation's vaults, the same thing once, sent with the next sync
    let staging = app.items(Some(ENGINEERING.into()), String::new()).unwrap()[0].id.clone();
    app.report_item_use(item.clone(), ItemUse::Copied);
    app.report_item_use(staging.clone(), ItemUse::Copied);
    app.report_item_use(staging.clone(), ItemUse::Copied);
    app.report_item_use(staging.clone(), ItemUse::Viewed);
    app.export_vaults(ExportKind::Json, vec![mine.clone(), ENGINEERING.into()], None).unwrap();
    app.send_reports();
    let events = mock.lock().unwrap().events.clone();
    let kinds: Vec<&str> = events.iter().map(|e| e["type"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["item.copied", "item.viewed", "vault.exported"]);
    assert!(events.iter().all(|e| e["vault_id"] == ENGINEERING));
}

#[derive(Default)]
struct Asks {
    answers: Mutex<Vec<bool>>,
    seen: Mutex<Vec<vaultspec_pass_ffi::ControlPrompt>>,
    pairs: Mutex<Vec<(String, String)>>,
    unlocks: Mutex<Vec<String>>,
    reads: Mutex<Vec<vaultspec_pass_ffi::EnvReadRequest>>,
    app: Mutex<Option<std::sync::Weak<PassApp>>>,
}

impl vaultspec_pass_ffi::ControlDelegate for Asks {
    fn approve(&self, prompt: vaultspec_pass_ffi::ControlPrompt) -> bool {
        self.seen.lock().unwrap().push(prompt);
        self.answers.lock().unwrap().pop().unwrap_or(true)
    }
    fn pair_browser(&self, browser: String, code: String) -> bool {
        self.pairs.lock().unwrap().push((browser, code));
        true
    }
    fn unlock(&self, reason: String) -> bool {
        self.unlocks.lock().unwrap().push(reason);
        let app = self.app.lock().unwrap().as_ref().and_then(|a| a.upgrade());
        app.is_some_and(|a| a.unlock(PASSWORD.into()).is_ok())
    }
    fn read_env(&self, request: vaultspec_pass_ffi::EnvReadRequest) -> bool {
        let allow = self.answers.lock().unwrap().pop().unwrap_or(true);
        let locked = request.locked;
        self.reads.lock().unwrap().push(request);
        if allow && locked {
            let app = self.app.lock().unwrap().as_ref().and_then(|a| a.upgrade());
            return app.is_some_and(|a| a.unlock(PASSWORD.into()).is_ok());
        }
        allow
    }
    fn changed(&self) {}
}

struct Line(std::io::BufReader<std::os::unix::net::UnixStream>, std::os::unix::net::UnixStream);

impl Line {
    fn open(path: &std::path::Path) -> Line {
        let s = std::os::unix::net::UnixStream::connect(path).unwrap();
        Line(std::io::BufReader::new(s.try_clone().unwrap()), s)
    }
    fn ask(&mut self, request: Value) -> Value {
        use std::io::{BufRead, Write};
        self.1.write_all(format!("{request}\n").as_bytes()).unwrap();
        let mut line = String::new();
        self.0.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    }
}

#[test]
fn vsp_agents_and_browsers_ask_first() {
    use vaultspec_pass_ffi::{AgentApprovalChoice, AgentGrantRow, ControlPromptKind, ControlSettings};
    let (base, _mock) = start(false, false);
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("control.sock");
    // SAFETY: only this test reads the variable.
    unsafe { std::env::set_var("VAULTSPEC_CONTROL_SOCK", &sock) };
    let keyring = Arc::new(MemoryKeyring::default());
    let app = app(&base, dir.path(), &keyring);
    app.sign_in("alex".into(), PASSWORD.into()).unwrap();
    app.sync().unwrap();
    let vault = app.vaults().unwrap()[0].clone();
    app.save_item(vault.id.clone(), None, json!({"type": "environment", "title": "acme dev", "variables": [{"key": "PORT", "value": "3000", "secret": false}, {"key": "TOKEN", "value": "tok-123456", "secret": true}]}).to_string()).unwrap();
    let asks = Arc::new(Asks::default());
    *asks.app.lock().unwrap() = Some(Arc::downgrade(&app));
    let me = std::env::current_exe().unwrap().to_string_lossy().into_owned();
    app.clone().control_start(asks.clone(), vec![me.clone()], me.clone(), "0.15.0".into()).unwrap();
    assert!(app.control_running() && sock.exists());
    assert_eq!(app.control_settings(), ControlSettings { vsp_enabled: true, browser_enabled: false });

    // A terminal: asked once, then the session (or this connection) is approved.
    let mut vsp = Line::open(&sock);
    let status = vsp.ask(json!({"id": 1, "method": "status"}));
    assert_eq!(status["result"]["status"]["signed_in"], true);
    asks.answers.lock().unwrap().push(false);
    let refused = vsp.ask(json!({"id": 2, "method": "resolve", "params": {"refs": ["vs://x/acme dev/PORT"], "command": "vsp read"}}));
    assert_eq!(refused["error"]["code"], "denied");
    let read = vsp.ask(json!({"id": 3, "method": "resolve", "params": {"refs": [format!("vs://{}/acme dev/PORT", vault.name)], "command": "vsp read"}}));
    assert_eq!(read["result"]["resolved"][0]["value"], "3000", "{read}");
    let again = vsp.ask(json!({"id": 4, "method": "items", "params": {"command": "vsp item list"}}));
    assert!(again["result"]["items"].as_array().unwrap().len() >= 1);
    assert_eq!(asks.seen.lock().unwrap().len(), 2, "asked twice: refused, then allowed");
    assert!(asks.seen.lock().unwrap()[1].text.contains("“vsp read”"));
    // Without a terminal (as here, under the test runner) the approval is this connection's alone: nothing is
    // remembered by process ID, which can come round again.
    if std::fs::File::open("/dev/tty").is_err() {
        assert!(app.control_sessions().is_empty(), "no session outside a terminal");
        assert!(asks.seen.lock().unwrap()[1].text.ends_with("this once"));
        asks.answers.lock().unwrap().push(false);
        let mut other = Line::open(&sock);
        let r = other.ask(json!({"id": 1, "method": "items", "params": {"command": "vsp item list"}}));
        assert_eq!(r["error"]["code"], "denied", "another connection asks again");
        assert_eq!(asks.seen.lock().unwrap().len(), 3);
    }
    let set = vsp.ask(json!({"id": 5, "method": "env_set", "params": {"item": "acme dev", "variables": [{"key": "NEW", "value": "1"}]}}));
    assert!(set["result"]["item"]["variables"].as_array().unwrap().iter().any(|v| v["key"] == "NEW"), "{set}");
    // Deleting asks every time.
    asks.answers.lock().unwrap().push(false);
    let kept = vsp.ask(json!({"id": 6, "method": "item_delete", "params": {"item": "acme dev"}}));
    assert_eq!(kept["error"]["code"], "denied");
    assert_eq!(asks.seen.lock().unwrap().last().unwrap().kind, ControlPromptKind::Delete);
    assert!(!app.control_activity().is_empty());
    // Locking ends the approval; the next request asks Pass to unlock, which counts as the approval.
    app.lock();
    let unlocked = vsp.ask(json!({"id": 7, "method": "items", "params": {"command": "vsp item list"}}));
    assert!(unlocked["result"]["items"].is_array(), "{unlocked}");
    assert_eq!(asks.unlocks.lock().unwrap().len(), 1);

    // Names you list are coding agents too (this test runs as none of them).
    app.control_set_extra_agents(vec![" not-this-test ".into(), String::new()]);
    // An agent: nothing until shared; then what's shared, as approved.
    let mut agent = Line::open(&sock);
    assert_eq!(agent.ask(json!({"id": 1, "method": "agent_list"}))["error"]["code"], "not_allowed", "hello first");
    let mut agent = Line::open(&sock);
    agent.ask(json!({"id": 1, "method": "agent_hello"}));
    assert_eq!(agent.ask(json!({"id": 2, "method": "status"}))["error"]["code"], "not_allowed", "an agent's connection stays one");
    assert_eq!(agent.ask(json!({"id": 3, "method": "agent_list"}))["error"]["code"], "not_found");
    let grant = AgentGrantRow { id: String::new(), vault_id: vault.id.clone(), item_id: None, vault_name: String::new(), item_title: None, clients: vec![], write: false, approval: AgentApprovalChoice::Session };
    assert!(matches!(app.save_agent_grant(grant.clone(), "wrong".into()), Err(PassError::WrongPassword)));
    let saved = app.save_agent_grant(grant, PASSWORD.into()).unwrap();
    assert_eq!(saved.vault_name, vault.name);
    let list = agent.ask(json!({"id": 4, "method": "agent_list"}));
    assert!(list["result"]["agent_items"].as_array().unwrap().iter().any(|i| i["title"] == "acme dev"), "{list}");
    let before = asks.seen.lock().unwrap().len();
    let env = agent.ask(json!({"id": 5, "method": "agent_get_env", "params": {"item": "acme dev", "agent": {"keys": ["PORT"], "reason": "start the server"}}}));
    assert_eq!(env["result"]["variables"][0]["value"], "3000", "{env}");
    agent.ask(json!({"id": 6, "method": "agent_get_env", "params": {"item": "acme dev", "agent": {"keys": ["PORT"]}}}));
    let seen = asks.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), before + 1, "approved for the session");
    assert_eq!(seen.last().unwrap().kind, ControlPromptKind::Agent);
    assert!(seen.last().unwrap().text.contains("“start the server”"));
    let write = agent.ask(json!({"id": 7, "method": "agent_set", "params": {"item": "acme dev", "variables": [{"key": "X", "value": "1"}]}}));
    assert_eq!(write["error"]["code"], "read_only");
    // A new connection isn't covered by that approval: refused three times, it isn't asked about again.
    let mut second = Line::open(&sock);
    second.ask(json!({"id": 1, "method": "agent_hello"}));
    for _ in 0..3 {
        asks.answers.lock().unwrap().push(false);
        let r = second.ask(json!({"id": 8, "method": "agent_resolve", "params": {"refs": [format!("vs://{}/acme dev/TOKEN", vault.name)]}}));
        assert_eq!(r["error"]["code"], "denied", "{r}");
    }
    let blocked = second.ask(json!({"id": 9, "method": "agent_resolve", "params": {"refs": [format!("vs://{}/acme dev/TOKEN", vault.name)]}}));
    assert!(blocked["error"]["message"].as_str().unwrap_or("").contains("won't ask again"), "{blocked}");
    assert!(asks.answers.lock().unwrap().is_empty());
    assert!(app.agent_activity().unwrap().len() >= 4);
    assert!(!app.agent_clients().unwrap().is_empty());
    assert!(app.agent_grant_removal_needs_password(saved.id.clone()).unwrap() == false);
    app.remove_agent_grant(saved.id, None).unwrap();
    // Confirmed by the app itself (Touch ID on the Mac): no password
    let grant = AgentGrantRow { id: "kept-id".into(), vault_id: vault.id.clone(), item_id: None, vault_name: String::new(), item_title: None, clients: vec![], write: true, approval: AgentApprovalChoice::Hours { hours: 2 } };
    assert_eq!(app.save_agent_grant_confirmed(grant.clone()).unwrap().id, "kept-id");
    app.set_development_vault_confirmed(vault.id.clone(), true).unwrap();
    assert_eq!(app.development_vaults().unwrap(), [vault.id.clone()]);
    app.set_development_vault_confirmed(vault.id.clone(), false).unwrap();
    // Bringing over: never over what Pass has (an agent already connected)
    assert!(!app.import_agent_access(vec![grant], vec![], vec![]).unwrap());
    app.remove_agent_grant_confirmed("kept-id".into()).unwrap();
    assert!(app.agent_grants().unwrap().is_empty());

    // A mounted .env: a pipe filled from the item each time it's read, once its app is allowed. Nothing on disk.
    #[cfg(target_os = "linux")]
    {
        use pass_core::envmount::{NOT_ALLOWED, read_with_timeout};
        use std::os::unix::fs::FileTypeExt;
        let read = |p: &std::path::Path| read_with_timeout(p, std::time::Duration::from_secs(10));
        let project = dir.path().join("project");
        std::fs::create_dir(&project).unwrap();
        let file = project.join(".env");
        std::fs::write(&file, "OLD=1\n").unwrap();
        // From the app: check the place, import the .env there as an item, mount that item in its place.
        {
            let web = dir.path().join("web");
            std::fs::create_dir(&web).unwrap();
            let env_file = web.join(".env.production");
            let path = env_file.display().to_string();
            assert!(app.check_env_mount(dir.path().join("nowhere/.env").display().to_string()).problem.is_some());
            let free = app.check_env_mount(path.clone());
            assert!(!free.exists && free.problem.is_none() && free.mounted_item.is_none(), "{free:?}");
            std::fs::write(&env_file, "API_KEY=sk-live-123456\n# note\nDEBUG=true\n").unwrap();
            let found = app.check_env_mount(path.clone());
            assert!(found.exists && found.variables == 2 && found.problem.is_none(), "{found:?}");
            assert!(app.add_env_mount(path.clone(), "acme dev".into()).is_err(), "never over a real file");
            let id = app.import_env_file(path.clone(), None).unwrap();
            let again = app.import_env_file(path.clone(), None).unwrap();
            let titles: Vec<String> = app.items(None, String::new()).unwrap().iter().filter(|i| i.id == id || i.id == again).map(|i| i.title.clone()).collect();
            assert!(titles.contains(&"web production".to_string()) && titles.contains(&"web production 2".to_string()), "{titles:?}");
            std::fs::remove_file(&env_file).unwrap();
            app.add_env_mount(path.clone(), id).unwrap();
            assert!(std::fs::symlink_metadata(&env_file).unwrap().file_type().is_fifo());
            assert_eq!(app.check_env_mount(path.clone()).mounted_item.as_deref(), Some("web production"));
            app.remove_env_mount(path.clone()).unwrap();
            assert!(app.env_mounts().is_empty() && std::fs::symlink_metadata(&env_file).is_err());
        }
        let taken = vsp.ask(json!({"id": 20, "method": "env_mount", "params": {"item": "acme dev", "path": file}}));
        assert!(taken["error"]["message"].as_str().unwrap_or("").contains("already exists"), "never over a real file: {taken}");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "OLD=1\n");
        std::fs::remove_file(&file).unwrap();
        let mounted = vsp.ask(json!({"id": 21, "method": "env_mount", "params": {"item": "acme dev", "path": file}}));
        assert_eq!(mounted["result"]["mounts"][0]["title"], "acme dev", "{mounted}");
        assert!(std::fs::symlink_metadata(&file).unwrap().file_type().is_fifo());
        assert_eq!(app.env_mounts().len(), 1);
        assert!(app.env_mounts()[0].serving);
        asks.answers.lock().unwrap().push(false);
        assert_eq!(read(&file).as_deref(), Some(NOT_ALLOWED), "refused");
        let text = read(&file).unwrap();
        assert!(text.contains("PORT=3000") && text.contains("TOKEN=tok-123456") && text.contains("NEW=1"), "{text}");
        assert_eq!(asks.reads.lock().unwrap().len(), 2);
        assert!(!asks.reads.lock().unwrap()[1].locked);
        // The same app reads again without asking, until Pass locks.
        assert!(read(&file).unwrap().contains("PORT=3000"));
        assert_eq!(asks.reads.lock().unwrap().len(), 2, "allowed for a while");
        app.lock();
        assert!(read(&file).unwrap().contains("PORT=3000"), "allowing while locked unlocks");
        let last = asks.reads.lock().unwrap().last().cloned().unwrap();
        assert!(last.locked && last.item_title == "acme dev" && last.path.ends_with("project/.env"), "{last:?}");
        assert!(app.control_activity().iter().any(|e| e.command.starts_with("read ") && e.command.ends_with("project/.env")));
        let list = vsp.ask(json!({"id": 22, "method": "env_mounts"}));
        assert_eq!(list["result"]["mounts"].as_array().unwrap().len(), 1, "{list}");
        let gone = vsp.ask(json!({"id": 23, "method": "env_unmount", "params": {"path": file}}));
        assert_eq!(gone["result"]["mounts"].as_array().unwrap().len(), 0, "{gone}");
        assert!(std::fs::symlink_metadata(&file).is_err(), "the pipe is removed");
        assert_eq!(vsp.ask(json!({"id": 24, "method": "env_unmount", "params": {"path": file}}))["error"]["code"], "not_found");
    }

    // A browser: off until turned on; pairing shows the code; unlocking seals the account key to it.
    let mut ext = Line::open(&sock);
    assert_eq!(ext.ask(json!({"id": 1, "method": "browser_hello"}))["error"]["code"], "disabled");
    app.clone().set_control_settings(ControlSettings { vsp_enabled: true, browser_enabled: true }).unwrap();
    let seed = [5u8; 32];
    let public = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, pass_core_xwing(&seed));
    let hello = ext.ask(json!({"id": 2, "method": "browser_hello", "params": {"browser": {"publicKey": public}}}));
    assert_eq!((hello["result"]["browser"]["paired"].as_bool(), hello["result"]["browser"]["version"].as_str()), (Some(false), Some("0.15.0")));
    let paired = ext.ask(json!({"id": 3, "method": "browser_pair", "params": {"browser": {"browser": "Firefox", "publicKey": public}}}));
    assert_eq!(paired["result"]["browser"]["paired"], true, "{paired}");
    assert_eq!(asks.pairs.lock().unwrap()[0].0, "Firefox");
    assert_eq!(app.browser_pairings().len(), 1);
    let nonce = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, [7u8; 16]);
    let other = ext.ask(json!({"id": 4, "method": "browser_unlock", "params": {"browser": {"publicKey": public, "email": "someone@else.test", "nonce": nonce}}}));
    assert_eq!(other["error"]["code"], "other_account");
    let email = match app.state() { AppState::Unlocked { email } => email.to_lowercase(), s => panic!("{s:?}") };
    let unlock = ext.ask(json!({"id": 5, "method": "browser_unlock", "params": {"browser": {"publicKey": public, "email": email, "nonce": nonce}}}));
    assert!(unlock["result"]["browser"]["ciphertext"].is_string() && unlock["result"]["browser"]["sealed"].is_object(), "{unlock}");
    assert_eq!(asks.seen.lock().unwrap().last().unwrap().kind, ControlPromptKind::BrowserUnlock);
    // Watching: the same state waits; a lock answers at once.
    let watcher = {
        let sock = sock.clone();
        let public = public.clone();
        std::thread::spawn(move || {
            let mut w = Line::open(&sock);
            w.ask(json!({"id": 1, "method": "browser_watch", "params": {"browser": {"publicKey": public, "since": {"signedIn": true, "unlocked": true, "email": email}}}}))
        })
    };
    std::thread::sleep(std::time::Duration::from_millis(300));
    app.lock();
    let woke = watcher.join().unwrap();
    assert_eq!(woke["result"]["browser"]["state"]["unlocked"], false, "{woke}");
    // The focused tab feeds Quick Access, from a paired browser only.
    let mut tab = Line::open(&sock);
    let told = tab.ask(json!({"id": 1, "method": "browser_active_tab", "params": {"browser": {"publicKey": public, "url": "https://github.com/login"}}}));
    assert!(told["result"].is_object(), "{told}");
    let unpaired = Line::open(&sock).ask(json!({"id": 1, "method": "browser_active_tab", "params": {"browser": {"publicKey": "nope", "url": "https://evil.example"}}}));
    assert_eq!(unpaired["error"]["code"], "not_paired");
    app.unlock(PASSWORD.into()).unwrap();
    let wayland = vaultspec_pass_ffi::QuickContext::default();
    assert_eq!(app.quick_context_site(wayland.clone()).as_deref(), Some("github.com"), "no window known: the tab");
    let terminal = vaultspec_pass_ffi::QuickContext { app_id: "org.gnome.Terminal".into(), ..Default::default() };
    assert_eq!(app.quick_context_site(terminal), None, "another app in front: not the tab");
    tab.ask(json!({"id": 2, "method": "browser_active_tab", "params": {"browser": {"publicKey": public, "url": ""}}}));
    assert_eq!(app.quick_context_site(wayland), None, "the browser lost focus");
    app.remove_browser_pairing(public.clone()).unwrap();
    assert!(app.browser_pairings().is_empty());
    // Bringing over the Mac's pairings: valid keys only, once each
    let old = vaultspec_pass_ffi::BrowserPairing { public_key: public.clone(), browser: "Chrome".into(), paired: "2026-12-01T10:00:00.000Z".into(), code: String::new() };
    let junk = vaultspec_pass_ffi::BrowserPairing { public_key: "nope".into(), ..old.clone() };
    app.import_browser_pairings(vec![old.clone(), junk, old]).unwrap();
    let back = app.browser_pairings();
    assert_eq!((back.len(), back[0].browser.as_str(), back[0].code.is_empty()), (1, "Chrome", false));
    app.remove_browser_pairing(public).unwrap();

    // The Safari extension's socket (the Mac's): the extension's own JSON lines, and only for a program the app's
    // check accepts, while browsers are on.
    let safari = dir.path().join("group/browser.sock");
    app.clone().control_set_safari_socket(safari.to_string_lossy().into()).unwrap();
    assert!(safari.exists());
    let refusal = {
        use std::io::BufRead;
        let mut line = String::new();
        std::io::BufReader::new(std::os::unix::net::UnixStream::connect(&safari).unwrap()).read_line(&mut line).unwrap();
        serde_json::from_str::<Value>(&line).unwrap()
    };
    assert_eq!(refusal["error"]["code"], "not_allowed", "no check from the app: no one: {refusal}");
    let callers = Arc::new(Callers::default());
    app.control_set_caller_check(callers.clone());
    let mut ext = Line::open(&safari);
    let hello = ext.ask(json!({"id": 6, "method": "hello", "params": {"browser": "Safari"}}));
    assert_eq!((hello["id"].as_i64(), hello["result"]["app"].as_str()), (Some(6), Some("VaultSpec Pass")), "{hello}");
    assert_eq!(ext.ask(json!({"id": 7, "method": "items"}))["error"]["code"], "invalid", "browser requests only");
    let seen = callers.0.lock().unwrap().last().cloned().unwrap();
    assert_eq!((seen.socket, seen.executable.as_str(), seen.audit_token.is_empty()), (vaultspec_pass_ffi::ControlSocket::Safari, me.as_str(), cfg!(not(target_os = "macos"))));
    assert_eq!(Line::open(&sock).ask(json!({"id": 1, "method": "status"}))["result"]["status"]["signed_in"], true, "vsp is checked too, and allowed");
    assert_eq!(callers.0.lock().unwrap().last().unwrap().socket, vaultspec_pass_ffi::ControlSocket::Vsp);
    // An agent named by the app's check of its signature (in a container the test may have no parent program to name)
    Line::open(&sock).ask(json!({"id": 1, "method": "agent_hello"}));
    let named = app.agent_clients().unwrap();
    assert!(named.iter().any(|c| (c.key == "TEAM/test" && c.name == "Signed Test" && c.recognised) || c.key == "unknown"), "{named:?}");
    app.clone().set_control_settings(ControlSettings { vsp_enabled: true, browser_enabled: false }).unwrap();
    assert!(!safari.exists(), "browsers off: Safari's socket closes");

    app.control_stop();
    assert!(!app.control_running());
}

#[derive(Default)]
struct Callers(Mutex<Vec<vaultspec_pass_ffi::ControlCaller>>);

impl vaultspec_pass_ffi::ControlCallerCheck for Callers {
    fn allows(&self, caller: vaultspec_pass_ffi::ControlCaller) -> bool {
        self.0.lock().unwrap().push(caller);
        true
    }

    fn signed_client(&self, pid: i32, executable: String) -> Option<vaultspec_pass_ffi::SignedClient> {
        (pid > 0).then(|| vaultspec_pass_ffi::SignedClient { key: "TEAM/test".into(), name: "Signed Test".into(), detail: executable })
    }
}

/// The extension's public key for a seed, as it computes it.
fn pass_core_xwing(seed: &[u8; 32]) -> Vec<u8> {
    pass_core::vsp::xwing_public_key(seed)
}

#[test]
fn quick_access_lists_suggests_copies_and_types() {
    use vaultspec_pass_ffi::{QuickContext, QuickFieldKind, QuickGroup, QuickStep};
    let (base, _mock) = start(false, false);
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyring::default());
    let app = app(&base, dir.path(), &keyring);
    app.sign_in("alex".into(), PASSWORD.into()).unwrap();
    app.sync().unwrap();
    let vault = app.vaults().unwrap()[0].id.clone();
    let save = |v: Value| app.save_item(vault.clone(), None, v.to_string()).unwrap();
    let gh = save(json!({"type": "login", "title": "GitHub", "username": "alex", "password": "pw-gh", "totp": "JBSWY3DPEHPK3PXP", "urls": ["https://github.com"],
        "fields": [{"id": "f1", "label": "Recovery", "kind": "concealed", "value": "rec-1"}, {"id": "f2", "label": "Team", "kind": "text", "value": "core"}]}));
    let gist = save(json!({"type": "login", "title": "GitHub Gists", "username": "alex", "password": "pw-gist", "urls": ["https://gist.github.com"]}));
    let note = save(json!({"type": "note", "title": "Recovery codes", "notes": "1234"}));
    let ctx = |url: &str| QuickContext { app_id: "firefox".into(), window_title: String::new(), url: url.into() };

    // The tab in front leads the list; searching ranks by title.
    let rows = app.quick_results(String::new(), ctx("https://github.com/login")).unwrap();
    let at = |id: &str| rows.iter().position(|r| r.item.id == id).unwrap();
    assert_eq!((rows[at(&gh)].group, rows[at(&gist)].group, rows[at(&note)].group), (QuickGroup::Suggested, QuickGroup::Suggested, QuickGroup::Other));
    assert!(at(&gh) < at(&gist), "the exact site before the same site under another name");
    let first_other = rows.iter().position(|r| r.group != QuickGroup::Suggested).unwrap();
    assert!(rows[..first_other].iter().all(|r| r.group == QuickGroup::Suggested) && at(&gist) < first_other);
    assert_eq!(app.quick_context_site(ctx("https://github.com/login")).as_deref(), Some("github.com"));
    let found: Vec<String> = app.quick_results("recov".into(), QuickContext::default()).unwrap().into_iter().map(|r| r.item.id).collect();
    assert!(found.contains(&note) && !found.contains(&gh), "a concealed field isn't searched, even its label");
    let team: Vec<String> = app.quick_results("team core".into(), QuickContext::default()).unwrap().into_iter().map(|r| r.item.id).collect();
    assert_eq!(team, vec![gh.clone()], "a text field is");

    // The preview hides secrets; copying gives them, and the code is the current one.
    let detail = app.quick_detail(gh.clone()).unwrap();
    let keys: Vec<(&str, QuickFieldKind, bool)> = detail.fields.iter().map(|f| (f.key.as_str(), f.kind, f.value.is_some())).collect();
    assert_eq!(keys, vec![("username", QuickFieldKind::Text, true), ("password", QuickFieldKind::Concealed, false), ("totp", QuickFieldKind::Code, false), ("url:0", QuickFieldKind::Url, true), ("field:f1", QuickFieldKind::Concealed, false), ("field:f2", QuickFieldKind::Text, true)]);
    assert!(detail.can_fill && !app.quick_detail(note.clone()).unwrap().can_fill);
    assert_eq!(app.quick_value(gh.clone(), "password".into()).unwrap(), "pw-gh");
    assert_eq!(app.quick_value(gh.clone(), "field:f1".into()).unwrap(), "rec-1");
    assert_eq!(app.quick_value(gh.clone(), "totp".into()).unwrap().len(), 6);
    assert!(matches!(app.quick_value(gh.clone(), "cvv".into()), Err(PassError::NotFound { .. })));

    // Used items lead an empty search with nothing in front.
    app.note_item_used(note.clone());
    let rows = app.quick_results(String::new(), QuickContext::default()).unwrap();
    assert_eq!(rows.iter().take(2).map(|r| (r.item.id.clone(), r.group)).collect::<Vec<_>>(), vec![(note.clone(), QuickGroup::Recent), (gh.clone(), QuickGroup::Recent)]);

    // Typing: the values in order, and whether the window is the item's.
    let fill = app.quick_fill(gh.clone(), ctx("https://github.com/login")).unwrap().unwrap();
    assert_eq!(fill.steps, vec![QuickStep::Text { text: "alex".into() }, QuickStep::Tab, QuickStep::Text { text: "pw-gh".into() }, QuickStep::Enter]);
    assert!(fill.window_matches);
    assert!(!app.quick_fill(gh.clone(), ctx("https://evil.example")).unwrap().unwrap().window_matches);
    assert!(app.quick_fill(note.clone(), QuickContext::default()).unwrap().is_none());

    // Locking forgets Recent and refuses.
    app.lock();
    assert!(matches!(app.quick_results(String::new(), QuickContext::default()), Err(PassError::Locked)));
    app.unlock(PASSWORD.into()).unwrap();
    let rows = app.quick_results(String::new(), QuickContext::default()).unwrap();
    assert!(rows.iter().all(|r| r.group != QuickGroup::Recent), "recent items are forgotten on lock");
}

// ─── Signing in with a VaultSpec sign-in the app finished itself (Android) ──────────────────────────────────────

mod cloud_sign_in {
    use super::*;
    use support::mock::ACCOUNT_ID;
    use vaultspec_account as account;
    use vaultspec_pass_ffi::{AccountKeys, CloudSignedIn, PassStep};

    /// The VaultSpec account's key in the mock (its password slot holds it).
    const ACCOUNT_KEY: [u8; 32] = [7u8; 32];

    fn pass_key() -> Vec<u8> {
        hex::decode(vectors()["accounts"][0]["account_key"].as_str().unwrap()).unwrap()
    }

    fn signed_in(pass_key: Option<Vec<u8>>, version2: bool) -> CloudSignedIn {
        CloudSignedIn {
            access_token: "cloud-access".into(),
            refresh_token: "cloud-refresh".into(),
            account: version2.then(|| AccountKeys { account_id: ACCOUNT_ID.into(), account_key: ACCOUNT_KEY.to_vec(), pass_key }),
        }
    }

    /// The product key the mock account keeps for Pass, opened.
    fn stored_pass_key(mock: &Arc<Mutex<support::mock::Mock>>) -> Option<Vec<u8>> {
        let env: account::Envelope = serde_json::from_value(mock.lock().unwrap().product_keys.get("pass")?.clone()).unwrap();
        Some(account::open_key(&ACCOUNT_KEY, &env, &account::aad_product_key("pass", ACCOUNT_ID)).unwrap().to_vec())
    }

    /// Pass's key sealed under an older account password, as after a reset elsewhere.
    fn seal_under(mock: &Arc<Mutex<support::mock::Mock>>, password: &str) {
        let key: [u8; 32] = pass_key().try_into().unwrap();
        let kdf = pass_core::vsp::Kdf { m: 1024, t: 1, p: 1, ..pass_core::vsp::DEFAULT_KDF };
        let c = pass_core::vsp::new_credentials(password, &key, kdf).unwrap();
        let mut m = mock.lock().unwrap();
        m.auth_key = pass_core::vsp::auth_key_for(password, &c.salt, &c.kdf).unwrap();
        m.pass_account["kdf"] = serde_json::to_value(c.kdf).unwrap();
        m.pass_account["salt"] = json!(c.salt);
        m.pass_account["account_key_password"] = serde_json::to_value(c.account_key_password).unwrap();
    }

    fn unlocked(app: &PassApp) -> bool {
        matches!(app.state(), AppState::Unlocked { .. })
    }

    #[test]
    fn an_older_account_sets_up_pass_with_its_own_recovery_kit() {
        let (base, mock) = start(false, false);
        mock.lock().unwrap().needs_setup = true;
        let dir = tempfile::tempdir().unwrap();
        let app = app(&base, dir.path(), &Arc::new(MemoryKeyring::default()));
        let PassStep::RecoveryKit { recovery_key } = app.sign_in_cloud(signed_in(None, false), PASSWORD.into()).unwrap() else { panic!() };
        assert_eq!(recovery_key.replace('-', "").len(), 52);
        assert!(!unlocked(&app));
        app.finish_setup().unwrap();
        assert!(unlocked(&app));
        assert!(mock.lock().unwrap().product_keys.is_empty());
        app.lock();
        app.unlock(PASSWORD.into()).unwrap();
        assert!(matches!(app.finish_setup(), Err(PassError::Failed { .. })));
    }

    #[test]
    fn a_newer_account_sets_up_pass_at_once_and_keeps_its_key() {
        let (base, mock) = start(false, false);
        mock.lock().unwrap().needs_setup = true;
        let dir = tempfile::tempdir().unwrap();
        let app = app(&base, dir.path(), &Arc::new(MemoryKeyring::default()));
        assert_eq!(app.sign_in_cloud(signed_in(None, true), PASSWORD.into()).unwrap(), PassStep::Done);
        assert!(unlocked(&app));
        // The key the account keeps opens the new Pass account
        let key = stored_pass_key(&mock).expect("kept in the account");
        let private: pass_core::vsp::Envelope = serde_json::from_value(mock.lock().unwrap().pass_account["private_keys"].clone()).unwrap();
        assert!(pass_core::vsp::open_private_keys(&key, &private).is_ok());
    }

    #[test]
    fn pass_key_is_kept_in_the_account_once() {
        let (base, mock) = start(false, false);
        let dir = tempfile::tempdir().unwrap();
        let app = app(&base, dir.path(), &Arc::new(MemoryKeyring::default()));
        assert_eq!(app.sign_in_cloud(signed_in(None, true), PASSWORD.into()).unwrap(), PassStep::Done);
        assert_eq!(stored_pass_key(&mock), Some(pass_key()));
        // Already there: not stored again
        mock.lock().unwrap().product_keys.clear();
        app.lock();
        assert_eq!(app.sign_in_cloud(signed_in(Some(pass_key()), true), PASSWORD.into()).unwrap(), PassStep::Done);
        assert!(mock.lock().unwrap().product_keys.is_empty());
    }

    #[test]
    fn a_password_changed_elsewhere_reseals_with_the_accounts_copy() {
        let (base, mock) = start(false, false);
        seal_under(&mock, "the password before the reset");
        let dir = tempfile::tempdir().unwrap();
        let app = app(&base, dir.path(), &Arc::new(MemoryKeyring::default()));
        assert_eq!(app.sign_in_cloud(signed_in(Some(pass_key()), true), PASSWORD.into()).unwrap(), PassStep::Done);
        assert_eq!(mock.lock().unwrap().resets, vec!["account".to_string()]);
        app.lock();
        app.unlock(PASSWORD.into()).unwrap();
    }

    #[test]
    fn without_it_the_previous_password_opens_and_reseals() {
        let (base, mock) = start(false, false);
        seal_under(&mock, "the password before the reset");
        let dir = tempfile::tempdir().unwrap();
        let app = app(&base, dir.path(), &Arc::new(MemoryKeyring::default()));
        assert_eq!(app.sign_in_cloud(signed_in(None, false), PASSWORD.into()).unwrap(), PassStep::PreviousPassword);
        assert!(matches!(app.unlock_previous("not it".into()), Err(PassError::WrongPassword)));
        app.unlock_previous("the password before the reset".into()).unwrap();
        assert!(unlocked(&app));
        app.lock();
        app.unlock(PASSWORD.into()).unwrap();

        // Leaving at that step leaves nothing behind
        let (base, mock) = start(false, false);
        seal_under(&mock, "the password before the reset");
        let dir = tempfile::tempdir().unwrap();
        let app = super::app(&base, dir.path(), &Arc::new(MemoryKeyring::default()));
        assert_eq!(app.sign_in_cloud(signed_in(None, false), PASSWORD.into()).unwrap(), PassStep::PreviousPassword);
        app.cancel_sign_in().unwrap();
        assert_eq!(app.state(), AppState::SignedOut);
    }

    #[test]
    fn the_second_password_then_keeps_pass_key_in_the_account() {
        let (base, mock) = start(true, false);
        let dir = tempfile::tempdir().unwrap();
        let app = app(&base, dir.path(), &Arc::new(MemoryKeyring::default()));
        assert_eq!(app.sign_in_cloud(signed_in(None, true), PASSWORD.into()).unwrap(), PassStep::SecondPassword);
        assert!(mock.lock().unwrap().product_keys.is_empty());
        app.unlock(SECOND.into()).unwrap();
        assert_eq!(stored_pass_key(&mock), Some(pass_key()));
    }
}

// ─── Teams, and new keys after someone leaves ────────────────────────────────

#[test]
fn teams_and_new_keys_after_someone_leaves() {
    use support::mock::{org_append, teams_demo, DANA, ENGINEERING, ORG, PLATFORM, PRIYA};
    use vaultspec_pass_ffi::GrantCheck;
    let (base, mock) = start(false, false);
    teams_demo(&mock);
    let dir = tempfile::tempdir().unwrap();
    let app = app(&base, dir.path(), &Arc::new(MemoryKeyring::default()));
    app.sign_in("alex".into(), PASSWORD.into()).unwrap();
    app.sync().unwrap();

    // A team key the record doesn't name isn't offered or used
    let real = mock.lock().unwrap().org_teams[ORG][0]["public"]["1"].clone();
    mock.lock().unwrap().org_teams.get_mut(ORG).unwrap()[0]["public"]["1"] = json!(pass_core::encoding::b64(&pass_core::vsp::xwing_public_key(&[9u8; 32])));
    assert!(app.teams_for(ENGINEERING.into()).unwrap().is_empty());
    assert!(failed(app.share_with_team(ENGINEERING.into(), PLATFORM.into(), VaultRole::Viewer)).contains("doesn't match the signed record"));
    mock.lock().unwrap().org_teams.get_mut(ORG).unwrap()[0]["public"]["1"] = real;

    // Sharing a work vault with a team: signed by alex, for the key the record names
    let choices = app.teams_for(ENGINEERING.into()).unwrap();
    assert_eq!(choices.iter().map(|t| (t.name.as_str(), t.members)).collect::<Vec<_>>(), vec![("Platform", 2)]);
    app.share_with_team(ENGINEERING.into(), PLATFORM.into(), VaultRole::Editor).unwrap();
    assert!(app.teams_for(ENGINEERING.into()).unwrap().is_empty());
    let team = app.vault_sharing(ENGINEERING.into()).unwrap().teams.remove(0);
    assert_eq!((team.name.as_str(), team.role, team.grant, team.added_by.as_deref()), ("Platform", VaultRole::Editor, GrantCheck::Verified, Some("alex@vaultspec.me")));

    // Dana leaves the team: the team gets a new key first, then the vault, wrapped for the team's new key
    {
        let mut m = mock.lock().unwrap();
        org_append(&mut m, ORG, PRIYA, "team-member", vec![PLATFORM.into(), DANA.into(), "none".into()]);
        m.org_teams.get_mut(ORG).unwrap()[0]["members"].as_array_mut().unwrap().retain(|x| x["user_id"] != DANA);
        let rev = m.bump();
        let v = m.vaults.get_mut(ENGINEERING).unwrap();
        v["needs_new_key"] = json!(true);
        v["revision"] = json!(rev);
    }
    app.sync().unwrap();
    let vault = || app.vaults().unwrap().into_iter().find(|v| v.id == ENGINEERING).unwrap();
    assert!(vault().needs_new_key);
    assert_eq!(app.change_keys().unwrap(), 2, "{:?}", vault().key_problem);
    let v = vault();
    assert!(!v.needs_new_key && v.key_problem.is_none());
    {
        let m = mock.lock().unwrap();
        let kinds: Vec<&str> = m.key_changes.iter().map(|(k, _, _)| k.as_str()).collect();
        assert_eq!(kinds, vec!["team", "vault"]);
        let team = &m.key_changes[0].2;
        assert!(team["members"].get(DANA).is_none() && team["members"].as_object().unwrap().len() == 1);
        let vault = &m.key_changes[1].2;
        assert_eq!(vault["teams"][PLATFORM]["team_epoch"], 2);
        assert!(vault["recovery_key"].is_object());
        assert_eq!(vault["members"].as_object().unwrap().len(), 2, "Priya and alex");
        assert_eq!(m.vaults[ENGINEERING]["key_epoch"], 2);
    }
    // The record with the team's new key checks out, and everything still opens under the vault's new key
    assert!(app.vault_sharing(ENGINEERING.into()).is_ok());
    let items = app.items(Some(ENGINEERING.into()), String::new()).unwrap();
    assert_eq!(items.iter().map(|i| i.title.as_str()).collect::<Vec<_>>(), vec!["Server 1", "Server 2"]);
    for i in &items {
        assert!(app.item_json(i.id.clone()).unwrap().contains("demo-staging-"));
    }
    // And saving uses it
    let id = app.save_item(ENGINEERING.into(), None, json!({ "type": "note", "title": "After", "notes": "x" }).to_string()).unwrap();
    assert!(app.item_json(id).unwrap().contains("After"));
    let team = app.vault_sharing(ENGINEERING.into()).unwrap().teams.remove(0);
    assert_eq!(team.grant, GrantCheck::Verified, "signed again for the new keys");

    // Nothing waiting: nothing changes
    assert_eq!(app.change_keys().unwrap(), 0);
    app.remove_team(ENGINEERING.into(), PLATFORM.into()).unwrap();
    assert!(app.vault_sharing(ENGINEERING.into()).unwrap().teams.is_empty());

    // Vault icons and storage
    app.set_vault_icon(ENGINEERING.into(), "work".into()).unwrap();
    assert_eq!(vault().icon, "work");
    assert_eq!(vault().name, "Engineering");
    app.set_vault_icon(ENGINEERING.into(), String::new()).unwrap();
    assert_eq!(vault().icon, "");
    let usage = app.storage_usage().unwrap();
    assert_eq!((usage.used, usage.limit, usage.max_file_size), (1_048_576, 1_073_741_824, 104_857_600));
}

#[test]
fn unlocking_with_a_key_the_device_keeps() {
    let (base, _mock) = start(false, false);
    let dir = tempfile::tempdir().unwrap();
    let app = app(&base, dir.path(), &Arc::new(MemoryKeyring::default()));
    app.sign_in("alex".into(), PASSWORD.into()).unwrap();
    let key = app.device_unlock_key().unwrap();
    assert_eq!(key.len(), 32);
    app.lock();
    assert!(matches!(app.device_unlock_key(), Err(PassError::Locked)));
    assert!(matches!(app.unlock_with_device_key(vec![1u8; 32]), Err(PassError::WrongPassword)));
    assert!(matches!(app.unlock_with_device_key(vec![1u8; 5]), Err(PassError::WrongPassword)));
    app.unlock_with_device_key(key).unwrap();
    assert!(matches!(app.state(), AppState::Unlocked { .. }));
}

#[test]
fn what_an_app_with_its_own_list_reads() {
    let (base, mock) = start(false, false);
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyring::default());
    let app = app(&base, dir.path(), &keyring);
    app.sign_in("alex".into(), PASSWORD.into()).unwrap();
    app.sync().unwrap();
    let vault = app.vaults().unwrap().remove(0);
    assert_eq!((vault.own_role, vault.added_by.as_deref(), vault.invites_ready, vault.team_ids.len()), (Some(VaultRole::Owner), None, 0, 0));
    assert!(vault.key_epoch >= 1);

    // An item with an ID chosen first, as when its files are uploaded before it's saved
    let id = "0b9f5d6e-7a8b-4c3d-9e1f-2a3b4c5d6e7f".to_string();
    let note = json!({ "type": "note", "title": "Wi-Fi", "notes": "hunter2" });
    assert!(app.save_new_item(vault.id.clone(), "not-a-uuid".into(), note.to_string()).is_err());
    app.save_new_item(vault.id.clone(), id.clone(), note.to_string()).unwrap();
    assert!(app.save_new_item(vault.id.clone(), id.clone(), note.to_string()).is_err(), "the ID is taken");
    let opened = app.opened_items().unwrap();
    assert_eq!(opened.len(), 2);
    let mine = opened.iter().find(|i| i.id == id).unwrap();
    assert_eq!((mine.vault_id.as_str(), mine.version), (vault.id.as_str(), 1));
    assert_eq!(serde_json::from_str::<Value>(&mine.payload_json).unwrap()["notes"], "hunter2");
    assert!(serde_json::from_str::<Value>(&app.org_records_json().unwrap()).unwrap().is_array());

    // Two-step sign-in turned on elsewhere
    assert!(!app.check_two_step().unwrap());
    mock.lock().unwrap().totp = true;
    assert!(app.check_two_step().unwrap());
    // Without the kept VaultSpec session there's nothing to ask with
    keyring.delete("pass-cloud".into()).unwrap();
    app.lock();
    app.unlock(PASSWORD.into()).unwrap();
    assert!(!app.check_two_step().unwrap());
    app.lock();
    assert!(matches!(app.opened_items(), Err(PassError::Locked)));
}

#[test]
fn trust_records_from_an_earlier_app_are_kept_once() {
    let (base, _mock) = start(false, false);
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyring::default());
    let earlier = json!({
        "key_pins": { "u-sam": "hash-sam" },
        "org_pins": { "o-good": { "first": "head-1" }, "o-bad": { "first": 7 } },
        "accepted_epochs": { "v-1": 3 },
    })
    .to_string();
    {
        let app = app(&base, dir.path(), &keyring);
        assert!(matches!(app.adopt_trust(earlier.clone()), Err(PassError::Locked)), "needs the vault open");
        app.sign_in("alex".into(), PASSWORD.into()).unwrap();
        app.sync().unwrap();
        assert_eq!(app.adopt_trust(earlier.clone()).unwrap(), 3, "the record that doesn't read is left out");
        assert_eq!(app.adopt_trust(earlier.clone()).unwrap(), 0, "taken once");
        let lower = json!({ "accepted_epochs": { "v-1": 2 } }).to_string();
        assert_eq!(app.adopt_trust(lower).unwrap(), 0, "an epoch only goes up");
    }
    // Kept in the sealed cache, so a restart has them
    let restarted = app(&base, dir.path(), &keyring);
    restarted.unlock(PASSWORD.into()).unwrap();
    assert_eq!(restarted.adopt_trust(earlier).unwrap(), 0);
    let higher = json!({ "accepted_epochs": { "v-1": 4 } }).to_string();
    assert_eq!(restarted.adopt_trust(higher).unwrap(), 1);
}
