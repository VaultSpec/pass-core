//! PIN and fingerprint unlock, including seals made by pass-FE `lib/pin.ts` (the Tauri apps).

use std::collections::HashMap;
use std::sync::Mutex;

use pass_core::encoding::unb64;
use pass_core::quick::{self, FingerprintSeal, PinAttempt, PinMode, PinSeal, SecretStore};
use pass_core::store::Store;
use pass_core::vsp::{Envelope, Kdf, DEFAULT_KDF};
use pass_core::Error;
use serde_json::Value;

const FAST: Kdf = Kdf { m: 1024, t: 1, p: 1, ..DEFAULT_KDF };
const USER: &str = "9c8b7a6d-0000-4000-8000-000000000003";

fn web() -> Value {
    let path = format!("{}/tests/vectors/pin-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn key32(v: &Value) -> [u8; 32] {
    unb64(v.as_str().unwrap()).unwrap().try_into().unwrap()
}

#[derive(Default)]
struct Keyring(Mutex<HashMap<String, String>>);

impl SecretStore for Keyring {
    fn get(&self, name: &str) -> Result<Option<String>, Error> {
        Ok(self.0.lock().unwrap().get(name).cloned())
    }
    fn set(&self, name: &str, value: &str) -> Result<(), Error> {
        self.0.lock().unwrap().insert(name.into(), value.into());
        Ok(())
    }
    fn delete(&self, name: &str) -> Result<(), Error> {
        self.0.lock().unwrap().remove(name);
        Ok(())
    }
}

#[test]
fn opens_what_the_web_app_sealed() {
    let w = web();
    let account_key = key32(&w["account_key"]);
    let user = w["user_id"].as_str().unwrap();
    let pin = w["pin"].as_str().unwrap();

    let seal: PinSeal = serde_json::from_value(w["pin_seal"].clone()).unwrap();
    assert_eq!(*quick::open_with_pin(pin, &seal, user).unwrap(), account_key);
    assert!(matches!(quick::open_with_pin("000000", &seal, user), Err(Error::Decrypt(_))));
    assert!(quick::open_with_pin(pin, &seal, "someone-else").is_err());

    let pin_box: Envelope = serde_json::from_value(w["pin_box"].clone()).unwrap();
    assert_eq!(quick::unbox_pin(&account_key, user, &pin_box).unwrap().as_str(), pin);

    let fp: FingerprintSeal = serde_json::from_value(w["fingerprint_seal"].clone()).unwrap();
    assert_eq!(*quick::open_fingerprint_seal(&fp, user).unwrap(), account_key);

    // The same JSON shape back, so the web app can read what the native app writes
    assert_eq!(serde_json::to_value(&seal).unwrap(), w["pin_seal"]);
    assert_eq!(serde_json::to_value(&fp).unwrap(), w["fingerprint_seal"]);
}

#[test]
fn pins_are_digits_6_to_12() {
    assert!(quick::valid_pin("123456") && quick::valid_pin("123456789012"));
    assert!(!quick::valid_pin("12345") && !quick::valid_pin("1234567890123") && !quick::valid_pin("12345a") && !quick::valid_pin("１２３４５６"));
    assert!(quick::seal_with_pin_kdf("12ab56", &[1; 32], USER, FAST).is_err());
}

#[test]
fn five_wrong_pins_lock_it() {
    let key = [5u8; 32];
    let mut seal = quick::seal_with_pin_kdf("246810", &key, USER, FAST).unwrap();
    for left in (1..5).rev() {
        assert!(matches!(quick::try_pin("111111", &mut seal, USER).unwrap(), PinAttempt::Wrong { left: l } if l == left));
    }
    // A right PIN before the last try resets the count
    assert!(matches!(quick::try_pin("246810", &mut seal, USER).unwrap(), PinAttempt::Opened(k) if *k == key));
    assert_eq!(seal.tries, 0);
    for _ in 0..4 {
        quick::try_pin("111111", &mut seal, USER).unwrap();
    }
    assert!(matches!(quick::try_pin("111111", &mut seal, USER).unwrap(), PinAttempt::Locked));
    // Locked stays locked, even for the right PIN
    assert!(matches!(quick::try_pin("246810", &mut seal, USER).unwrap(), PinAttempt::Locked));
}

#[test]
fn set_up_keep_in_the_keyring_reseal_and_forget() {
    let key = [9u8; 32];
    let keyring = Keyring::default();
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();

    // "Also when Pass starts", with fingerprint
    let mut setup = quick::set_up_pin("13579246", PinMode::Start, true, &key, USER).unwrap();
    setup.seal = quick::seal_with_pin_kdf("13579246", &key, USER, FAST).unwrap();
    store.save_pin_saved(&setup.saved).unwrap();
    quick::store_in_keyring(&keyring, &setup, USER).unwrap();
    assert!(keyring.0.lock().unwrap().contains_key("pin:9c8b7a6d-0000-4000-8000-000000000003"));
    assert!(keyring.0.lock().unwrap().contains_key("fp:9c8b7a6d-0000-4000-8000-000000000003"));

    // Next start: both open, and the settings file holds no PIN in the clear
    let (pin, fp) = quick::load_from_keyring(&keyring, USER).unwrap();
    assert_eq!(*quick::open_with_pin("13579246", &pin.unwrap(), USER).unwrap(), key);
    assert_eq!(*quick::open_fingerprint_seal(&fp.unwrap(), USER).unwrap(), key);
    let saved = store.load_pin_saved().unwrap().unwrap();
    assert!(!std::fs::read_to_string(dir.path().join("pin.json")).unwrap().contains("13579246"));

    // After a password unlock, the PIN seals the key again without being asked for
    let again = quick::reseal_after_password(&saved, &key, USER).unwrap();
    assert_eq!(again.saved.mode, PinMode::Start);
    assert!(again.fingerprint.is_some());
    assert_eq!(quick::unbox_pin(&key, USER, &again.saved.pin_box).unwrap().as_str(), "13579246");

    // "While Pass is open" takes it out of the keyring
    let open_only = quick::set_up_pin("13579246", PinMode::Open, false, &key, USER).unwrap();
    quick::store_in_keyring(&keyring, &open_only, USER).unwrap();
    assert!(keyring.0.lock().unwrap().is_empty());

    // A damaged keyring entry reads as none
    keyring.set("pin:9c8b7a6d-0000-4000-8000-000000000003", "{not json").unwrap();
    assert!(quick::load_from_keyring(&keyring, USER).unwrap().0.is_none());

    // Off
    quick::forget_keyring(&keyring, USER).unwrap();
    store.delete_pin_saved().unwrap();
    store.delete_pin_saved().unwrap();
    assert!(store.load_pin_saved().unwrap().is_none());
    let fp = again.fingerprint.unwrap();
    assert!(!format!("{fp:?}").contains(&fp.k));
}
