//! Mock VaultSpec servers for trying the apps without a real account: the shared test account, signed in as "alex"
//! with the test vectors' password. Run, then start an app with VAULTSPEC_CLOUD_API and VAULTSPEC_PASS_API set to
//! the address printed (and VAULTSPEC_BREACH_API, for the breach check). Options: --addr 0.0.0.0:8790, --password <a test password> (instead of the vectors' one),
//! --two-factor (code 123456), --second-password ("a long second password"), --demo (adds sample items of many kinds,
//! for checking how the apps draw them; card numbers are the networks' published test numbers).

#[path = "../tests/support/mock.rs"]
mod mock;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let addr = args.iter().position(|a| a == "--addr").and_then(|i| args.get(i + 1)).cloned().unwrap_or_else(|| "127.0.0.1:8790".into());
    let password = args.iter().position(|a| a == "--password").and_then(|i| args.get(i + 1)).cloned().unwrap_or_else(|| mock::PASSWORD.into());
    let (base, mock_state) = mock::start_with(&addr, &password, args.iter().any(|a| a == "--second-password"), args.iter().any(|a| a == "--two-factor"));
    if args.iter().any(|a| a == "--demo") {
        demo(&base, &password);
        mock::sharing_demo(&mock_state);
    }
    println!("Mock VaultSpec servers at {base}");
    loop {
        std::thread::park();
    }
}

struct Keys(std::sync::Mutex<std::collections::BTreeMap<String, String>>);

impl vaultspec_pass_ffi::Keyring for Keys {
    fn get(&self, name: String) -> Option<String> {
        self.0.lock().unwrap().get(&name).cloned()
    }
    fn set(&self, name: String, value: String) -> Result<(), vaultspec_pass_ffi::PassError> {
        self.0.lock().unwrap().insert(name, value);
        Ok(())
    }
    fn delete(&self, name: String) -> Result<(), vaultspec_pass_ffi::PassError> {
        self.0.lock().unwrap().remove(&name);
        Ok(())
    }
}

/// Sample items, saved through a throwaway client so they reach every app that signs in.
fn demo(base: &str, password: &str) {
    use serde_json::json;
    let dir = std::env::temp_dir().join(format!("pass-mock-demo-{}", std::process::id()));
    let config = vaultspec_pass_ffi::AppConfig { cloud_api: base.into(), pass_api: base.into(), device_name: "Linux".into(), data_dir: dir.to_string_lossy().into(), breach_api: base.into() };
    let app = vaultspec_pass_ffi::PassApp::new(config, std::sync::Arc::new(Keys(Default::default()))).expect("demo client");
    app.sign_in("alex".into(), password.into()).expect("demo sign-in");
    app.sync().expect("demo sync");
    // A real key, so the SSH agent can offer and sign with it
    let ssh = vaultspec_pass_ffi::generate_ssh_key("alex@example".into());
    let vault = app.vaults().expect("vaults")[0].id.clone();
    let items = [
        json!({"type": "login", "title": "Netflix", "username": "alex@example.com", "password": "demo-pass-1", "urls": ["https://www.netflix.com"], "favorite": true}),
        json!({"type": "login", "title": "Proton Mail", "username": "alex@proton.me", "password": "demo-pass-2", "urls": ["https://account.proton.me"]}),
        json!({"type": "login", "title": "VaultSpec", "username": "alex", "password": "demo-pass-3", "urls": ["https://vaultspec.in"]}),
        json!({"type": "login", "title": "Kernel.org", "username": "alex", "password": "demo-pass-4", "urls": ["https://www.kernel.org"]}),
        json!({"type": "login", "title": "Zephyr Intranet", "username": "alex", "password": "zephyr1", "urls": ["https://intranet.zephyr.local"]}),
        json!({"type": "login", "title": "Mumbai Library", "username": "alex", "password": "demo-pass-4"}),
        json!({"type": "card", "title": "HDFC Millennia", "cardholder": "Alex Doe", "number": "5500 0000 0000 0004", "expiry": "08/29", "cvv": "123"}),
        json!({"type": "card", "title": "SBI SimplyCLICK", "cardholder": "Alex Doe", "number": "4111 1111 1111 1111", "expiry": "01/30", "cvv": "456"}),
        json!({"type": "card", "title": "Travel Card", "cardholder": "Alex Doe", "number": "6521 0000 0000 0000", "expiry": "03/28", "cvv": "789"}),
        json!({"type": "card", "title": "Amex Gold", "cardholder": "Alex Doe", "number": "3782 822463 10005", "expiry": "11/27", "cvv": "1234"}),
        json!({"type": "bank_account", "title": "Salary Account", "bank_name": "ICICI Bank", "account_holder": "Alex Doe", "account_number": "000000000000"}),
        json!({"type": "bank_account", "title": "Savings", "bank_name": "Kotak Mahindra Bank", "account_holder": "Alex Doe", "account_number": "111111111111"}),
        json!({"type": "note", "title": "Wi-Fi at home", "notes": "Router in the hall cupboard."}),
        json!({"type": "ssh_key", "title": "Build server key", "key_type": "ssh-ed25519", "public_key": ssh.public_key, "private_key": ssh.private_key}),
        json!({"type": "environment", "title": "acme-api / development", "variables": [
            {"key": "DATABASE_URL", "value": "postgres://dev:demo@localhost/acme", "secret": true},
            {"key": "LOG_LEVEL", "value": "debug", "secret": false},
            {"key": "STRIPE_KEY", "value": "sk_test_demo_000000", "secret": true}]}),
        json!({"type": "identity", "title": "Alex Doe", "full_name": "Alex Doe"}),
        // For Password Health: Netflix's password is in the mock's breaches, Mumbai Library reuses Kernel.org's,
        // Zephyr's is weak, and this token runs out soon
        json!({"type": "api_credential", "title": "Deploy token", "username": "ci", "credential": "demo-token", "key_type": "Bearer",
            "expires": pass_core::health::Day::from_days(pass_core::health::Day::today().days() + 9).iso()}),
        json!({"type": "login", "title": "Acme Console", "username": "alex@acme.example", "password": "demo-pass-7",
            "totp": "JBSWY3DPEHPK3PXP", "urls": ["https://console.acme.example", "https://admin.acme.example"],
            "notes": "Staff account. Rotate the password every quarter.",
            "passkeys": [{"credential_id": "demo-cred", "rp_id": "console.acme.example", "user_name": "alex", "user_display_name": "Alex Doe", "key": "demo"}],
            "fields": [
                {"id": "f1", "label": "Employee ID", "kind": "text", "value": "E-1042"},
                {"id": "f2", "label": "Recovery code", "kind": "concealed", "value": "ABCD-EFGH-IJKL", "section": "Recovery"},
                {"id": "f3", "label": "Security question", "kind": "text", "value": "First school", "section": "Recovery"}]}),
    ];
    for item in items {
        app.save_item(vault.clone(), None, item.to_string()).expect("demo item");
    }
    let _ = std::fs::remove_dir_all(dir);
}
