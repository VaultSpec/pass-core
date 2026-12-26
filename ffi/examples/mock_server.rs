//! Mock VaultSpec servers for trying the apps without a real account: the shared test account, signed in as "alex"
//! with the test vectors' password. Run, then start an app with VAULTSPEC_CLOUD_API and VAULTSPEC_PASS_API set to
//! the address printed. Options: --addr 0.0.0.0:8790, --password <a test password> (instead of the vectors' one),
//! --two-factor (code 123456), --second-password ("a long second password").

#[path = "../tests/support/mock.rs"]
mod mock;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let addr = args.iter().position(|a| a == "--addr").and_then(|i| args.get(i + 1)).cloned().unwrap_or_else(|| "127.0.0.1:8790".into());
    let password = args.iter().position(|a| a == "--password").and_then(|i| args.get(i + 1)).cloned().unwrap_or_else(|| mock::PASSWORD.into());
    let (base, _mock) = mock::start_with(&addr, &password, args.iter().any(|a| a == "--second-password"), args.iter().any(|a| a == "--two-factor"));
    println!("Mock VaultSpec servers at {base}");
    loop {
        std::thread::park();
    }
}
