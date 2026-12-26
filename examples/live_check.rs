//! Read-only check of pass-core against the real VaultSpec servers, with your own account.
//!
//! Signs in (VaultSpec Cloud, then Pass), unlocks, syncs everything, opens every vault and item in memory, checks the
//! grants on vaults shared with you, and round-trips the encrypted local cache in a temporary folder. It changes
//! nothing on the servers, prints only counts and problems (never names, items or secrets), and signs this device's
//! Pass session out at the end.
//!
//!   live_check                 # https://api.vaultspec.in and https://pass-api.vaultspec.in
//!   CLOUD_API=… PASS_API=… live_check

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::time::Instant;

use pass_core::api::{CloudSignIn, PassClient, Role, UnlockMode};
use pass_core::cloud::{CloudClient, LegacyStart, SignInResult};
use pass_core::org::GrantStatus;
use pass_core::payload::Payload;
use pass_core::store::{Cache, Store};
use pass_core::{org, rotate, unlock};

fn ask(prompt: &str) -> String {
    print!("{prompt}");
    io::stdout().flush().ok();
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line).ok();
    line.trim().to_string()
}

fn secret(prompt: &str) -> String {
    rpassword::prompt_password(prompt).unwrap_or_default()
}

fn step(name: &str) {
    println!("\n▸ {name}");
}

fn ok(text: impl AsRef<str>) {
    println!("  ✓ {}", text.as_ref());
}

fn bad(text: impl AsRef<str>) {
    println!("  ✗ {}", text.as_ref());
}

fn fail(what: &str, e: pass_core::Error) -> ! {
    bad(format!("{what}: {e}"));
    std::process::exit(1)
}

fn main() {
    let cloud_api = std::env::var("CLOUD_API").unwrap_or_else(|_| "https://api.vaultspec.in".into());
    let pass_api = std::env::var("PASS_API").unwrap_or_else(|_| "https://pass-api.vaultspec.in".into());
    println!("VaultSpec Pass core: live check (read-only)");
    println!("  Cloud {cloud_api}\n  Pass  {pass_api}");
    println!("Nothing is changed on the servers. Only counts and problems are printed.\n");

    let name = ask("VaultSpec username or email: ");
    let password = zeroize::Zeroizing::new(secret("Account password (hidden): "));

    // ── 1. VaultSpec Cloud
    step("Signing in to VaultSpec Cloud");
    let cloud = CloudClient::new(&cloud_api, "linux");
    let started = Instant::now();
    let (cloud_token, version2) = match cloud.sign_in(&name, &password) {
        Ok(SignInResult::SignedIn(s)) => {
            ok(format!("version 2 sign-in (OPAQUE), account key opened ({} ms)", started.elapsed().as_millis()));
            (s.session.access_token.clone(), true)
        }
        Ok(SignInResult::TwoFactorRequired(pending)) => {
            let code = ask(&format!("Two-step code ({}): ", pending.methods.join(" or ")));
            match cloud.complete_two_factor(&pending, &code) {
                Ok(s) => {
                    ok("version 2 sign-in with two-step code, account key opened");
                    (s.session.access_token.clone(), true)
                }
                Err(e) => fail("two-step code", e),
            }
        }
        Ok(SignInResult::Failed { legacy: true }) => {
            ok("not a version 2 account: trying version 1");
            match cloud.legacy_start(&name, &password) {
                Ok(how) => {
                    let what = if how == LegacyStart::CodeSent { "Code from the email" } else { "Authenticator app code" };
                    let code = ask(&format!("{what}: "));
                    match cloud.legacy_finish(&name, &password, &code) {
                        Ok(s) => {
                            ok("version 1 sign-in");
                            (s.access_token, false)
                        }
                        Err(e) => fail("version 1 code", e),
                    }
                }
                Err(e) => fail("version 1 sign-in", e),
            }
        }
        Ok(SignInResult::Failed { legacy: false }) => {
            bad("wrong username or password");
            std::process::exit(1)
        }
        Err(e) => fail("Cloud sign-in", e),
    };

    // ── 2. Pass
    step("Signing in to Pass");
    let pass = PassClient::new(&pass_api, "Linux (core live check)");
    let session = match pass.sign_in(&cloud_token) {
        Ok(CloudSignIn::SignedIn { session, .. }) => session,
        Ok(CloudSignIn::SetupRequired { .. }) => {
            ok("this account hasn't set up Pass yet; nothing more to check");
            return;
        }
        Err(e) => fail("Pass sign-in", e),
    };
    let account = session.account.clone();
    ok(format!(
        "signed in; unlock with {}, key version {}",
        if account.unlock_mode == UnlockMode::Account { "the account password" } else { "a second password" },
        account.key_version
    ));

    // ── 3. Unlock
    step("Unlocking");
    let unlock_password = match account.unlock_mode {
        UnlockMode::Account => password.clone(),
        UnlockMode::SecondPassword => zeroize::Zeroizing::new(secret("Second password (hidden): ")),
    };
    let started = Instant::now();
    let me = match unlock::with_password(&account, &unlock_password) {
        Ok(u) => u,
        Err(e) => {
            let _ = pass.logout();
            fail("unlock", e)
        }
    };
    ok(format!("account key and keys opened, public keys match the server's ({} ms)", started.elapsed().as_millis()));
    ok(format!("fingerprint {}", me.public_keys.fingerprint()));

    // ── 4. Sync
    step("Syncing everything");
    let started = Instant::now();
    let result = match pass.sync(0) {
        Ok(r) => r,
        Err(e) => {
            let _ = pass.logout();
            fail("sync", e)
        }
    };
    let mut cache = Cache::default();
    cache.apply(result);
    ok(format!(
        "{} vaults, {} items, {} organisations, revision {} ({} ms)",
        cache.vaults.len(),
        cache.items.len(),
        cache.orgs.len(),
        cache.revision,
        started.elapsed().as_millis()
    ));
    ok(format!("personal key changes on the server: {}", if cache.personal_key_changes { "on" } else { "off" }));

    // ── 5. Open
    step("Opening every vault and item");
    let started = Instant::now();
    let opened = cache.open(&me);
    let elapsed = started.elapsed().as_millis();
    let (mut personal, mut shared, mut orgv, mut teamv, mut epochs) = (0, 0, 0, 0, BTreeMap::<u64, usize>::new());
    for v in cache.vaults.values() {
        *epochs.entry(v.key_epoch).or_default() += 1;
        if v.org_id.is_some() {
            orgv += 1;
        } else if v.role == Role::Owner {
            personal += 1;
        } else {
            shared += 1;
        }
        if v.wrapped_key.is_none() && !v.teams.is_empty() {
            teamv += 1;
        }
    }
    ok(format!("{} of {} vaults opened ({} ms)", opened.vaults.len(), cache.vaults.len(), elapsed));
    println!("    yours {personal}, shared with you {shared}, organisation {orgv} (only through a team: {teamv})");
    println!("    key epochs: {}", epochs.iter().map(|(e, n)| format!("{e}→{n}")).collect::<Vec<_>>().join(", "));
    let total_items = cache.items.values().filter(|i| i.data.is_some()).count();
    ok(format!("{} of {} items opened", opened.items.len(), total_items));
    let (mut v1, mut v2) = (0, 0);
    for i in cache.items.values() {
        match i.data {
            Some(pass_core::items::ItemData::V1(_)) => v1 += 1,
            Some(pass_core::items::ItemData::V2(_)) => v2 += 1,
            None => {}
        }
    }
    println!("    item formats: version 1 {v1}, version 2 {v2}");
    let mut types = BTreeMap::<String, usize>::new();
    let (mut files, mut codes, mut code_ok) = (0, 0, 0);
    for item in &opened.items {
        let Some(p) = Payload::from_value(item.payload.clone()) else { continue };
        let t = p.item_type().map(|t| t.wire().to_string()).unwrap_or_else(|| "unknown type".into());
        *types.entry(t).or_default() += 1;
        files += p.attachments().len();
        let totp = p.text("totp");
        if !totp.is_empty() {
            codes += 1;
            if pass_core::payload::Totp::parse(totp).is_some() {
                code_ok += 1;
            }
        }
    }
    println!("    types: {}", types.iter().map(|(t, n)| format!("{t} {n}")).collect::<Vec<_>>().join(", "));
    println!("    files on items: {files}; one-time codes that read correctly: {code_ok} of {codes}");
    if opened.problems.is_empty() {
        ok("no problems");
    } else {
        bad(format!("{} problems:", opened.problems.len()));
        for p in opened.problems.iter().take(20) {
            let place = match &p.item_id {
                Some(i) => format!("item {}… in vault {}…", &i[..8], &p.vault_id[..8]),
                None => format!("vault {}…", &p.vault_id[..8]),
            };
            println!("    {place}: {}", p.error);
        }
    }

    // ── 6. Grants
    step("Checking grants on vaults shared with you");
    let mut statuses = BTreeMap::<&str, usize>::new();
    let teams = org::my_teams(&cache.orgs);
    for v in cache.vaults.values().filter(|v| v.role != Role::Owner && v.wrapped_key.is_some()) {
        let Ok(key) = pass_core::items::open_vault_key(&me, v, &teams) else { continue };
        let status = match v.added_by.as_deref() {
            None => GrantStatus::Unverified,
            Some(by) => match pass.user_keys(by).and_then(|k| rotate::verify_user_keys(&k)) {
                Ok(giver) => rotate::check_vault_grant(v, &key, by, &giver.keys, &me),
                Err(_) => GrantStatus::Unverified,
            },
        };
        *statuses.entry(match status {
            GrantStatus::Verified => "verified",
            GrantStatus::Unverified => "not verified",
            GrantStatus::Failed => "FAILED",
        }).or_default() += 1;
    }
    for v in cache.vaults.values().filter(|v| v.role == Role::Owner && v.key_epoch > 1 && v.org_id.is_none()) {
        let Ok(key) = pass_core::items::open_vault_key(&me, v, &teams) else { continue };
        let status = rotate::check_vault_grant(v, &key, &me.user_id, &me.public_keys, &me);
        *statuses.entry(if status == GrantStatus::Verified { "yours, verified" } else { "yours, FAILED" }).or_default() += 1;
    }
    if statuses.is_empty() {
        ok("nothing to check");
    } else {
        for (s, n) in &statuses {
            if s.contains("FAILED") { bad(format!("{s}: {n}")) } else { ok(format!("{s}: {n}")) }
        }
    }

    // ── 7. Local cache
    step("Encrypted local cache (temporary folder, deleted after)");
    let dir = tempfile::tempdir().expect("temp folder");
    let store = Store::open(dir.path()).expect("store");
    match store.save_cache(&me, &cache).and_then(|_| store.load_cache(&me)) {
        Ok(back) if back == cache => ok("saved, reopened and identical"),
        Ok(_) => bad("reopened cache differs"),
        Err(e) => bad(format!("local cache: {e}")),
    }
    let raw = std::fs::read(dir.path().join("cache.vsp")).unwrap_or_default();
    ok(format!("{} KB on disk, sealed to this account", raw.len() / 1024));

    // ── 8. Done
    step("Signing this device's Pass session out");
    match pass.logout() {
        Ok(()) => ok("signed out"),
        Err(e) => bad(format!("sign out: {e}")),
    }
    let _ = version2;
    println!("\nDone.");
}
