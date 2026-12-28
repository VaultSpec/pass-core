//! The SSH agent: keys read and sign as OpenSSH expects, the protocol, approvals, setup and the socket.

use std::io::{Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::Signer as _;
use p256::pkcs8::EncodePrivateKey as _;
use pass_core::ssh::key::{self, LoadError, SigningKey};
use pass_core::ssh::policy::{App, Approval, Approvals, KeySetting, Settings, clean};
use pass_core::ssh::protocol::{self, Client, Identity, SignPurpose};
use pass_core::ssh::wire::{Reader, mpint, string};
use pass_core::ssh::{server, setup};
use rsa::pkcs1::EncodeRsaPrivateKey as _;
use rsa::traits::{PrivateKeyParts as _, PublicKeyParts as _};

fn signs_and_verifies(k: &SigningKey, flags: u32, algorithm: &str) {
    let data = b"session data to sign";
    let sig = k.sign(data, flags);
    assert_eq!(Reader::new(&sig).string().unwrap(), algorithm.as_bytes());
    assert!(key::verify(&k.public_blob, data, &sig), "{algorithm} verifies");
    assert!(!key::verify(&k.public_blob, b"other data", &sig), "{algorithm} is bound to its data");
}

#[test]
fn ed25519_keys_written_and_read_back() {
    let (private, public) = key::generate_ed25519("alex@laptop");
    assert!(private.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n") && public.starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5"));
    let k = SigningKey::from_text(&private, "fallback").unwrap();
    assert_eq!(k.public_key_line(), public);
    assert_eq!(k.comment, "alex@laptop");
    assert_eq!(k.key_type(), "ssh-ed25519");
    assert!(k.fingerprint().starts_with("SHA256:") && k.fingerprint().len() == 50);
    assert_eq!(key::blob_of_line(&public).unwrap(), k.public_blob);
    signs_and_verifies(&k, 0, "ssh-ed25519");

    // Pasted on one line, and as PKCS#8
    let one_line = private.replace('\n', " ");
    assert_eq!(SigningKey::from_text(&one_line, "").unwrap().public_blob, k.public_blob);
    let seed = [9u8; 32];
    let der = [vec![0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20], seed.to_vec()].concat();
    let pem = format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", STANDARD.encode(der));
    let k8 = SigningKey::from_text(&pem, "work").unwrap();
    assert_eq!(k8.public_blob, SigningKey::from_text(&key::openssh_ed25519(&seed, ""), "").unwrap().public_blob);
    assert_eq!(k8.comment, "work");

    // Version 2 (OneAsymmetricKey) carrying the public key, and keys with attributes: read by structure, as the
    // Mac reads them, not by an exact layout.
    let public = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let alg = [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
    let private = [vec![0x04, 0x22, 0x04, 0x20], seed.to_vec()].concat();
    let public_field = [vec![0x81, 0x21, 0x00], public.to_vec()].concat();
    let attributes = vec![0xa0, 0x02, 0x30, 0x00];
    for (version, extra) in [(1u8, public_field.clone()), (0, attributes.clone()), (1, [attributes, public_field].concat())] {
        let body = [vec![0x02, 0x01, version], alg.to_vec(), private.clone(), extra].concat();
        let der = [vec![0x30, body.len() as u8], body].concat();
        let pem = format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", STANDARD.encode(der));
        assert_eq!(SigningKey::from_text(&pem, "").unwrap().public_blob, k8.public_blob, "version {version}");
    }
    // Kinds the agent can't use say which kind.
    let pss = [0x30, 0x12, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x04, 0x00];
    let pem = format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", STANDARD.encode(&pss[..]));
    assert_eq!(SigningKey::from_text(&pem, "").err().map(|e| e.message()).as_deref(), Some("RSA-PSS keys can't be used by the agent."));
}

#[test]
fn p521_keys_sign_as_openssh_expects() {
    let secret = p521::SecretKey::random(&mut rand_core06::OsRng);
    let der = p521::pkcs8::EncodePrivateKey::to_pkcs8_der(&secret).unwrap();
    let pem = format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", STANDARD.encode(der.as_bytes()));
    let k = SigningKey::from_text(&pem, "big").unwrap();
    assert_eq!(k.key_type(), "ecdsa-sha2-nistp521");
    signs_and_verifies(&k, 0, "ecdsa-sha2-nistp521");
}

/// An OpenSSH RSA private key file, as ssh-keygen writes one.
fn openssh_rsa(k: &rsa::RsaPrivateKey) -> String {
    let n = |b: &rsa::BigUint| string(&mpint(&b.to_bytes_be()));
    let primes = k.primes();
    let blob = [string(b"ssh-rsa"), n(k.e()), n(k.n())].concat();
    let iqmp = k.crt_coefficient().unwrap();
    let mut private = [1u8, 2, 3, 4, 1, 2, 3, 4].to_vec();
    private.extend([string(b"ssh-rsa"), n(k.n()), n(k.e()), n(k.d()), n(&iqmp), n(&primes[0]), n(&primes[1]), string(b"rsa@test")].concat());
    let mut pad = 1;
    while private.len() % 8 != 0 {
        private.push(pad);
        pad += 1;
    }
    let file = [b"openssh-key-v1\0".to_vec(), string(b"none"), string(b"none"), string(b""), 1u32.to_be_bytes().to_vec(), string(&blob), string(&private)].concat();
    format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n", STANDARD.encode(file))
}

#[test]
fn rsa_keys_sign_with_the_hash_ssh_asks_for() {
    let mut rng = rand_core06::OsRng;
    let k = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let pem = k.to_pkcs1_pem(rsa::pkcs8::LineEnding::LF).unwrap();
    let from_pkcs1 = SigningKey::from_text(&pem, "deploy").unwrap();
    assert_eq!(from_pkcs1.key_type(), "ssh-rsa");
    signs_and_verifies(&from_pkcs1, key::RSA_SHA2_256, "rsa-sha2-256");
    signs_and_verifies(&from_pkcs1, key::RSA_SHA2_512, "rsa-sha2-512");
    assert_eq!(Reader::new(&from_pkcs1.sign(b"x", 0)).string().unwrap(), b"ssh-rsa", "SHA-1 only when nothing else is asked for");
    let from_openssh = SigningKey::from_text(&openssh_rsa(&k), "").unwrap();
    assert_eq!(from_openssh.public_blob, from_pkcs1.public_blob);
    assert_eq!(from_openssh.comment, "rsa@test");
    signs_and_verifies(&from_openssh, key::RSA_SHA2_512, "rsa-sha2-512");
    let pkcs8 = k.to_pkcs8_pem(rsa::pkcs8::LineEnding::LF).unwrap();
    assert_eq!(SigningKey::from_text(&pkcs8, "").unwrap().public_blob, from_pkcs1.public_blob);
}

#[test]
fn ecdsa_keys() {
    let mut rng = rand_core06::OsRng;
    let k256 = p256::SecretKey::random(&mut rng);
    let sec1 = k256.to_sec1_pem(p256::pkcs8::LineEnding::LF).unwrap();
    let a = SigningKey::from_text(&sec1, "").unwrap();
    assert_eq!(a.key_type(), "ecdsa-sha2-nistp256");
    signs_and_verifies(&a, 0, "ecdsa-sha2-nistp256");
    let pkcs8 = k256.to_pkcs8_pem(p256::pkcs8::LineEnding::LF).unwrap();
    assert_eq!(SigningKey::from_text(&pkcs8, "").unwrap().public_blob, a.public_blob);
    let k384 = p384::SecretKey::random(&mut rng);
    let b = SigningKey::from_text(&k384.to_pkcs8_pem(p384::pkcs8::LineEnding::LF).unwrap(), "").unwrap();
    assert_eq!(b.key_type(), "ecdsa-sha2-nistp384");
    signs_and_verifies(&b, 0, "ecdsa-sha2-nistp384");
}

#[test]
fn keys_the_agent_cant_use_say_why() {
    assert_eq!(SigningKey::from_text("  ", "").err(), Some(LoadError::Missing));
    assert_eq!(SigningKey::from_text("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----", "").err(), Some(LoadError::Encrypted));
    assert_eq!(SigningKey::from_text("not a key", "").err(), Some(LoadError::Damaged));
    // An OpenSSH key with a passphrase: cipher aes256-ctr
    let file = [b"openssh-key-v1\0".to_vec(), string(b"aes256-ctr"), string(b"bcrypt"), string(b"x"), 1u32.to_be_bytes().to_vec(), string(b"blob"), string(b"secret")].concat();
    let pem = format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----", STANDARD.encode(file));
    let e = SigningKey::from_text(&pem, "").err().unwrap();
    assert_eq!(e, LoadError::Encrypted);
    assert!(e.message().contains("passphrase"));
}

fn identity(name: &str) -> Identity {
    let (private, _) = key::generate_ed25519("");
    Identity { key: Arc::new(SigningKey::from_text(&private, "").unwrap()), name: name.into(), item_id: format!("item-{name}") }
}

#[test]
fn the_protocol_lists_signs_and_binds_hosts() {
    let keys = vec![identity("GitHub"), identity("Work")];
    let list = || keys.clone();
    let client = Client::new(42, "ssh".into());
    let yes = |_: &Identity, _: &SignPurpose, _: &Client| true;
    let no = |_: &Identity, _: &SignPurpose, _: &Client| false;

    let answer = protocol::respond(&[11], &client, &list, &yes);
    let mut r = Reader::new(&answer[1..]);
    assert_eq!(answer[0], 12);
    assert_eq!(r.u32().unwrap(), 2);
    assert_eq!(r.string().unwrap(), keys[0].key.public_blob.as_slice());
    assert_eq!(r.string().unwrap(), b"GitHub");

    // A host proves its key over the session; a login for that session names it
    let host_seed = [3u8; 32];
    let host = ed25519_dalek::SigningKey::from_bytes(&host_seed);
    let host_blob = [string(b"ssh-ed25519"), string(&host.verifying_key().to_bytes())].concat();
    let session = b"session-id-0123456789".to_vec();
    let proof = [string(b"ssh-ed25519"), string(&host.sign(&session).to_bytes())].concat();
    let bind = [vec![27], string(b"session-bind@openssh.com"), string(&host_blob), string(&session), string(&proof), vec![0]].concat();
    assert_eq!(protocol::respond(&bind, &client, &list, &yes), [6]);
    assert!(!client.is_forwarded());
    let login = [string(&session), vec![50], string(b"git"), string(b"ssh-connection"), string(b"publickey"), vec![1]].concat();
    assert_eq!(SignPurpose::of(&login), SignPurpose::Login { user: "git".into() });
    let sign = [vec![13], string(&keys[1].key.public_blob), string(&login), 0u32.to_be_bytes().to_vec()].concat();
    let seen = std::sync::Mutex::new(None);
    let watch = |i: &Identity, p: &SignPurpose, c: &Client| {
        *seen.lock().unwrap() = Some((i.name.clone(), p.summary(), c.signing_for()));
        true
    };
    let signed = protocol::respond(&sign, &client, &list, &watch);
    assert_eq!(signed[0], 14);
    let sig = Reader::new(&signed[1..]).string().unwrap().to_vec();
    assert!(key::verify(&keys[1].key.public_blob, &login, &sig));
    assert_eq!(seen.lock().unwrap().clone(), Some(("Work".into(), "sign in as git".into(), Some(host_blob.clone()))));

    // A host that didn't prove it isn't named; a refused request fails; unknown keys fail
    let bad = [vec![27], string(b"session-bind@openssh.com"), string(&host_blob), string(b"other-session"), string(&proof), vec![1]].concat();
    assert_eq!(protocol::respond(&bad, &client, &list, &yes), [6]);
    assert!(client.is_forwarded());
    let other_login = [string(b"other-session"), vec![50], string(b"git")].concat();
    let sign2 = [vec![13], string(&keys[0].key.public_blob), string(&other_login), 0u32.to_be_bytes().to_vec()].concat();
    protocol::respond(&sign2, &client, &list, &watch);
    assert_eq!(seen.lock().unwrap().as_ref().unwrap().2, None);
    assert_eq!(protocol::respond(&sign, &client, &list, &no), [5]);
    let unknown = [vec![13], string(b"nope"), string(b"data")].concat();
    assert_eq!(protocol::respond(&unknown, &client, &list, &yes), [5]);
    assert_eq!(protocol::respond(&[17], &client, &list, &yes), [5], "adding keys isn't supported");
    assert_eq!(protocol::respond(&[], &client, &list, &yes), [5]);

    let sshsig = [b"SSHSIG".to_vec(), string(b"git")].concat();
    assert_eq!(SignPurpose::of(&sshsig).summary(), "sign a git commit or tag");
    assert_eq!(SignPurpose::of(b"junk").summary(), "sign data");
}

#[test]
fn approvals_last_as_long_as_chosen() {
    let app = App { name: "konsole".into(), pid: 10, started: 99 };
    let other = App { name: "code".into(), pid: 11, started: 5 };
    let mut a = Approvals::default();
    let now = Instant::now();
    let running = |_: &App| true;
    assert!(!a.covers("k", &app, false, now, running));
    a.record("k", &app, Approval::Minutes(5), now);
    assert!(a.covers("k", &app, false, now + Duration::from_secs(60), running));
    assert!(!a.covers("k", &app, false, now + Duration::from_secs(301), running));
    assert!(!a.covers("k", &other, false, now, running), "per app");
    assert!(!a.covers("k", &app, true, now, running), "forwarded always asks");
    a.record("k", &app, Approval::UntilAppQuits, now);
    assert!(a.covers("k", &app, false, now + Duration::from_secs(86_400), running));
    assert!(!a.covers("k", &app, false, now, |_| false), "the app quit");
    a.record("k", &app, Approval::EveryTime, now);
    assert!(!a.covers("k", &app, false, now, running));
    a.record("k", &app, Approval::UntilLocked, now);
    a.end_all();
    assert!(!a.covers("k", &app, false, now, running));

    let mut s = Settings::default();
    assert_eq!(s.approval_for("k"), Approval::UntilLocked);
    s.keys.insert("k".into(), KeySetting { off: false, approval: Some(Approval::EveryTime) });
    s.keys.insert("off".into(), KeySetting { off: true, approval: None });
    s.hidden_vaults.insert("work".into());
    assert_eq!(s.approval_for("k"), Approval::EveryTime);
    assert!(s.offers("k", "personal") && !s.offers("off", "personal") && !s.offers("k", "work"));
    let mut stricter = s.clone();
    stricter.approval = Approval::Minutes(5);
    stricter.hidden_vaults.insert("more".into());
    assert!(stricter.no_looser_than(&s) && !s.no_looser_than(&stricter));
    let mut on_again = s.clone();
    on_again.keys.remove("off");
    assert!(!on_again.no_looser_than(&s), "turning a key back on asks for the password");
    let mut longer = s.clone();
    longer.keys.get_mut("k").unwrap().approval = None;
    assert!(!longer.no_looser_than(&s));
    assert!(s.no_looser_than(&s));
    let json = serde_json::to_string(&s).unwrap();
    assert_eq!(serde_json::from_str::<Settings>(&json).unwrap(), s);
    assert!(json.contains("\"every_time\""));

    assert_eq!(clean("evil\u{1b}[2J name\nhere", 80), "evil [2J name here");
    assert_eq!(clean("abcdefghij", 5), "abcd…");
}

#[test]
fn hosts_are_named_from_known_hosts() {
    let host = [string(b"ssh-ed25519"), string(&[5u8; 32])].concat();
    let b64 = STANDARD.encode(&host);
    let known = format!("# comment\n|1|hashed|name ssh-ed25519 {b64}\ngithub.com,140.82.112.3 ssh-ed25519 {b64}\n");
    assert_eq!(key::host_name(&host, &known), "github.com");
    let hashed_only = format!("|1|abc|def ssh-ed25519 {b64}\n");
    assert!(key::host_name(&host, &hashed_only).starts_with("an unnamed host (SHA256:"));
}

#[test]
fn being_the_default_agent_keeps_other_settings() {
    let dir = tempfile::tempdir().unwrap();
    let places = setup::Places { home: dir.path().join("home"), config: dir.path().join("config") };
    let sock = dir.path().join("run/vaultspec-pass/ssh-agent.sock");
    let ssh = places.home.join(".ssh");
    std::fs::create_dir_all(&ssh).unwrap();
    let before = "Host *\n\tIdentityAgent ~/.1password/agent.sock\n\nHost box\n  User me\n";
    std::fs::write(ssh.join("config"), before).unwrap();
    assert!(!setup::is_default(&places, &sock));

    setup::set_default(&places, &sock, true).unwrap();
    let on = std::fs::read_to_string(ssh.join("config")).unwrap();
    assert!(on.starts_with("# VaultSpec Pass SSH agent\nHost *\n  IdentityAgent \""), "{on}");
    assert!(on.ends_with(before));
    assert!(setup::is_default(&places, &sock));
    assert_eq!(std::fs::read_to_string(ssh.join("config.before-vaultspec")).unwrap(), before);
    if cfg!(target_os = "linux") {
        let env = std::fs::read_to_string(places.config.join("environment.d/90-vaultspec-pass-ssh.conf")).unwrap();
        assert!(env.contains(&format!("SSH_AUTH_SOCK={}", sock.display())));
    }
    setup::set_default(&places, &sock, true).unwrap();
    assert_eq!(std::fs::read_to_string(ssh.join("config")).unwrap(), on, "turning it on twice changes nothing");

    setup::set_default(&places, &sock, false).unwrap();
    assert_eq!(std::fs::read_to_string(ssh.join("config")).unwrap(), before);
    assert!(!places.config.join("environment.d/90-vaultspec-pass-ssh.conf").exists());
    assert!(!setup::is_default(&places, &sock));

    // No config yet: made with ours alone
    let fresh = setup::Places { home: dir.path().join("fresh"), config: dir.path().join("fresh-config") };
    setup::set_default(&fresh, &sock, true).unwrap();
    assert!(setup::is_default(&fresh, &sock));
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(fresh.home.join(".ssh/config")).unwrap().permissions().mode() & 0o777, 0o600);
}

#[test]
fn the_socket_serves_its_own_user() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("agent/ssh-agent.sock");
    let keys = vec![identity("GitHub")];
    let handler: server::Handler = Arc::new(move |req: &[u8], client: &Client| {
        assert!(client.pid > 0 && !client.name.is_empty());
        protocol::respond(req, client, &|| keys.clone(), &|_, _, _| true)
    });
    let s = server::Server::start(&path, handler).unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::metadata(path.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
    let mut c = std::os::unix::net::UnixStream::connect(&path).unwrap();
    for _ in 0..2 {
        c.write_all(&[0, 0, 0, 1, 11]).unwrap();
        let mut len = [0u8; 4];
        c.read_exact(&mut len).unwrap();
        let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
        c.read_exact(&mut body).unwrap();
        assert_eq!((body[0], u32::from_be_bytes(body[1..5].try_into().unwrap())), (12, 1));
    }
    // Too long a message closes the connection
    c.write_all(&[0x10, 0, 0, 0]).unwrap();
    let mut buf = [0u8; 4];
    assert!(matches!(c.read(&mut buf), Ok(0) | Err(_)));
    s.stop();
    assert!(!path.exists());
    assert!(std::os::unix::net::UnixStream::connect(&path).is_err());

    // Who's asking: this test process, by name
    let me = server::process(std::process::id() as i32).unwrap();
    assert!(me.started > 0 && me.parent > 0);
    let app = server::app_in(&[
        server::Process { pid: 3, name: "ssh".into(), path: "/usr/bin/ssh".into(), args: vec![], parent: 2, started: 30 },
        server::Process { pid: 2, name: "bash".into(), path: "/usr/bin/bash".into(), args: vec![], parent: 1, started: 20 },
        server::Process { pid: 1, name: "konsole".into(), path: "/usr/bin/konsole".into(), args: vec![], parent: 0, started: 10 },
    ]);
    assert_eq!((app.name.as_str(), app.pid), ("konsole", 1));
    let agent = server::app_in(&[
        server::Process { pid: 3, name: "ssh".into(), path: "/usr/bin/ssh".into(), args: vec![], parent: 2, started: 30 },
        server::Process { pid: 2, name: "node".into(), path: "/usr/bin/node".into(), args: vec!["node".into(), "/home/a/.local/bin/claude".into()], parent: 1, started: 20 },
        server::Process { pid: 1, name: "konsole".into(), path: "/usr/bin/konsole".into(), args: vec![], parent: 0, started: 10 },
    ]);
    assert_eq!((agent.name.as_str(), agent.pid), ("claude", 2), "a coding agent's requests are its own");
}
