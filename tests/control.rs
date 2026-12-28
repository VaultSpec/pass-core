//! The control protocol: answers from the vault, agent grants and approvals, the browser link, agent setup files, git
//! signing and the socket's checks.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use pass_core::control::agent::{AgentApproval, AgentApprovals, AgentClient, AgentData, AgentGrant, AgentParams, AgentState, Outcome, Purpose};
use pass_core::control::data::{ControlData, Item, VaultInfo};
use pass_core::control::{Answer, Code, Connections, Method, Params, Request, Response, Variable, browser, clients};
use pass_core::payload::Payload;
use serde_json::json;

fn item(id: &str, vault: &str, payload: serde_json::Value) -> Item {
    Item { id: id.into(), vault_id: vault.into(), payload: Payload::from_value(payload).unwrap() }
}

fn data() -> ControlData {
    ControlData {
        vaults: vec![
            VaultInfo { id: "v1".into(), name: "Work".into(), can_edit: true },
            VaultInfo { id: "v2".into(), name: "Shared".into(), can_edit: false },
        ],
        items: vec![
            item("i1", "v1", json!({"type": "environment", "title": "acme dev", "favorite": false, "project": "acme", "variables": [
                {"key": "DATABASE_URL", "value": "postgres://u:pw@db/acme", "secret": true}, {"key": "PORT", "value": "3000", "secret": false}]})),
            item("i2", "v1", json!({"type": "login", "title": "GitHub", "favorite": false, "username": "alex", "password": "gh-pass", "totp": "JBSWY3DPEHPK3PXP", "urls": ["https://github.com"]})),
            item("i3", "v1", json!({"type": "ssh_key", "title": "Laptop", "favorite": false, "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n-----END OPENSSH PRIVATE KEY-----",
                "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test"})),
            item("i4", "v2", json!({"type": "password", "title": "Wifi", "favorite": false, "password": "shared-pw"})),
        ],
    }
}

fn params(v: serde_json::Value) -> Params {
    serde_json::from_value(v).unwrap()
}

#[test]
fn wire_format() {
    let line = br#"{"id":3,"method":"env_set","params":{"vault":"Work","item":"acme dev","variables":[{"key":"A","value":"1"}],"type":"login"}}"#;
    let r: Request = serde_json::from_slice(line).unwrap();
    assert_eq!(r.method, Method::EnvSet);
    assert_eq!(r.params.kind.as_deref(), Some("login"));
    assert!(Method::AgentGetEnv.is_agent() && Method::BrowserWatch.is_browser() && !Method::Status.is_agent());
    let out = serde_json::to_value(Response::ok(3, Answer { totp: Some(pass_core::control::Totp { code: "123456".into(), seconds_left: 9 }), ..Default::default() })).unwrap();
    assert_eq!(out, json!({"id": 3, "result": {"totp": {"code": "123456", "seconds_left": 9}}}));
    assert!(serde_json::from_slice::<Request>(br#"{"id":1,"method":"nope"}"#).is_err());
    assert_eq!(pass_core::control::iso(0), "1970-01-01T00:00:00Z");
    assert_eq!(pass_core::control::iso(1_798_372_800), "2026-12-27T12:00:00Z");
    assert_eq!(pass_core::control::clean("a\u{202e}b “q”\n c", 40), "a b 'q' c");
}

#[test]
fn connections_keep_their_kind() {
    let mut c = Connections::default();
    assert_eq!(c.admit(Method::AgentList, 1).unwrap_err().code, Code::NotAllowed);
    c.admit(Method::AgentHello, 1).unwrap();
    c.admit(Method::AgentList, 1).unwrap();
    assert!(c.admit(Method::Item, 1).is_err());
    c.admit(Method::Status, 2).unwrap();
    assert_eq!(c.admit(Method::AgentHello, 2).unwrap_err().message, "Too late to be an agent.");
    c.admit(Method::BrowserHello, 3).unwrap();
    assert!(c.admit(Method::Resolve, 3).is_err());
}

#[test]
fn answers_from_the_vault() {
    let d = data();
    let rows = d.item_rows(&params(json!({"vault": "work"}))).unwrap();
    assert_eq!(rows.iter().map(|r| r.title.as_str()).collect::<Vec<_>>(), ["acme dev", "GitHub", "Laptop"]);
    assert_eq!(d.item_rows(&params(json!({"type": "Login"}))).unwrap().len(), 1);
    let detail = d.detail(&params(json!({"item": "github"}))).unwrap();
    assert!(detail.fields.iter().any(|f| f.name == "password" && f.secret));
    assert_eq!(detail.urls, ["https://github.com"]);
    let resolved = d.resolve(&["vs://Work/acme dev/PORT".into(), "vs://Work/GitHub/password".into(), "nope".into(), "vs://Work/Nope/x".into()]);
    assert_eq!(resolved[0].value.as_deref(), Some("3000"));
    assert_eq!(resolved[1].secret, Some(true));
    assert_eq!(resolved[2].error.as_ref().unwrap().code, Code::Invalid);
    assert_eq!(resolved[3].error.as_ref().unwrap().code, Code::NotFound);
    let totp = d.totp(&params(json!({"item": "GitHub"})), 59).unwrap();
    assert_eq!((totp.code.len(), totp.seconds_left), (6, 1));
    let answer = Answer { resolved: Some(resolved), ..Default::default() };
    assert_eq!(d.handed_over(&Params::default(), &answer), ["i2"]);
    // Writing
    let (existing, payload) = d.env_set(&params(json!({"item": "acme dev", "variables": [{"key": "PORT", "value": "4000"}, {"key": "NEW", "value": "x"}]}))).unwrap();
    assert_eq!(existing.id, "i1");
    assert!(!payload.variable("PORT").unwrap().secret, "keeps whether it's secret");
    assert_eq!(payload.variable("NEW").unwrap().value, "x");
    assert_eq!(d.env_set(&params(json!({"item": "GitHub", "variables": [{"key": "A", "value": "1"}]}))).unwrap_err().code, Code::Invalid);
    assert_eq!(d.env_set(&params(json!({"item": "acme dev", "variables": [{"key": "1A", "value": "1"}]}))).unwrap_err().code, Code::Invalid);
    let (vault, p) = d.env_create(&params(json!({"title": "acme prod", "stage": "production"}))).unwrap();
    assert_eq!((vault.as_str(), p.text("stage")), ("v1", "production"));
    assert!(d.env_create(&params(json!({"title": "ACME DEV"}))).is_err(), "duplicate title");
    assert_eq!(d.env_create(&params(json!({"title": "x", "vault": "Shared"}))).unwrap_err().code, Code::ReadOnly);
    let (_, p) = d.item_create(&params(json!({"type": "login", "title": "New", "fields": {"username": "me"}, "urls": ["https://x.test"]}))).unwrap();
    assert_eq!(p.text("username"), "me");
    assert!(d.item_create(&params(json!({"type": "login", "title": "New2", "fields": {"nope": "x"}}))).is_err());
    assert!(d.item_create(&params(json!({"type": "login", "title": "New3", "fields": {"totp": "not a code!"}}))).is_err());
    assert!(d.item_create(&params(json!({"type": "note", "title": "N", "urls": ["https://x"]}))).is_err());
    let (_, p) = d.item_edit(&params(json!({"item": "GitHub", "fields": {"username": ""}}))).unwrap();
    assert_eq!(p.text("username"), "");
    assert_eq!(d.item_edit(&params(json!({"item": "GitHub", "title": "GitHub"}))).unwrap_err().message, "Nothing to change.");
    assert_eq!(d.item_delete(&params(json!({"item": "Wifi"}))).unwrap_err().code, Code::ReadOnly);
    let keys = d.ssh_keys();
    assert_eq!(keys.len(), 1);
    assert!(keys[0].fingerprint.starts_with("SHA256:") && keys[0].key_type == "Ed25519");
}

fn claude() -> AgentClient {
    AgentClient { key: "agent:claude".into(), name: "claude".into(), verified: true, detail: "/usr/bin/claude".into() }
}

#[test]
fn agents_see_only_what_is_shared() {
    let d = data();
    let client = claude();
    let mut state = AgentState::default();
    let none = AgentData::new(&state, &client, &d);
    assert!(none.list().is_empty());
    assert_eq!(none.plan(Method::AgentGetEnv, &params(json!({"item": "acme dev"}))).unwrap_err().code, Code::NotFound);

    state.grants.push(AgentGrant { id: "g1".into(), vault_id: "v1".into(), item_id: None, clients: None, write: false, approval: AgentApproval::Session });
    let a = AgentData::new(&state, &client, &d);
    let list = a.list();
    assert_eq!(list.len(), 3);
    let laptop = list.iter().find(|i| i.title == "Laptop").unwrap();
    assert_eq!(laptop.fields, ["public_key"], "no private key");
    let github = list.iter().find(|i| i.title == "GitHub").unwrap();
    assert!(!github.fields.contains(&"totp".to_string()), "no code setup");
    assert_eq!(github.reference, "vs://Work/GitHub");

    let plan = a.plan(Method::AgentGetEnv, &params(json!({"item": "acme dev", "agent": {"keys": ["PORT"], "reason": "start the server"}}))).unwrap();
    assert_eq!((plan.verb.as_str(), plan.targets[0].fields.clone(), plan.free), ("read", vec!["PORT".to_string()], false));
    let text = plan.prompt(&client, Some("start the server"), None);
    assert_eq!(text, "let claude read PORT in “acme dev” (Work).\n\nThe agent says: “start the server”");
    assert_eq!(a.plan(Method::AgentSet, &params(json!({"item": "acme dev", "variables": [{"key": "A", "value": "1"}]}))).unwrap_err().code, Code::ReadOnly);
    assert_eq!(a.plan(Method::AgentResolve, &params(json!({"refs": ["vs://Work/Laptop/private_key"]}))).unwrap_err().code, Code::NotAllowed);
    assert_eq!(a.plan(Method::AgentResolve, &params(json!({"refs": ["vs://Work/GitHub/totp"]}))).unwrap_err().code, Code::NotAllowed);
    let run = a.plan(Method::AgentResolve, &params(json!({"refs": ["vs://Work/GitHub/password", "vs://Work/acme dev/PORT"], "agent": {"purpose": "run", "detail": "npm start"}}))).unwrap();
    assert!(run.always_asks && run.targets.len() == 2);
    assert!(a.plan(Method::AgentSshKey, &params(json!({"item": "Laptop"}))).unwrap().free);
    assert!(a.plan(Method::AgentTotp, &params(json!({"item": "GitHub"}))).unwrap().always_asks);
    assert_eq!(a.plan(Method::AgentResolve, &params(json!({"refs": ["vs://Shared/Wifi/password"]}))).unwrap_err().code, Code::NotFound, "other vault hidden");

    // An item's own grant narrows its vault's.
    state.grants.push(AgentGrant { id: "g2".into(), vault_id: "v1".into(), item_id: Some("i2".into()), clients: Some(BTreeSet::from(["agent:codex".into()])), write: true, approval: AgentApproval::Each });
    let a = AgentData::new(&state, &client, &d);
    assert!(a.list().iter().all(|i| i.title != "GitHub"));

    // Writing, with read and write.
    state.grants[0].write = true;
    let a = AgentData::new(&state, &client, &d);
    let set = params(json!({"item": "acme dev", "variables": [{"key": "API_KEY", "value": "k"}]}));
    assert!(a.plan(Method::AgentSet, &set).unwrap().write);
    match a.perform(Method::AgentSet, &set, &d).unwrap() {
        Outcome::Save { existing, payload, .. } => {
            assert_eq!(existing.unwrap().id, "i1");
            assert!(payload.variable("API_KEY").unwrap().secret);
        }
        _ => panic!("save"),
    }
    let generate = params(json!({"item": "acme dev", "agent": {"key": "DEPLOY", "kind": "ed25519"}}));
    match a.perform(Method::AgentGenerate, &generate, &d).unwrap() {
        Outcome::Save { payload, answer, .. } => {
            assert!(payload.variable("DEPLOY").unwrap().value.contains("OPENSSH PRIVATE KEY"));
            assert!(payload.variable("DEPLOY_PUBLIC").unwrap().value.starts_with("ssh-ed25519 "));
            assert_eq!(answer.variables.unwrap().len(), 2);
        }
        _ => panic!("save"),
    }
    assert!(a.plan(Method::AgentGenerate, &params(json!({"item": "acme dev", "agent": {"key": "PORT"}}))).is_err(), "taken without replace");
    assert!(a.plan(Method::AgentGenerate, &params(json!({"item": "acme dev", "agent": {"key": "X", "kind": "rsa"}}))).is_err());
    let delete = a.plan(Method::AgentDeleteKey, &params(json!({"item": "acme dev", "agent": {"key": "PORT"}}))).unwrap();
    assert!(delete.always_asks);
    let create = params(json!({"vault": "Work", "title": "acme ci", "agent": {"generate": {"TOKEN": "hex"}}}));
    match a.perform(Method::AgentCreate, &create, &d).unwrap() {
        Outcome::Save { existing: None, vault_id, payload, .. } => {
            assert_eq!(vault_id, "v1");
            assert_eq!(payload.variable("TOKEN").unwrap().value.len(), 64);
        }
        _ => panic!("save"),
    }
    let file = params(json!({"item": "acme dev", "agent": {"purpose": "file"}}));
    assert_eq!(a.plan(Method::AgentGetEnv, &file).unwrap().verb, "write to a file");
    let _ = AgentParams { purpose: Some(Purpose::Read), ..Default::default() };
}

#[test]
fn approvals_last_as_long_as_chosen() {
    let client = claude();
    let mut a = AgentApprovals::default();
    assert!(!a.covers("i1", false, AgentApproval::Session, &client, 1, 0));
    a.record("i1", false, AgentApproval::Session, &client, 1, 0);
    assert!(a.covers("i1", false, AgentApproval::Session, &client, 1, 0));
    assert!(!a.covers("i1", true, AgentApproval::Session, &client, 1, 0), "a read doesn't cover a write");
    assert!(!a.covers("i1", false, AgentApproval::Session, &client, 2, 0), "another connection");
    a.record("i2", false, AgentApproval::Hours { hours: 1 }, &client, 1, 100);
    assert!(a.covers("i2", false, AgentApproval::Hours { hours: 1 }, &client, 9, 3699));
    assert!(!a.covers("i2", false, AgentApproval::Hours { hours: 1 }, &client, 9, 3700));
    assert!(!a.covers("i1", false, AgentApproval::Each, &client, 1, 0));
    for _ in 0..3 {
        a.denied(5);
    }
    assert!(a.blocked(5));
    a.end(1);
    assert!(!a.covers("i1", false, AgentApproval::Session, &client, 1, 0));
    let mut state = AgentState::default();
    let grant = AgentGrant { id: "g".into(), vault_id: "v1".into(), item_id: None, clients: None, write: false, approval: AgentApproval::WhileUnlocked };
    assert_eq!(state.approval(&grant), AgentApproval::Session, "only in development vaults");
    state.development_vaults.insert("v1".into());
    assert_eq!(state.approval(&grant), AgentApproval::WhileUnlocked);
    let saved = serde_json::to_string(&grant).unwrap();
    assert_eq!(serde_json::from_str::<AgentGrant>(&saved).unwrap(), grant);
}

#[test]
fn browser_link() {
    let seed = [7u8; 32];
    let public = pass_core::vsp::xwing_public_key(&seed);
    let text = browser::b64url(&public);
    assert_eq!(browser::public_key(Some(&text)).unwrap(), public);
    assert!(browser::public_key(Some("AAAA")).is_none());
    let code = browser::displayed_code(&public);
    assert_eq!(code.len(), 7);
    assert!(code.chars().all(|c| c == '-' || "ABCDEFGHJKLMNPQRSTUVWXYZ23456789".contains(c)));
    let key = [9u8; 32];
    let nonce = browser::b64url(&[1u8; 16]);
    let (ct, sealed) = browser::seal(&key, &public, "alex@vaultspec.me", &nonce).unwrap();
    assert_eq!(&**browser::open(&ct, &sealed, &seed, "alex@vaultspec.me", &nonce).unwrap(), &key);
    assert!(browser::open(&ct, &sealed, &seed, "someone@else.me", &nonce).is_err(), "bound to the email");

    match browser::incoming(br#"{"id":4,"method":"pair","params":{"browser":"Firefox","since":{"signedIn":true,"unlocked":true,"email":null}}}"#) {
        browser::Incoming::Request(r) => {
            assert_eq!(r.method, Method::BrowserPair);
            let p = r.params.browser.unwrap();
            assert_eq!(p.browser.as_deref(), Some("Firefox"));
            assert!(p.since.is_none(), "only vsp sets since");
        }
        _ => panic!("request"),
    }
    match browser::incoming(br#"{"id":6,"method":"active_tab","params":{"publicKey":"k","url":"https://github.com"}}"#) {
        browser::Incoming::Request(r) => {
            assert_eq!(r.method, Method::BrowserActiveTab);
            assert_eq!(r.params.browser.unwrap().url.as_deref(), Some("https://github.com"));
        }
        _ => panic!("active_tab request"),
    }
    match browser::incoming(br#"{"id":5,"method":"item"}"#) {
        browser::Incoming::Invalid(r) => assert_eq!((r.id, r.error.unwrap().code), (5, Code::Invalid)),
        _ => panic!("invalid"),
    }
    let out = browser::outgoing(&Response::ok(4, browser::answer(browser::BrowserResult { paired: Some(true), ..Default::default() })));
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&out).unwrap(), json!({"id": 4, "result": {"paired": true}}));
    let state = browser::BrowserState { signed_in: false, unlocked: false, email: None };
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&browser::event(&state)).unwrap(), json!({"event": "state", "state": {"signedIn": false, "unlocked": false, "email": null}}));

    let framed = [browser::frame(b"{\"a\":1}"), browser::frame(b"{}")].concat();
    let mut reader = browser::Reader::default();
    assert_eq!(reader.feed(&framed[..5]).unwrap().len(), 0);
    assert_eq!(reader.feed(&framed[5..]).unwrap(), vec![b"{\"a\":1}".to_vec(), b"{}".to_vec()]);
    assert!(reader.feed(&(2u32 << 20).to_le_bytes()).is_err());
    let s = |v: &[&str]| v.iter().map(|a| a.to_string()).collect::<Vec<_>>();
    assert!(browser::is_invocation(&s(&[browser::DEVELOPMENT_ORIGIN])) && browser::is_allowed_caller(&s(&[browser::DEVELOPMENT_ORIGIN])));
    assert!(browser::is_invocation(&s(&["chrome-extension://other/"])) && !browser::is_allowed_caller(&s(&["chrome-extension://other/"])));
    assert!(browser::is_allowed_caller(&s(&["/home/a/.mozilla/native-messaging-hosts/me.vaultspec.pass.json", browser::FIREFOX_EXTENSION_ID])));
    assert!(!browser::is_invocation(&s(&["status"])));

    let home = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(home.path().join(".config/chromium")).unwrap();
    std::fs::create_dir_all(home.path().join(".mozilla")).unwrap();
    let m = browser::HostManifests { home: home.path().into(), host_path: "/usr/bin/vsp".into() };
    assert_eq!(m.install().unwrap(), ["Chromium", "Firefox"]);
    let chromium: serde_json::Value = serde_json::from_slice(&std::fs::read(home.path().join(".config/chromium/NativeMessagingHosts/me.vaultspec.pass.json")).unwrap()).unwrap();
    assert_eq!(chromium["allowed_origins"][0], browser::DEVELOPMENT_ORIGIN);
    assert_eq!(m.installed(), ["Chromium", "Firefox"]);
    m.remove();
    assert!(m.installed().is_empty());
}

#[test]
fn agent_setup_files() {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    let vsp = "/usr/bin/vsp";
    assert_eq!(clients::status(clients::App::Cursor, h, vsp), clients::Status::NotInstalled);
    // Claude Code: an existing file with other servers.
    std::fs::write(h.join(".claude.json"), "{\n  \"numStartups\": 3,\n  \"mcpServers\": {\n    \"other\": { \"command\": \"x\" }\n  }\n}\n").unwrap();
    let change = clients::plan(clients::App::ClaudeCode, h, vsp).unwrap();
    assert!(change.added.contains("\"command\": \"/usr/bin/vsp\""));
    clients::apply(&change).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(h.join(".claude.json")).unwrap()).unwrap();
    assert_eq!(v["mcpServers"]["vaultspec"], json!({"type": "stdio", "command": vsp, "args": ["mcp"]}));
    assert_eq!(v["mcpServers"]["other"]["command"], "x");
    assert_eq!(v["numStartups"], 3);
    assert_eq!(clients::status(clients::App::ClaudeCode, h, vsp), clients::Status::Connected);
    assert!(clients::plan(clients::App::ClaudeCode, h, vsp).is_err());
    // VS Code: a new file in an existing folder.
    std::fs::create_dir_all(h.join(".config/Code/User")).unwrap();
    clients::apply(&clients::plan(clients::App::VsCode, h, vsp).unwrap()).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(h.join(".config/Code/User/mcp.json")).unwrap()).unwrap();
    assert_eq!(v["servers"]["vaultspec"]["command"], vsp);
    // Comments: by hand.
    std::fs::create_dir_all(h.join(".cursor")).unwrap();
    std::fs::write(h.join(".cursor/mcp.json"), "// mine\n{}").unwrap();
    assert!(matches!(clients::status(clients::App::Cursor, h, vsp), clients::Status::Unreadable(_)));
    // Codex: TOML.
    std::fs::create_dir_all(h.join(".codex")).unwrap();
    std::fs::write(h.join(".codex/config.toml"), "model = \"o3\"\n").unwrap();
    clients::apply(&clients::plan(clients::App::Codex, h, vsp).unwrap()).unwrap();
    assert_eq!(clients::status(clients::App::Codex, h, vsp), clients::Status::Connected);
    assert!(std::fs::read_to_string(h.join(".codex/config.toml")).unwrap().starts_with("model = \"o3\"\n\n[mcp_servers.vaultspec]"));
    // A change made meanwhile isn't overwritten.
    std::fs::write(h.join(".config/Claude/claude_desktop_config.json").parent().map(|p| std::fs::create_dir_all(p).map(|_| p.join("claude_desktop_config.json"))).unwrap().unwrap(), "{}").unwrap();
    let change = clients::plan(clients::App::ClaudeDesktop, h, vsp).unwrap();
    std::fs::write(h.join(".config/Claude/claude_desktop_config.json"), "{\"x\": 1}").unwrap();
    assert!(clients::apply(&change).is_err());
}

#[test]
fn git_signing_turns_on_and_off() {
    if pass_core::control::signing::git_path().is_none() {
        eprintln!("git isn't installed here; skipped");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("gitconfig");
    std::fs::write(&config, "[user]\n\temail = alex@vaultspec.me\n[gpg]\n\tformat = openpgp\n").unwrap();
    let mut s = pass_core::control::signing::GitSigning::new(dir.path().join("agent.sock"), dir.path().join("support"));
    s.environment = BTreeMap::from([("GIT_CONFIG_GLOBAL".into(), config.to_string_lossy().into_owned()), ("HOME".into(), dir.path().to_string_lossy().into_owned())]);
    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test";
    assert!(!s.status().unwrap().enabled);
    s.enable(key, true).unwrap();
    let st = s.status().unwrap();
    assert!(st.enabled && st.signs_tags && st.restores_previous);
    assert_eq!(st.public_key.as_deref(), Some(key));
    assert!(std::fs::read_to_string(s.allowed_signers_path()).unwrap().starts_with("alex@vaultspec.me namespaces=\"git\" ssh-ed25519 "));
    assert!(std::fs::read_to_string(s.program_path()).unwrap().contains("agent.sock"));
    assert!(dir.path().join("gitconfig.before-vaultspec").exists());
    s.disable().unwrap();
    let st = s.status().unwrap();
    assert!(!st.enabled && st.public_key.is_none());
    assert!(std::fs::read_to_string(&config).unwrap().contains("openpgp"), "earlier setting back");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn socket_accepts_only_the_allowed_program() {
    use pass_core::control::server::{self, Server};
    use std::io::{BufRead, BufReader, Write};
    use std::sync::Arc;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.sock");
    let me = std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    let handler: server::Handler = Arc::new(|r: Request, peer: &server::Peer| {
        assert!(peer.unchanged());
        Response::ok(r.id, Answer { status: Some(pass_core::control::Status { signed_in: true, unlocked: false, email: Some(peer.name.clone()), session_expires: None }), ..Default::default() })
    });
    let ask = |allowed: HashSet<std::path::PathBuf>| {
        let s = Server::start(&path, server::Codec::Control, server::allowing(allowed), handler.clone(), Arc::new(|_: &server::Peer| {})).unwrap();
        let mut c = std::os::unix::net::UnixStream::connect(&path).unwrap();
        c.write_all(b"{\"id\":7,\"method\":\"status\"}\n").unwrap();
        let mut line = String::new();
        BufReader::new(&c).read_line(&mut line).unwrap();
        s.stop();
        serde_json::from_str::<Response>(&line).unwrap()
    };
    let ok = ask(HashSet::from([me.clone()]));
    assert_eq!(ok.id, 7, "{ok:?}");
    assert!(ok.result.unwrap().status.unwrap().signed_in);
    let refused = ask(HashSet::from([std::path::PathBuf::from("/usr/bin/vsp")]));
    assert_eq!(refused.error.unwrap().code, Code::NotAllowed);
    let _ = Variable::new("A", "1", None);
}
