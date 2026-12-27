//! vsp against an in-memory stand-in for the app: commands, run with masking, inject, env files, MCP and the browser
//! host.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use pass_core::control::agent::{AgentApproval, AgentClient, AgentData, AgentGrant, AgentState, Outcome};
use pass_core::control::data::{ControlData, Item, VaultInfo};
use pass_core::control::{Answer, Code, Failure, Method, Request, Response, Status, browser};
use pass_core::payload::Payload;
use serde_json::{Value, json};
use vsp::backend::Backend;
use vsp::console::{Console, R};

struct Fake {
    data: Mutex<ControlData>,
    agents: AgentState,
    seen: Mutex<Vec<Request>>,
}

fn item(id: &str, vault: &str, payload: Value) -> Item {
    Item { id: id.into(), vault_id: vault.into(), payload: Payload::from_value(payload).unwrap() }
}

impl Fake {
    fn new() -> Arc<Fake> {
        let mut agents = AgentState::default();
        agents.grants.push(AgentGrant { id: "g".into(), vault_id: "v1".into(), item_id: None, clients: None, write: true, approval: AgentApproval::Session });
        Arc::new(Fake {
            data: Mutex::new(ControlData {
                vaults: vec![VaultInfo { id: "v1".into(), name: "Work".into(), can_edit: true }],
                items: vec![
                    item("i1", "v1", json!({"type": "environment", "title": "acme dev", "favorite": false, "variables": [
                        {"key": "DATABASE_URL", "value": "postgres://u:s3cret-pw@db/acme", "secret": true}, {"key": "PORT", "value": "3000", "secret": false}]})),
                    item("i2", "v1", json!({"type": "login", "title": "GitHub", "favorite": false, "username": "alex", "password": "gh-pass-123", "totp": "JBSWY3DPEHPK3PXP"})),
                ],
            }),
            agents,
            seen: Mutex::new(vec![]),
        })
    }

    fn answer(&self, r: &Request) -> Result<Answer, Failure> {
        let mut data = self.data.lock().unwrap();
        let p = &r.params;
        let client = AgentClient { key: "agent:claude".into(), name: "claude".into(), verified: true, detail: String::new() };
        let save = |data: &mut ControlData, existing: Option<Item>, vault: String, payload: Payload| -> Item {
            match existing {
                Some(e) => {
                    let i = data.items.iter_mut().find(|i| i.id == e.id).unwrap();
                    i.payload = payload;
                    i.clone()
                }
                None => {
                    let new = Item { id: format!("n{}", data.items.len()), vault_id: vault, payload };
                    data.items.push(new.clone());
                    new
                }
            }
        };
        Ok(match r.method {
            Method::Status | Method::Signin => Answer { status: Some(Status { signed_in: true, unlocked: true, email: Some("alex@vaultspec.test".into()), session_expires: Some("2026-12-27T12:10:00Z".into()) }), ..Default::default() },
            Method::Signout => Answer::default(),
            Method::Items => Answer { items: Some(data.item_rows(p)?), ..Default::default() },
            Method::Item => Answer { item: Some(data.detail(p)?), ..Default::default() },
            Method::Resolve => Answer { resolved: Some(data.resolve(p.refs.as_deref().unwrap_or_default())), ..Default::default() },
            Method::Totp => Answer { totp: Some(data.totp(p, 59)?), ..Default::default() },
            Method::EnvSet => {
                let (existing, payload) = data.env_set(p)?;
                let saved = save(&mut data, Some(existing), String::new(), payload);
                Answer { item: Some(data.detail_of(&saved)), ..Default::default() }
            }
            Method::EnvCreate => {
                let (vault, payload) = data.env_create(p)?;
                let saved = save(&mut data, None, vault, payload);
                Answer { item: Some(data.detail_of(&saved)), ..Default::default() }
            }
            Method::ItemCreate => {
                let (vault, payload) = data.item_create(p)?;
                let saved = save(&mut data, None, vault, payload);
                Answer { item: Some(data.detail_of(&saved)), ..Default::default() }
            }
            Method::ItemDelete => {
                let gone = data.item_delete(p)?;
                let row = data.row(&gone);
                data.items.retain(|i| i.id != gone.id);
                Answer { deleted: Some(row), ..Default::default() }
            }
            Method::SshKeys => Answer { ssh_keys: Some(data.ssh_keys()), ..Default::default() },
            Method::AgentHello => Answer::default(),
            m if m.is_agent() => {
                let snapshot = data.clone();
                let a = AgentData::new(&self.agents, &client, &snapshot);
                if m == Method::AgentList {
                    Answer { agent_items: Some(a.list()), ..Default::default() }
                } else {
                    a.plan(m, p)?;
                    match a.perform(m, p, &snapshot)? {
                        Outcome::Answer(answer) => answer,
                        Outcome::Save { existing, vault_id, payload, mut answer } => {
                            let saved = save(&mut data, existing, vault_id, payload);
                            answer.item = Some(data.detail_of(&saved));
                            answer
                        }
                    }
                }
            }
            Method::BrowserStatus => Answer { browser: Some(browser::BrowserResult { paired: Some(true), ..Default::default() }), ..Default::default() },
            Method::BrowserWatch => Answer { browser: Some(browser::BrowserResult { state: Some(browser::BrowserState { signed_in: true, unlocked: true, email: None }), ..Default::default() }), ..Default::default() },
            _ => return Err(Failure::new(Code::Invalid, "not in the fake")),
        })
    }
}

impl Backend for Fake {
    fn send(&self, r: Request) -> R<Response> {
        self.seen.lock().unwrap().push(r.clone());
        Ok(match self.answer(&r) {
            Ok(a) => Response::ok(r.id, a),
            Err(e) => Response::failed(r.id, e),
        })
    }

    fn new_connection(&self) -> Arc<dyn Backend> {
        // The watch: one state, then the app "goes away".
        struct Once(Mutex<bool>);
        impl Backend for Once {
            fn send(&self, r: Request) -> R<Response> {
                let mut done = self.0.lock().unwrap();
                if *done {
                    return Err(vsp::console::VspError::new(3, "gone"));
                }
                *done = true;
                Ok(Response::ok(r.id, Answer { browser: Some(browser::BrowserResult { state: Some(browser::BrowserState { signed_in: true, unlocked: false, email: Some("a@b.test".into()) }), ..Default::default() }), ..Default::default() }))
            }
            fn new_connection(&self) -> Arc<dyn Backend> {
                unreachable!()
            }
        }
        Arc::new(Once(Mutex::new(false)))
    }
}

struct Run {
    code: i32,
    out: String,
    err: String,
}

fn vsp(fake: &Arc<Fake>, cwd: &Path, input: &str, args: &[&str]) -> Run {
    let out = Arc::new(Mutex::new(Vec::new()));
    let err = Arc::new(Mutex::new(Vec::new()));
    let (o, e) = (out.clone(), err.clone());
    let input = input.as_bytes().to_vec();
    let console = Console {
        out: Arc::new(move |b: &[u8]| o.lock().unwrap().extend_from_slice(b)),
        err: Arc::new(move |b: &[u8]| e.lock().unwrap().extend_from_slice(b)),
        read_input: Arc::new(move || input.clone()),
        environment: HashMap::from([("PATH".into(), "/usr/bin:/bin".into()), ("HOME".into(), "/nonexistent".into())]),
        cwd: cwd.to_path_buf(),
        out_is_terminal: false,
    };
    let code = vsp::Vsp::new(fake.clone(), console).main(args.iter().map(|s| s.to_string()).collect());
    let text = |b: &Arc<Mutex<Vec<u8>>>| String::from_utf8(b.lock().unwrap().clone()).unwrap();
    Run { code, out: text(&out), err: text(&err) }
}

#[test]
fn reading_and_items() {
    let fake = Fake::new();
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let r = vsp(&fake, d, "", &["read", "vs://Work/GitHub/password"]);
    assert_eq!((r.code, r.out.as_str()), (0, "gh-pass-123\n"));
    let r = vsp(&fake, d, "", &["read", "vs://Work/Nope/password"]);
    assert_eq!(r.code, 1);
    assert!(r.err.contains("Couldn't resolve a reference"), "{}", r.err);
    assert_eq!(vsp(&fake, d, "", &["read", "GitHub"]).code, 2);
    let r = vsp(&fake, d, "", &["item", "list"]);
    assert!(r.out.starts_with("VAULT  TITLE     TYPE"), "{}", r.out);
    let r = vsp(&fake, d, "", &["item", "get", "Work/GitHub"]);
    assert!(r.out.contains("••••••••") && !r.out.contains("gh-pass-123"));
    let r = vsp(&fake, d, "", &["item", "get", "GitHub", "--field", "username"]);
    assert_eq!(r.out, "alex\n");
    let r = vsp(&fake, d, "", &["totp", "GitHub", "--json"]);
    assert_eq!(serde_json::from_str::<Value>(&r.out).unwrap()["seconds_left"], 1);
    let r = vsp(&fake, d, "s3cr3t-typed\n", &["item", "create", "--type", "login", "--title", "New", "username=me", "password=-"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.err.is_empty(), "no history warning for stdin");
    let r = vsp(&fake, d, "", &["item", "create", "--type", "login", "--title", "New 2", "password=typed"]);
    assert!(r.err.contains("shell history"));
    assert_eq!(vsp(&fake, d, "", &["item", "delete", "New 2"]).code, 0);
    let r = vsp(&fake, d, "", &["item", "types", "login"]);
    assert!(r.out.contains("password") && r.out.contains("hidden"));
    let r = vsp(&fake, d, "", &["status"]);
    assert!(r.out.starts_with("Signed in as alex@vaultspec.test"));
    let r = vsp(&fake, d, "", &["generate", "--kind", "hex", "--length", "8"]);
    assert_eq!(r.out.trim().len(), 16);
    assert_eq!(vsp(&fake, d, "", &["generate", "--kind", "nope"]).code, 2);
    assert_eq!(vsp(&fake, d, "", &["nope"]).code, 2);
    assert!(vsp(&fake, d, "", &["completion", "bash"]).out.contains("complete -o default -F _vsp vsp"));
    // Every request says which command and folder it's for.
    let seen = fake.seen.lock().unwrap();
    assert!(seen.iter().all(|r| r.params.command.as_deref().is_some_and(|c| c.starts_with("vsp ")) && r.params.cwd.is_some()));
}

#[test]
fn run_and_inject() {
    let fake = Fake::new();
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    std::fs::write(d.join(".env.vsp"), "DB=vs://Work/acme dev/DATABASE_URL\nPORT=vs://Work/acme dev/PORT\nPLAIN=x\n").unwrap();
    let r = vsp(&fake, d, "", &["run", "--env-file", ".env.vsp", "--", "sh", "-c", "echo $DB $PORT $PLAIN"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(r.out, "<concealed by VaultSpec> 3000 x\n");
    // Unmasked, the command keeps vsp's own output (a terminal stays a terminal), so nothing passes through here.
    let r = vsp(&fake, d, "", &["run", "--env-file", ".env.vsp", "--no-masking", "--", "sh", "-c", "test \"$DB\" = postgres://u:s3cret-pw@db/acme && exit 7"]);
    assert_eq!((r.code, r.out.as_str()), (7, ""));
    assert_eq!(vsp(&fake, d, "", &["run", "sh"]).code, 2);
    let r = vsp(&fake, d, "url={{ vs://Work/acme dev/DATABASE_URL }} port={{vs://Work/acme dev/PORT}}\n", &["inject"]);
    assert_eq!(r.out, "url=postgres://u:s3cret-pw@db/acme port=3000\n");
    std::fs::write(d.join("t.tpl"), "{{ vs://Work/GitHub/username }}").unwrap();
    let r = vsp(&fake, d, "", &["inject", "-i", "t.tpl", "-o", "out.txt"]);
    assert_eq!(r.code, 0, "{}", r.err);
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(d.join("out.txt")).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::read_to_string(d.join("out.txt")).unwrap(), "alex");
    assert_eq!(vsp(&fake, d, "", &["inject", "-i", "t.tpl", "-o", "out.txt"]).code, 1, "exists");
}

#[test]
fn environments() {
    let fake = Fake::new();
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().join("shop");
    std::fs::create_dir(&d).unwrap();
    std::fs::write(d.join(".env.staging"), "API_KEY=sk_test_abcdefghijklmnop\nDEBUG=true\n").unwrap();
    let r = vsp(&fake, &d, "", &["env", "import", ".env.staging"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.contains("Saved 2 variables to “shop staging” in Work (1 hidden)."), "{}", r.out);
    let refs = std::fs::read_to_string(d.join(".env.vsp")).unwrap();
    assert!(refs.contains("API_KEY=\"vs://Work/shop staging/API_KEY\"") || refs.contains("API_KEY='vs://Work/shop staging/API_KEY'"), "{refs}");
    assert_eq!(vsp(&fake, &d, "", &["env", "get"]).code, 2, "not linked");
    let r = vsp(&fake, &d, "", &["env", "link", "Work/shop staging"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(std::fs::read_to_string(d.join(".vsp.toml")).unwrap().contains("item = \"shop staging\""));
    assert_eq!(vsp(&fake, &d, "", &["env", "get", ".", "DEBUG"]).out, "true\n");
    assert_eq!(vsp(&fake, &d, "", &["env", "set", ".", "NEW=1", "OTHER=2"]).code, 0);
    let r = vsp(&fake, &d, "", &["env", "get", "--json"]);
    let keys: Vec<String> = serde_json::from_str::<Vec<Value>>(&r.out).unwrap().iter().map(|v| v["key"].as_str().unwrap().into()).collect();
    assert_eq!(keys, ["API_KEY", "DEBUG", "NEW", "OTHER"]);
    assert_eq!(vsp(&fake, &d, "", &["env", "set", ".", "1BAD=1"]).code, 2);
    let r = vsp(&fake, &d, "", &["env", "generate", "SESSION_SECRET", "--kind", "hex"]);
    assert!(r.out.contains("Reference: vs://Work/shop staging/SESSION_SECRET"), "{}", r.out);
    let r = vsp(&fake, &d, "", &["env", "write", "--path", ".env.local"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(std::fs::read_to_string(d.join(".env.local")).unwrap().contains("DEBUG=true"));
}

fn mcp_call(server: &vsp::mcp::Server, out: &Arc<Mutex<Vec<u8>>>, line: Value) -> Value {
    out.lock().unwrap().clear();
    server.receive(serde_json::to_string(&line).unwrap().as_bytes());
    let text = String::from_utf8(out.lock().unwrap().clone()).unwrap();
    serde_json::from_str(text.trim()).unwrap_or(Value::Null)
}

#[test]
fn mcp_server() {
    let fake = Fake::new();
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("proj");
    std::fs::create_dir_all(project.join(".git")).unwrap();
    std::fs::write(project.join(".vsp.toml"), "[environment]\nvault_id = \"v1\"\nitem_id = \"i1\"\n").unwrap();
    let out = Arc::new(Mutex::new(Vec::new()));
    let o = out.clone();
    let backend: Arc<dyn Backend> = Arc::new(vsp::backend::AgentBackend::new(fake.clone()));
    let server = vsp::mcp::Server::new(backend, project.clone(), HashMap::from([("PATH".into(), "/usr/bin:/bin".into()), ("HOME".into(), dir.path().join("home").to_string_lossy().into_owned())]), Arc::new(move |b: &[u8]| o.lock().unwrap().extend_from_slice(b)));
    let early = mcp_call(&server, &out, json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_secrets"}}));
    assert_eq!(early["error"]["code"], -32002);
    let init = mcp_call(&server, &out, json!({"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}));
    assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
    let list = mcp_call(&server, &out, json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}));
    assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 11);
    let call = |id: i64, name: &str, args: Value| mcp_call(&server, &out, json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": name, "arguments": args}}));
    let text = |v: &Value| v["result"]["content"][0]["text"].as_str().unwrap_or("").to_string();
    let r = call(4, "list_secrets", json!({}));
    assert!(text(&r).contains("vs://Work/acme dev"), "{r}");
    let r = call(5, "get_env", json!({"keys": ["PORT"], "reason": "start it"}));
    assert_eq!(text(&r), "PORT=3000\n");
    let r = call(6, "get_env", json!({"keys": "PORT"}));
    assert_eq!((r["result"]["isError"].as_bool(), text(&r).as_str()), (Some(true), "“keys” must be a list of strings."));
    let r = call(7, "nope", json!({}));
    assert_eq!(r["error"]["code"], -32602);
    let r = call(8, "run_with_secrets", json!({"command": ["sh", "-c", "echo $DB | cut -c1-8; echo done"], "env": {"DB": "vs://Work/acme dev/DATABASE_URL"}}));
    assert_eq!(text(&r), "Exit code 0\npostgres\ndone\n", "{r}");
    let r = call(9, "run_with_secrets", json!({"command": ["sh", "-c", "echo $DB"], "env": {"DB": "vs://Work/acme dev/DATABASE_URL"}}));
    assert_eq!(text(&r), "Exit code 0\n<concealed by VaultSpec>\n");
    let r = call(10, "run_with_secrets", json!({"command": ["sleep", "5"], "env": {"DB": "vs://Work/acme dev/PORT"}, "timeout": 1}));
    assert!(text(&r).starts_with("Stopped after 1 seconds (exit code 124)"), "{r}");
    let r = call(11, "write_env_file", json!({"path": "../x/.env"}));
    assert_eq!(r["result"]["isError"], true);
    let r = call(12, "write_env_file", json!({"path": "notes.txt"}));
    assert_eq!(text(&r), "Only .env, .env.<name> and .envrc files can be written.");
    let r = call(13, "write_env_file", json!({"path": ".envrc"}));
    assert_eq!(r["result"]["isError"], false, "{r}");
    assert!(std::fs::read_to_string(project.join(".envrc")).unwrap().contains("export PORT='3000'"));
    let r = call(14, "set_env", json!({"values": {"STRIPE_KEY": "sk_test_1"}}));
    assert_eq!(text(&r), "Saved STRIPE_KEY.");
    let r = call(15, "generate_secret", json!({"key": "DEPLOY", "kind": "ed25519"}));
    assert!(text(&r).contains("DEPLOY_PUBLIC=\"ssh-ed25519 ") || text(&r).contains("DEPLOY_PUBLIC='ssh-ed25519 "), "{r}");
    let r = call(16, "get_secret", json!({"ref": "vs://Work/GitHub/password"}));
    assert_eq!(text(&r), "gh-pass-123");
    // agent_hello came first, once.
    let seen = fake.seen.lock().unwrap();
    assert_eq!(seen[0].method, Method::AgentHello);
    assert_eq!(seen.iter().filter(|r| r.method == Method::AgentHello).count(), 1);
    // Cancelled: no answer.
    drop(seen);
    out.lock().unwrap().clear();
    server.receive(br#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":20}}"#);
    server.receive(br#"{"jsonrpc":"2.0","id":20,"method":"ping"}"#);
    assert!(out.lock().unwrap().is_empty());
    // Outside a project.
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let o2 = out.clone();
    let at_home = vsp::mcp::Server::new(Arc::new(vsp::backend::AgentBackend::new(fake.clone())), home.clone(), HashMap::from([("HOME".into(), home.to_string_lossy().into_owned())]), Arc::new(move |b: &[u8]| o2.lock().unwrap().extend_from_slice(b)));
    assert!(at_home.project().is_err());
}

#[test]
fn browser_host() {
    let fake = Fake::new();
    let out = Arc::new(Mutex::new(Vec::new()));
    let o = out.clone();
    let ended = Arc::new(Mutex::new(false));
    let e = ended.clone();
    let host = vsp::native::Host::new(fake.clone(), Arc::new(move |b: &[u8]| o.lock().unwrap().extend_from_slice(b)), Arc::new(move || *e.lock().unwrap() = true));
    host.receive(br#"{"id":1,"method":"status","params":{"publicKey":"abc"}}"#);
    host.receive(br#"{"id":2,"method":"watch"}"#);
    for _ in 0..100 {
        if *ended.lock().unwrap() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(*ended.lock().unwrap(), "the watch ends when the app goes");
    let mut reader = browser::Reader::default();
    let frames: Vec<Value> = reader.feed(&out.lock().unwrap()).unwrap().iter().map(|f| serde_json::from_slice(f).unwrap()).collect();
    assert_eq!(frames[0], json!({"id": 1, "result": {"paired": true}}));
    assert_eq!(frames[1], json!({"id": 2, "result": {}}));
    assert_eq!(frames[2], json!({"event": "state", "state": {"signedIn": true, "unlocked": false, "email": "a@b.test"}}));
    let seen = fake.seen.lock().unwrap();
    assert_eq!(seen[1].params.browser.as_ref().unwrap().public_key.as_deref(), Some("abc"), "watch carries the key");
    // Only our extension may start the host.
    let code = vsp::native::run(fake.clone(), &["chrome-extension://someone-else/".into()], Arc::new(|_: &[u8]| {}), std::io::empty());
    assert_eq!(code, 4);
}
