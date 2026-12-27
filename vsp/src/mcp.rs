//! `vsp mcp`: a Model Context Protocol server over stdin and stdout, one JSON-RPC message per line. It holds no
//! secrets and decides nothing: every call goes to the Pass app, which applies your grants and asks you.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pass_core::control::agent::{AgentParams, Purpose};
use pass_core::control::{Answer, Method, Params, Variable};
use pass_core::env::{self, SecretKind, SecretRef};
use serde_json::{Map, Value, json};

use crate::args::{Arguments, locate};
use crate::backend::{AgentBackend, Backend};
use crate::console::{R, Sink, VspError, exit};
use crate::project::{self, IgnoreStatus, ProjectLink};
use crate::{VERSION, Vsp, runner, write_secret_file};

pub const VERSIONS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];
const MAX_LINE: usize = 4 << 20;
pub const MAX_OUTPUT: usize = 200_000;

const INSTRUCTIONS: &str = "VaultSpec Pass holds this project's environment values. Only items the user has shared with agents are visible; list_secrets shows them. Reads and changes may ask the user to approve in Pass, so call a tool once and wait. Pass `ref` as vs://Vault/Item, or leave it out to use the item linked in .vsp.toml. Prefer run_with_secrets when you don't need to see a value, and write_env_file over writing values yourself. Never print values in chat or commit them.";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Str,
    Int,
    Bool,
    Strings,
    Map,
}

struct P {
    name: &'static str,
    kind: Kind,
    about: String,
    required: bool,
}

fn p(name: &'static str, kind: Kind, about: &str) -> P {
    P { name, kind, about: about.into(), required: false }
}

fn req(name: &'static str, kind: Kind, about: &str) -> P {
    P { name, kind, about: about.into(), required: true }
}

pub struct Tool {
    pub name: &'static str,
    about: &'static str,
    read_only: bool,
    destructive: bool,
    params: Vec<P>,
}

impl Tool {
    fn json(&self) -> Value {
        let mut properties = Map::new();
        for p in &self.params {
            let mut schema = json!({ "description": p.about });
            match p.kind {
                Kind::Strings => {
                    schema["type"] = "array".into();
                    schema["items"] = json!({ "type": "string" });
                }
                Kind::Map => {
                    schema["type"] = "object".into();
                    schema["additionalProperties"] = json!({ "type": "string" });
                }
                Kind::Str => schema["type"] = "string".into(),
                Kind::Int => schema["type"] = "integer".into(),
                Kind::Bool => schema["type"] = "boolean".into(),
            }
            properties.insert(p.name.into(), schema);
        }
        json!({
            "name": self.name,
            "description": self.about,
            "inputSchema": { "type": "object", "properties": properties, "required": self.params.iter().filter(|p| p.required).map(|p| p.name).collect::<Vec<_>>(), "additionalProperties": false },
            "annotations": { "readOnlyHint": self.read_only, "destructiveHint": self.destructive, "openWorldHint": false },
        })
    }

    /// What's wrong with the arguments, if anything. Names only, so a value can't end up in an error.
    fn problem(&self, args: &Map<String, Value>) -> Option<String> {
        let mut keys: Vec<&String> = args.keys().collect();
        keys.sort();
        if let Some(extra) = keys.into_iter().find(|k| !self.params.iter().any(|p| p.name == k.as_str())) {
            return Some(format!("{} has no argument “{extra}”.", self.name));
        }
        for p in &self.params {
            let Some(value) = args.get(p.name).filter(|v| !v.is_null()) else {
                if p.required {
                    return Some(format!("{} needs “{}”.", self.name, p.name));
                }
                continue;
            };
            let ok = match p.kind {
                Kind::Str => value.is_string(),
                Kind::Bool => value.is_boolean(),
                Kind::Int => value.is_i64() || value.is_u64(),
                Kind::Strings => value.as_array().is_some_and(|a| a.iter().all(Value::is_string)),
                Kind::Map => value.as_object().is_some_and(|m| m.values().all(Value::is_string)),
            };
            if !ok {
                let what = match p.kind {
                    Kind::Strings => "a list of strings",
                    Kind::Map => "an object of strings",
                    Kind::Str => "a string",
                    Kind::Int => "an integer",
                    Kind::Bool => "a boolean",
                };
                return Some(format!("“{}” must be {what}.", p.name));
            }
        }
        None
    }
}

pub fn tools() -> Vec<Tool> {
    let reference = || p("ref", Kind::Str, "vs://Vault/Item. Leave out to use the item linked in .vsp.toml.");
    let reason = || p("reason", Kind::Str, "Why you need this, in a few words. Shown to the user.");
    let secret_kinds = SecretKind::ALL.iter().map(|k| k.name()).collect::<Vec<_>>().join(", ");
    let kinds = format!("{secret_kinds}, {}", pass_core::env::KEY_PAIR_KINDS.join(", "));
    vec![
        Tool { name: "list_secrets", about: "Items the user has shared with agents: references, titles, types and field names. Never values.", read_only: true, destructive: false, params: vec![p("query", Kind::Str, "Only items matching this text.")] },
        Tool { name: "get_env", about: "KEY=value pairs of an Environment item, all or the keys named. The user may be asked to approve.", read_only: true, destructive: false, params: vec![reference(), p("keys", Kind::Strings, "Only these keys."), reason()] },
        Tool { name: "get_secret", about: "One field's value from any shared item: vs://Vault/Item/field. The user may be asked to approve.", read_only: true, destructive: false, params: vec![req("ref", Kind::Str, "vs://Vault/Item/field"), reason()] },
        Tool {
            name: "generate_secret",
            about: "Makes a new random value, stores it in an Environment item under key, and returns it.",
            read_only: false,
            destructive: false,
            params: vec![
                reference(),
                req("key", Kind::Str, "The variable's name."),
                p("kind", Kind::Str, &format!("{kinds}. Default password. A key pair also stores KEY_PUBLIC.")),
                p("length", Kind::Int, "Characters or bytes, depending on kind."),
                p("replace", Kind::Bool, "Replace a value that's already there."),
                reason(),
            ],
        },
        Tool { name: "set_env", about: "Adds or updates values you got elsewhere, such as a key you just created with a provider.", read_only: false, destructive: true, params: vec![reference(), req("values", Kind::Map, "{KEY: value}"), reason()] },
        Tool {
            name: "create_env",
            about: "Makes a new Environment item for a project, optionally generating keys.",
            read_only: false,
            destructive: false,
            params: vec![
                req("name", Kind::Str, "The item's title."),
                req("vault", Kind::Str, "The vault's name or ID."),
                p("generate", Kind::Map, &format!("{{KEY: kind}} to generate. Kinds: {secret_kinds}.")),
                p("project", Kind::Str, "Project name."),
                p("stage", Kind::Str, "development, staging…"),
                reason(),
            ],
        },
        Tool {
            name: "write_env_file",
            about: "Writes an Environment item's values to a .env or .envrc file inside the project, without showing them to you. Refuses a path git doesn't ignore.",
            read_only: false,
            destructive: true,
            params: vec![
                reference(),
                p("path", Kind::Str, "Default .env. Must be a .env… or .envrc file in the project."),
                p("add_to_gitignore", Kind::Bool, "Add the file to .gitignore if it isn't ignored."),
                p("overwrite", Kind::Bool, "Replace the file if it exists."),
                reason(),
            ],
        },
        Tool {
            name: "run_with_secrets",
            about: "Runs a command in the project with values in its environment, hidden from the output. Asks the user every time, showing the command.",
            read_only: false,
            destructive: true,
            params: vec![
                req("command", Kind::Strings, "Program and arguments. No shell."),
                req("env", Kind::Map, "{NAME: vs://Vault/Item/field}"),
                p("cwd", Kind::Str, "Folder inside the project. Default: the project."),
                p("timeout", Kind::Int, "Seconds before it's stopped, 1 to 3600. Default 300."),
                reason(),
            ],
        },
        Tool { name: "get_totp", about: "The current one-time code of an item. Asks the user every time.", read_only: true, destructive: false, params: vec![req("ref", Kind::Str, "vs://Vault/Item"), reason()] },
        Tool { name: "ssh_public_key", about: "The public key of a shared SSH key item.", read_only: true, destructive: false, params: vec![req("ref", Kind::Str, "vs://Vault/Item")] },
        Tool { name: "delete_env_key", about: "Removes a key from an Environment item. Asks the user every time.", read_only: false, destructive: true, params: vec![reference(), req("key", Kind::Str, "The variable's name."), reason()] },
    ]
}

pub struct Server {
    backend: Arc<dyn Backend>,
    pub cwd: PathBuf,
    pub environment: HashMap<String, String>,
    pub home: PathBuf,
    write: Sink,
    lock: Mutex<State>,
    tools: Vec<Tool>,
}

#[derive(Default)]
struct State {
    initialized: bool,
    cancelled: HashSet<String>,
}

fn id_key(id: &Value) -> String {
    match id {
        Value::String(s) => format!("s:{s}"),
        other => format!("n:{other}"),
    }
}

struct RpcError(i64, &'static str);

fn content(text: &str, error: bool) -> Value {
    json!({ "content": [{ "type": "text", "text": text }], "isError": error })
}

fn s<'a>(args: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Value::as_str)
}

fn strings(args: &Map<String, Value>, key: &str) -> Option<Vec<String>> {
    args.get(key).and_then(Value::as_array).map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
}

fn map(args: &Map<String, Value>, key: &str) -> Option<BTreeMap<String, String>> {
    args.get(key).and_then(Value::as_object).map(|m| m.iter().filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string()))).collect())
}

fn dotenv(variables: Option<Vec<Variable>>) -> String {
    let pairs: Vec<(String, String)> = variables.unwrap_or_default().into_iter().map(|v| (v.key, v.value)).collect();
    env::write_dotenv(&pairs, &[])
}

fn real(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn shell_name(name: &str) -> bool {
    env::is_shell_name(name)
}

impl Server {
    pub fn new(backend: Arc<dyn Backend>, cwd: PathBuf, environment: HashMap<String, String>, write: Sink) -> Server {
        let home = environment.get("HOME").map(PathBuf::from).unwrap_or_else(pass_core::control::home);
        Server { backend, cwd, environment, home, write, lock: Mutex::new(State::default()), tools: tools() }
    }

    fn send(&self, mut message: Value) {
        message["jsonrpc"] = "2.0".into();
        let mut line = serde_json::to_vec(&crate::sorted_value(message)).unwrap_or_default();
        line.push(b'\n');
        // One writer at a time, so lines never interleave.
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        (self.write)(&line);
    }

    /// Whether a line starts a tool call, which may wait for an approval and so runs beside the reader.
    pub fn is_tool_call(line: &[u8]) -> bool {
        line.windows(12).any(|w| w == b"\"tools/call\"")
    }

    /// Handles one line.
    pub fn receive(&self, line: &[u8]) {
        if line.iter().all(|b| b" \t\r".contains(b)) {
            return;
        }
        let Ok(any) = serde_json::from_slice::<Value>(line) else {
            return self.send(json!({ "id": null, "error": { "code": -32700, "message": "Parse error" } }));
        };
        let method = any.get("method").and_then(Value::as_str);
        let Some(method) = method.filter(|_| any.get("jsonrpc").and_then(Value::as_str) == Some("2.0")) else {
            // A response to something we never asked, or not a request at all.
            if any.get("result").is_some() || any.get("error").is_some() {
                return;
            }
            return self.send(json!({ "id": null, "error": { "code": -32600, "message": "Invalid request" } }));
        };
        let params = any.get("params").and_then(Value::as_object).cloned().unwrap_or_default();
        let Some(id) = any.get("id").filter(|i| i.is_string() || i.is_number()).cloned() else {
            if method == "notifications/cancelled"
                && let Some(target) = params.get("requestId")
            {
                self.lock.lock().unwrap_or_else(|e| e.into_inner()).cancelled.insert(id_key(target));
            }
            return;
        };
        let result = self.answer(method, &params);
        // A cancelled call gets no answer, so its values aren't sent either.
        if self.lock.lock().unwrap_or_else(|e| e.into_inner()).cancelled.remove(&id_key(&id)) {
            return;
        }
        match result {
            Ok(result) => self.send(json!({ "id": id, "result": result })),
            Err(RpcError(code, message)) => self.send(json!({ "id": id, "error": { "code": code, "message": message } })),
        }
    }

    fn answer(&self, method: &str, params: &Map<String, Value>) -> Result<Value, RpcError> {
        match method {
            "initialize" => {
                let wanted = s(params, "protocolVersion").unwrap_or("");
                self.lock.lock().unwrap_or_else(|e| e.into_inner()).initialized = true;
                Ok(json!({
                    "protocolVersion": if VERSIONS.contains(&wanted) { wanted } else { VERSIONS[0] },
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": { "name": "vaultspec", "title": "VaultSpec Pass", "version": VERSION },
                    "instructions": INSTRUCTIONS,
                }))
            }
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": self.tools.iter().map(Tool::json).collect::<Vec<_>>() })),
            "tools/call" => {
                if !self.lock.lock().unwrap_or_else(|e| e.into_inner()).initialized {
                    return Err(RpcError(-32002, "Not initialized"));
                }
                let tool = s(params, "name").and_then(|n| self.tools.iter().find(|t| t.name == n)).ok_or(RpcError(-32602, "Unknown tool"))?;
                let args = params.get("arguments").and_then(Value::as_object).cloned().unwrap_or_default();
                if let Some(problem) = tool.problem(&args) {
                    return Ok(content(&problem, true));
                }
                Ok(match self.run(tool.name, &args) {
                    Ok(text) => content(&text, false),
                    Err(e) => content(&e.message, true),
                })
            }
            _ => Err(RpcError(-32601, "Method not found")),
        }
    }

    fn call(&self, method: Method, params: Params) -> R<Answer> {
        self.backend.call(method, Params { command: Some("vsp mcp".into()), cwd: Some(self.cwd.to_string_lossy().into_owned()), ..params })
    }

    /// The item a call names, or the project's linked one.
    fn item(&self, args: &Map<String, Value>) -> R<Params> {
        if let Some(r) = s(args, "ref").filter(|r| !r.is_empty() && *r != ".") {
            return locate(r);
        }
        let link = project::find(&self.cwd).map(|f| ProjectLink::load(&f)).transpose()?.flatten();
        let link = link.ok_or_else(|| VspError::usage("This project isn't linked to an Environment item. Pass ref, or ask the user to run: vsp env link <vault>/<item>"))?;
        Ok(Params { vault: Some(link.vault_id), item: Some(link.item_id), ..Default::default() })
    }

    pub fn run(&self, name: &str, args: &Map<String, Value>) -> R<String> {
        let reason = s(args, "reason").map(str::to_string);
        let agent = |a: AgentParams| Some(AgentParams { reason: reason.clone(), ..a });
        match name {
            "list_secrets" => {
                let items = self.call(Method::AgentList, Params { query: s(args, "query").map(str::to_string), ..Default::default() })?.agent_items.unwrap_or_default();
                if items.is_empty() {
                    return Ok(format!("Nothing is shared with agents{}. The user can share a vault or item in Pass ▸ Settings ▸ Developer ▸ Agent Access.", if args.contains_key("query") { " that matches" } else { "" }));
                }
                Ok(serde_json::to_string_pretty(&crate::sorted_value(serde_json::to_value(items).unwrap_or_default())).unwrap_or_default())
            }
            "get_env" => {
                let params = Params { agent: agent(AgentParams { keys: strings(args, "keys"), purpose: Some(Purpose::Read), ..Default::default() }), ..self.item(args)? };
                Ok(dotenv(self.call(Method::AgentGetEnv, params)?.variables))
            }
            "get_secret" => {
                let r = s(args, "ref").unwrap_or("").to_string();
                let answer = self.call(Method::AgentResolve, Params { refs: Some(vec![r]), agent: agent(AgentParams { purpose: Some(Purpose::Read), ..Default::default() }), ..Default::default() })?;
                answer.resolved.and_then(|r| r.into_iter().next()).and_then(|r| r.value).ok_or_else(|| VspError::failed("No value."))
            }
            "generate_secret" => {
                let a = AgentParams {
                    key: s(args, "key").map(str::to_string),
                    kind: s(args, "kind").map(str::to_string),
                    length: args.get("length").and_then(Value::as_u64).map(|n| n as usize),
                    replace: args.get("replace").and_then(Value::as_bool),
                    ..Default::default()
                };
                let params = Params { agent: agent(a), ..self.item(args)? };
                Ok(dotenv(self.call(Method::AgentGenerate, params)?.variables))
            }
            "set_env" => {
                let values = map(args, "values").unwrap_or_default();
                let params = Params { variables: Some(values.iter().map(|(k, v)| Variable::new(k, v, None)).collect()), agent: agent(AgentParams::default()), ..self.item(args)? };
                self.call(Method::AgentSet, params)?;
                Ok(format!("Saved {}.", values.keys().cloned().collect::<Vec<_>>().join(", ")))
            }
            "create_env" => {
                let params = Params {
                    vault: s(args, "vault").map(str::to_string),
                    title: s(args, "name").map(str::to_string),
                    project: s(args, "project").map(str::to_string),
                    stage: s(args, "stage").map(str::to_string),
                    agent: agent(AgentParams { generate: map(args, "generate"), ..Default::default() }),
                    ..Default::default()
                };
                let answer = self.call(Method::AgentCreate, params)?;
                let row = answer.item.map(|d| d.row).ok_or_else(|| VspError::failed("Pass didn't return the new item."))?;
                Ok(format!("Created {}\n{}", SecretRef::item_text(&row.vault, &row.title), dotenv(answer.variables)))
            }
            "write_env_file" => self.write_file(args, reason),
            "run_with_secrets" => self.run_command(args, reason),
            "get_totp" => {
                let params = Params { agent: agent(AgentParams::default()), ..self.item(args)? };
                let code = self.call(Method::AgentTotp, params)?.totp.ok_or_else(|| VspError::failed("No code."))?;
                Ok(format!("{} ({} seconds left)", code.code, code.seconds_left))
            }
            "ssh_public_key" => {
                let key = self.call(Method::AgentSshKey, self.item(args)?)?.ssh_keys.and_then(|k| k.into_iter().next()).ok_or_else(|| VspError::failed("No public key."))?;
                Ok(key.public_key)
            }
            "delete_env_key" => {
                let params = Params { agent: agent(AgentParams { key: s(args, "key").map(str::to_string), ..Default::default() }), ..self.item(args)? };
                self.call(Method::AgentDeleteKey, params)?;
                Ok(format!("Deleted {}.", s(args, "key").unwrap_or("")))
            }
            _ => Err(VspError::usage("Unknown tool.")),
        }
    }

    // ── Files and commands

    /// The project: the git checkout, or the folder the client started vsp in. Never / or the home folder, where some
    /// clients start servers: vsp isn't in the agent's sandbox, so it mustn't write or run just anywhere.
    pub fn project(&self) -> R<PathBuf> {
        let root = real(&project::git_root(&self.cwd).unwrap_or_else(|| self.cwd.clone()));
        let home = real(&self.home);
        if root == Path::new("/") || root == home || home.starts_with(&root) {
            return Err(VspError::failed("The client started vsp outside a project, so it can't use files or run commands here."));
        }
        Ok(root)
    }

    /// An existing folder inside the project, with symbolic links followed.
    pub fn folder(&self, path: &str) -> R<PathBuf> {
        let root = self.project()?;
        let dir = real(&if path.starts_with('/') { PathBuf::from(path) } else { self.cwd.join(path) });
        if !dir.is_dir() {
            return Err(VspError::failed("That folder doesn't exist."));
        }
        if !dir.starts_with(&root) {
            return Err(VspError::failed("That's outside the project."));
        }
        if dir.components().any(|c| c.as_os_str() == ".git") {
            return Err(VspError::failed("Not inside .git."));
        }
        Ok(dir)
    }

    fn write_file(&self, args: &Map<String, Value>, reason: Option<String>) -> R<String> {
        let path = s(args, "path").unwrap_or(".env");
        let given = Path::new(path);
        let name = given.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if !(name == ".envrc" || name == ".env" || name.starts_with(".env.")) {
            return Err(VspError::usage("Only .env, .env.<name> and .envrc files can be written."));
        }
        let parent = given.parent().map(|p| p.to_string_lossy().into_owned()).filter(|p| !p.is_empty()).unwrap_or_else(|| ".".into());
        let file = self.folder(&parent)?.join(&name);
        let overwrite = args.get("overwrite").and_then(Value::as_bool) == Some(true);
        let check = || -> R<()> {
            if std::fs::symlink_metadata(&file).is_ok_and(|m| m.file_type().is_symlink()) {
                return Err(VspError::failed(format!("{path} is a symbolic link.")));
            }
            if file.exists() && !overwrite {
                return Err(VspError::failed(format!("{path} already exists. Pass overwrite: true to replace it.")));
            }
            Ok(())
        };
        check()?;
        let status = project::ignore_status(&file);
        if status == IgnoreStatus::Tracked {
            return Err(VspError::failed(format!("{path} is tracked by git, so its values would be committed.")));
        }
        if status == IgnoreStatus::NotIgnored && args.get("add_to_gitignore").and_then(Value::as_bool) != Some(true) {
            return Err(VspError::failed(format!("git doesn't ignore {path}. Pass add_to_gitignore: true to add it.")));
        }
        let params = Params { agent: Some(AgentParams { reason, purpose: Some(Purpose::File), detail: Some(file.to_string_lossy().into_owned()), ..Default::default() }), ..self.item(args)? };
        let variables = self.call(Method::AgentGetEnv, params)?.variables.unwrap_or_default();
        // The approval can take a while: check again.
        check()?;
        if status == IgnoreStatus::NotIgnored {
            let ignore = file.with_file_name(".gitignore");
            if std::fs::symlink_metadata(&ignore).is_ok_and(|m| m.file_type().is_symlink()) {
                return Err(VspError::failed(".gitignore is a symbolic link."));
            }
            project::add_to_gitignore(&file)?;
            if project::ignore_status(&file) != IgnoreStatus::Ignored {
                return Err(VspError::failed(format!("git still doesn't ignore {path}; nothing was written.")));
            }
        }
        let body = if name == ".envrc" {
            // direnv runs this as a shell script: single quotes, so nothing in a value is ever expanded.
            let bad: Vec<&str> = variables.iter().filter(|v| !shell_name(&v.key)).map(|v| v.key.as_str()).collect();
            if !bad.is_empty() {
                return Err(VspError::failed(format!(".envrc can't hold these names: {}.", bad.join(", "))));
            }
            let mut out = String::from("# From VaultSpec Pass. Don't commit this file.\n");
            for v in &variables {
                out.push_str(&format!("export {}='{}'\n", v.key, v.value.replace('\'', "'\\''")));
            }
            out
        } else {
            let pairs: Vec<(String, String)> = variables.iter().map(|v| (v.key.clone(), v.value.clone())).collect();
            env::write_dotenv(&pairs, &["From VaultSpec Pass. Don't commit this file."])
        };
        write_secret_file(&file, &body, 0o600)?;
        Ok(format!("Wrote {} to {}.", variables.iter().map(|v| v.key.as_str()).collect::<Vec<_>>().join(", "), file.display()))
    }

    fn run_command(&self, args: &Map<String, Value>, reason: Option<String>) -> R<String> {
        let command = strings(args, "command").unwrap_or_default();
        let names = map(args, "env").unwrap_or_default();
        if command.first().is_none_or(|p| p.is_empty()) {
            return Err(VspError::usage("Give a command."));
        }
        if names.is_empty() {
            return Err(VspError::usage("Give at least one value in env. Without one, run the command yourself."));
        }
        if let Some(bad) = names.keys().find(|n| !shell_name(n)) {
            return Err(VspError::usage(format!("“{bad}” isn't a valid variable name.")));
        }
        let seconds = args.get("timeout").and_then(Value::as_i64).unwrap_or(300);
        if !(1..=3600).contains(&seconds) {
            return Err(VspError::usage("timeout must be 1 to 3600 seconds."));
        }
        let cwd = self.folder(s(args, "cwd").unwrap_or("."))?;
        let shown = command.iter().map(|c| if c.is_empty() || c.chars().any(char::is_whitespace) { format!("'{c}'") } else { c.clone() }).collect::<Vec<_>>().join(" ");
        // The prompt has to show all of it: what you approve is what runs.
        let printable = shown.chars().all(|c| !c.is_control() && !matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}'));
        if shown.chars().count() > 180 || !printable {
            return Err(VspError::usage("That command is too long to show in the approval. Put it in a script in the project and run that."));
        }
        let mut refs: Vec<String> = names.values().cloned().collect();
        refs.sort();
        refs.dedup();
        let answer = self.call(Method::AgentResolve, Params { refs: Some(refs), agent: Some(AgentParams { reason, purpose: Some(Purpose::Run), detail: Some(shown), ..Default::default() }), ..Default::default() })?;
        let values: HashMap<String, String> = answer.resolved.unwrap_or_default().into_iter().filter_map(|r| Some((r.reference, r.value?))).collect();
        let mut environment = self.environment.clone();
        let mut secrets = vec![];
        for (name, r) in &names {
            let value = values.get(r).ok_or_else(|| VspError::failed(format!("No value for {name}.")))?;
            environment.insert(name.clone(), value.clone());
            // All of them are hidden, marked secret or not: the point is that the agent doesn't see them.
            secrets.push(value.clone());
            secrets.extend(value.lines().filter(|l| l.chars().count() >= 8).map(str::to_string));
        }
        let collected = Arc::new(Mutex::new((Vec::<u8>::new(), false)));
        let sink: Sink = {
            let c = collected.clone();
            Arc::new(move |more: &[u8]| {
                let mut g = c.lock().unwrap_or_else(|e| e.into_inner());
                let room = MAX_OUTPUT.saturating_sub(g.0.len());
                if more.len() > room {
                    g.1 = true;
                }
                g.0.extend_from_slice(&more[..more.len().min(room)]);
            })
        };
        let status = runner::run(runner::Run { command: &command, environment: &environment, cwd: &cwd, mask: Some(secrets), out: sink.clone(), err: sink, input: false, timeout: Some(Duration::from_secs(seconds as u64)) })?;
        let ended = if status == runner::TIMED_OUT { format!("Stopped after {seconds} seconds (exit code {status})") } else { format!("Exit code {status}") };
        let g = collected.lock().unwrap_or_else(|e| e.into_inner());
        Ok(format!("{ended}\n{}{}", String::from_utf8_lossy(&g.0), if g.1 { "\n[output cut]" } else { "" }))
    }
}

impl Vsp {
    pub(crate) fn mcp(&self, args: &[String]) -> R<i32> {
        let a = Arguments::new(args, &[], &[], &[])?;
        a.expect(0..=0, "vsp mcp (started by your agent, not by hand)")?;
        let backend: Arc<dyn Backend> = Arc::new(AgentBackend::new(self.backend.clone()));
        let server = Arc::new(Server::new(backend, self.console.cwd.clone(), self.console.environment.clone(), self.console.out.clone()));
        serve(server, std::io::stdin());
        // The client has gone: pending approvals have nobody to answer.
        std::process::exit(exit::OK);
    }
}

/// Reads lines until the input ends. initialize is answered before anything that follows it; tool calls run beside
/// the reader.
pub fn serve(server: Arc<Server>, mut input: impl Read) {
    let mut buffer = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        let n = match input.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        buffer.extend_from_slice(&chunk[..n]);
        while let Some(end) = buffer.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = buffer.drain(..=end).take(end).collect();
            if Server::is_tool_call(&line) {
                let s = server.clone();
                std::thread::spawn(move || s.receive(&line));
            } else {
                server.receive(&line);
            }
        }
        if buffer.len() > MAX_LINE {
            break;
        }
    }
}
