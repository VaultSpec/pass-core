//! The `vsp` command line (a port of the Mac's VSPCLI). Every command that touches the vault goes through the Pass
//! app, which asks you once per terminal session; coding agents use `vsp mcp`, and browsers start `vsp` as the
//! extension's native-messaging host.

pub mod args;
pub mod backend;
pub mod console;
pub mod envs;
pub mod items;
pub mod mcp;
pub mod native;
pub mod project;
pub mod runner;
pub mod scan;

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;

use pass_core::control::signing::GitSigning;
use pass_core::control::{Answer, Method, Params, Resolved, browser};
use pass_core::env::{self, SecretKind, SecretRef};
use serde::Serialize;

use args::{Arguments, locate};
use backend::Backend;
use console::{Console, R, VspError, exit};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub struct Vsp {
    pub backend: Arc<dyn Backend>,
    pub console: Console,
    /// Git signing as the app sets it up: the SSH agent's socket and the script's folder.
    pub signing: GitSigning,
    command_line: Vec<String>,
}

/// Where the app keeps the git signing script: `$XDG_DATA_HOME/vaultspec-pass`, else `~/.local/share/vaultspec-pass`;
/// on the Mac, `~/Library/Application Support/VaultSpec Pass`.
pub fn support_dir(environment: &HashMap<String, String>) -> PathBuf {
    let home = || environment.get("HOME").map(PathBuf::from).unwrap_or_else(pass_core::control::home);
    if cfg!(target_os = "macos") {
        return home().join("Library/Application Support/VaultSpec Pass");
    }
    match environment.get("XDG_DATA_HOME").filter(|d| !d.is_empty()) {
        Some(d) => PathBuf::from(d).join("vaultspec-pass"),
        None => home().join(".local/share/vaultspec-pass"),
    }
}

impl Vsp {
    pub fn new(backend: Arc<dyn Backend>, console: Console) -> Vsp {
        let signing = GitSigning::new(pass_core::ssh::server::socket_path(), support_dir(&console.environment));
        Vsp { backend, console, signing, command_line: vec![] }
    }

    /// Runs one command line (without the program name) and returns the exit code.
    pub fn main(&mut self, args: Vec<String>) -> i32 {
        // Started by a browser for the extension: no command line of ours.
        if browser::is_invocation(&args) {
            return native::run(self.backend.clone(), &args, self.console.out.clone(), std::io::stdin());
        }
        self.command_line = args.clone();
        match self.dispatch(&args) {
            Ok(code) => code,
            Err(e) => {
                if !e.message.is_empty() {
                    self.console.warn(&e.message);
                }
                e.code
            }
        }
    }

    fn dispatch(&mut self, args: &[String]) -> R<i32> {
        let Some(command) = args.first() else {
            self.console.print(&help());
            return Ok(exit::USAGE);
        };
        let rest = &args[1..];
        match command.as_str() {
            "help" | "-h" | "--help" => {
                self.console.print(&help());
                Ok(exit::OK)
            }
            "version" | "--version" => {
                let a = Arguments::new(rest, &[], &["json"], &[])?;
                a.expect(0..=0, "vsp version [--json]")?;
                if a.flag("json") {
                    self.print_json(&serde_json::json!({ "version": VERSION }))?;
                } else {
                    self.console.line(&format!("vsp {VERSION}"));
                }
                Ok(exit::OK)
            }
            "signin" => self.signin(rest),
            "signout" => self.signout(rest),
            "status" | "whoami" => self.status(rest),
            "read" => self.read(rest),
            "run" => self.run(rest),
            "inject" => self.inject(rest),
            "item" => self.item(rest),
            "totp" => self.totp(rest),
            "generate" => self.generate(rest),
            "env" => self.env(rest),
            "ssh" => self.ssh(rest),
            "git" => self.git(rest),
            "mcp" => self.mcp(rest),
            "scan" => scan::command(&self.console, rest, |v| self.print_json(v)),
            "completion" | "completions" => self.completion(rest),
            other => Err(VspError::usage(format!("Unknown command “{other}”. See `vsp help`."))),
        }
    }

    // ── Talking to the app

    pub fn call(&self, method: Method, mut params: Params) -> R<Answer> {
        let shown = std::iter::once("vsp".to_string()).chain(self.command_line.iter().cloned()).collect::<Vec<_>>().join(" ");
        params.command = Some(shown.chars().take(300).collect());
        params.cwd = Some(self.console.cwd.to_string_lossy().into_owned());
        self.backend.call(method, params)
    }

    /// Values for references, or an error that lists every one that failed.
    pub fn resolve(&self, refs: &[String]) -> R<HashMap<String, Resolved>> {
        if refs.is_empty() {
            return Ok(HashMap::new());
        }
        let mut unique: Vec<String> = refs.to_vec();
        unique.sort();
        unique.dedup();
        let answers = self.call(Method::Resolve, Params { refs: Some(unique), ..Default::default() })?.resolved.unwrap_or_default();
        let failed: Vec<&Resolved> = answers.iter().filter(|a| a.error.is_some()).collect();
        if !failed.is_empty() {
            let lines = failed.iter().map(|f| format!("  {}: {}", f.reference, f.error.as_ref().map(|e| e.message.as_str()).unwrap_or(""))).collect::<Vec<_>>().join("\n");
            let what = if failed.len() == 1 { "a reference".to_string() } else { format!("{} references", failed.len()) };
            return Err(VspError::failed(format!("Couldn't resolve {what}:\n{lines}")));
        }
        Ok(answers.into_iter().map(|a| (a.reference.clone(), a)).collect())
    }

    pub fn print_json<T: Serialize>(&self, value: &T) -> R<()> {
        // Through Value, so keys come out sorted.
        let v = serde_json::to_value(value).map_err(|e| VspError::failed(e.to_string()))?;
        self.console.line(&serde_json::to_string_pretty(&sorted_value(v)).unwrap_or_default());
        Ok(())
    }

    // ── Session

    fn signin(&self, args: &[String]) -> R<i32> {
        let a = Arguments::new(args, &[], &["json"], &[])?;
        let status = self.call(Method::Signin, Params::default())?.status;
        if a.flag("json") {
            self.print_json(&status)?;
            return Ok(exit::OK);
        }
        match status.and_then(|s| s.session_expires) {
            Some(until) => self.console.line(&format!("Approved for this terminal until {}.", local_time(&until))),
            None => self.console.line("Approved."),
        }
        Ok(exit::OK)
    }

    fn signout(&self, args: &[String]) -> R<i32> {
        let a = Arguments::new(args, &[], &["json"], &[])?;
        self.call(Method::Signout, Params::default())?;
        if a.flag("json") {
            self.print_json(&serde_json::json!({ "ended": true }))?;
        } else {
            self.console.line("This terminal's approval has ended. The next command asks again.");
        }
        Ok(exit::OK)
    }

    fn status(&self, args: &[String]) -> R<i32> {
        let a = Arguments::new(args, &[], &["json"], &[])?;
        let status = self.call(Method::Status, Params::default())?.status.ok_or_else(|| VspError::failed("No answer."))?;
        if a.flag("json") {
            self.print_json(&status)?;
            return Ok(exit::OK);
        }
        if !status.signed_in {
            self.console.line("VaultSpec Pass is running but not signed in.");
            return Ok(exit::DENIED);
        }
        self.console.line(&format!("Signed in as {}{}", status.email.as_deref().unwrap_or("unknown"), if status.unlocked { "" } else { " · locked" }));
        match &status.session_expires {
            Some(until) => self.console.line(&format!("This terminal is approved until {}.", local_time(until))),
            None => self.console.line("This terminal isn't approved yet. The next command asks you in Pass (or run `vsp signin`)."),
        }
        Ok(exit::OK)
    }

    // ── Reading

    fn read(&self, args: &[String]) -> R<i32> {
        let a = Arguments::new(args, &[], &["n", "no-newline", "json"], &[])?;
        a.expect(1..=1, "vsp read vs://<vault>/<item>/<field> [-n] [--json]")?;
        let reference = &a.positional[0];
        if SecretRef::parse(reference).is_err() {
            return Err(VspError::usage(format!("“{reference}” isn't a reference. They look like vs://Work/Stripe/credential.")));
        }
        let found = self.resolve(std::slice::from_ref(reference))?.remove(reference).ok_or_else(|| VspError::failed("No value."))?;
        let value = found.value.clone().ok_or_else(|| VspError::failed("No value."))?;
        if a.flag("json") {
            self.print_json(&serde_json::json!({ "reference": reference, "value": value, "secret": found.secret.unwrap_or(true) }))?;
            return Ok(exit::OK);
        }
        let newline = if a.flag("n") || a.flag("no-newline") { "" } else { "\n" };
        self.console.print(&format!("{value}{newline}"));
        Ok(exit::OK)
    }

    fn totp(&self, args: &[String]) -> R<i32> {
        let a = Arguments::new(args, &[], &["json"], &[])?;
        a.expect(1..=1, "vsp totp <vault>/<item>")?;
        let totp = self.call(Method::Totp, locate(&a.positional[0])?)?.totp.ok_or_else(|| VspError::failed("No code."))?;
        if a.flag("json") {
            self.print_json(&totp)?;
        } else {
            self.console.line(&totp.code);
        }
        Ok(exit::OK)
    }

    // ── run

    fn run(&self, args: &[String]) -> R<i32> {
        let a = Arguments::new(args, &["env-file"], &["no-masking"], &[])?;
        let command = a.rest.clone().filter(|c| !c.is_empty()).ok_or_else(|| VspError::usage("vsp run [--env-file .env.vsp]… [--no-masking] -- <command> [args…]"))?;
        if !a.positional.is_empty() {
            return Err(VspError::usage(format!("Put the command after --: vsp run -- {}", a.positional.join(" "))));
        }
        // Values from env files (later files win), then references already in the environment.
        let mut environment = self.console.environment.clone();
        for file in a.values("env-file") {
            let text = std::fs::read_to_string(self.console.path(&file)).map_err(|_| VspError::failed(format!("Can't read {file}.")))?;
            let parsed = env::parse_dotenv(&text);
            if !parsed.invalid_lines.is_empty() {
                let lines = parsed.invalid_lines.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(", ");
                return Err(VspError::failed(format!("{file}: line{} {lines} can't be read.", if parsed.invalid_lines.len() == 1 { "" } else { "s" })));
            }
            environment.extend(parsed.variables);
        }
        let refs: Vec<String> = environment.values().filter(|v| env::is_reference(v)).cloned().collect();
        let values = self.resolve(&refs)?;
        let mut secrets = vec![];
        for value in environment.values_mut() {
            if env::is_reference(value)
                && let Some(found) = values.get(value.as_str())
                && let Some(resolved) = found.value.clone()
            {
                if found.secret.unwrap_or(true) {
                    secrets.push(resolved.clone());
                }
                *value = resolved;
            }
        }
        runner::run(runner::Run {
            command: &command,
            environment: &environment,
            cwd: &self.console.cwd,
            mask: (!a.flag("no-masking")).then_some(secrets),
            out: self.console.out.clone(),
            err: self.console.err.clone(),
            input: true,
            timeout: None,
        })
    }

    // ── inject

    fn inject(&self, args: &[String]) -> R<i32> {
        let a = Arguments::new(args, &["in-file", "out-file"], &["force"], &[("i", "in-file"), ("o", "out-file")])?;
        a.expect(0..=0, "vsp inject [-i template] [-o output] [--force]")?;
        let template = match a.value("in-file") {
            Some(input) => std::fs::read_to_string(self.console.path(&input)).map_err(|_| VspError::failed(format!("Can't read {input}.")))?,
            None => self.console.input_text(),
        };
        let found = placeholders(&template);
        let values = self.resolve(&found.iter().map(|(_, r)| r.clone()).collect::<Vec<_>>())?;
        let mut output = template.clone();
        for (range, reference) in found.iter().rev() {
            output.replace_range(range.clone(), values.get(reference).and_then(|v| v.value.as_deref()).unwrap_or(""));
        }
        match a.value("out-file") {
            Some(path) => {
                let file = self.console.path(&path);
                if file.exists() && !a.flag("force") {
                    return Err(VspError::failed(format!("{path} already exists. Add --force to replace it.")));
                }
                write_secret_file(&file, &output, 0o600)?;
                self.console.eprint(&format!("Wrote {path} with {} value{} (readable only by you).\n", found.len(), if found.len() == 1 { "" } else { "s" }));
            }
            None => self.console.print(&output),
        }
        Ok(exit::OK)
    }

    // ── item list / get

    fn item(&self, args: &[String]) -> R<i32> {
        let usage = "vsp item list|get|create|edit|delete|types …";
        let Some(sub) = args.first() else { return Err(VspError::usage(usage)) };
        let rest = &args[1..];
        match sub.as_str() {
            "list" | "ls" => {
                let a = Arguments::new(rest, &["vault", "type", "query"], &["json"], &[])?;
                a.expect(0..=0, "vsp item list [--vault V] [--type T] [--query Q] [--json]")?;
                let rows = self.call(Method::Items, Params { vault: a.value("vault"), kind: a.value("type"), query: a.value("query"), ..Default::default() })?.items.unwrap_or_default();
                if a.flag("json") {
                    self.print_json(&rows)?;
                } else {
                    self.table(Some(&["VAULT", "TITLE", "TYPE", "ID"]), rows.iter().map(|r| vec![r.vault.clone(), r.title.clone(), r.kind.clone(), r.id.clone()]).collect());
                }
                Ok(exit::OK)
            }
            "get" | "show" => {
                let a = Arguments::new(rest, &["field"], &["json", "reveal"], &[])?;
                a.expect(1..=1, "vsp item get <vault>/<item> [--field NAME] [--reveal] [--json]")?;
                let detail = self.call(Method::Item, locate(&a.positional[0])?)?.item.ok_or_else(|| VspError::failed("No item."))?;
                if let Some(name) = a.value("field") {
                    let mut matches: Vec<pass_core::control::Field> = detail.fields.iter().filter(|f| f.name == name || f.label.to_lowercase() == name.to_lowercase()).cloned().collect();
                    matches.extend(detail.variables.iter().flatten().filter(|v| v.key == name).map(|v| pass_core::control::Field { name: v.key.clone(), label: v.key.clone(), value: v.value.clone(), secret: v.secret.unwrap_or(true), kind: String::new() }));
                    let field = matches.into_iter().next().ok_or_else(|| VspError::failed(format!("“{}” has no field “{name}”.", detail.row.title)))?;
                    if a.flag("json") {
                        self.print_json(&field)?;
                    } else {
                        self.console.line(&field.value);
                    }
                    return Ok(exit::OK);
                }
                if a.flag("json") {
                    self.print_json(&detail)?;
                    return Ok(exit::OK);
                }
                let reveal = a.flag("reveal");
                let shown = |v: &str, secret: bool| if secret && !reveal { "••••••••".to_string() } else { v.to_string() };
                self.console.line(&format!("{}  ({}, {})", detail.row.title, detail.row.kind, detail.row.vault));
                self.console.line(&format!("ID: {}", detail.row.id));
                let mut rows: Vec<Vec<String>> = detail.fields.iter().map(|f| vec![if f.label.is_empty() { f.name.clone() } else { f.label.clone() }, shown(&f.value, f.secret)]).collect();
                rows.extend(detail.urls.iter().map(|u| vec!["Website".into(), u.clone()]));
                rows.extend(detail.variables.iter().flatten().map(|v| vec![v.key.clone(), shown(&v.value, v.secret.unwrap_or(true))]));
                self.table(None, rows);
                let hidden = detail.fields.iter().any(|f| f.secret) || detail.variables.iter().flatten().any(|v| v.secret.unwrap_or(true));
                if !reveal && hidden {
                    self.console.eprint(&format!("Hidden values: add --reveal, or read one with vsp read vs://{}/{}/<field>.\n", detail.row.vault, detail.row.title));
                }
                Ok(exit::OK)
            }
            "create" | "new" => self.item_create(rest),
            "edit" | "set" => self.item_edit(rest),
            "delete" | "rm" => self.item_delete(rest),
            "types" => self.item_types(rest),
            _ => Err(VspError::usage(usage)),
        }
    }

    pub fn table(&self, header: Option<&[&str]>, rows: Vec<Vec<String>>) {
        let mut all: Vec<Vec<String>> = header.map(|h| vec![h.iter().map(|s| s.to_string()).collect()]).unwrap_or_default();
        all.extend(rows.into_iter().map(|r| r.into_iter().map(|c| console::printable(&c.replace('\n', " "))).collect()));
        let Some(columns) = all.iter().map(Vec::len).max().filter(|c| *c > 0) else { return };
        let mut widths = vec![0usize; columns];
        for row in &all {
            for (i, cell) in row.iter().enumerate() {
                widths[i] = widths[i].max(cell.chars().count()).min(48);
            }
        }
        for row in &all {
            let cells: Vec<String> = row
                .iter()
                .enumerate()
                .map(|(i, cell)| {
                    let clipped = if cell.chars().count() > 48 { cell.chars().take(47).collect::<String>() + "…" } else { cell.clone() };
                    if i == row.len() - 1 { clipped } else { format!("{clipped:<width$}", width = widths[i]) }
                })
                .collect();
            self.console.line(cells.join("  ").trim_end());
        }
    }

    // ── generate

    fn generate(&self, args: &[String]) -> R<i32> {
        let a = Arguments::new(args, &["kind", "length"], &["list-kinds", "json"], &[])?;
        if a.flag("list-kinds") {
            if a.flag("json") {
                self.print_json(&SecretKind::ALL.iter().map(|k| serde_json::json!({ "kind": k.name(), "summary": k.summary() })).collect::<Vec<_>>())?;
            } else {
                for k in SecretKind::ALL {
                    self.console.line(&format!("{:<13} {}", k.name(), k.summary()));
                }
            }
            return Ok(exit::OK);
        }
        let kind = kind(a.value("kind").as_deref())?;
        let value = kind.generate(a.int("length")?);
        if a.flag("json") {
            self.print_json(&serde_json::json!({ "kind": kind.name(), "value": value }))?;
        } else {
            self.console.line(&value);
        }
        Ok(exit::OK)
    }
}

pub fn kind(name: Option<&str>) -> R<SecretKind> {
    match name {
        None => Ok(SecretKind::Password),
        Some(n) => SecretKind::from_name(n).ok_or_else(|| VspError::usage(format!("Unknown kind “{n}”. Kinds: {}.", SecretKind::ALL.iter().map(|k| k.name()).collect::<Vec<_>>().join(", ")))),
    }
}

/// `{{ vs://vault/item/field }}`, spaces inside the braces allowed: each one's byte range and reference.
pub fn placeholders(text: &str) -> Vec<(std::ops::Range<usize>, String)> {
    let re = regex::Regex::new(r"(?i)\{\{\s*(vs://.+?)\s*\}\}").expect("pattern");
    re.captures_iter(text).filter_map(|c| Some((c.get(0)?.range(), c.get(1)?.as_str().to_string()))).collect()
}

pub fn sorted_value(v: serde_json::Value) -> serde_json::Value {
    match v {
        serde_json::Value::Object(m) => {
            let ordered: BTreeMap<String, serde_json::Value> = m.into_iter().map(|(k, v)| (k, sorted_value(v))).collect();
            serde_json::Value::Object(ordered.into_iter().collect())
        }
        serde_json::Value::Array(a) => serde_json::Value::Array(a.into_iter().map(sorted_value).collect()),
        other => other,
    }
}

/// "14:05" in local time, from an ISO 8601 UTC time.
pub fn local_time(iso: &str) -> String {
    let parse = || -> Option<i64> {
        let (date, time) = iso.trim_end_matches('Z').split_once('T')?;
        let d: Vec<i64> = date.split('-').map(|p| p.parse().ok()).collect::<Option<_>>()?;
        let t: Vec<i64> = time.split(':').map(|p| p.split('.').next().unwrap_or("0").parse().ok()).collect::<Option<_>>()?;
        let (y, m, day) = (d[0] - i64::from(d[1] <= 2), d[1], d[2]);
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + day - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        Some((era * 146_097 + doe - 719_468) * 86_400 + t[0] * 3600 + t[1] * 60 + t.get(2).copied().unwrap_or(0))
    };
    let Some(unix) = parse() else { return iso.into() };
    // SAFETY: localtime_r fills the zeroed tm from a valid time_t.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let t = unix as libc::time_t;
    if unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
        return iso.into();
    }
    format!("{:02}:{:02}", tm.tm_hour, tm.tm_min)
}

/// Files with values in them: written atomically, readable only by you unless `mode` says otherwise. Never through a
/// symbolic link.
pub fn write_secret_file(path: &std::path::Path, text: &str, mode: u32) -> R<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let random: String = pass_core::encoding::random::<3>().iter().map(|b| format!("{b:02x}")).collect();
    let temp = path.with_file_name(format!(".{name}.vsp-{random}"));
    let written = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&temp).and_then(|mut f| f.write_all(text.as_bytes()));
    if written.is_err() {
        let _ = std::fs::remove_file(&temp);
        return Err(VspError::failed(format!("Can't write {}.", path.display())));
    }
    std::fs::rename(&temp, path).map_err(|e| {
        let _ = std::fs::remove_file(&temp);
        VspError::failed(format!("Can't write {}: {e}", path.display()))
    })
}

pub fn help() -> String {
    format!(
        "vsp {VERSION} · VaultSpec Pass on the command line

Every command that reads or changes your vault goes through the Pass app on this computer and asks you to approve
it once per terminal session (10 minutes).

Secret references look like vs://<vault>/<item>/<field>, for example vs://Work/Stripe/credential.
Names ignore case; IDs work too. For an Environment item the field is the variable's name.

Every command takes --json, except run, inject, completion and help.

Commands
  signin                         Approve this terminal now
  signout                        End this terminal's approval
  status                         Signed in, locked, approved?
  read <ref> [-n]                Print one value
  run [--env-file F]… -- <cmd>   Run a command with references resolved into its environment.
                                 Values in env files and in the current environment that are references
                                 are replaced; secret values are masked in the output (--no-masking to keep a TTY).
  inject [-i in] [-o out]        Fill {{{{ vs://… }}}} placeholders in a template (stdin → stdout by default)
  item list [--vault V] [--type T] [--query Q] [--json]
  item get <vault>/<item> [--field NAME] [--reveal] [--json]
  item create --type T --title X [--vault V] [--url U]… [KEY=VALUE…]   (VALUE \"-\" reads stdin)
  item edit <vault>/<item> [--title X] [--url U]… [KEY=VALUE…]      (empty VALUE clears a field)
  item delete <vault>/<item>     Asks you every time
  item types [TYPE]              Item types and their field names
  totp <vault>/<item>            The current one-time code
  generate [--kind K] [--length N]   A new random value (--list-kinds)

SSH and git
  ssh list [--json]              SSH keys in your vault, with fingerprints
  git signing status|setup|off   setup [--key NAME] [--tags]: sign commits with a key from Pass

  completion zsh|bash|fish       Shell completions, e.g. vsp completion bash > ~/.local/share/bash-completion/completions/vsp

Environments (projects' KEY=value sets)
  env import <.env> --title T [--vault V] [--project P] [--stage S] [--refs-out .env.vsp]
  env link [<vault>/<item>] [--dir D] [--force]   Record this project's item in .vsp.toml, or show it.
                                 The commands below then take . for it, or no item where that's clear.
  env get [<vault>/<item>] [KEY…] [--refs]
  env set <vault>/<item> KEY=VALUE… [--secret | --plain]     (VALUE \"-\" reads it from stdin)
  env generate [<vault>/<item>] KEY [--kind K] [--length N] [--print]
  env write [<vault>/<item>] [--path .env] [--force] [--add-gitignore]
  env mount [<vault>/<item>] [--path .env]   Pass fills the file each time an app reads it, once you allow that
                                 app; nothing is written to disk. env unmount [--path .env], env mounts: the list.

Checking a project
  scan [folder] [--json]         Finds secrets written in plain text. Nothing leaves this computer.
                                 Exits 1 if it finds any.

For coding agents
  mcp                            The MCP server, started by Claude Code, Cursor and others.
                                 Set it up in Pass ▸ Settings ▸ Developer.

Exit codes: 0 ok, 1 failed, 2 usage, 3 Pass not available, 4 declined, locked or signed out.

"
    )
}
