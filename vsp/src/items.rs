//! `vsp item create/edit/delete/types`, `vsp ssh`, `vsp git signing` and `vsp completion`.

use std::collections::BTreeMap;

use pass_core::control::data::{creatable, find_type};
use pass_core::control::{Method, Params, SshKeyRow};
use pass_core::env::SecretKind;
use pass_core::payload::ItemType;
use serde::Serialize;

use crate::args::{Arguments, locate};
use crate::console::{R, VspError, exit};
use crate::Vsp;

impl Vsp {
    /// `KEY=VALUE` arguments. A value of `-` is read from standard input (once), which keeps it out of shell history.
    pub fn assignments<'a>(&self, args: impl IntoIterator<Item = &'a String>) -> R<BTreeMap<String, String>> {
        let mut out = BTreeMap::new();
        let mut used_input = false;
        for pair in args {
            let Some(eq) = pair.find('=').filter(|e| *e > 0) else {
                return Err(VspError::usage(format!("“{pair}” isn't KEY=VALUE.")));
            };
            let key = pair[..eq].to_string();
            let mut value = pair[eq + 1..].to_string();
            if value == "-" {
                if used_input {
                    return Err(VspError::usage("Only one value can come from standard input."));
                }
                used_input = true;
                value = self.console.input_text();
                if value.ends_with("\r\n") {
                    value.truncate(value.len() - 2);
                } else if value.ends_with('\n') {
                    value.pop();
                }
            }
            if out.contains_key(&key) {
                return Err(VspError::usage(format!("{key} is given twice.")));
            }
            out.insert(key, value);
        }
        Ok(out)
    }

    /// A reminder when a secret was typed on the command line.
    fn warn_about_history(&self, fields: &BTreeMap<String, String>, kind: Option<ItemType>, raw: &[String]) {
        let secret: Vec<&str> = kind.map(|t| t.fields().iter().filter(|f| f.kind.is_secret()).map(|f| f.key).collect()).unwrap_or_default();
        let typed = raw.iter().find_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            (secret.contains(&key) && value != "-" && !fields.get(key).map(String::is_empty).unwrap_or(true)).then(|| key.to_string())
        });
        if let Some(key) = typed {
            self.console.warn(&format!("{key} is now in your shell history. Next time use {key}=- and type or pipe it in."));
        }
    }

    pub(crate) fn item_create(&self, args: &[String]) -> R<i32> {
        let a = Arguments::new(args, &["type", "title", "vault", "url"], &["json"], &[])?;
        let type_name = a.value("type").ok_or_else(|| VspError::usage("Usage: vsp item create --type T --title X [--vault V] [--url U]… [KEY=VALUE…]. See vsp item types."))?;
        let fields = self.assignments(&a.positional)?;
        let urls = a.values("url");
        let answer = self.call(Method::ItemCreate, Params { vault: a.value("vault"), kind: Some(type_name), title: a.value("title"), fields: Some(fields.clone()), urls: (!urls.is_empty()).then_some(urls), ..Default::default() })?;
        let detail = answer.item.ok_or_else(|| VspError::failed("VaultSpec Pass didn't return the new item."))?;
        self.warn_about_history(&fields, ItemType::from_wire(&detail.row.kind), &a.positional);
        if a.flag("json") {
            self.print_json(&detail.row)?;
        } else {
            self.console.line(&format!("Added “{}” ({}) to {}. ID: {}", detail.row.title, detail.row.kind, detail.row.vault, detail.row.id));
        }
        Ok(exit::OK)
    }

    pub(crate) fn item_edit(&self, args: &[String]) -> R<i32> {
        let a = Arguments::new(args, &["title", "url"], &["json", "clear-urls"], &[])?;
        let locator = a.positional.first().ok_or_else(|| VspError::usage("Usage: vsp item edit <vault>/<item> [--title X] [--url U]… [--clear-urls] [KEY=VALUE…]"))?;
        let raw = a.positional[1..].to_vec();
        let fields = self.assignments(&raw)?;
        let mut urls = Some(a.values("url"));
        if urls.as_ref().is_some_and(Vec::is_empty) {
            urls = a.flag("clear-urls").then(Vec::new);
        }
        let target = locate(locator)?;
        let answer = self.call(Method::ItemEdit, Params { title: a.value("title"), fields: (!fields.is_empty()).then(|| fields.clone()), urls: urls.clone(), ..target })?;
        let detail = answer.item.ok_or_else(|| VspError::failed("VaultSpec Pass didn't return the item."))?;
        self.warn_about_history(&fields, ItemType::from_wire(&detail.row.kind), &raw);
        if a.flag("json") {
            self.print_json(&detail.row)?;
            return Ok(exit::OK);
        }
        let mut changed: Vec<String> = fields.keys().cloned().collect();
        if a.value("title").is_some() {
            changed.push("title".into());
        }
        if urls.is_some() {
            changed.push("websites".into());
        }
        self.console.line(&format!("Updated {} in “{}”.", changed.join(", "), detail.row.title));
        Ok(exit::OK)
    }

    pub(crate) fn item_delete(&self, args: &[String]) -> R<i32> {
        let a = Arguments::new(args, &[], &["json"], &[])?;
        a.expect(1..=1, "vsp item delete <vault>/<item>")?;
        let row = self.call(Method::ItemDelete, locate(&a.positional[0])?)?.deleted.ok_or_else(|| VspError::failed("VaultSpec Pass didn't confirm the deletion."))?;
        if a.flag("json") {
            self.print_json(&row)?;
        } else {
            self.console.line(&format!("Deleted “{}” from {}.", row.title, row.vault));
        }
        Ok(exit::OK)
    }

    pub(crate) fn item_types(&self, args: &[String]) -> R<i32> {
        #[derive(Serialize)]
        struct FieldOut {
            key: String,
            label: String,
            secret: bool,
        }
        #[derive(Serialize)]
        struct TypeOut {
            #[serde(rename = "type")]
            kind: String,
            name: String,
            fields: Vec<FieldOut>,
        }
        let out = |t: ItemType| TypeOut {
            kind: t.wire().into(),
            name: t.label().into(),
            fields: t.fields().iter().map(|f| FieldOut { key: f.key.into(), label: f.label.into(), secret: f.kind.is_secret() }).chain([FieldOut { key: "notes".into(), label: "Notes".into(), secret: false }]).collect(),
        };
        let a = Arguments::new(args, &[], &["json"], &[])?;
        a.expect(0..=1, "vsp item types [TYPE] [--json]")?;
        if let Some(name) = a.positional.first() {
            let t = find_type(name).ok_or_else(|| VspError::usage(format!("Unknown type “{name}”. See vsp item types.")))?;
            if a.flag("json") {
                self.print_json(&out(t))?;
                return Ok(exit::OK);
            }
            self.console.line(&format!("{} ({})", t.label(), t.wire()));
            let mut rows: Vec<Vec<String>> = t.fields().iter().map(|f| vec![f.key.into(), f.label.into(), if f.kind.is_secret() { "hidden".into() } else { String::new() }]).collect();
            rows.push(vec!["notes".into(), "Notes".into(), String::new()]);
            if t == ItemType::Login {
                rows.push(vec!["--url".into(), "Website (repeat for more)".into(), String::new()]);
            }
            if t == ItemType::Environment {
                rows.push(vec![String::new(), "Variables: use vsp env set".into(), String::new()]);
            }
            self.table(Some(&["FIELD", "LABEL", ""]), rows);
        } else if a.flag("json") {
            self.print_json(&creatable().map(out).collect::<Vec<_>>())?;
        } else {
            self.table(Some(&["TYPE", "NAME", "FIELDS"]), creatable().map(|t| vec![t.wire().into(), t.label().into(), t.fields().iter().map(|f| f.key).collect::<Vec<_>>().join(" ")]).collect());
        }
        Ok(exit::OK)
    }

    // ── SSH

    pub(crate) fn ssh(&self, args: &[String]) -> R<i32> {
        if !matches!(args.first().map(String::as_str), Some("list" | "ls")) {
            return Err(VspError::usage("vsp ssh list [--json]"));
        }
        let a = Arguments::new(&args[1..], &[], &["json"], &[])?;
        a.expect(0..=0, "vsp ssh list [--json]")?;
        let keys = self.call(Method::SshKeys, Params::default())?.ssh_keys.unwrap_or_default();
        if a.flag("json") {
            self.print_json(&keys)?;
        } else if keys.is_empty() {
            self.console.line("No SSH keys in your vault yet. Add an SSH Key item in Pass.");
        } else {
            self.table(Some(&["VAULT", "TITLE", "TYPE", "FINGERPRINT"]), keys.iter().map(|k| vec![k.row.vault.clone(), k.row.title.clone(), k.key_type.clone(), k.fingerprint.clone()]).collect());
        }
        Ok(exit::OK)
    }

    // ── Git signing

    pub(crate) fn git(&self, args: &[String]) -> R<i32> {
        let usage = "vsp git signing status|setup|off";
        if args.first().map(String::as_str) != Some("signing") {
            return Err(VspError::usage(usage));
        }
        let mut rest = args[1..].to_vec();
        if rest.first().is_some_and(|r| r.starts_with('-')) {
            rest.insert(0, "status".into());
        }
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Out {
            enabled: bool,
            signs_tags: bool,
            public_key: Option<String>,
            fingerprint: Option<String>,
            other_setup: Option<String>,
        }
        let status = || self.signing.status().map_err(VspError::failed);
        let print_status = || -> R<()> {
            let s = status()?;
            self.print_json(&Out { enabled: s.enabled, signs_tags: s.signs_tags, fingerprint: s.public_key.as_deref().and_then(pass_core::sshkey::fingerprint), public_key: s.public_key, other_setup: s.other_setup })
        };
        let sub = rest.first().cloned().unwrap_or_else(|| "status".into());
        let tail = if rest.is_empty() { &[][..] } else { &rest[1..] };
        match sub.as_str() {
            "status" => {
                let a = Arguments::new(tail, &[], &["json"], &[])?;
                if a.flag("json") {
                    print_status()?;
                    return Ok(exit::OK);
                }
                let s = status()?;
                if s.enabled {
                    self.console.line(&format!("Git signs {} with your key from VaultSpec Pass.", if s.signs_tags { "commits and tags" } else { "commits" }));
                    if let Some(f) = s.public_key.as_deref().and_then(pass_core::sshkey::fingerprint) {
                        self.console.line(&format!("Key: {f}"));
                    }
                } else {
                    self.console.line(s.other_setup.as_deref().unwrap_or("Git doesn't sign commits with VaultSpec Pass. Turn it on with: vsp git signing setup"));
                }
                Ok(exit::OK)
            }
            "setup" | "on" => {
                let a = Arguments::new(tail, &["key"], &["tags", "json"], &[])?;
                a.expect(0..=0, "vsp git signing setup [--key NAME] [--tags] [--json]")?;
                let keys = self.call(Method::SshKeys, Params::default())?.ssh_keys.unwrap_or_default();
                let key = pick(&keys, a.value("key").as_deref())?;
                self.signing.enable(&key.public_key, a.flag("tags")).map_err(VspError::failed)?;
                if !a.flag("json") {
                    self.console.line(&format!("Git now signs {} with “{}” ({}).", if a.flag("tags") { "commits and tags" } else { "commits" }, key.row.title, key.fingerprint));
                }
                if !self.signing.socket_path.exists() {
                    self.console.warn("The SSH agent isn't on yet, so signing will fail. Turn it on in Pass ▸ Settings ▸ SSH Agent.");
                }
                if a.flag("json") {
                    print_status()?;
                } else {
                    self.console.line("Upload the public key to GitHub as a signing key so commits show as Verified.");
                }
                Ok(exit::OK)
            }
            "off" => {
                let a = Arguments::new(tail, &[], &["json"], &[])?;
                self.signing.disable().map_err(VspError::failed)?;
                if a.flag("json") {
                    print_status()?;
                } else {
                    self.console.line("Git no longer signs with VaultSpec Pass. Any earlier signing setup is back.");
                }
                Ok(exit::OK)
            }
            _ => Err(VspError::usage(usage)),
        }
    }

    // ── Completions

    pub(crate) fn completion(&self, args: &[String]) -> R<i32> {
        let a = Arguments::new(args, &[], &[], &[])?;
        a.expect(1..=1, "vsp completion zsh|bash|fish")?;
        let script = completion_script(&a.positional[0]).ok_or_else(|| VspError::usage("Shells: zsh, bash, fish."))?;
        self.console.print(&script);
        Ok(exit::OK)
    }
}

pub fn pick<'a>(keys: &'a [SshKeyRow], name: Option<&str>) -> R<&'a SshKeyRow> {
    if keys.is_empty() {
        return Err(VspError::failed("There are no SSH keys in your vault. Add an SSH Key item in Pass first."));
    }
    if let Some(name) = name {
        let lower = name.to_lowercase();
        let matches: Vec<&SshKeyRow> = keys
            .iter()
            .filter(|k| k.row.id == name || k.fingerprint == name || k.row.title.to_lowercase() == lower || format!("{}/{}", k.row.vault, k.row.title).to_lowercase() == lower)
            .collect();
        return match matches.as_slice() {
            [one] => Ok(one),
            [] => Err(VspError::failed(format!("No SSH key “{name}”. See vsp ssh list."))),
            _ => Err(VspError::failed(format!("More than one key is named “{name}”. Use Vault/Title or the ID."))),
        };
    }
    match keys {
        [one] => Ok(one),
        _ => Err(VspError::usage(format!("Choose a key with --key:\n{}", keys.iter().map(|k| format!("  {}/{}", k.row.vault, k.row.title)).collect::<Vec<_>>().join("\n")))),
    }
}

/// Commands and their subcommands, for completions.
pub const COMMANDS: &[(&str, &[&str])] = &[
    ("signin", &[]),
    ("signout", &[]),
    ("status", &[]),
    ("read", &[]),
    ("run", &[]),
    ("inject", &[]),
    ("item", &["list", "get", "create", "edit", "delete", "types"]),
    ("totp", &[]),
    ("generate", &[]),
    ("env", &["import", "link", "get", "set", "generate", "write", "mount", "unmount", "mounts"]),
    ("ssh", &["list"]),
    ("mcp", &[]),
    ("scan", &[]),
    ("git", &["signing"]),
    ("completion", &["zsh", "bash", "fish"]),
    ("help", &[]),
    ("version", &[]),
];

pub fn completion_script(shell: &str) -> Option<String> {
    let commands = COMMANDS.iter().map(|c| c.0).collect::<Vec<_>>().join(" ");
    let kinds = SecretKind::ALL.iter().map(|k| k.name()).collect::<Vec<_>>().join(" ");
    let types = creatable().map(|t| t.wire()).collect::<Vec<_>>().join(" ");
    let with_subs = || COMMANDS.iter().filter(|c| !c.1.is_empty());
    match shell {
        "bash" => {
            let cases = with_subs().map(|(c, s)| format!("            {c}) words=\"{}\" ;;", s.join(" "))).collect::<Vec<_>>().join("\n");
            Some(format!(
                r#"# vsp completions for bash. Add to ~/.bashrc: eval "$(vsp completion bash)"
_vsp() {{
    local cur prev words
    cur="${{COMP_WORDS[COMP_CWORD]}}"
    prev="${{COMP_WORDS[COMP_CWORD-1]}}"
    case "$prev" in
        --kind) COMPREPLY=($(compgen -W "{kinds}" -- "$cur")); return ;;
        --type) COMPREPLY=($(compgen -W "{types}" -- "$cur")); return ;;
        --env-file|-i|-o|--in-file|--out-file|--path|--refs-out) COMPREPLY=($(compgen -f -- "$cur")); return ;;
    esac
    if [ "$COMP_CWORD" -eq 1 ]; then
        COMPREPLY=($(compgen -W "{commands}" -- "$cur")); return
    fi
    if [ "$COMP_CWORD" -eq 2 ]; then
        case "${{COMP_WORDS[1]}}" in
{cases}
            *) words="" ;;
        esac
        COMPREPLY=($(compgen -W "$words" -- "$cur"))
    fi
}}
complete -o default -F _vsp vsp
"#
            ))
        }
        "zsh" => {
            let cases = with_subs().map(|(c, s)| format!("      {c}) _values 'subcommand' {} ;;", s.join(" "))).collect::<Vec<_>>().join("\n");
            Some(format!(
                r#"#compdef vsp
# vsp completions for zsh. Save as _vsp in a folder on your $fpath, or: source <(vsp completion zsh)
_vsp() {{
  case $words[CURRENT-1] in
    --kind) _values 'kind' {kinds}; return ;;
    --type) _values 'type' {types}; return ;;
    --env-file|-i|-o|--in-file|--out-file|--path|--refs-out) _files; return ;;
  esac
  if (( CURRENT == 2 )); then
    _values 'command' {commands}
  elif (( CURRENT == 3 )); then
    case $words[2] in
{cases}
      *) _files ;;
    esac
  else
    _files
  fi
}}
if [[ $zsh_eval_context[-1] == loadautofunc ]]; then _vsp "$@"; else compdef _vsp vsp; fi
"#
            ))
        }
        "fish" => {
            let mut lines = vec!["# vsp completions for fish. Save as ~/.config/fish/completions/vsp.fish".to_string(), "complete -c vsp -f".into()];
            for (c, subs) in COMMANDS {
                lines.push(format!("complete -c vsp -n '__fish_use_subcommand' -a {c}"));
                for s in *subs {
                    lines.push(format!("complete -c vsp -n '__fish_seen_subcommand_from {c}' -a {s}"));
                }
            }
            lines.push(format!("complete -c vsp -l kind -x -a '{kinds}'"));
            lines.push(format!("complete -c vsp -l type -x -a '{types}'"));
            lines.push("complete -c vsp -l env-file -r -F".into());
            Some(lines.join("\n") + "\n")
        }
        _ => None,
    }
}
