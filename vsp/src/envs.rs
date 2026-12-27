//! `vsp env …`: Environment items, a project's KEY=value set kept in the vault.

use pass_core::control::{ItemDetail, Method, Params, Variable};
use pass_core::env::{self, SecretRef};
use serde::Serialize;
use serde_json::json;

use crate::args::{Arguments, locate};
use crate::console::{R, VspError, exit};
use crate::project::{self, IgnoreStatus, ProjectLink};
use crate::{Vsp, kind, write_secret_file};

fn reference(vault: &str, item: &str, field: &str) -> String {
    SecretRef { vault: vault.into(), item: item.into(), field: field.into() }.to_string()
}

/// ".env.staging" → "staging", ".env.production.local" → "production", ".env" → "development".
pub fn stage_from_file_name(name: &str) -> String {
    name.split('.').find(|p| !p.is_empty() && *p != "env" && *p != "local").unwrap_or("development").to_string()
}

impl Vsp {
    pub(crate) fn env(&self, args: &[String]) -> R<i32> {
        let usage = "vsp env import|link|get|set|generate|write|mount|unmount|mounts …";
        let Some(sub) = args.first() else { return Err(VspError::usage(usage)) };
        let rest = &args[1..];
        match sub.as_str() {
            "import" => self.env_import(rest),
            "get" | "show" => self.env_get(rest),
            "set" => self.env_set(rest),
            "generate" | "gen" => self.env_generate(rest),
            "write" | "export" => self.env_write(rest),
            "link" => self.env_link(rest),
            "mount" => self.env_mount(rest),
            "unmount" => self.env_unmount(rest),
            "mounts" => self.env_mounts(rest),
            _ => Err(VspError::usage(usage)),
        }
    }

    /// The item a command names; `.` or nothing is the project's linked Environment item.
    pub fn env_params(&self, locator: Option<&str>) -> R<Params> {
        if let Some(l) = locator.filter(|l| *l != ".") {
            return locate(l);
        }
        let link = project::find(&self.console.cwd).map(|f| ProjectLink::load(&f)).transpose()?.flatten();
        let link = link.ok_or_else(|| VspError::usage("This project isn't linked to an Environment item. Name one, or run: vsp env link <vault>/<item>"))?;
        Ok(Params { vault: Some(link.vault_id), item: Some(link.item_id), ..Default::default() })
    }

    pub fn env_item(&self, params: Params) -> R<ItemDetail> {
        let detail = self.call(Method::Item, params)?.item.ok_or_else(|| VspError::failed("No item."))?;
        if detail.variables.is_none() {
            return Err(VspError::failed(format!("“{}” isn't an Environment item.", detail.row.title)));
        }
        Ok(detail)
    }

    /// Reads a .env file into a new Environment item and writes a `.env.vsp` of references beside it, which is safe
    /// to commit and works with `vsp run --env-file .env.vsp`.
    fn env_import(&self, args: &[String]) -> R<i32> {
        let a = Arguments::new(args, &["title", "vault", "project", "stage", "refs-out"], &["no-refs", "force", "json"], &[])?;
        a.expect(1..=1, "vsp env import <.env> --title T [--vault V] [--project P] [--stage S] [--refs-out .env.vsp] [--json]")?;
        let file = &a.positional[0];
        let path = self.console.path(file);
        let text = std::fs::read_to_string(&path).map_err(|_| VspError::failed(format!("Can't read {file}.")))?;
        let parsed = env::parse_dotenv(&text);
        if parsed.variables.is_empty() {
            return Err(VspError::failed(format!("{file} has no variables.")));
        }
        if !parsed.invalid_lines.is_empty() {
            let n = parsed.invalid_lines.iter().map(|l| l.to_string()).collect::<Vec<_>>().join(", ");
            self.console.warn(&format!("Skipped line{} {n} of {file}: not KEY=value.", if parsed.invalid_lines.len() == 1 { "" } else { "s" }));
        }
        let dir = path.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| self.console.cwd.clone());
        let project = a.value("project").unwrap_or_else(|| dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default());
        let stage = a.value("stage").unwrap_or_else(|| stage_from_file_name(&path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()));
        let title = a.value("title").unwrap_or_else(|| [project.as_str(), stage.as_str()].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(" "));
        let refs_path = a.value("refs-out").map(|r| self.console.path(&r)).unwrap_or_else(|| dir.join(".env.vsp"));
        let refs_name = refs_path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let write_refs = !a.flag("no-refs");
        if write_refs && refs_path.exists() && !a.flag("force") {
            return Err(VspError::failed(format!("{refs_name} already exists. Add --force to replace it, --refs-out to pick another name, or --no-refs.")));
        }
        let variables: Vec<Variable> = parsed.variables.iter().map(|(k, v)| Variable::new(k, v, Some(env::looks_secret(k, v)))).collect();
        let answer = self.call(Method::EnvCreate, Params { vault: a.value("vault"), variables: Some(variables.clone()), title: Some(title), project: Some(project), stage: Some(stage), ..Default::default() })?;
        let row = answer.item.map(|d| d.row).ok_or_else(|| VspError::failed("VaultSpec Pass didn't return the new item."))?;
        let hidden = variables.iter().filter(|v| v.secret.unwrap_or(true)).count();
        let say = |t: &str| {
            if !a.flag("json") {
                self.console.line(t)
            }
        };
        say(&format!("Saved {} variable{} to “{}” in {} ({hidden} hidden).", variables.len(), if variables.len() == 1 { "" } else { "s" }, row.title, row.vault));
        if write_refs {
            let lines: Vec<(String, String)> = parsed.variables.iter().map(|(k, _)| (k.clone(), reference(&row.vault, &row.title, k))).collect();
            let header1 = format!("References to “{}” in VaultSpec Pass. Safe to commit: there are no values here.", row.title);
            let header2 = format!("Run with: vsp run --env-file {refs_name} -- <command>");
            write_secret_file(&refs_path, &env::write_dotenv(&lines, &[&header1, &header2]), 0o644)?;
            say(&format!("Wrote {refs_name}. Try: vsp run --env-file {refs_name} -- env"));
        }
        if a.flag("json") {
            self.print_json(&json!({
                "item": row,
                "variables": variables.iter().map(|v| json!({"key": v.key, "secret": v.secret.unwrap_or(true)})).collect::<Vec<_>>(),
                "refsFile": write_refs.then(|| refs_path.to_string_lossy().into_owned()),
                "skippedLines": parsed.invalid_lines,
            }))?;
        }
        say(&format!("You can delete {file} now, or keep it ignored by git."));
        Ok(exit::OK)
    }

    fn env_get(&self, args: &[String]) -> R<i32> {
        let a = Arguments::new(args, &[], &["json", "refs"], &[])?;
        let detail = self.env_item(self.env_params(a.positional.first().map(String::as_str))?)?;
        let keys: Vec<String> = a.positional.iter().skip(1).cloned().collect();
        let mut variables = detail.variables.clone().unwrap_or_default();
        if !keys.is_empty() {
            let missing: Vec<&str> = keys.iter().filter(|k| !variables.iter().any(|v| &v.key == *k)).map(String::as_str).collect();
            if !missing.is_empty() {
                return Err(VspError::failed(format!("“{}” has no {}.", detail.row.title, missing.join(", "))));
            }
            variables = keys.iter().filter_map(|k| variables.iter().find(|v| &v.key == k).cloned()).collect();
        }
        if a.flag("refs") {
            variables = variables.iter().map(|v| Variable::new(&v.key, &reference(&detail.row.vault, &detail.row.title, &v.key), Some(false))).collect();
        }
        if a.flag("json") {
            self.print_json(&variables)?;
        } else if keys.len() == 1 && !a.flag("refs") {
            self.console.line(&variables[0].value);
        } else {
            let pairs: Vec<(String, String)> = variables.iter().map(|v| (v.key.clone(), v.value.clone())).collect();
            self.console.print(&env::write_dotenv(&pairs, &[]));
        }
        Ok(exit::OK)
    }

    fn env_set(&self, args: &[String]) -> R<i32> {
        let a = Arguments::new(args, &[], &["secret", "plain", "json"], &[])?;
        if a.positional.len() < 2 {
            return Err(VspError::usage("Usage: vsp env set <vault>/<item> KEY=VALUE… [--secret | --plain] [--json] (. is the linked item)"));
        }
        if a.flag("secret") && a.flag("plain") {
            return Err(VspError::usage("Use --secret or --plain, not both."));
        }
        let secret = if a.flag("secret") { Some(true) } else if a.flag("plain") { Some(false) } else { None };
        let pairs = a.positional[1..].to_vec();
        for pair in &pairs {
            let key = pair.split_once('=').map(|(k, _)| k).ok_or_else(|| VspError::usage(format!("“{pair}” isn't KEY=VALUE.")))?;
            if !env::is_valid_key(key) {
                return Err(VspError::usage(format!("“{key}” isn't a valid name: letters, digits, _ . - and not starting with a digit.")));
            }
        }
        // In the order given.
        let values = self.assignments(&pairs)?;
        let variables: Vec<Variable> = pairs.iter().filter_map(|p| p.split_once('=')).map(|(k, _)| Variable { key: k.into(), value: values[k].clone(), secret }).collect();
        let params = self.env_params(Some(&a.positional[0]))?;
        let answer = self.call(Method::EnvSet, Params { variables: Some(variables.clone()), ..params })?;
        let keys: Vec<String> = variables.iter().map(|v| v.key.clone()).collect();
        if a.flag("json") {
            self.print_json(&json!({ "item": answer.item.map(|d| d.row), "keys": keys }))?;
            return Ok(exit::OK);
        }
        let title = answer.item.map(|d| d.row.title).unwrap_or_else(|| a.positional[0].clone());
        self.console.line(&format!("Updated {} in “{title}”.", keys.join(", ")));
        Ok(exit::OK)
    }

    fn env_generate(&self, args: &[String]) -> R<i32> {
        let a = Arguments::new(args, &["kind", "length"], &["print", "json"], &[])?;
        a.expect(1..=2, "vsp env generate [<vault>/<item>] KEY [--kind K] [--length N] [--print] [--json]")?;
        let key = a.positional.last().cloned().unwrap_or_default();
        let locator = (a.positional.len() == 2).then(|| a.positional[0].clone());
        if !env::is_valid_key(&key) {
            return Err(VspError::usage(format!("“{key}” isn't a valid name.")));
        }
        let kind = kind(a.value("kind").as_deref())?;
        let value = kind.generate(a.int("length")?);
        let params = self.env_params(locator.as_deref())?;
        let answer = self.call(Method::EnvSet, Params { variables: Some(vec![Variable::new(&key, &value, Some(true))]), ..params })?;
        let row = answer.item.map(|d| d.row);
        let refers = row.as_ref().map(|r| reference(&r.vault, &r.title, &key));
        if a.flag("json") {
            #[derive(Serialize)]
            struct Out<'a> {
                item: Option<pass_core::control::ItemRow>,
                key: &'a str,
                kind: &'a str,
                reference: Option<String>,
                value: Option<&'a str>,
            }
            self.print_json(&Out { item: row, key: &key, kind: kind.name(), reference: refers, value: a.flag("print").then_some(value.as_str()) })?;
            return Ok(exit::OK);
        }
        if a.flag("print") {
            self.console.line(&value);
        } else {
            let title = row.as_ref().map(|r| r.title.clone()).or(locator).unwrap_or_else(|| "the linked item".into());
            self.console.line(&format!("Saved a new {} as {key} in “{title}”.", kind.name()));
            if let Some(r) = refers {
                self.console.line(&format!("Reference: {r}"));
            }
        }
        Ok(exit::OK)
    }

    /// Writes the values to a real .env file, for tools that can't use `vsp run`. Refuses a path git would commit.
    fn env_write(&self, args: &[String]) -> R<i32> {
        let a = Arguments::new(args, &["path"], &["force", "add-gitignore", "json"], &[])?;
        a.expect(0..=1, "vsp env write [<vault>/<item>] [--path .env] [--force] [--add-gitignore] [--json]")?;
        let params = self.env_params(a.positional.first().map(String::as_str))?;
        let path = a.value("path").unwrap_or_else(|| ".env".into());
        let file = self.console.path(&path);
        if file.exists() && !a.flag("force") {
            return Err(VspError::failed(format!("{path} already exists. Add --force to replace it.")));
        }
        let mut gitignore_updated = false;
        match project::ignore_status(&file) {
            IgnoreStatus::NotRepository | IgnoreStatus::Ignored => {}
            IgnoreStatus::Tracked => return Err(VspError::failed(format!("{path} is tracked by git, so its values would be committed. Pick another --path."))),
            IgnoreStatus::NotIgnored => {
                if !a.flag("add-gitignore") {
                    return Err(VspError::failed(format!("git doesn't ignore {path}, so its values could be committed. Add it to .gitignore, or run again with --add-gitignore.")));
                }
                let ignore = project::add_to_gitignore(&file)?;
                gitignore_updated = true;
                self.console.eprint(&format!("Added {} to {}.\n", file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(), ignore.display()));
            }
        }
        let detail = self.env_item(params)?;
        let variables = detail.variables.clone().unwrap_or_default();
        let pairs: Vec<(String, String)> = variables.iter().map(|v| (v.key.clone(), v.value.clone())).collect();
        let header = format!("From “{}” in VaultSpec Pass ({}). Don't commit this file.", detail.row.title, detail.row.vault);
        write_secret_file(&file, &env::write_dotenv(&pairs, &[&header]), 0o600)?;
        if a.flag("json") {
            self.print_json(&json!({ "item": detail.row, "path": file, "keys": variables.iter().map(|v| &v.key).collect::<Vec<_>>(), "gitignoreUpdated": gitignore_updated }))?;
            return Ok(exit::OK);
        }
        self.console.line(&format!("Wrote {} variable{} to {path} (readable only by you).", variables.len(), if variables.len() == 1 { "" } else { "s" }));
        Ok(exit::OK)
    }

    /// `vsp env mount`: makes the file a pipe that Pass fills from the item each time a program reads it, once you
    /// allow that program's app. The values never reach the disk.
    fn env_mount(&self, args: &[String]) -> R<i32> {
        let a = Arguments::new(args, &["path"], &["json"], &[])?;
        a.expect(0..=1, "vsp env mount [<vault>/<item>] [--path .env] [--json]")?;
        let mut params = self.env_params(a.positional.first().map(String::as_str))?;
        let shown = a.value("path").unwrap_or_else(|| ".env".into());
        let file = self.console.path(&shown);
        params.path = Some(file.to_string_lossy().into_owned());
        let mounts = self.call(Method::EnvMount, params)?.mounts.unwrap_or_default();
        let row = mounts.iter().find(|m| std::path::Path::new(&m.path) == file).ok_or_else(|| VspError::failed("VaultSpec Pass didn't mount it."))?;
        if a.flag("json") {
            self.print_json(row)?;
            return Ok(exit::OK);
        }
        self.console.line(&format!("{shown} now comes from “{}”. Each app that reads it asks you first; nothing is written to disk.", row.title));
        self.console.line("It works while VaultSpec Pass is running. Stop with: vsp env unmount");
        Ok(exit::OK)
    }

    fn env_unmount(&self, args: &[String]) -> R<i32> {
        let a = Arguments::new(args, &["path"], &["json"], &[])?;
        a.expect(0..=0, "vsp env unmount [--path .env] [--json]")?;
        let shown = a.value("path").unwrap_or_else(|| ".env".into());
        let file = self.console.path(&shown);
        let mounts = self.call(Method::EnvUnmount, Params { path: Some(file.to_string_lossy().into_owned()), ..Default::default() })?.mounts.unwrap_or_default();
        if a.flag("json") {
            self.print_json(&mounts)?;
            return Ok(exit::OK);
        }
        self.console.line(&format!("Unmounted {shown}."));
        Ok(exit::OK)
    }

    fn env_mounts(&self, args: &[String]) -> R<i32> {
        let a = Arguments::new(args, &[], &["json"], &[])?;
        a.expect(0..=0, "vsp env mounts [--json]")?;
        let mounts = self.call(Method::EnvMounts, Params::default())?.mounts.unwrap_or_default();
        if a.flag("json") {
            self.print_json(&mounts)?;
            return Ok(exit::OK);
        }
        if mounts.is_empty() {
            self.console.line("Nothing is mounted. Try: vsp env mount <vault>/<item> --path .env");
        }
        for m in &mounts {
            self.console.line(&format!("{}  ← “{}”", m.path, m.title));
        }
        Ok(exit::OK)
    }

    /// `vsp env link`: records the project's Environment item in `.vsp.toml`, or shows it.
    fn env_link(&self, args: &[String]) -> R<i32> {
        let a = Arguments::new(args, &["dir"], &["force", "json"], &[])?;
        a.expect(0..=1, "vsp env link [<vault>/<item>] [--dir D] [--force] [--json]")?;
        let dir = a.value("dir").map(|d| self.console.path(&d));
        let show = |link: &ProjectLink, file: &std::path::Path| self.print_json(&json!({ "file": file, "vault": link.vault, "item": link.item, "vaultId": link.vault_id, "itemId": link.item_id }));
        let Some(locator) = a.positional.first() else {
            let file = project::find(dir.as_deref().unwrap_or(&self.console.cwd));
            let link = file.as_ref().map(|f| ProjectLink::load(f)).transpose()?.flatten();
            let (Some(file), Some(link)) = (file, link) else {
                return Err(VspError::failed("This project isn't linked. Run: vsp env link <vault>/<item>"));
            };
            if a.flag("json") {
                show(&link, &file)?;
            } else {
                self.console.line(&format!("Linked to “{}” in {} ({}).", link.item, link.vault, file.display()));
            }
            return Ok(exit::OK);
        };
        let file = dir.or_else(|| project::git_root(&self.console.cwd)).unwrap_or_else(|| self.console.cwd.clone()).join(project::FILE_NAME);
        let link = ProjectLink::of(&self.env_item(locate(locator)?)?.row);
        if file.exists() && !a.flag("force")
            && let Some(current) = ProjectLink::load(&file)?
            && current.item_id != link.item_id
        {
            return Err(VspError::failed(format!("{} links to “{}” in {}. Add --force to change it.", file.display(), current.item, current.vault)));
        }
        link.save(&file)?;
        if a.flag("json") {
            show(&link, &file)?;
            return Ok(exit::OK);
        }
        self.console.line(&format!("Linked this project to “{}” in {}. {} is safe to commit.", link.item, link.vault, file.display()));
        self.console.line("Now: vsp env get, vsp env write, vsp env set . KEY=VALUE");
        Ok(exit::OK)
    }
}
