//! Mounted .env files (`vsp env mount`): a named pipe that Pass fills from an Environment item each time a program
//! reads it, once you allow that program's app. Nothing is written to disk. An app you allow may read it again for
//! 10 minutes, until Pass locks. The list is kept in `env-mounts.json`; the pipes exist only while Pass runs.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};

use pass_core::control::{self as ctl, Code, EnvMountRow, Failure, Params, clean, now};
use pass_core::env;
use pass_core::envmount::{self, Reader, Server};
use serde::{Deserialize, Serialize};

use crate::control::{EnvMountCheck, EnvMountInfo, EnvReadRequest, data_of, fail, take};
use crate::{PassApp, R, failed};

/// How long an app you allowed may read a mounted file again.
pub const MOUNT_SECONDS: u64 = 10 * 60;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct Saved {
    path: PathBuf,
    vault_id: String,
    item_id: String,
    title: String,
}

#[derive(Default)]
pub(crate) struct Mounts {
    servers: Mutex<HashMap<PathBuf, Server>>,
    /// (file, app pid, app start time) → until.
    approvals: Mutex<HashMap<(PathBuf, i32, u64), u64>>,
    /// One prompt at a time.
    turn: Mutex<()>,
}

impl Mounts {
    pub(crate) fn forget(&self) {
        take(&self.approvals).clear();
    }
}

fn home_short(path: &Path) -> String {
    let home = ctl::home();
    match path.strip_prefix(&home) {
        Ok(rest) => format!("~/{}", rest.display()),
        Err(_) => path.display().to_string(),
    }
}

impl PassApp {
    fn mounts_path(&self) -> PathBuf {
        self.store.dir().join("env-mounts.json")
    }

    fn saved_mounts(&self) -> Vec<Saved> {
        std::fs::read(self.mounts_path()).ok().and_then(|d| serde_json::from_slice(&d).ok()).unwrap_or_default()
    }

    fn save_mounts(&self, list: &[Saved]) -> Result<(), Failure> {
        let data = serde_json::to_vec_pretty(list).map_err(|e| fail(Code::Failed, &e.to_string()))?;
        pass_core::control::browser::write_atomic(&self.mounts_path(), &data).map_err(|e| fail(Code::Failed, &format!("Couldn't save the mounts: {e}")))
    }

    fn row(saved: &Saved) -> EnvMountRow {
        EnvMountRow { path: saved.path.display().to_string(), vault_id: saved.vault_id.clone(), item_id: saved.item_id.clone(), title: saved.title.clone() }
    }

    pub(crate) fn mount_rows(&self) -> Vec<EnvMountRow> {
        self.saved_mounts().iter().map(Self::row).collect()
    }

    /// Serves every saved mount (at launch). One whose place is taken by something else is left alone.
    pub(crate) fn start_mounts(self: &Arc<Self>) {
        for saved in self.saved_mounts() {
            if take(&self.control.mounts.servers).contains_key(&saved.path) {
                continue;
            }
            if !envmount::is_pipe(&saved.path) && (saved.path.symlink_metadata().is_ok() || envmount::create(&saved.path).is_err()) {
                continue;
            }
            self.serve(&saved);
        }
    }

    /// Stops serving, and removes the pipes so nothing waits on them while Pass isn't running.
    pub(crate) fn stop_mounts(&self) {
        for (_, server) in take(&self.control.mounts.servers).drain() {
            server.stop(true);
        }
        self.control.mounts.forget();
    }

    fn serve(self: &Arc<Self>, saved: &Saved) {
        let app: Weak<PassApp> = Arc::downgrade(self);
        let path = saved.path.clone();
        let serve: envmount::Serve = Arc::new(move |reader: Option<Reader>| app.upgrade().and_then(|a| a.answer_read(&path, reader)));
        take(&self.control.mounts.servers).insert(saved.path.clone(), Server::start(saved.path.clone(), serve));
    }

    /// What a reader of a mounted file gets: the variables, if you allow it.
    fn answer_read(&self, path: &Path, reader: Option<Reader>) -> Option<String> {
        let saved = self.saved_mounts().into_iter().find(|s| s.path == path)?;
        if !self.guard().account.is_some() {
            return None;
        }
        let (app_name, program, key) = match &reader {
            Some(r) => (r.app.name.clone(), r.program.clone(), (path.to_path_buf(), r.app.pid, r.app.started)),
            None => ("Unknown app".into(), "a program".into(), (path.to_path_buf(), 0, 0)),
        };
        let unlocked = || self.guard().unlocked.is_some();
        let valid = || key.1 != 0 && take(&self.control.mounts.approvals).get(&key).is_some_and(|until| *until > now());
        let mounts = &self.control.mounts;
        let _turn = take(&mounts.turn);
        if !(unlocked() && valid()) {
            let generation = self.control.generation();
            let request = EnvReadRequest { app_name: clean(&app_name, 40), program: clean(&program, 60), path: home_short(path), item_title: clean(&saved.title, 80), locked: !unlocked() };
            let allowed = self.control.delegate().is_some_and(|d| d.read_env(request)) && unlocked() && generation == self.control.generation();
            self.control.log(&format!("read {}", home_short(path)), &app_name, allowed);
            if !allowed {
                return None;
            }
            if key.1 != 0 {
                take(&mounts.approvals).insert(key, now() + MOUNT_SECONDS);
            }
        }
        let data = data_of(&self.guard());
        let Some(item) = data.items.iter().find(|i| i.id == saved.item_id) else {
            return Some(format!("# “{}” is no longer in VaultSpec Pass.\n", saved.title));
        };
        let variables: Vec<(String, String)> = item.payload.variables().into_iter().map(|v| (v.key, v.value)).collect();
        let title = item.payload.display_title();
        let header = format!("From “{title}” in VaultSpec Pass, for this read only.");
        self.report_item_use(item.id.clone(), crate::share::ItemUse::Copied);
        Some(env::write_dotenv(&variables, &[&header]))
    }

    /// env_mount: makes `path` a pipe Pass serves from the Environment item (or points a mount at another item).
    pub(crate) fn mount(self: &Arc<Self>, params: &Params) -> Result<Vec<EnvMountRow>, Failure> {
        let path = PathBuf::from(params.path.as_deref().ok_or_else(|| fail(Code::Invalid, "Say where: --path .env"))?);
        if !path.is_absolute() || path.file_name().is_none() {
            return Err(fail(Code::Invalid, "The path must be a file's full path."));
        }
        if !path.parent().is_some_and(Path::is_dir) {
            return Err(fail(Code::Invalid, &format!("There's no folder {}.", path.parent().map(home_short).unwrap_or_default())));
        }
        let data = data_of(&self.guard());
        let name = params.item.as_deref().ok_or_else(|| fail(Code::Invalid, "Name an Environment item."))?;
        let item = data.item(params.vault.as_deref(), name)?;
        if !env::is_environment(&item.payload) {
            return Err(fail(Code::Invalid, &format!("“{}” isn't an Environment item.", item.payload.display_title())));
        }
        let saved = Saved { path: path.clone(), vault_id: item.vault_id.clone(), item_id: item.id.clone(), title: item.payload.display_title() };
        let mut list = self.saved_mounts();
        let ours = list.iter().any(|s| s.path == path);
        if !ours {
            if path.symlink_metadata().is_ok() {
                let shown = home_short(&path);
                return Err(fail(
                    Code::Invalid,
                    &format!("{shown} already exists. Save it to Pass first (vsp env import {shown} --title …), delete it, then mount."),
                ));
            }
            envmount::create(&path).map_err(|e| fail(Code::Failed, &format!("Couldn't make {}: {e}", home_short(&path))))?;
        }
        list.retain(|s| s.path != path);
        list.push(saved.clone());
        self.save_mounts(&list)?;
        // A new item for a mounted file: approvals were for the old one.
        take(&self.control.mounts.approvals).retain(|k, _| k.0 != path);
        if !take(&self.control.mounts.servers).contains_key(&path) {
            if !envmount::is_pipe(&path) {
                envmount::create(&path).map_err(|e| fail(Code::Failed, &format!("Couldn't make {}: {e}", home_short(&path))))?;
            }
            self.serve(&saved);
        }
        Ok(self.mount_rows())
    }

    /// env_unmount: stops serving `path` and removes the pipe.
    pub(crate) fn unmount(&self, path: &Path) -> Result<Vec<EnvMountRow>, Failure> {
        let mut list = self.saved_mounts();
        if !list.iter().any(|s| s.path == path) {
            return Err(fail(Code::NotFound, &format!("Nothing is mounted at {}.", home_short(path))));
        }
        list.retain(|s| s.path != path);
        self.save_mounts(&list)?;
        match take(&self.control.mounts.servers).remove(path) {
            Some(server) => server.stop(true),
            None if envmount::is_pipe(path) => drop(std::fs::remove_file(path)),
            None => {}
        }
        take(&self.control.mounts.approvals).retain(|k, _| k.0 != path);
        Ok(self.mount_rows())
    }
}

impl PassApp {
    pub(crate) fn mount_infos(&self) -> Vec<EnvMountInfo> {
        let data = data_of(&self.guard());
        let servers = take(&self.control.mounts.servers);
        self.saved_mounts()
            .iter()
            .map(|s| EnvMountInfo {
                path: home_short(&s.path),
                item_title: data.items.iter().find(|i| i.id == s.item_id).map(|i| i.payload.display_title()).unwrap_or_else(|| s.title.clone()),
                vault_name: data.vault_name(&s.vault_id),
                serving: servers.contains_key(&s.path),
            })
            .collect()
    }

    pub(crate) fn remove_mount(&self, path: String) -> R<()> {
        let full = self.saved_mounts().into_iter().find(|s| home_short(&s.path) == path || s.path.display().to_string() == path).map(|s| s.path);
        let full = full.ok_or_else(|| failed("That file isn't mounted."))?;
        self.unmount(&full).map(|_| ()).map_err(|e| failed(&e.message))?;
        if let Some(d) = self.control.delegate() {
            d.changed();
        }
        Ok(())
    }
}

/// "development" for .env, "production" for .env.production.
fn stage_of(path: &Path) -> String {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    name.split('.').find(|p| !p.is_empty() && *p != "env" && *p != "local").unwrap_or("development").to_string()
}

impl PassApp {
    pub(crate) fn mount_check(&self, path: &str) -> EnvMountCheck {
        let full = PathBuf::from(path);
        let mut check = EnvMountCheck { path: home_short(&full), mounted_item: None, exists: false, variables: 0, problem: None };
        if !full.is_absolute() || full.file_name().is_none() || !full.parent().is_some_and(Path::is_dir) {
            check.problem = Some("Choose a folder that exists.".into());
            return check;
        }
        if let Some(saved) = self.saved_mounts().into_iter().find(|s| s.path == full) {
            let data = data_of(&self.guard());
            check.mounted_item = Some(data.items.iter().find(|i| i.id == saved.item_id).map(|i| i.payload.display_title()).unwrap_or(saved.title));
            return check;
        }
        let Ok(meta) = full.symlink_metadata() else { return check };
        check.exists = true;
        if !meta.is_file() {
            check.problem = Some(format!("{} is there and isn't a file.", check.path));
        } else if meta.len() > 1 << 20 {
            check.problem = Some(format!("{} is too large to be a .env file.", check.path));
        } else {
            match std::fs::read_to_string(&full) {
                Ok(text) => check.variables = env::parse_dotenv(&text).variables.len() as u32,
                Err(_) => check.problem = Some(format!("Can't read {}.", check.path)),
            }
        }
        check
    }

    pub(crate) fn mount_from_app(&self, path: String, item_id: String) -> R<()> {
        let me = self.control.me().ok_or_else(|| failed("VaultSpec Pass is quitting."))?;
        me.mount(&Params { path: Some(path), item: Some(item_id), ..Default::default() }).map_err(|e| failed(&e.message))?;
        if let Some(d) = self.control.delegate() {
            d.changed();
        }
        Ok(())
    }

    pub(crate) fn import_dotenv_file(&self, path: &str, vault_id: Option<String>) -> R<String> {
        let full = PathBuf::from(path);
        let text = std::fs::read_to_string(&full).map_err(|_| failed(&format!("Can't read {}.", home_short(&full))))?;
        let parsed = env::parse_dotenv(&text);
        if parsed.variables.is_empty() {
            return Err(failed(&format!("{} has no variables.", home_short(&full))));
        }
        let project = full.parent().and_then(Path::file_name).map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let stage = stage_of(&full);
        let data = data_of(&self.guard());
        let base = [project.as_str(), stage.as_str()].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(" ");
        let variables: Vec<ctl::Variable> = parsed.variables.iter().map(|(k, v)| ctl::Variable::new(k, v, Some(env::looks_secret(k, v)))).collect();
        // A free title: "acme-api development", then "… 2"
        let mut params = Params { vault: vault_id, variables: Some(variables), project: Some(project), stage: Some(stage), ..Default::default() };
        let mut created = None;
        for n in 1..50 {
            params.title = Some(if n == 1 { base.clone() } else { format!("{base} {n}") });
            match data.env_create(&params) {
                Ok(c) => {
                    created = Some(c);
                    break;
                }
                Err(e) if e.message.contains("already has an item named") => continue,
                Err(e) => return Err(failed(&e.message)),
            }
        }
        let (vault_id, payload) = created.ok_or_else(|| failed("Couldn't find a free name for the new item."))?;
        drop(data);
        let json = serde_json::to_string(&serde_json::Value::Object(payload.0)).map_err(|e| failed(&e.to_string()))?;
        self.save_item(vault_id, None, json)
    }
}
