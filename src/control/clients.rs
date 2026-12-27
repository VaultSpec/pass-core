//! Connecting a coding agent: adds `vaultspec` to its MCP configuration (a port of the Mac's AgentClientSetup, with
//! Linux paths). These files belong to other apps, so this only ever inserts text, checks that nothing else changed,
//! and refuses anything it doesn't fully understand.

use std::path::{Path, PathBuf};

use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum App {
    ClaudeCode,
    ClaudeDesktop,
    Cursor,
    VsCode,
    Codex,
    Windsurf,
    Gemini,
}

impl App {
    pub const ALL: [App; 7] = [App::ClaudeCode, App::ClaudeDesktop, App::Cursor, App::VsCode, App::Codex, App::Windsurf, App::Gemini];

    pub fn name(self) -> &'static str {
        match self {
            App::ClaudeCode => "Claude Code",
            App::ClaudeDesktop => "Claude Desktop",
            App::Cursor => "Cursor",
            App::VsCode => "VS Code",
            App::Codex => "Codex",
            App::Windsurf => "Windsurf",
            App::Gemini => "Gemini CLI",
        }
    }

    pub fn from_name(name: &str) -> Option<App> {
        App::ALL.into_iter().find(|a| a.name() == name)
    }

    /// Relative to the home folder.
    pub fn path(self) -> &'static str {
        match self {
            App::ClaudeCode => ".claude.json",
            App::ClaudeDesktop => ".config/Claude/claude_desktop_config.json",
            App::Cursor => ".cursor/mcp.json",
            App::VsCode => ".config/Code/User/mcp.json",
            App::Codex => ".codex/config.toml",
            App::Windsurf => ".codeium/windsurf/mcp_config.json",
            App::Gemini => ".gemini/settings.json",
        }
    }

    fn key(self) -> &'static str {
        if self == App::VsCode { "servers" } else { "mcpServers" }
    }

    /// The folder that shows the app is installed, when its file doesn't exist yet.
    fn folder(self, home: &Path) -> PathBuf {
        match self {
            App::ClaudeCode => home.join(".claude"),
            _ => home.join(self.path()).parent().map(Path::to_path_buf).unwrap_or_default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    NotInstalled,
    NotConnected,
    Connected,
    /// It has a `vaultspec` entry that runs something else.
    Other,
    /// Why it can't be edited.
    Unreadable(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub file: PathBuf,
    /// The lines that will be added, for showing before anything is written.
    pub added: String,
    before: Option<Vec<u8>>,
    after: String,
}

/// A JSON string, which is also a TOML basic string.
fn quote(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_else(|_| "\"\"".into())
}

fn entry(app: App, vsp: &str) -> String {
    let kind = if matches!(app, App::VsCode | App::ClaudeCode) { "\"type\": \"stdio\", " } else { "" };
    format!("{{ {kind}\"command\": {}, \"args\": [\"mcp\"] }}", quote(vsp))
}

/// The entry to add by hand, when a file can't be edited safely.
pub fn snippet(app: App, vsp: &str) -> String {
    if app == App::Codex {
        return format!("[mcp_servers.vaultspec]\ncommand = {}\nargs = [\"mcp\"]\n", quote(vsp));
    }
    format!("\"vaultspec\": {}", entry(app, vsp))
}

/// The file, following a link a dotfiles manager may have made (edit what it points to, and keep the link).
pub fn file(app: App, home: &Path) -> PathBuf {
    let path = home.join(app.path());
    std::fs::canonicalize(&path).unwrap_or(path)
}

fn codex_table(text: &str) -> Option<&str> {
    let mut start = None;
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        let t = line.trim();
        if start.is_some() && t.starts_with('[') {
            return Some(&text[start?..offset]);
        }
        let compact: String = t.chars().filter(|c| !c.is_whitespace()).collect();
        if start.is_none() && (compact == "[mcp_servers.vaultspec]" || compact == "[mcp_servers.\"vaultspec\"]") {
            start = Some(offset + line.len());
        }
        offset += line.len();
    }
    start.map(|s| &text[s..])
}

pub fn status(app: App, home: &Path, vsp: &str) -> Status {
    let path = file(app, home);
    let Ok(data) = std::fs::read(&path) else {
        return if app.folder(home).exists() { Status::NotConnected } else { Status::NotInstalled };
    };
    let text = String::from_utf8_lossy(&data);
    if app == App::Codex {
        return match codex_table(&text) {
            None => Status::NotConnected,
            Some(table) if table.contains(&format!("command = {}", quote(vsp))) => Status::Connected,
            Some(_) => Status::Other,
        };
    }
    if text.trim().is_empty() {
        return Status::NotConnected;
    }
    let Ok(Value::Object(root)) = serde_json::from_slice::<Value>(&data) else {
        return Status::Unreadable("It has comments or isn't plain JSON, so add the entry by hand.".into());
    };
    match root.get(app.key()).and_then(|s| s.get("vaultspec")) {
        None => Status::NotConnected,
        Some(existing) if existing.get("command").and_then(Value::as_str) == Some(vsp) => Status::Connected,
        Some(_) => Status::Other,
    }
}

fn skip_space(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    i
}

fn open_brace(b: &[u8], start: usize) -> Option<usize> {
    let i = skip_space(b, start);
    (i < b.len() && b[i] == b'{').then_some(i)
}

fn is_empty_object(b: &[u8], open: usize) -> bool {
    let i = skip_space(b, open + 1);
    i < b.len() && b[i] == b'}'
}

/// The end (exclusive) of the string that starts at `i`.
fn string_end(b: &[u8], i: usize) -> Option<usize> {
    let mut i = i + 1;
    while i < b.len() {
        if b[i] == b'\\' {
            i += 2;
            continue;
        }
        if b[i] == b'"' {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

/// Where the value of a direct key of the object starts.
fn value_start(b: &[u8], object: usize, key: &str) -> Option<usize> {
    let (mut i, mut depth, mut found) = (object + 1, 0usize, None);
    while i < b.len() {
        match b[i] {
            b'"' => {
                let end = string_end(b, i)?;
                let next = skip_space(b, end);
                if depth == 0 && next < b.len() && b[next] == b':' && serde_json::from_slice::<String>(&b[i..end]).ok().as_deref() == Some(key) {
                    found = Some(skip_space(b, next + 1));
                }
                i = end;
                continue;
            }
            b'{' | b'[' => depth += 1,
            b'}' | b']' => {
                if depth == 0 {
                    return found;
                }
                depth -= 1;
            }
            _ => {}
        }
        i += 1;
    }
    found
}

/// What connecting would change. Nothing is written.
pub fn plan(app: App, home: &Path, vsp: &str) -> Result<Change, String> {
    let path = file(app, home);
    match status(app, home, vsp) {
        Status::Connected => return Err("Already connected.".into()),
        Status::Other => return Err("It already has a different “vaultspec” entry. Remove that first.".into()),
        Status::Unreadable(why) => return Err(why),
        Status::NotInstalled | Status::NotConnected => {}
    }
    let before = std::fs::read(&path).ok();
    let text = match &before {
        Some(b) => String::from_utf8(b.clone()).map_err(|_| "The file isn't text.".to_string())?,
        None => String::new(),
    };
    if app == App::Codex {
        let added = snippet(app, vsp);
        // A dotted or inline mcp_servers would clash with a table of our own.
        if text.lines().any(|l| {
            let t = l.trim_start();
            t.strip_prefix("mcp_servers").is_some_and(|rest| rest.trim_start().starts_with(['=', '.']))
        }) {
            return Err("Its servers are written in a way Pass can't edit, so add the entry by hand.".into());
        }
        let gap = if text.is_empty() {
            ""
        } else if text.ends_with('\n') {
            "\n"
        } else {
            "\n\n"
        };
        let after = format!("{text}{gap}{added}");
        return Ok(Change { file: path, added, before, after });
    }
    let line = format!("\"vaultspec\": {}", entry(app, vsp));
    let key = app.key();
    let (after, added) = if text.trim().is_empty() {
        let all = format!("{{\n  \"{key}\": {{\n    {line}\n  }}\n}}\n");
        (all.clone(), all)
    } else {
        let bytes = text.as_bytes();
        let root = open_brace(bytes, 0).ok_or("Pass couldn't find where to add it, so add the entry by hand.")?;
        let (at, insert) = match value_start(bytes, root, key) {
            Some(servers) => {
                if bytes[servers] != b'{' {
                    return Err(format!("Its “{key}” isn't an object, so add the entry by hand."));
                }
                (servers + 1, format!("\n    {line}{}", if is_empty_object(bytes, servers) { "\n  " } else { "," }))
            }
            None => (root + 1, format!("\n  \"{key}\": {{\n    {line}\n  }}{}", if is_empty_object(bytes, root) { "\n" } else { "," })),
        };
        let added = insert.trim_matches(|c| c == '\n' || c == ' ' || c == ',').to_string();
        (format!("{}{insert}{}", &text[..at], &text[at..]), added)
    };
    // Parsed again, it must be exactly the old contents plus our entry.
    let mut expected: Value = before.as_ref().and_then(|b| serde_json::from_slice(b).ok()).unwrap_or_else(|| Value::Object(Default::default()));
    let parsed_entry: Value = serde_json::from_str(&entry(app, vsp)).map_err(|e| e.to_string())?;
    let servers = expected.as_object_mut().ok_or("Not an object")?.entry(key).or_insert_with(|| Value::Object(Default::default()));
    servers.as_object_mut().ok_or("Not an object")?.insert("vaultspec".into(), parsed_entry);
    match serde_json::from_str::<Value>(&after) {
        Ok(got) if got == expected => Ok(Change { file: path, added, before, after }),
        _ => Err("Pass couldn't edit it safely, so add the entry by hand.".into()),
    }
}

/// Writes the change, unless the file has changed since it was planned.
pub fn apply(change: &Change) -> Result<(), String> {
    if std::fs::read(&change.file).ok() != change.before {
        return Err("The file changed meanwhile. Try again.".into());
    }
    let dir = change.file.parent().ok_or("No folder")?;
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    // These files can hold other servers' tokens: keep the permissions, and a new one is yours only.
    let name = change.file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let temp = dir.join(format!(".{name}.vaultspec-{}", crate::encoding::random::<3>().iter().map(|b| format!("{b:02x}")).collect::<String>()));
    let written = std::fs::write(&temp, change.after.as_bytes())
        .and_then(|_| keep_mode(&change.file, &temp))
        .and_then(|_| std::fs::rename(&temp, &change.file));
    written.map_err(|e| {
        let _ = std::fs::remove_file(&temp);
        format!("Can't write {}: {e}", change.file.display())
    })
}

#[cfg(unix)]
fn keep_mode(original: &Path, temp: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(original).map(|m| m.permissions().mode() & 0o777).unwrap_or(0o600);
    std::fs::set_permissions(temp, std::fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn keep_mode(_: &Path, _: &Path) -> std::io::Result<()> {
    Ok(())
}
