//! Which Environment item belongs to a project: the `[environment]` table of `.vsp.toml`, safe to commit. It holds
//! names for people to read and the IDs that are used, so renaming the item or vault keeps the link. Also git's view
//! of a file: tracked, ignored or neither.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use pass_core::control::ItemRow;

use crate::console::{R, VspError};

pub const FILE_NAME: &str = ".vsp.toml";
const TABLE: &str = "[environment]";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectLink {
    pub vault: String,
    pub item: String,
    pub vault_id: String,
    pub item_id: String,
}

fn malformed() -> VspError {
    VspError::failed(format!("{FILE_NAME} can't be read. Link again with: vsp env link <vault>/<item> --force"))
}

fn lines(text: &str) -> Vec<String> {
    text.replace("\r\n", "\n").split('\n').map(str::to_string).collect()
}

/// The table's lines: its header up to the next header or the end.
fn section(lines: &[String]) -> Option<std::ops::Range<usize>> {
    let header = |line: &str| -> Option<String> {
        let t = line.trim();
        if !t.starts_with('[') {
            return None;
        }
        let close = t.rfind(']')?;
        Some(t[..=close].replace(' ', ""))
    };
    let start = lines.iter().position(|l| header(l).as_deref() == Some(TABLE))?;
    let end = lines[start + 1..].iter().position(|l| header(l).is_some()).map(|p| p + start + 1).unwrap_or(lines.len());
    Some(start..end)
}

fn quote(value: &str) -> String {
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 || c as u32 == 0x7F => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out + "\""
}

fn unquote(text: &str) -> R<String> {
    let chars: Vec<char> = text.chars().collect();
    let mark = *chars.first().filter(|m| **m == '"' || **m == '\'').ok_or_else(malformed)?;
    let mut out = String::new();
    let mut i = 1;
    while i < chars.len() && chars[i] != mark {
        if mark == '"' && chars[i] == '\\' {
            i += 1;
            match chars.get(i).ok_or_else(malformed)? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                'u' => {
                    let hex: String = chars.get(i + 1..i + 5).ok_or_else(malformed)?.iter().collect();
                    out.push(u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32).ok_or_else(malformed)?);
                    i += 4;
                }
                _ => return Err(malformed()),
            }
        } else {
            out.push(chars[i]);
        }
        i += 1;
    }
    if i >= chars.len() {
        return Err(malformed());
    }
    let tail: String = chars[i + 1..].iter().collect();
    let tail = tail.trim();
    if !tail.is_empty() && !tail.starts_with('#') {
        return Err(malformed());
    }
    Ok(out)
}

impl ProjectLink {
    pub fn of(row: &ItemRow) -> ProjectLink {
        ProjectLink { vault: row.vault.clone(), item: row.title.clone(), vault_id: row.vault_id.clone(), item_id: row.id.clone() }
    }

    /// Reads the `[environment]` table; None if there is none. Other tables and keys are ignored.
    pub fn parse(text: &str) -> R<Option<ProjectLink>> {
        let all = lines(text);
        let Some(range) = section(&all) else { return Ok(None) };
        let mut found = std::collections::HashMap::new();
        for line in &all[range.start + 1..range.end] {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            let (key, value) = t.split_once('=').ok_or_else(malformed)?;
            let key = key.trim();
            if !["vault", "item", "vault_id", "item_id"].contains(&key) {
                continue;
            }
            if found.contains_key(key) {
                return Err(malformed());
            }
            found.insert(key.to_string(), unquote(value.trim())?);
        }
        let take = |k: &str| found.get(k).cloned().unwrap_or_default();
        let link = ProjectLink { vault: take("vault"), item: take("item"), vault_id: take("vault_id"), item_id: take("item_id") };
        if link.vault_id.is_empty() || link.item_id.is_empty() {
            return Err(malformed());
        }
        Ok(Some(link))
    }

    /// `text` with its `[environment]` table replaced or added; everything else is kept.
    pub fn written_into(&self, text: &str) -> String {
        let table = vec![TABLE.to_string(), format!("vault = {}", quote(&self.vault)), format!("item = {}", quote(&self.item)), format!("vault_id = {}", quote(&self.vault_id)), format!("item_id = {}", quote(&self.item_id))];
        let mut all = lines(text);
        if let Some(range) = section(&all) {
            // Keep the blank lines and comments that end the table: they belong to the next one.
            let mut end = range.end;
            while end - 1 > range.start && (all[end - 1].trim().is_empty() || all[end - 1].trim().starts_with('#')) {
                end -= 1;
            }
            all.splice(range.start..end, table);
            return all.join("\n");
        }
        if text.is_empty() {
            return format!("# VaultSpec Pass: this project's Environment item. Safe to commit: there are no values here.\n{}\n", table.join("\n"));
        }
        format!("{text}{}{}\n", if text.ends_with('\n') { "\n" } else { "\n\n" }, table.join("\n"))
    }

    pub fn load(file: &Path) -> R<Option<ProjectLink>> {
        let text = std::fs::read_to_string(file).map_err(|_| VspError::failed(format!("Can't read {}.", file.display())))?;
        ProjectLink::parse(&text)
    }

    /// Never writes through a symbolic link, which could point outside the project.
    pub fn save(&self, file: &Path) -> R<()> {
        if std::fs::symlink_metadata(file).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(VspError::failed(format!("{} is a symbolic link. Replace it with a file first.", file.display())));
        }
        let text = if file.exists() { std::fs::read_to_string(file).map_err(|_| VspError::failed(format!("Can't read {}.", file.display())))? } else { String::new() };
        crate::write_secret_file(file, &self.written_into(&text), 0o644)
    }
}

fn normal(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

/// The top of the git checkout (or worktree) containing `dir`, if any.
pub fn git_root(dir: &Path) -> Option<PathBuf> {
    let mut at = normal(dir);
    loop {
        if at.join(".git").exists() {
            return Some(at);
        }
        if !at.pop() {
            return None;
        }
    }
}

/// The nearest `.vsp.toml` from `dir` up to the top of its git checkout. Outside git, only `dir` itself.
pub fn find(dir: &Path) -> Option<PathBuf> {
    let root = git_root(dir).unwrap_or_else(|| normal(dir));
    let mut at = normal(dir);
    loop {
        let file = at.join(FILE_NAME);
        if file.exists() {
            return Some(file);
        }
        if at == root || !at.pop() {
            return None;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IgnoreStatus {
    NotRepository,
    Ignored,
    NotIgnored,
    Tracked,
}

fn git(args: &[&str]) -> i32 {
    let Some(program) = pass_core::control::signing::git_path() else { return -1 };
    // Nothing the project configures may run.
    Command::new(program)
        .arg("-c")
        .arg("core.fsmonitor=false")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()
        .and_then(|s| s.code())
        .unwrap_or(-1)
}

pub fn ignore_status(file: &Path) -> IgnoreStatus {
    let dir = file.parent().map(|d| d.to_string_lossy().into_owned()).unwrap_or_else(|| ".".into());
    let name = file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    if git(&["-C", &dir, "rev-parse", "--is-inside-work-tree"]) != 0 {
        return IgnoreStatus::NotRepository;
    }
    if git(&["-C", &dir, "ls-files", "--error-unmatch", "--", &name]) == 0 {
        return IgnoreStatus::Tracked;
    }
    if git(&["-C", &dir, "check-ignore", "-q", "--", &name]) == 0 { IgnoreStatus::Ignored } else { IgnoreStatus::NotIgnored }
}

pub fn add_to_gitignore(file: &Path) -> R<PathBuf> {
    let ignore = file.with_file_name(".gitignore");
    let mut text = std::fs::read_to_string(&ignore).unwrap_or_default();
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&format!("/{}\n", file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()));
    pass_core::control::browser::write_atomic(&ignore, text.as_bytes()).map_err(|e| VspError::failed(format!("Can't update {}: {e}", ignore.display())))?;
    Ok(ignore)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_round_trip() {
        let link = ProjectLink { vault: "Work \"main\"".into(), item: "acme\tdev".into(), vault_id: "v1".into(), item_id: "i1".into() };
        let text = link.written_into("");
        assert_eq!(ProjectLink::parse(&text).unwrap(), Some(link.clone()));
        let other = "[tool]\nx = 1\n\n[environment]\nitem_id = 'old'\nvault_id = \"v0\"\n\n# next\n[more]\ny = 2\n";
        let replaced = link.written_into(other);
        assert!(replaced.starts_with("[tool]\nx = 1\n\n[environment]\nvault = "));
        assert!(replaced.ends_with("\n\n# next\n[more]\ny = 2\n"));
        assert_eq!(ProjectLink::parse(&replaced).unwrap(), Some(link));
        assert!(ProjectLink::parse("[environment]\nitem_id = \"x\"\n").is_err());
        assert_eq!(ProjectLink::parse("[other]\n").unwrap(), None);
    }
}
