//! `vsp scan`: secrets written in plain text in a project. Runs entirely here: nothing is sent, and a value is never
//! printed whole.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Serialize;

use crate::args::Arguments;
use crate::console::{Console, R, VspError, exit, printable};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub file: String,
    pub line: usize,
    pub kind: String,
    pub preview: String,
}

const PATTERNS: &[(&str, &str)] = &[
    ("Private key", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"),
    ("AWS access key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b"),
    ("Stripe key", r"\b[sr]k_live_[A-Za-z0-9]{16,}\b"),
    ("Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{20,}\b"),
    ("Anthropic key", r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    ("OpenAI key", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}"),
    ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}"),
    ("JSON web token", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    ("Password in a URL", r#"\b[a-z][a-z0-9+.-]*://[^\s:/@'"]+:([^\s@/'"$<{]{6,})@"#),
    ("Secret assignment", r#"(?i)\b[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_?KEY)[A-Z0-9_]*["']?\s*[:=]\s*["']([^"'\s$<{]{12,})["']"#),
];

pub struct Scanner {
    patterns: Vec<(&'static str, regex::Regex)>,
}

impl Default for Scanner {
    fn default() -> Scanner {
        Scanner { patterns: PATTERNS.iter().map(|(k, p)| (*k, regex::Regex::new(p).expect("pattern"))).collect() }
    }
}

impl Scanner {
    /// What's in one line, the most specific kind first.
    pub fn find(&self, line: &str) -> Option<(&'static str, String)> {
        for (kind, re) in &self.patterns {
            // An example or placeholder doesn't hide a real value later on the line.
            for caps in re.captures_iter(line) {
                let m = caps.get(1).or_else(|| caps.get(0))?;
                let value = m.as_str();
                let lower = value.to_lowercase();
                let placeholder = ["example", "changeme", "placeholder", "xxxx", "your_", "your-", "vs://"].iter().any(|p| lower.contains(p));
                if !placeholder {
                    return Some((kind, value.to_string()));
                }
            }
        }
        None
    }
}

pub fn preview(value: &str) -> String {
    if value.starts_with("-----") { "-----BEGIN…".into() } else { format!("{}… ({} characters)", value.chars().take(4).collect::<String>(), value.chars().count()) }
}

/// The files git would show, tracked or not yet ignored; outside git, every file not in a build or dependency folder.
pub fn files(root: &Path) -> Vec<PathBuf> {
    if let Some(git) = pass_core::control::signing::git_path() {
        // Nothing the project configures may run.
        let out = Command::new(git)
            .args(["-c", "core.fsmonitor=false", "-C"])
            .arg(root)
            .args(["ls-files", "-z", "--cached", "--others", "--exclude-standard"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output();
        if let Ok(out) = out
            && out.status.success()
        {
            let mut names: Vec<String> = out.stdout.split(|b| *b == 0).filter(|n| !n.is_empty()).map(|n| String::from_utf8_lossy(n).into_owned()).collect();
            names.sort();
            names.dedup();
            return names.into_iter().map(|n| root.join(n)).collect();
        }
    }
    const SKIP: &[&str] = &["node_modules", ".git", ".build", "build", "dist", "target", ".venv", "__pycache__"];
    let mut out = vec![];
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if SKIP.contains(&name.as_str()) {
                continue;
            }
            match e.file_type() {
                Ok(t) if t.is_dir() => stack.push(e.path()),
                Ok(_) => out.push(e.path()),
                Err(_) => {}
            }
        }
    }
    out.sort();
    out
}

pub fn run(root: &Path) -> Vec<Finding> {
    let scanner = Scanner::default();
    let mut out = vec![];
    for path in files(root) {
        // Links aren't followed: they can point anywhere, or at a pipe that never ends.
        let Ok(meta) = std::fs::symlink_metadata(&path) else { continue };
        if !meta.is_file() || meta.len() > 1_000_000 {
            continue;
        }
        let Ok(data) = std::fs::read(&path) else { continue };
        if data[..data.len().min(8000)].contains(&0) {
            continue;
        }
        let name = path.strip_prefix(root).map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|_| path.to_string_lossy().into_owned());
        for (index, line) in String::from_utf8_lossy(&data).lines().enumerate() {
            if line.len() > 20_000 {
                continue;
            }
            if let Some((kind, value)) = scanner.find(line) {
                out.push(Finding { file: name.clone(), line: index + 1, kind: kind.into(), preview: preview(&value) });
            }
        }
    }
    out
}

pub fn command(console: &Console, args: &[String], print_json: impl Fn(&serde_json::Value) -> R<()>) -> R<i32> {
    let a = Arguments::new(args, &[], &["json"], &[])?;
    a.expect(0..=1, "vsp scan [folder] [--json]")?;
    let root = console.path(a.positional.first().map(String::as_str).unwrap_or("."));
    if !root.is_dir() {
        return Err(VspError::failed("That folder doesn't exist."));
    }
    let found = run(&root);
    if a.flag("json") {
        print_json(&serde_json::to_value(&found).unwrap_or_default())?;
    } else if found.is_empty() {
        console.line("No plain-text secrets found.");
    } else {
        // A file's name is the project's: control characters in it mustn't reach the terminal.
        for f in &found {
            console.line(&format!("{}:{}  {}  {}", printable(&f.file), f.line, f.kind, f.preview));
        }
        console.line(&format!("\n{} possible secret{}. Move .env values with vsp env import, and replace what was ever committed.", found.len(), if found.len() == 1 { "" } else { "s" }));
    }
    Ok(if found.is_empty() { exit::OK } else { exit::FAILURE })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_secrets_but_not_placeholders() {
        let s = Scanner::default();
        assert_eq!(s.find("key = AKIAABCDEFGHIJKLMNOP").unwrap().0, "AWS access key");
        assert_eq!(s.find(r#"API_KEY = "abcdefghijklmnop""#).unwrap().0, "Secret assignment");
        assert!(s.find(r#"API_KEY = "your_api_key_here""#).is_none());
        assert_eq!(s.find("postgres://user:hunter22@db").unwrap().1, "hunter22");
        assert!(s.find("DATABASE_URL=vs://Work/acme/DATABASE_URL").is_none());
        assert_eq!(preview("abcdefgh"), "abcd… (8 characters)");
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.env"), "X=1\nTOKEN=\"0123456789abcdef\"\n").unwrap();
        std::fs::create_dir(dir.path().join("node_modules")).unwrap();
        std::fs::write(dir.path().join("node_modules/b.js"), "AKIAABCDEFGHIJKLMNOP").unwrap();
        let found = run(dir.path());
        assert_eq!(found, vec![Finding { file: "a.env".into(), line: 2, kind: "Secret assignment".into(), preview: "0123… (16 characters)".into() }]);
    }
}
