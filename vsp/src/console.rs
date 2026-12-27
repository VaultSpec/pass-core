//! Output, input, environment and working directory, swappable in tests; exit codes and errors.

use std::collections::HashMap;
use std::io::{IsTerminal, Read, Write};
use std::path::PathBuf;
use std::sync::Arc;

use pass_core::control::{Code, Failure};

/// Exit codes, documented in `vsp help`.
pub mod exit {
    pub const OK: i32 = 0;
    /// Something failed: a value wasn't found, a file couldn't be written.
    pub const FAILURE: i32 = 1;
    /// The command line was wrong.
    pub const USAGE: i32 = 2;
    /// VaultSpec Pass isn't running or can't be reached.
    pub const UNAVAILABLE: i32 = 3;
    /// You declined the approval, or Pass is locked or signed out.
    pub const DENIED: i32 = 4;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VspError {
    pub code: i32,
    pub message: String,
}

impl VspError {
    pub fn new(code: i32, message: impl Into<String>) -> VspError {
        VspError { code, message: message.into() }
    }

    pub fn usage(message: impl Into<String>) -> VspError {
        VspError::new(exit::USAGE, message)
    }

    pub fn failed(message: impl Into<String>) -> VspError {
        VspError::new(exit::FAILURE, message)
    }

    /// How an answer from the app maps to an exit code.
    pub fn from_failure(f: &Failure) -> VspError {
        let code = match f.code {
            Code::Denied | Code::Locked | Code::SignedOut | Code::NotAllowed | Code::Declined => exit::DENIED,
            Code::Invalid => exit::USAGE,
            Code::Unavailable | Code::Disabled => exit::UNAVAILABLE,
            _ => exit::FAILURE,
        };
        VspError::new(code, f.message.clone())
    }
}

impl std::fmt::Display for VspError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

pub type R<T> = Result<T, VspError>;

pub type Sink = Arc<dyn Fn(&[u8]) + Send + Sync>;

#[derive(Clone)]
pub struct Console {
    pub out: Sink,
    pub err: Sink,
    pub read_input: Arc<dyn Fn() -> Vec<u8> + Send + Sync>,
    pub environment: HashMap<String, String>,
    pub cwd: PathBuf,
    pub out_is_terminal: bool,
}

impl Console {
    pub fn standard() -> Console {
        Console {
            out: Arc::new(|b: &[u8]| {
                let mut o = std::io::stdout().lock();
                let _ = o.write_all(b);
                let _ = o.flush();
            }),
            err: Arc::new(|b: &[u8]| {
                let mut e = std::io::stderr().lock();
                let _ = e.write_all(b);
                let _ = e.flush();
            }),
            read_input: Arc::new(|| {
                let mut v = vec![];
                let _ = std::io::stdin().read_to_end(&mut v);
                v
            }),
            environment: std::env::vars().collect(),
            cwd: std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")),
            out_is_terminal: std::io::stdout().is_terminal(),
        }
    }

    pub fn print(&self, text: &str) {
        (self.out)(text.as_bytes());
    }

    pub fn line(&self, text: &str) {
        (self.out)(format!("{text}\n").as_bytes());
    }

    pub fn eprint(&self, text: &str) {
        (self.err)(text.as_bytes());
    }

    pub fn warn(&self, text: &str) {
        (self.err)(format!("vsp: {text}\n").as_bytes());
    }

    pub fn input_text(&self) -> String {
        String::from_utf8_lossy(&(self.read_input)()).into_owned()
    }

    /// A path from the command line: `~` expanded, relative to the working folder.
    pub fn path(&self, text: &str) -> PathBuf {
        let expanded = match text.strip_prefix("~/") {
            Some(rest) => self.environment.get("HOME").map(PathBuf::from).unwrap_or_else(pass_core::control::home).join(rest),
            None if text == "~" => self.environment.get("HOME").map(PathBuf::from).unwrap_or_else(pass_core::control::home),
            None => PathBuf::from(text),
        };
        if expanded.is_absolute() { expanded } else { self.cwd.join(expanded) }
    }
}

/// One line without control characters, for a name that came from a file or the vault.
pub fn printable(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).collect()
}
