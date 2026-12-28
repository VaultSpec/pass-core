//! Making Pass the default SSH agent (Linux and macOS), as the earlier Linux app did and as the Mac does with
//! ~/.ssh/config:
//!
//! On: a marked block at the top of ~/.ssh/config (the first IdentityAgent ssh finds wins, so it goes before any
//! other agent's, such as 1Password's, which stays below it), and SSH_AUTH_SOCK for the login session
//! (environment.d, read at login by systemd, Plasma and GNOME; and the running session's systemd manager). macOS has
//! only the file, which names the socket as ~/.vaultspec/agent.sock, as the Mac app always did.
//! Off: both are taken out again, and ssh goes back to whatever the file said before.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

const MARKER: &str = "# VaultSpec Pass SSH agent";
const END_MARKER: &str = "# End VaultSpec Pass";

/// Where the files are: the home folder and the config folder (XDG_CONFIG_HOME, else ~/.config).
pub struct Places {
    pub home: PathBuf,
    pub config: PathBuf,
}

impl Places {
    pub fn of_user() -> Places {
        let home = PathBuf::from(std::env::var_os("HOME").unwrap_or_default());
        let config = std::env::var_os("XDG_CONFIG_HOME").filter(|c| !c.is_empty()).map(PathBuf::from).unwrap_or_else(|| home.join(".config"));
        Places { home, config }
    }

    fn ssh_config(&self) -> PathBuf {
        self.home.join(".ssh").join("config")
    }

    fn environment(&self) -> PathBuf {
        self.config.join("environment.d").join("90-vaultspec-pass-ssh.conf")
    }
}

/// The file with our block taken out (also an older hand-made one: a marker line, `Host *` and our IdentityAgent).
pub fn without_block(text: &str, socket: &str) -> String {
    let lines: Vec<&str> = text.split('\n').collect();
    let mut out: Vec<&str> = Vec::with_capacity(lines.len());
    let mut i = 0;
    while i < lines.len() {
        if lines[i].trim() == MARKER {
            // Through the end marker, or the next blank line for a block without one
            let mut j = i + 1;
            while j < lines.len() && lines[j].trim() != END_MARKER && !lines[j].trim().is_empty() {
                j += 1;
            }
            if j < lines.len() && lines[j].trim() == END_MARKER {
                j += 1;
            }
            while j < lines.len() && lines[j].trim().is_empty() {
                j += 1;
            }
            i = j;
            continue;
        }
        out.push(lines[i]);
        i += 1;
    }
    // Nothing of ours may be left pointing at the socket
    out.retain(|l| !(l.to_lowercase().contains("identityagent") && names_socket(l, socket)));
    out.join("\n")
}

/// The socket as the file names it: from the home folder (~/…) on macOS, like the Mac app; in full on Linux.
fn written(socket: &str) -> String {
    if cfg!(target_os = "macos")
        && let Some(home) = std::env::var_os("HOME").map(|h| h.to_string_lossy().trim_end_matches('/').to_string()).filter(|h| !h.is_empty())
        && let Some(rest) = socket.strip_prefix(&format!("{home}/"))
    {
        return format!("~/{rest}");
    }
    socket.to_string()
}

/// A line names the socket, in full or from the home folder.
fn names_socket(line: &str, socket: &str) -> bool {
    line.contains(socket) || line.contains(&written(socket))
}

/// The config with our block first.
pub fn with_block(text: &str, socket: &str) -> String {
    let rest = without_block(text, socket);
    format!("{MARKER}\nHost *\n  IdentityAgent \"{}\"\n{END_MARKER}\n\n{}", written(socket), rest.trim_start_matches('\n'))
}

/// True when ~/.ssh/config starts with our block for this socket.
pub fn is_default(places: &Places, socket: &Path) -> bool {
    let text = std::fs::read_to_string(places.ssh_config()).unwrap_or_default();
    let socket = socket.to_string_lossy();
    text.trim_start().starts_with(MARKER) && text.lines().take(4).any(|l| l.to_lowercase().contains("identityagent") && names_socket(l, &socket))
}

/// Turns being the default agent on or off. Keeps a copy of ~/.ssh/config the first time it changes it.
pub fn set_default(places: &Places, socket: &Path, on: bool) -> std::io::Result<()> {
    let socket = socket.to_string_lossy().into_owned();
    let config = places.ssh_config();
    let text = std::fs::read_to_string(&config).unwrap_or_default();
    let next = if on { with_block(&text, &socket) } else { without_block(&text, &socket).trim_start_matches('\n').to_string() };
    if next != text {
        if let Some(dir) = config.parent() {
            std::fs::create_dir_all(dir)?;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        if !text.is_empty() {
            let backup = config.with_file_name("config.before-vaultspec");
            if !backup.exists() {
                std::fs::write(&backup, &text)?;
                std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o600))?;
            }
        }
        std::fs::write(&config, next)?;
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600))?;
    }
    if cfg!(target_os = "macos") {
        return Ok(());
    }
    let env = places.environment();
    if on {
        if let Some(dir) = env.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&env, format!("# VaultSpec Pass SSH agent (Settings ▸ SSH Agent)\nSSH_AUTH_SOCK={socket}\n"))?;
    } else if env.exists() {
        std::fs::remove_file(&env)?;
    }
    Ok(())
}

/// The running session: programs systemd starts from now on get (or lose) SSH_AUTH_SOCK.
pub fn tell_session(socket: &Path, on: bool) {
    if cfg!(target_os = "macos") {
        return;
    }
    let mut cmd = std::process::Command::new("systemctl");
    cmd.arg("--user");
    if on {
        cmd.arg("set-environment").arg(format!("SSH_AUTH_SOCK={}", socket.to_string_lossy()));
    } else {
        cmd.arg("unset-environment").arg("SSH_AUTH_SOCK");
    }
    let _ = cmd.stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
}
