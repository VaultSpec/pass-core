//! The agent's Unix socket (Linux and macOS). Only processes of the same user may connect; each connection is served
//! on its own thread, and requests are answered by the handler (which may wait for an approval).

use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use super::policy::App;
use super::protocol::Client;

const MAX_MESSAGE: usize = 256 * 1024;

pub type Handler = Arc<dyn Fn(&[u8], &Client) -> Vec<u8> + Send + Sync>;

/// Where the agent listens: `$XDG_RUNTIME_DIR/vaultspec-pass/ssh-agent.sock`, else (and always on the Mac, whose
/// ~/.ssh/config names it) `~/.vaultspec/agent.sock`. VAULTSPEC_SSH_SOCK overrides it, for tests.
pub fn socket_path() -> PathBuf {
    if let Some(p) = std::env::var_os("VAULTSPEC_SSH_SOCK") {
        return PathBuf::from(p);
    }
    if cfg!(target_os = "macos") {
        return PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".vaultspec").join("agent.sock");
    }
    match std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()) {
        Some(dir) => PathBuf::from(dir).join("vaultspec-pass").join("ssh-agent.sock"),
        None => PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".vaultspec").join("agent.sock"),
    }
}

pub struct Server {
    path: PathBuf,
    listener: UnixListener,
    clients: Arc<Mutex<Vec<UnixStream>>>,
}

impl Server {
    /// Listens at `path` (any old socket is replaced), mode 0600, in a 0700 directory.
    pub fn start(path: &Path, handler: Handler) -> std::io::Result<Server> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        let accept = listener.try_clone()?;
        let clients: Arc<Mutex<Vec<UnixStream>>> = Arc::default();
        let open = clients.clone();
        std::thread::Builder::new().name("ssh agent".into()).spawn(move || {
            for stream in accept.incoming() {
                let Ok(stream) = stream else { break };
                let Some((pid, uid)) = peer_cred(&stream) else { continue };
                // SAFETY: getuid has no preconditions.
                if uid != unsafe { libc::getuid() } {
                    continue;
                }
                if let Ok(copy) = stream.try_clone() {
                    let mut list = open.lock().unwrap_or_else(|e| e.into_inner());
                    list.retain(|s| s.peer_addr().is_ok());
                    list.push(copy);
                }
                let handler = handler.clone();
                let _ = std::thread::Builder::new().name("ssh agent client".into()).spawn(move || serve(stream, Client::new(pid, describe(pid)), handler));
            }
        })?;
        Ok(Server { path: path.to_path_buf(), listener, clients })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn stop(&self) {
        // SAFETY: shutting down sockets this server owns; accept() then returns an error and its thread ends.
        unsafe { libc::shutdown(self.listener.as_raw_fd(), libc::SHUT_RDWR) };
        for c in self.clients.lock().unwrap_or_else(|e| e.into_inner()).drain(..) {
            let _ = c.shutdown(std::net::Shutdown::Both);
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}

fn serve(mut stream: UnixStream, client: Client, handler: Handler) {
    exchange(&mut stream, &client, &handler);
    // Closes the copy kept for stop() too
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

fn exchange(stream: &mut UnixStream, client: &Client, handler: &Handler) {
    loop {
        let mut len = [0u8; 4];
        if stream.read_exact(&mut len).is_err() {
            return;
        }
        let len = u32::from_be_bytes(len) as usize;
        if len == 0 || len > MAX_MESSAGE {
            return;
        }
        let mut request = vec![0u8; len];
        if stream.read_exact(&mut request).is_err() {
            return;
        }
        let reply = handler(&request, client);
        let mut out = (reply.len() as u32).to_be_bytes().to_vec();
        out.extend(reply);
        if stream.write_all(&out).is_err() {
            return;
        }
    }
}

/// The connecting process and its user.
#[cfg(target_os = "macos")]
pub fn peer_cred(stream: &UnixStream) -> Option<(i32, u32)> {
    super::darwin::peer(stream)
}

/// The connecting process and its user.
#[cfg(target_os = "linux")]
pub fn peer_cred(stream: &UnixStream) -> Option<(i32, u32)> {
    let mut cred = libc::ucred { pid: 0, uid: u32::MAX, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: cred and len are valid for getsockopt to write a ucred into.
    let rc = unsafe { libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut cred).cast(), &mut len) };
    (rc == 0).then_some((cred.pid, cred.uid))
}

// ─── Who's asking ────────────────────────────────────────────────────────────

/// A process: its name, executable path, first arguments, parent and start time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Process {
    pub pid: i32,
    pub name: String,
    pub path: String,
    pub args: Vec<String>,
    pub parent: i32,
    pub started: u64,
}

#[cfg(target_os = "macos")]
pub fn process(pid: i32) -> Option<Process> {
    super::darwin::process(pid)
}

#[cfg(target_os = "linux")]
pub fn process(pid: i32) -> Option<Process> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (open, close) = (stat.find('(')?, stat.rfind(')')?);
    let name = stat[open + 1..close].to_string();
    let rest: Vec<&str> = stat.get(close + 2..)?.split(' ').collect();
    let path = std::fs::read_link(format!("/proc/{pid}/exe")).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    let args = std::fs::read(format!("/proc/{pid}/cmdline")).map(|b| b.split(|c| *c == 0).take(3).map(|a| String::from_utf8_lossy(a).into_owned()).collect()).unwrap_or_default();
    // After the name: state(0) ppid(1) … starttime(19)
    Some(Process { pid, name, path, args, parent: rest.get(1)?.parse().ok()?, started: rest.get(19)?.parse().ok()? })
}

/// Where a chain of parents stops: the session itself.
const ROOTS: &[&str] = &[
    "systemd", "init", "gnome-shell", "plasmashell", "kwin_wayland", "kwin_x11", "gdm-session-wor", "sddm-helper", "lightdm", "xfce4-session",
    "startplasma-x11", "startplasma-wayland", "gnome-session-b", "cinnamon-sessio", "mate-session", "sway", "Hyprland", "Xorg", "xinit",
    "launchd", "loginwindow",
];

/// Shells and plumbing between a program and the app it runs in.
const PLUMBING: &[&str] = &[
    "ssh", "git", "git-remote-http", "scp", "sftp", "rsync", "ssh-keygen", "sh", "bash", "zsh", "fish", "dash", "ksh", "tcsh", "sudo", "doas", "env",
    "tmux", "tmux: server", "screen", "login", "sshd", "su", "nohup", "xargs", "make", "timeout", "flatpak-spawn", "bwrap",
];

/// Coding agents: what they run asks for itself, not with the terminal's approvals.
pub const AGENTS: &[&str] = &["claude", "codex", "cursor-agent", "gemini", "aider", "opencode", "goose", "amp", "crush", "copilot"];

/// From the process up to (not including) the session.
pub fn chain(pid: i32) -> Vec<Process> {
    let mut out = vec![];
    let mut next = pid;
    for _ in 0..32 {
        if next <= 1 {
            break;
        }
        let Some(p) = process(next) else { break };
        if ROOTS.contains(&p.name.as_str()) {
            break;
        }
        next = p.parent;
        out.push(p);
    }
    out
}

/// The coding agent a process is, if it is one (node scripts are named by their path).
pub fn agent(p: &Process) -> Option<String> {
    let base = |s: &str| s.rsplit('/').next().unwrap_or("").to_lowercase();
    let mut names = vec![p.name.to_lowercase(), base(&p.path)];
    names.extend(p.args.iter().take(2).map(|a| base(a)));
    if p.path.contains("/versions/") || p.args.first().is_some_and(|a| a.contains("/versions/")) {
        // Claude Code's program is named after its version: …/claude/versions/2.1.0
        let path = if p.path.contains("/versions/") { &p.path } else { &p.args[0] };
        names.extend(path.split('/').map(str::to_lowercase));
    }
    names.into_iter().find(|n| AGENTS.contains(&n.as_str()))
}

/// The app behind a client: a coding agent if one is above it, or else the outermost program, like the terminal.
pub fn app_in(chain: &[Process]) -> App {
    let chosen = chain.iter().rev().find(|p| agent(p).is_some()).or_else(|| chain.iter().rev().find(|p| !PLUMBING.contains(&p.name.as_str())));
    match chosen {
        Some(p) => App { name: agent(p).unwrap_or_else(|| bundle_name(&p.path).unwrap_or_else(|| p.name.clone())), pid: p.pid, started: p.started },
        None => App { name: "Unknown app".into(), pid: 0, started: 0 },
    }
}

/// The outermost app bundle in a path, on the Mac: "Visual Studio Code" for …/Visual Studio Code.app/…/Code Helper.app/….
pub fn bundle_name(path: &str) -> Option<String> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    path.split('/').find_map(|part| part.strip_suffix(".app")).filter(|n| !n.is_empty()).map(String::from)
}

pub fn app_of(pid: i32) -> App {
    app_in(&chain(pid))
}

pub fn is_running(app: &App) -> bool {
    app.started != 0 && process(app.pid).is_some_and(|p| p.started == app.started)
}

/// "ssh", or "git → ssh" when ssh was started by another tool.
pub fn describe(pid: i32) -> String {
    let Some(p) = process(pid).filter(|_| pid > 0) else { return "Unknown app".into() };
    match process(p.parent) {
        Some(parent) if !["zsh", "bash", "fish", "sh", "dash", "login", "systemd", "tmux", "tmux: server"].contains(&parent.name.as_str()) => {
            format!("{} → {}", parent.name, p.name)
        }
        _ => p.name,
    }
}
