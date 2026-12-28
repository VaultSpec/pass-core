//! The app's end of the control socket (Linux and macOS): JSON lines, a thread per connection, same user only (a port
//! of the Mac's ControlServer and ControlShell). Who is on the other end is worked out from the process, never from
//! what it sends, and `accept` decides whether that process may talk to the app at all (the app checks it's its own
//! vsp, or on the Mac its signed Safari extension).
//!
//! Every connection must come from a process that holds its end of the connection itself (so a program can't
//! connect, start vsp and keep talking on vsp's connection) and isn't traced. On Linux, which has no code signatures,
//! it also may have no libraries loaded beyond the C runtime (so LD_PRELOAD can't run other code inside vsp). That
//! keeps out other programs, not someone who can already change your files: they could change vsp too. On macOS the
//! app checks the code signature with the peer's audit token instead.

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use super::{Code, Failure, Request, Response, encode};
use crate::ssh::server::{self as procs, Process};

const MAX_LINE: usize = 1 << 20;

/// A terminal session: approvals are kept per session, so another terminal window, or a process outside any terminal,
/// asks again.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Session {
    /// The controlling terminal's device number; None outside a terminal.
    pub terminal: Option<u64>,
    /// The session ID (the terminal's shell); the process itself outside a terminal.
    pub id: i32,
    /// "pts/3".
    pub terminal_name: Option<String>,
}

pub use super::SessionKey;

impl Session {
    pub fn key(&self) -> SessionKey {
        SessionKey(self.terminal, self.id)
    }
}

impl std::fmt::Display for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} · session {}", self.terminal_name.as_deref().unwrap_or("no terminal"), self.id)
    }
}

/// Who is on the other end of a connection.
#[derive(Debug, Clone)]
pub struct Peer {
    pub pid: i32,
    /// "zsh → vsp".
    pub name: String,
    /// The connecting executable when the connection was accepted.
    pub executable: Option<String>,
    /// When the process started (clock ticks since boot), so a reused process ID doesn't match.
    pub started: u64,
    /// One per connection.
    pub connection: u64,
    pub session: Session,
    /// macOS: the kernel's token for the process (audit_token_t), for checking its code signature.
    pub audit_token: Option<Vec<u8>>,
}

impl Peer {
    /// The processes above this one, nearest first, up to the desktop session.
    pub fn ancestors(&self) -> Vec<Process> {
        procs::process(self.pid).map(|p| procs::chain(p.parent)).unwrap_or_default()
    }

    /// Whether it's still the same process, running the same program.
    pub fn unchanged(&self) -> bool {
        let Some(p) = procs::process(self.pid) else { return false };
        p.started == self.started && Some(&p.path) == self.executable.as_ref()
    }
}

static CONNECTIONS: AtomicU64 = AtomicU64::new(1);

#[cfg(target_os = "macos")]
fn session_of(pid: i32) -> Session {
    let (terminal, id, terminal_name) = crate::ssh::darwin::session(pid);
    Session { terminal, id, terminal_name }
}

#[cfg(target_os = "linux")]
fn session_of(pid: i32) -> Session {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    let rest: Vec<&str> = stat.rfind(')').and_then(|c| stat.get(c + 2..)).map(|r| r.split(' ').collect()).unwrap_or_default();
    // After the name: state(0) ppid(1) pgrp(2) session(3) tty_nr(4)
    let sid: i32 = rest.get(3).and_then(|s| s.parse().ok()).unwrap_or(pid);
    let tty: u64 = rest.get(4).and_then(|s| s.parse().ok()).unwrap_or(0);
    if tty == 0 {
        // Outside a terminal, the process itself is the session: each run asks again.
        return Session { terminal: None, id: pid, terminal_name: None };
    }
    let (major, minor) = ((tty >> 8) & 0xfff, (tty & 0xff) | ((tty >> 12) & 0xfff00));
    let name = match major {
        136..=143 => format!("pts/{}", (major - 136) * 256 + minor),
        4 => format!("tty{minor}"),
        _ => format!("terminal {major}:{minor}"),
    };
    Session { terminal: Some(tty), id: sid, terminal_name: Some(name) }
}

#[cfg(target_os = "linux")]
fn inode(fd: i32) -> Option<u64> {
    // SAFETY: fstat writes into a zeroed stat for an open descriptor.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    (unsafe { libc::fstat(fd, &mut st) } == 0).then_some(st.st_ino)
}

/// The inode of the other end of a connected Unix socket, from the kernel's socket diagnostics.
#[cfg(target_os = "linux")]
fn peer_inode(fd: i32) -> Option<u64> {
    let ino = u32::try_from(inode(fd)?).ok()?;
    // SAFETY: a netlink socket this function owns and closes.
    let nl = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, libc::NETLINK_SOCK_DIAG) };
    if nl < 0 {
        return None;
    }
    struct Close(i32);
    impl Drop for Close {
        fn drop(&mut self) {
            // SAFETY: closing the netlink socket opened above.
            unsafe { libc::close(self.0) };
        }
    }
    let _close = Close(nl);
    // nlmsghdr (16) + unix_diag_req (24)
    let mut req = Vec::with_capacity(40);
    req.extend_from_slice(&40u32.to_ne_bytes()); // nlmsg_len
    req.extend_from_slice(&20u16.to_ne_bytes()); // SOCK_DIAG_BY_FAMILY
    req.extend_from_slice(&(libc::NLM_F_REQUEST as u16).to_ne_bytes());
    req.extend_from_slice(&1u32.to_ne_bytes()); // seq
    req.extend_from_slice(&0u32.to_ne_bytes()); // pid
    req.push(libc::AF_UNIX as u8); // sdiag_family
    req.push(0); // sdiag_protocol
    req.extend_from_slice(&0u16.to_ne_bytes()); // pad
    req.extend_from_slice(&u32::MAX.to_ne_bytes()); // udiag_states
    req.extend_from_slice(&ino.to_ne_bytes()); // udiag_ino
    req.extend_from_slice(&4u32.to_ne_bytes()); // udiag_show: UDIAG_SHOW_PEER
    req.extend_from_slice(&u32::MAX.to_ne_bytes()); // cookie: none
    req.extend_from_slice(&u32::MAX.to_ne_bytes());
    // SAFETY: a zeroed sockaddr_nl addressed to the kernel.
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    // SAFETY: req and addr are valid for the lengths given.
    let sent = unsafe { libc::sendto(nl, req.as_ptr().cast(), req.len(), 0, (&raw const addr).cast(), std::mem::size_of::<libc::sockaddr_nl>() as u32) };
    if sent != req.len() as isize {
        return None;
    }
    let mut buf = [0u8; 8192];
    // SAFETY: buf is valid for writes of its length.
    let n = unsafe { libc::recv(nl, buf.as_mut_ptr().cast(), buf.len(), 0) };
    if n < 36 {
        return None;
    }
    let buf = &buf[..n as usize];
    let len = u32::from_ne_bytes(buf[0..4].try_into().ok()?) as usize;
    let kind = u16::from_ne_bytes(buf[4..6].try_into().ok()?);
    if kind != 20 || len > buf.len() {
        return None;
    }
    // unix_diag_msg (16 bytes) after the header, then attributes.
    let mut at = 16 + 16;
    while at + 4 <= len {
        let alen = u16::from_ne_bytes(buf[at..at + 2].try_into().ok()?) as usize;
        let atype = u16::from_ne_bytes(buf[at + 2..at + 4].try_into().ok()?);
        if alen < 4 || at + alen > len {
            break;
        }
        if atype == 2 && alen >= 8 {
            // UNIX_DIAG_PEER
            return Some(u64::from(u32::from_ne_bytes(buf[at + 4..at + 8].try_into().ok()?)));
        }
        at += (alen + 3) & !3;
    }
    None
}

/// Whether the process made the connection itself: every descriptor it holds for the other end is close-on-exec,
/// which one inherited through an exec can't be.
#[cfg(target_os = "macos")]
fn opened_by(pid: i32, fd: i32) -> Option<bool> {
    crate::ssh::darwin::opened_by(pid, fd)
}

#[cfg(target_os = "linux")]
fn opened_by(pid: i32, fd: i32) -> Option<bool> {
    let wanted = peer_inode(fd)?;
    let link = format!("socket:[{wanted}]");
    let mut held = 0;
    for entry in std::fs::read_dir(format!("/proc/{pid}/fd")).ok()?.flatten() {
        if std::fs::read_link(entry.path()).ok().is_some_and(|l| l.to_string_lossy() == link) {
            let info = std::fs::read_to_string(format!("/proc/{pid}/fdinfo/{}", entry.file_name().to_string_lossy())).ok()?;
            let flags = info.lines().find_map(|l| l.strip_prefix("flags:")).and_then(|f| u32::from_str_radix(f.trim(), 8).ok())?;
            if flags & libc::O_CLOEXEC as u32 == 0 {
                return Some(false);
            }
            held += 1;
        }
    }
    Some(held > 0)
}

#[cfg(target_os = "linux")]
const RUNTIME: &[&str] = &["ld-linux", "libc.so", "libm.so", "libgcc_s.so", "libpthread.so", "libdl.so", "librt.so", "libutil.so", "ld-musl"];

/// No debugger attached (the app checks the code signature, whose hardened runtime keeps out injected libraries).
#[cfg(target_os = "macos")]
fn clean_process(pid: i32, _exe: &str) -> bool {
    crate::ssh::darwin::untraced(pid)
}

/// No debugger attached, and no code loaded beyond the program and the C runtime.
#[cfg(target_os = "linux")]
fn clean_process(pid: i32, exe: &str) -> bool {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let traced = status.lines().find_map(|l| l.strip_prefix("TracerPid:")).is_none_or(|t| t.trim() != "0");
    if traced {
        return false;
    }
    let Ok(maps) = std::fs::read_to_string(format!("/proc/{pid}/maps")) else { return false };
    maps.lines().all(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (Some(perms), Some(path)) = (fields.get(1), fields.get(5)) else { return true };
        if !perms.contains('x') || !path.starts_with('/') {
            return true;
        }
        if *path == exe {
            return true;
        }
        let name = path.rsplit('/').next().unwrap_or("");
        let system = ["/lib/", "/lib64/", "/usr/lib/", "/usr/lib64/"].iter().any(|d| path.starts_with(d));
        system && RUNTIME.iter().any(|r| name.starts_with(r))
    })
}

/// Whether a process may talk to the app at all, once it's known to be untouched and holding its own connection.
pub type Accept = Arc<dyn Fn(&Peer) -> bool + Send + Sync>;

/// Accepts these programs (real paths).
pub fn allowing(paths: HashSet<PathBuf>) -> Accept {
    Arc::new(move |peer: &Peer| peer.executable.as_ref().is_some_and(|exe| paths.contains(&std::fs::canonicalize(exe).unwrap_or_else(|_| PathBuf::from(exe)))))
}

#[cfg(target_os = "macos")]
fn audit_token(stream: &UnixStream) -> Option<Vec<u8>> {
    crate::ssh::darwin::audit_token(stream)
}

#[cfg(target_os = "linux")]
fn audit_token(_: &UnixStream) -> Option<Vec<u8>> {
    None
}

/// Who connected, and whether it may: a program `accept` allows, itself, untouched.
pub fn check(stream: &UnixStream, accept: &Accept) -> Result<Peer, &'static str> {
    let (pid, uid) = procs::peer_cred(stream).ok_or("unknown peer")?;
    // SAFETY: getuid has no preconditions.
    if uid != unsafe { libc::getuid() } {
        return Err("another user");
    }
    let process = procs::process(pid).ok_or("process gone")?;
    let peer = Peer {
        pid,
        name: procs::describe(pid),
        executable: (!process.path.is_empty()).then(|| process.path.clone()),
        started: process.started,
        connection: CONNECTIONS.fetch_add(1, Ordering::SeqCst),
        session: session_of(pid),
        audit_token: audit_token(stream),
    };
    let exe = peer.executable.clone().ok_or("no executable")?;
    // Sockets diagnostics may be missing from the kernel: then only the program is checked.
    if opened_by(pid, stream.as_raw_fd()) == Some(false) {
        return Err("inherited connection");
    }
    if !clean_process(pid, &exe) {
        return Err("changed process");
    }
    if !accept(&peer) {
        return Err("not allowed");
    }
    if !peer.unchanged() {
        return Err("changed process");
    }
    Ok(peer)
}

/// How lines are read and written: vsp's control JSON, or a browser extension's (the Mac's Safari extension talks to
/// its own socket this way).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    Control,
    Browser,
}

impl Codec {
    /// A request, or the answer to a line that isn't one.
    pub fn decode(self, line: &[u8]) -> Result<Request, Response> {
        match self {
            Codec::Control => serde_json::from_slice::<Request>(line).map_err(|_| Response::failed(0, Failure::new(Code::Invalid, "That request couldn't be read."))),
            Codec::Browser => match super::browser::incoming(line) {
                super::browser::Incoming::Request(r) => Ok(r),
                super::browser::Incoming::Invalid(response) => Err(response),
            },
        }
    }

    pub fn encode(self, response: &Response) -> Vec<u8> {
        match self {
            Codec::Control => encode(response),
            Codec::Browser => {
                let mut out = super::browser::outgoing(response);
                out.push(b'\n');
                out
            }
        }
    }
}

pub type Handler = Arc<dyn Fn(Request, &Peer) -> Response + Send + Sync>;
pub type Closed = Arc<dyn Fn(&Peer) + Send + Sync>;

pub struct Server {
    path: PathBuf,
    listener: UnixListener,
    clients: Arc<Mutex<Vec<UnixStream>>>,
}

impl Server {
    /// Listens at `path` (an old socket is replaced), mode 0600, in a 0700 folder. `accept`: who may connect.
    pub fn start(path: &Path, codec: Codec, accept: Accept, handler: Handler, closed: Closed) -> std::io::Result<Server> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        let incoming = listener.try_clone()?;
        let clients: Arc<Mutex<Vec<UnixStream>>> = Arc::default();
        let open = clients.clone();
        std::thread::Builder::new().name("vsp control".into()).spawn(move || {
            for stream in incoming.incoming() {
                let Ok(mut stream) = stream else { break };
                let peer = match check(&stream, &accept) {
                    Ok(peer) => peer,
                    Err(_) => {
                        let refusal = Response::failed(0, Failure::new(Code::NotAllowed, "Only the vsp that comes with VaultSpec Pass can use it."));
                        let _ = stream.write_all(&codec.encode(&refusal));
                        continue;
                    }
                };
                if let Ok(copy) = stream.try_clone() {
                    let mut list = open.lock().unwrap_or_else(|e| e.into_inner());
                    list.retain(|s| s.peer_addr().is_ok());
                    list.push(copy);
                }
                let (handler, closed) = (handler.clone(), closed.clone());
                let _ = std::thread::Builder::new().name("vsp control client".into()).spawn(move || {
                    serve(&stream, codec, &peer, &handler);
                    closed(&peer);
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                });
            }
        })?;
        Ok(Server { path: path.to_path_buf(), listener, clients })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn stop(&self) {
        // SAFETY: shutting down a socket this server owns; accept() then fails and its thread ends.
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

fn serve(stream: &UnixStream, codec: Codec, peer: &Peer, handler: &Handler) {
    let Ok(read) = stream.try_clone() else { return };
    let mut reader = BufReader::new(read);
    let mut writer = stream;
    loop {
        let mut line = Vec::new();
        match (&mut reader).take(MAX_LINE as u64 + 1).read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) if line.len() > MAX_LINE => return,
            Ok(_) => {}
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let response = match codec.decode(&line) {
            Ok(request) => handler(request, peer),
            Err(answer) => answer,
        };
        if writer.write_all(&codec.encode(&response)).is_err() {
            return;
        }
    }
}

use std::io::Read;

// ─── Who's asking ────────────────────────────────────────────────────────────

/// A process's whole command line.
#[cfg(target_os = "macos")]
pub fn command_line(pid: i32) -> Vec<String> {
    crate::ssh::darwin::command_line(pid)
}

/// A process's whole command line.
#[cfg(target_os = "linux")]
pub fn command_line(pid: i32) -> Vec<String> {
    std::fs::read(format!("/proc/{pid}/cmdline")).map(|b| b.split(|c| *c == 0).filter(|a| !a.is_empty()).map(|a| String::from_utf8_lossy(a).into_owned()).collect()).unwrap_or_default()
}

/// The coding agent running this, if one is: by its program, or an editor's extension host (VS Code, Cursor, Windsurf
/// and their relatives run extensions in a helper started with `--type=extensionHost` or as a Node service).
pub fn agent_in(ancestors: &[Process], extra: &[String]) -> Option<String> {
    for p in ancestors {
        if let Some(name) = procs::agent(p) {
            return Some(name);
        }
        let names = [p.name.to_lowercase(), p.path.rsplit('/').next().unwrap_or("").to_lowercase()];
        if let Some(n) = names.iter().find(|n| extra.iter().any(|e| e.eq_ignore_ascii_case(n))) {
            return Some(n.clone());
        }
        let line = command_line(p.pid);
        if line.iter().any(|a| a == "--type=extensionHost" || a.contains("node.mojom.NodeService")) {
            return Some(format!("{} extension", title_case(editor_of(p))));
        }
    }
    None
}

/// The editor an extension host belongs to: the outermost app bundle on macOS ("Visual Studio Code" from
/// …/Visual Studio Code.app/…/Code Helper (Plugin)), else the program's folder.
fn editor_of(p: &Process) -> &str {
    if let Some(app) = p.path.split('/').find_map(|c| c.strip_suffix(".app")).filter(|a| !a.is_empty()) {
        return app;
    }
    p.path.rsplit('/').nth(1).filter(|d| !d.is_empty() && !["bin", "lib"].contains(d)).unwrap_or(&p.name)
}

fn title_case(s: &str) -> String {
    match s {
        "code" | "Code" | "vscode" => "VS Code".into(),
        _ => {
            let mut c = s.chars();
            c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
        }
    }
}

const SHELLS: &[&str] = &["sh", "bash", "zsh", "fish", "dash", "ksh", "login", "env", "sudo", "nu", "xonsh"];
const TERMINALS: &[&str] = &[
    "gnome-terminal-", "gnome-terminal-server", "konsole", "xterm", "uxterm", "alacritty", "kitty", "wezterm-gui", "wezterm", "tilix", "terminator",
    "xfce4-terminal", "qterminal", "lxterminal", "mate-terminal", "foot", "ghostty", "warp", "kgx", "ptyxis", "blackbox", "rio", "tmux", "tmux: server", "screen",
    "Terminal", "iTerm2", "Ghostty", "WezTerm", "Alacritty", "Warp",
];

/// The program that started `vsp mcp`: the first one above it that isn't a shell. A known coding agent is named as
/// such; anything else by its path, and the prompt says Pass doesn't recognise it. This names the program honestly;
/// it isn't what keeps a hostile program out, since that could drive a known one. Your approval is.
/// The first program above vsp that isn't a shell: the one an agent's grant names.
pub fn first_program(ancestors: &[Process]) -> Option<&Process> {
    ancestors.iter().find(|a| !SHELLS.contains(&a.name.as_str()))
}

pub fn client_of(ancestors: &[Process], extra: &[String]) -> super::agent::AgentClient {
    use super::agent::AgentClient;
    let Some(p) = first_program(ancestors) else {
        return AgentClient { key: "unknown".into(), name: "An unknown program".into(), verified: false, detail: String::new() };
    };
    let lower = p.name.to_lowercase();
    if let Some(name) = procs::agent(p).or_else(|| extra.iter().find(|e| e.to_lowercase() == lower).cloned()) {
        return AgentClient { key: format!("agent:{name}"), name, verified: true, detail: p.path.clone() };
    }
    let name = p.path.rsplit('/').next().filter(|n| !n.is_empty()).unwrap_or(&p.name).to_string();
    AgentClient { key: format!("path:{}", p.path), name: super::clean(&name, 40), verified: false, detail: p.path.clone() }
}

/// The process that started `vsp mcp`, unless it's a terminal (`vsp mcp` typed into a terminal doesn't make the
/// terminal an agent).
pub fn agent_process(ancestors: &[Process]) -> Option<i32> {
    let p = ancestors.iter().find(|a| !SHELLS.contains(&a.name.as_str()))?;
    let base = p.path.rsplit('/').next().unwrap_or("");
    (!TERMINALS.contains(&p.name.as_str()) && !TERMINALS.contains(&base)).then_some(p.pid)
}

/// Whether a terminal's approval may cover this command: you'd have typed it there. A coding agent started in that
/// terminal shares its session, so it asks every time; so does a process cut off from the session's first one.
pub fn may_reuse_approval(peer: &Peer, ancestors: &[Process], agent_pids: &HashSet<i32>, extra: &[String]) -> bool {
    if agent_in(ancestors, extra).is_some() || ancestors.iter().any(|a| agent_pids.contains(&a.pid)) {
        return false;
    }
    peer.pid == peer.session.id || ancestors.iter().any(|a| a.pid == peer.session.id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn finds_the_other_end_and_who_holds_it() {
        let (a, b) = UnixStream::pair().unwrap();
        let other = peer_inode(a.as_raw_fd());
        assert_eq!(other, inode(b.as_raw_fd()), "socket diagnostics");
        // This process holds both ends, made close-on-exec by the standard library.
        assert_eq!(opened_by(std::process::id() as i32, a.as_raw_fd()), Some(true));
        assert!(clean_process(std::process::id() as i32, &std::env::current_exe().unwrap().to_string_lossy()));
    }

    #[test]
    fn holds_its_own_connection() {
        let (a, _b) = UnixStream::pair().unwrap();
        assert_eq!(opened_by(std::process::id() as i32, a.as_raw_fd()), Some(true));
        let (pid, uid) = procs::peer_cred(&a).unwrap();
        assert_eq!(pid, std::process::id() as i32);
        // SAFETY: getuid has no preconditions.
        assert_eq!(uid, unsafe { libc::getuid() });
    }

    #[test]
    fn browser_lines() {
        let request = Codec::Browser.decode(br#"{"id":4,"method":"hello","params":{"browser":"Safari"}}"#).unwrap();
        assert_eq!(request.id, 4);
        assert!(request.method.is_browser());
        let bad = Codec::Browser.decode(br#"{"id":5,"method":"items"}"#).unwrap_err();
        assert_eq!(bad.id, 5);
        let line = Codec::Browser.encode(&bad);
        assert!(line.ends_with(b"\n") && !line[..line.len() - 1].contains(&b'\n'));
        assert!(Codec::Control.decode(b"nonsense").is_err());
    }

    #[test]
    fn editor_names() {
        let p = |path: &str| Process { pid: 1, name: "x".into(), path: path.into(), args: vec![], parent: 0, started: 0 };
        assert_eq!(editor_of(&p("/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)")), "Visual Studio Code");
        assert_eq!(editor_of(&p("/usr/share/code/code")), "code");
    }
}
