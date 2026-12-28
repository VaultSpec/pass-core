//! What macOS says about the process on the other end of a Unix socket, for the agent's and the control socket's
//! servers (where Linux reads /proc). The kernel's structs that libc doesn't describe are read at their offsets in the
//! macOS SDK's headers (sys/sysctl.h, sys/proc_info.h), the same on Intel and Apple silicon.

use std::ffi::{CStr, c_void};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

use super::server::Process;

// struct kinfo_proc
const KINFO_SIZE: usize = 648;
const KP_STARTTIME: usize = 0; // kp_proc.p_starttime: tv_sec (i64), tv_usec (i32)
const KP_FLAG: usize = 32; // kp_proc.p_flag
const KP_COMM: usize = 243; // kp_proc.p_comm[17]
const KP_COMM_LEN: usize = 17;
const KP_PPID: usize = 560; // kp_eproc.e_ppid
const KP_TDEV: usize = 572; // kp_eproc.e_tdev
const P_TRACED: i32 = 0x800;

// struct socket_fdinfo
const PROC_PIDFDSOCKETINFO: i32 = 3;
const SOCKINFO_UN: i32 = 3;
const PROC_FP_CLEXEC: u32 = 2;
const SFI_STATUS: usize = 4; // pfi.fi_status
const SFI_SO: usize = 160; // psi.soi_so
const SFI_KIND: usize = 256; // psi.soi_kind
const SFI_CONN_SO: usize = 264; // psi.soi_proto.pri_un.unsi_conn_so
/// Bigger than socket_fdinfo (792 bytes): the kernel writes its size and says how much.
const SFI_BUFFER: usize = 1024;

fn read<const N: usize>(buf: &[u8], at: usize) -> Option<[u8; N]> {
    buf.get(at..at + N)?.try_into().ok()
}

fn i32_at(buf: &[u8], at: usize) -> Option<i32> {
    read::<4>(buf, at).map(i32::from_ne_bytes)
}

fn u64_at(buf: &[u8], at: usize) -> Option<u64> {
    read::<8>(buf, at).map(u64::from_ne_bytes)
}

/// The kernel's record of a process (any user's).
struct Kinfo([u8; KINFO_SIZE]);

impl Kinfo {
    fn of(pid: i32) -> Option<Kinfo> {
        let mut buf = [0u8; KINFO_SIZE];
        let mut size = KINFO_SIZE;
        let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, pid];
        // SAFETY: buf is valid for size bytes, which sysctl writes at most.
        let rc = unsafe { libc::sysctl(mib.as_mut_ptr(), 4, buf.as_mut_ptr().cast(), &mut size, std::ptr::null_mut(), 0) };
        (rc == 0 && size == KINFO_SIZE).then_some(Kinfo(buf))
    }

    fn name(&self) -> String {
        let comm = &self.0[KP_COMM..KP_COMM + KP_COMM_LEN];
        let end = comm.iter().position(|b| *b == 0).unwrap_or(comm.len());
        String::from_utf8_lossy(&comm[..end]).into_owned()
    }

    fn parent(&self) -> i32 {
        i32_at(&self.0, KP_PPID).unwrap_or(0)
    }

    /// Microseconds since 1970: with the PID, names one run of a program.
    fn started(&self) -> u64 {
        let sec = read::<8>(&self.0, KP_STARTTIME).map(i64::from_ne_bytes).unwrap_or(0);
        let usec = i32_at(&self.0, KP_STARTTIME + 8).unwrap_or(0);
        (sec.max(0) as u64) * 1_000_000 + usec.max(0) as u64
    }

    fn traced(&self) -> bool {
        i32_at(&self.0, KP_FLAG).is_none_or(|f| f & P_TRACED != 0)
    }

    /// The controlling terminal's device; None outside a terminal (NODEV).
    fn terminal(&self) -> Option<u32> {
        i32_at(&self.0, KP_TDEV).filter(|d| *d != -1).map(|d| d as u32)
    }
}

/// The connecting process and its user.
pub fn peer(stream: &UnixStream) -> Option<(i32, u32)> {
    let fd = stream.as_raw_fd();
    let (mut uid, mut gid) = (u32::MAX, u32::MAX);
    // SAFETY: getpeereid writes the two IDs.
    if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0 {
        return None;
    }
    let mut pid: libc::pid_t = 0;
    let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: pid and len are valid for getsockopt to write a pid_t into.
    let rc = unsafe { libc::getsockopt(fd, libc::SOL_LOCAL, libc::LOCAL_PEERPID, (&raw mut pid).cast(), &mut len) };
    (rc == 0 && pid > 0).then_some((pid, uid))
}

/// The kernel's token for the peer (audit_token_t, 32 bytes): unlike a PID it isn't reused, and it stops matching
/// when the process execs, so the app can check the program's code signature with it.
pub fn audit_token(stream: &UnixStream) -> Option<Vec<u8>> {
    let mut token = [0u8; 32];
    let mut len = token.len() as libc::socklen_t;
    // SAFETY: token and len are valid for getsockopt to write an audit_token_t into.
    let rc = unsafe { libc::getsockopt(stream.as_raw_fd(), libc::SOL_LOCAL, libc::LOCAL_PEERTOKEN, token.as_mut_ptr().cast(), &mut len) };
    (rc == 0 && len as usize == token.len()).then(|| token.to_vec())
}

pub fn executable(pid: i32) -> String {
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: buf is valid for its length.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if n <= 0 {
        return String::new();
    }
    buf.truncate(n as usize);
    String::from_utf8_lossy(&buf).into_owned()
}

/// A process's whole command line (same user only), from KERN_PROCARGS2: argc, the executable's path, padding,
/// then the arguments.
pub fn command_line(pid: i32) -> Vec<String> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut size = 0usize;
    // SAFETY: asks only for the size.
    if unsafe { libc::sysctl(mib.as_mut_ptr(), 3, std::ptr::null_mut(), &mut size, std::ptr::null_mut(), 0) } != 0 || size < 4 {
        return vec![];
    }
    let mut buf = vec![0u8; size];
    // SAFETY: buf is valid for size bytes.
    if unsafe { libc::sysctl(mib.as_mut_ptr(), 3, buf.as_mut_ptr().cast(), &mut size, std::ptr::null_mut(), 0) } != 0 {
        return vec![];
    }
    buf.truncate(size);
    let argc = i32_at(&buf, 0).unwrap_or(0).max(0) as usize;
    let rest = &buf[4..];
    let Some(path_end) = rest.iter().position(|b| *b == 0) else { return vec![] };
    let args_start = rest[path_end..].iter().position(|b| *b != 0).map_or(rest.len(), |p| path_end + p);
    rest[args_start..].split(|b| *b == 0).take(argc).map(|a| String::from_utf8_lossy(a).into_owned()).collect()
}

pub fn process(pid: i32) -> Option<Process> {
    if pid <= 0 {
        return None;
    }
    let info = Kinfo::of(pid)?;
    let path = executable(pid);
    let args = command_line(pid).into_iter().take(3).collect();
    // p_comm is cut at 16 characters: the executable's own name when the path is known.
    let name = path.rsplit('/').next().filter(|n| !n.is_empty()).map(str::to_string).unwrap_or_else(|| info.name());
    Some(Process { pid, name, path, args, parent: info.parent(), started: info.started() })
}

/// The controlling terminal (its device and name, "ttys003") and the session's ID; outside a terminal the process
/// itself.
pub fn session(pid: i32) -> (Option<u64>, i32, Option<String>) {
    let Some(dev) = Kinfo::of(pid).and_then(|k| k.terminal()) else { return (None, pid, None) };
    // SAFETY: devname returns a static string or null.
    let name = unsafe { libc::devname(dev as libc::dev_t, libc::S_IFCHR) };
    let name = (!name.is_null()).then(|| unsafe { CStr::from_ptr(name) }.to_string_lossy().into_owned());
    // SAFETY: getsid has no preconditions.
    let sid = unsafe { libc::getsid(pid) };
    (Some(u64::from(dev)), if sid > 0 { sid } else { pid }, name)
}

/// No debugger attached. Code injected another way (DYLD_INSERT_LIBRARIES) is kept out by the hardened runtime of a
/// signed vsp, which the app checks with the audit token.
pub fn untraced(pid: i32) -> bool {
    Kinfo::of(pid).is_some_and(|k| !k.traced())
}

fn socket_info(pid: i32, fd: i32) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; SFI_BUFFER];
    // SAFETY: buf is valid for its length; the kernel writes at most that.
    let n = unsafe { libc::proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, buf.as_mut_ptr().cast::<c_void>(), SFI_BUFFER as i32) };
    if n <= SFI_CONN_SO as i32 + 8 {
        return None;
    }
    buf.truncate(n as usize);
    (i32_at(&buf, SFI_KIND)? == SOCKINFO_UN).then_some(buf)
}

/// Whether the process made the connection itself: every descriptor it holds for the other end of `fd` (ours) is
/// close-on-exec, which one inherited through an exec can't be.
pub fn opened_by(pid: i32, fd: i32) -> Option<bool> {
    // SAFETY: getpid has no preconditions.
    let ours = socket_info(unsafe { libc::getpid() }, fd)?;
    let wanted = u64_at(&ours, SFI_CONN_SO)?;
    if wanted == 0 {
        return Some(false);
    }
    let entry = std::mem::size_of::<libc::proc_fdinfo>();
    // SAFETY: a null buffer asks for the size.
    let need = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
    if need <= 0 {
        return None;
    }
    let mut fds: Vec<libc::proc_fdinfo> = vec![libc::proc_fdinfo { proc_fd: 0, proc_fdtype: 0 }; need as usize / entry + 16];
    // SAFETY: fds is valid for the length given.
    let got = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, fds.as_mut_ptr().cast(), (fds.len() * entry) as i32) };
    if got <= 0 {
        return None;
    }
    let mut held = 0;
    for f in fds.iter().take(got as usize / entry).filter(|f| f.proc_fdtype == libc::PROX_FDTYPE_SOCKET as u32) {
        let Some(info) = socket_info(pid, f.proc_fd) else { continue };
        if u64_at(&info, SFI_SO) != Some(wanted) {
            continue;
        }
        let status = read::<4>(&info, SFI_STATUS).map(u32::from_ne_bytes)?;
        if status & PROC_FP_CLEXEC == 0 {
            return Some(false);
        }
        held += 1;
    }
    Some(held > 0)
}
