//! `.env` files that Pass fills when they're read (`vsp env mount`): the file is a named pipe, so the values are
//! never written to disk. Each time a program opens it, [`Server`] works out which program that is and asks
//! `serve` what to give it: the variables once you allow it, or a comment line if you don't. Linux only.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::ssh::policy::App;
use crate::ssh::server as procs;

/// What a program reads when it isn't allowed: a comment, so .env readers see an empty file and don't fail.
pub const NOT_ALLOWED: &str = "# VaultSpec Pass didn't allow this read.\n";

/// The program reading a mounted file.
#[derive(Debug, Clone)]
pub struct Reader {
    pub pid: i32,
    /// "node", or "npm → node".
    pub program: String,
    /// The app it runs in: a coding agent, or else the terminal or other outermost program.
    pub app: App,
}

pub type Serve = Arc<dyn Fn(Option<Reader>) -> Option<String> + Send + Sync>;

/// Makes the named pipe, readable only by you. Fails if anything is already at `path`.
pub fn create(path: &Path) -> io::Result<()> {
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad path"))?;
    // SAFETY: a valid C string; mkfifo doesn't keep it.
    if unsafe { libc::mkfifo(c.as_ptr(), 0o600) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn is_pipe(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_fifo())
}

/// Serves one mounted file until stopped.
pub struct Server {
    path: PathBuf,
    stop: Arc<AtomicBool>,
}

impl Server {
    pub fn start(path: PathBuf, serve: Serve) -> Server {
        let stop = Arc::new(AtomicBool::new(false));
        let (p, s) = (path.clone(), stop.clone());
        std::thread::Builder::new().name("pass-env-mount".into()).spawn(move || serve_loop(&p, &s, &serve)).ok();
        Server { path, stop }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Stops serving and, with `remove`, deletes the pipe (never anything else that's there now).
    pub fn stop(self, remove: bool) {
        self.stop.store(true, Ordering::SeqCst);
        // The server waits in open() for a reader: be one, briefly, so it wakes and sees the stop.
        drop(OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW).open(&self.path));
        if remove && is_pipe(&self.path) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn serve_loop(path: &Path, stop: &AtomicBool, serve: &Serve) {
    while !stop.load(Ordering::SeqCst) {
        // Waits until a program opens the file to read it. O_NOFOLLOW: never a link put in its place.
        let opened = OpenOptions::new().write(true).custom_flags(libc::O_NOFOLLOW).open(path);
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let Ok(mut file) = opened else {
            // Deleted or replaced: stop, rather than write somewhere else.
            if !is_pipe(path) {
                return;
            }
            std::thread::sleep(Duration::from_millis(200));
            continue;
        };
        let Some((dev, ino)) = file.metadata().ok().filter(|m| m.file_type().is_fifo()).map(|m| (m.dev(), m.ino())) else { return };
        let reader = reader_of(dev, ino);
        let text = serve(reader.clone()).unwrap_or_else(|| NOT_ALLOWED.into());
        let _ = file.write_all(text.as_bytes());
        drop(file);
        // Until this reader closes it, the next open() would return at once for the same read.
        let until = Instant::now() + Duration::from_secs(3);
        while Instant::now() < until && reader.as_ref().is_some_and(|r| holds(r.pid, dev, ino)) {
            std::thread::sleep(Duration::from_millis(15));
        }
        if reader.is_none() {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// The process that has the pipe open to read it (not the writer, which is this one).
pub fn reader_of(dev: u64, ino: u64) -> Option<Reader> {
    let pid = std::fs::read_dir("/proc").ok()?.flatten().filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok()).find(|pid| holds(*pid, dev, ino))?;
    Some(Reader { pid, program: procs::describe(pid), app: procs::app_of(pid) })
}

/// Whether `pid` has the pipe open for reading.
fn holds(pid: i32, dev: u64, ino: u64) -> bool {
    let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { return false };
    fds.flatten().any(|fd| {
        std::fs::metadata(fd.path()).is_ok_and(|m| m.dev() == dev && m.ino() == ino && m.file_type().is_fifo())
            && std::fs::read_to_string(format!("/proc/{pid}/fdinfo/{}", fd.file_name().to_string_lossy()))
                .ok()
                .and_then(|info| info.lines().find_map(|l| l.strip_prefix("flags:").map(|f| u32::from_str_radix(f.trim(), 8).unwrap_or(0))))
                .is_some_and(|flags| flags & libc::O_ACCMODE as u32 == libc::O_RDONLY as u32)
    })
}

/// Reads a mounted file as a program would, for tests and checks: gives up after `timeout`.
pub fn read_with_timeout(path: &Path, timeout: Duration) -> Option<String> {
    let path = path.to_path_buf();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(std::fs::read_to_string(&path).ok());
    });
    rx.recv_timeout(timeout).ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn serves_each_read_and_knows_the_reader() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".env");
        create(&path).unwrap();
        assert!(create(&path).is_err(), "never over something already there");
        assert!(is_pipe(&path));
        let seen = Arc::new(Mutex::new(vec![]));
        let answers = Arc::new(Mutex::new(vec![None, Some("A=1\n".to_string())]));
        let (s, a) = (seen.clone(), answers.clone());
        let server = Server::start(path.clone(), Arc::new(move |r: Option<Reader>| {
            s.lock().unwrap().push(r.map(|r| r.pid));
            a.lock().unwrap().pop().flatten()
        }));
        assert_eq!(read_with_timeout(&path, Duration::from_secs(5)).as_deref(), Some("A=1\n"));
        assert_eq!(read_with_timeout(&path, Duration::from_secs(5)).as_deref(), Some(NOT_ALLOWED));
        assert_eq!(*seen.lock().unwrap(), vec![Some(std::process::id() as i32); 2], "the reader is this test");
        server.stop(true);
        assert!(!path.exists(), "the pipe is removed");
    }

    #[test]
    fn stops_rather_than_write_to_a_file_put_in_its_place() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".env");
        create(&path).unwrap();
        let server = Server::start(path.clone(), Arc::new(|_| Some("SECRET=1\n".into())));
        std::thread::sleep(Duration::from_millis(100));
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, "MINE=1\n").unwrap();
        std::thread::sleep(Duration::from_millis(400));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "MINE=1\n");
        server.stop(true);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "MINE=1\n", "only a pipe is removed");
    }
}
