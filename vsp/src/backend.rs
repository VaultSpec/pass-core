//! Where vsp gets its answers: the Pass app over its control socket, or a fake in tests.

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pass_core::control::{Answer, Method, Params, Request, Response, encode};

use crate::console::{R, VspError, exit};

static IDS: AtomicI64 = AtomicI64::new(1);

pub trait Backend: Send + Sync {
    /// One request as it is, and the app's response, errors included.
    fn send(&self, request: Request) -> R<Response>;

    /// Another connection to the app, for requests that wait (browser_watch).
    fn new_connection(&self) -> Arc<dyn Backend>;

    fn call(&self, method: Method, params: Params) -> R<Answer> {
        let response = self.send(Request { id: IDS.fetch_add(1, Ordering::SeqCst), method, params })?;
        if let Some(e) = response.error {
            return Err(VspError::from_failure(&e));
        }
        response.result.ok_or_else(|| VspError::failed("VaultSpec Pass sent an empty answer."))
    }
}

struct Connection {
    reader: BufReader<std::os::unix::net::UnixStream>,
    writer: std::os::unix::net::UnixStream,
}

/// The running app's control socket. If Pass isn't running, it's started and vsp waits for it.
pub struct SocketBackend {
    path: PathBuf,
    launch: bool,
    connection: Mutex<Option<Connection>>,
}

/// The app's program, as the package installs it.
pub const APP: &str = "vaultspec-pass-native";

/// The Mac app, opened by its bundle identifier.
pub const MAC_APP: &str = "com.vaultspec.pass.mac";

impl SocketBackend {
    pub fn new(path: PathBuf, launch: bool) -> SocketBackend {
        SocketBackend { path, launch, connection: Mutex::new(None) }
    }

    fn lost() -> VspError {
        VspError::new(exit::UNAVAILABLE, "Lost the connection to VaultSpec Pass.")
    }

    fn connect(&self) -> R<Connection> {
        // The standard library makes the socket close-on-exec: what `vsp run` starts mustn't inherit an approved
        // connection, and the app checks that.
        let stream = match std::os::unix::net::UnixStream::connect(&self.path) {
            Ok(s) => s,
            Err(_) if self.launch => self.launch_app()?,
            Err(_) => return Err(VspError::new(exit::UNAVAILABLE, "VaultSpec Pass isn't running.")),
        };
        let reader = BufReader::new(stream.try_clone().map_err(|_| Self::lost())?);
        Ok(Connection { reader, writer: stream })
    }

    fn launch_app(&self) -> R<std::os::unix::net::UnixStream> {
        let quiet = std::process::Stdio::null;
        let started = if cfg!(target_os = "macos") {
            // In the background, as a login item would open it
            std::process::Command::new("/usr/bin/open")
                .args(["-g", "-b", MAC_APP, "--args", "-background"])
                .stdin(quiet())
                .stdout(quiet())
                .stderr(quiet())
                .status()
                .is_ok_and(|s| s.success())
        } else {
            std::process::Command::new(APP).stdin(quiet()).stdout(quiet()).stderr(quiet()).spawn().is_ok()
        };
        if !started {
            return Err(VspError::new(exit::UNAVAILABLE, "VaultSpec Pass isn't installed or can't be opened. vsp needs the Pass app."));
        }
        for _ in 0..60 {
            std::thread::sleep(Duration::from_millis(250));
            if let Ok(s) = std::os::unix::net::UnixStream::connect(&self.path) {
                return Ok(s);
            }
        }
        Err(VspError::new(exit::UNAVAILABLE, "VaultSpec Pass didn't start its command-line connection. Turn on vsp in Pass ▸ Settings ▸ Developer."))
    }
}

impl Backend for SocketBackend {
    fn send(&self, request: Request) -> R<Response> {
        let mut guard = self.connection.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            *guard = Some(self.connect()?);
        }
        let c = guard.as_mut().expect("connected");
        // Pass can refuse a connection before the request is sent: then sending fails, but its reason is there to read.
        let sent = c.writer.write_all(&encode(&request)).is_ok();
        if !sent {
            let _ = c.writer.shutdown(std::net::Shutdown::Write);
        }
        // Approvals can take a while, so there's no timeout.
        let mut line = Vec::new();
        let read = c.reader.read_until(b'\n', &mut line);
        if read.is_err() || line.is_empty() {
            *guard = None;
            return Err(Self::lost());
        }
        let response: Response = serde_json::from_slice(&line).map_err(|_| Self::lost())?;
        if !sent && response.error.is_none() {
            *guard = None;
            return Err(Self::lost());
        }
        if response.id == 0 && response.error.is_some() {
            // A refusal: the app has closed the connection.
            *guard = None;
        }
        Ok(response)
    }

    fn new_connection(&self) -> Arc<dyn Backend> {
        Arc::new(SocketBackend::new(self.path.clone(), false))
    }
}

/// For `vsp mcp`: says agent_hello once, before the first request, so the app treats the connection as an agent's.
pub struct AgentBackend {
    inner: Arc<dyn Backend>,
    said_hello: Mutex<bool>,
}

impl AgentBackend {
    pub fn new(inner: Arc<dyn Backend>) -> AgentBackend {
        AgentBackend { inner, said_hello: Mutex::new(false) }
    }
}

impl Backend for AgentBackend {
    fn send(&self, request: Request) -> R<Response> {
        {
            let mut hello = self.said_hello.lock().unwrap_or_else(|e| e.into_inner());
            if !*hello {
                self.inner.call(Method::AgentHello, Params::default())?;
                *hello = true;
            }
        }
        self.inner.send(request)
    }

    fn new_connection(&self) -> Arc<dyn Backend> {
        Arc::new(AgentBackend::new(self.inner.new_connection()))
    }
}
