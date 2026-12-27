//! vsp as the browser extension's native-messaging host: each message from the extension becomes a browser_* control
//! request to the app, and its response goes back. After `watch`, a second connection long-polls browser_watch and
//! pushes `{"event":"state"}` whenever the app's lock state changes.

use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use pass_core::control::browser::{self, BrowserParams, BrowserState, Incoming};
use pass_core::control::{Answer, Code, Failure, Method, Params, Request, Response};

use crate::backend::Backend;
use crate::console::{Sink, exit};

pub struct Host {
    backend: Arc<dyn Backend>,
    write: Sink,
    lock: Mutex<()>,
    /// The app can't be reached any more: the host ends, which the extension sees as its port closing.
    lost: AtomicBool,
    watching: AtomicBool,
    /// The extension's key, from its requests: the watch stops if it's unpaired.
    public_key: Mutex<Option<String>>,
    /// The watch stopped for good: vsp exits so the extension sees its port close.
    ended: Arc<dyn Fn() + Send + Sync>,
}

impl Host {
    pub fn new(backend: Arc<dyn Backend>, write: Sink, ended: Arc<dyn Fn() + Send + Sync>) -> Arc<Host> {
        Arc::new(Host { backend, write, lock: Mutex::new(()), lost: AtomicBool::new(false), watching: AtomicBool::new(false), public_key: Mutex::new(None), ended })
    }

    fn write(&self, json: &[u8]) {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        (self.write)(&browser::frame(json));
    }

    fn send(&self, request: Request, over: &dyn Backend) -> Response {
        let id = request.id;
        match over.send(request) {
            Ok(r) => r,
            Err(e) => {
                self.lost.store(true, Ordering::SeqCst);
                Response::failed(id, Failure::new(Code::Unavailable, e.message))
            }
        }
    }

    pub fn is_lost(&self) -> bool {
        self.lost.load(Ordering::SeqCst)
    }

    /// One message from the extension.
    pub fn receive(self: &Arc<Self>, message: &[u8]) {
        let mut request = match browser::incoming(message) {
            Incoming::Invalid(response) => return self.write(&browser::outgoing(&response)),
            Incoming::Request(r) => r,
        };
        if let Some(key) = request.params.browser.as_ref().and_then(|b| b.public_key.clone()) {
            *self.public_key.lock().unwrap_or_else(|e| e.into_inner()) = Some(key);
        }
        if request.method != Method::BrowserWatch {
            let response = self.send(request, &*self.backend);
            return self.write(&browser::outgoing(&response));
        }
        // watch: checked by the app, answered with {}, then the state comes as events.
        let mut params = request.params.browser.take().unwrap_or_default();
        if params.public_key.is_none() {
            params.public_key = self.public_key.lock().unwrap_or_else(|e| e.into_inner()).clone();
        }
        request.params.browser = Some(params);
        let response = self.send(request, &*self.backend);
        let ok = response.error.is_none();
        let reply = if ok { Response::ok(response.id, Answer::default()) } else { response };
        self.write(&browser::outgoing(&reply));
        if ok && !self.watching.swap(true, Ordering::SeqCst) {
            let host = self.clone();
            let connection = self.backend.new_connection();
            std::thread::spawn(move || host.watch(&*connection));
        }
    }

    /// The state now, then each change, until the port or the app goes away.
    fn watch(&self, connection: &dyn Backend) {
        let mut last: Option<BrowserState> = None;
        let mut id = 1;
        loop {
            let key = self.public_key.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let request = Request { id, method: Method::BrowserWatch, params: Params { browser: Some(BrowserParams { public_key: key, since: last.clone(), ..Default::default() }), ..Default::default() } };
            id += 1;
            let response = connection.send(request).ok();
            // The app went away, or browser extensions were turned off or this one unpaired.
            let Some(state) = response.and_then(|r| r.result).and_then(|r| r.browser).and_then(|b| b.state) else {
                (self.ended)();
                return;
            };
            if last.as_ref() != Some(&state) {
                self.write(&browser::event(&state));
                last = Some(state);
            }
        }
    }
}

/// Serves until the browser closes the port (or the app goes away). Returns the exit code.
pub fn run(backend: Arc<dyn Backend>, caller: &[String], write: Sink, mut input: impl Read) -> i32 {
    if !browser::is_allowed_caller(caller) {
        return exit::DENIED;
    }
    let host = Host::new(backend, write, Arc::new(|| std::process::exit(exit::UNAVAILABLE)));
    let mut reader = browser::Reader::default();
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        let n = match input.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        let Ok(messages) = reader.feed(&chunk[..n]) else { return exit::USAGE };
        for m in messages {
            host.receive(&m);
            if host.is_lost() {
                return exit::OK;
            }
        }
    }
    exit::OK
}
