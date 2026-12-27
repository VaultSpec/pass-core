//! The OpenSSH agent protocol (draft-miller-ssh-agent): list keys and sign. Pass's agent is read-only: keys are
//! added and removed in the app, not with ssh-add.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use super::key::{self, SigningKey};
use super::wire::{Reader, string, u32};

const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const EXTENSION: u8 = 27;

/// What a sign request is for, read from the data being signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignPurpose {
    /// Public-key authentication to a server (RFC 4252 §7), as this user.
    Login { user: String },
    /// An `ssh-keygen -Y sign` signature (SSHSIG), e.g. namespace "git" for commit signing.
    Signature { namespace: String },
    Other,
}

impl SignPurpose {
    pub fn of(data: &[u8]) -> SignPurpose {
        if let Some(rest) = data.strip_prefix(b"SSHSIG") {
            let namespace = Reader::new(rest).string().map(|n| String::from_utf8_lossy(n).into_owned()).unwrap_or_default();
            return SignPurpose::Signature { namespace };
        }
        let mut r = Reader::new(data);
        if r.string().is_ok() && r.byte() == Ok(50)
            && let Ok(user) = r.string()
        {
            return SignPurpose::Login { user: String::from_utf8_lossy(user).into_owned() };
        }
        SignPurpose::Other
    }

    /// The SSH session a login is for.
    fn session(&self, data: &[u8]) -> Option<Vec<u8>> {
        matches!(self, SignPurpose::Login { .. }).then(|| Reader::new(data).string().ok().map(<[u8]>::to_vec)).flatten()
    }

    /// "sign in as git", "sign a git commit or tag": for prompts and the activity log.
    pub fn summary(&self) -> String {
        match self {
            SignPurpose::Login { user } => format!("sign in as {user}"),
            SignPurpose::Signature { namespace } if namespace == "git" => "sign a git commit or tag".into(),
            SignPurpose::Signature { namespace } => format!("sign data ({namespace})"),
            SignPurpose::Other => "sign data".into(),
        }
    }
}

#[derive(Default)]
struct Bound {
    host_key: Option<Vec<u8>>,
    forwarded: bool,
    sessions: HashMap<Vec<u8>, Vec<u8>>,
    signing_for: Option<Vec<u8>>,
    /// You unlocked Pass from this connection's prompt: its next signature needs no second prompt.
    authorized: bool,
}

/// One client of the agent: a process that opened the socket. `ssh` binds each connection to a host key and says
/// whether it's being forwarded (session-bind@openssh.com).
pub struct Client {
    pub pid: i32,
    /// "ssh", or "git → ssh".
    pub name: String,
    bound: Mutex<Bound>,
}

impl Client {
    pub fn new(pid: i32, name: String) -> Client {
        Client { pid, name, bound: Mutex::default() }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Bound> {
        self.bound.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn is_forwarded(&self) -> bool {
        self.lock().forwarded
    }

    pub fn host_key(&self) -> Option<Vec<u8>> {
        self.lock().host_key.clone()
    }

    /// You authorized this connection by unlocking Pass from its prompt.
    pub fn authorize_once(&self) {
        self.lock().authorized = true;
    }

    /// Whether this connection was authorized by unlocking, using that up: one signature per unlock.
    pub fn take_authorized(&self) -> bool {
        std::mem::take(&mut self.lock().authorized)
    }

    /// The host that proved it holds its key for the session the current sign request is for.
    pub fn signing_for(&self) -> Option<Vec<u8>> {
        self.lock().signing_for.clone()
    }

    fn bind(&self, host_key: Vec<u8>, session: Option<Vec<u8>>, forwarded: bool) {
        let mut b = self.lock();
        if let Some(s) = session
            && b.sessions.len() < 16
        {
            b.sessions.entry(s).or_insert_with(|| host_key.clone());
        }
        b.host_key = Some(host_key);
        b.forwarded |= forwarded;
    }
}

/// A key the agent offers.
#[derive(Clone)]
pub struct Identity {
    pub key: Arc<SigningKey>,
    /// Shown to ssh-add -l and in prompts: the item's title.
    pub name: String,
    pub item_id: String,
}

/// The reply to one request (without the length prefix).
pub fn respond(request: &[u8], client: &Client, identities: &dyn Fn() -> Vec<Identity>, approve: &dyn Fn(&Identity, &SignPurpose, &Client) -> bool) -> Vec<u8> {
    let Some((&kind, rest)) = request.split_first() else { return vec![FAILURE] };
    let mut r = Reader::new(rest);
    match kind {
        REQUEST_IDENTITIES => {
            let keys = identities();
            let mut out = vec![IDENTITIES_ANSWER];
            out.extend(u32(keys.len() as u32));
            for k in keys {
                out.extend(string(&k.key.public_blob));
                out.extend(string(k.name.as_bytes()));
            }
            out
        }
        SIGN_REQUEST => {
            let (Ok(blob), Ok(data)) = (r.string(), r.string()) else { return vec![FAILURE] };
            let flags = r.u32().unwrap_or(0);
            let Some(identity) = identities().into_iter().find(|i| i.key.public_blob == blob) else { return vec![FAILURE] };
            let purpose = SignPurpose::of(data);
            {
                let mut b = client.lock();
                b.signing_for = purpose.session(data).and_then(|s| b.sessions.get(&s).cloned());
            }
            if !approve(&identity, &purpose, client) {
                return vec![FAILURE];
            }
            let mut out = vec![SIGN_RESPONSE];
            out.extend(string(&identity.key.sign(data, flags)));
            out
        }
        EXTENSION => {
            if r.string() != Ok(b"session-bind@openssh.com".as_slice()) {
                return vec![FAILURE];
            }
            let (Ok(host_key), Ok(session), Ok(signature)) = (r.string(), r.string(), r.string()) else { return vec![FAILURE] };
            let forwarded = r.byte().unwrap_or(0) != 0;
            let proven = key::verify(host_key, session, signature);
            client.bind(host_key.to_vec(), proven.then(|| session.to_vec()), forwarded);
            vec![SUCCESS]
        }
        // Adding, removing and locking keys, smartcards: not supported
        _ => vec![FAILURE],
    }
}
