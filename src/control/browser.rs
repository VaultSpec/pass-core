//! The browser extension's link to the app, with vsp as its native-messaging host (a port of the Mac's BrowserLink,
//! NativeMessaging and HostManifests). The extension pairs once, by comparing a code shown in both places, and can then
//! ask to be unlocked: the app seals the account key to the extension's X-Wing key for that one request.

use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{Answer, Code, Failure, Method, Params, Request, Response};
use crate::vsp::{self, Envelope};

/// The native-messaging host's name, in manifests and in the extension.
pub const HOST_NAME: &str = "me.vaultspec.pass";
pub const FIREFOX_EXTENSION_ID: &str = "pass@vaultspec.me";
/// The unpacked development build's origin, from the key in its manifest.
pub const DEVELOPMENT_ORIGIN: &str = "chrome-extension://ehnikmlkfjjnhpdpcgdbpeljepoolkai/";
/// Chrome Web Store and Edge Add-ons origins, once published.
pub const STORE_ORIGINS: &[&str] = &[];

pub fn chrome_origins() -> Vec<&'static str> {
    std::iter::once(DEVELOPMENT_ORIGIN).chain(STORE_ORIGINS.iter().copied()).collect()
}

/// The extension's own messages are camelCase, and so are these wherever they go.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserState {
    pub signed_in: bool,
    pub unlocked: bool,
    /// Always written, as null when signed out.
    pub email: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct BrowserParams {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub browser: Option<String>,
    /// The extension's X-Wing public key, base64url.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// 16 random bytes, base64url, bound into the sealed key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    /// For browser_watch: the state the caller last saw. Only vsp's long poll sets it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since: Option<BrowserState>,
    /// For browser_active_tab: the focused tab's address, or empty when the browser loses focus.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct BrowserResult {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paired: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<BrowserState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ciphertext: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sealed: Option<Envelope>,
}

/// The extension's method names, without the `browser_` prefix.
pub fn method(name: &str) -> Option<Method> {
    Some(match name {
        "hello" => Method::BrowserHello,
        "pair" => Method::BrowserPair,
        "unlock" => Method::BrowserUnlock,
        "status" => Method::BrowserStatus,
        "watch" => Method::BrowserWatch,
        "unpair" => Method::BrowserUnpair,
        "active_tab" => Method::BrowserActiveTab,
        _ => return None,
    })
}

/// A message from the extension: a request, or the answer to one that isn't.
pub enum Incoming {
    Request(Request),
    Invalid(Response),
}

pub fn incoming(json: &[u8]) -> Incoming {
    #[derive(Deserialize)]
    struct Message {
        id: Option<i64>,
        method: Option<String>,
        params: Option<BrowserParams>,
    }
    let Ok(message) = serde_json::from_slice::<Message>(json) else {
        let id = serde_json::from_slice::<serde_json::Value>(json).ok().and_then(|v| v["id"].as_i64()).unwrap_or(0);
        return Incoming::Invalid(Response::failed(id, Failure::new(Code::Invalid, "That request couldn't be read.")));
    };
    let id = message.id.unwrap_or(0);
    let Some(m) = message.method.as_deref().and_then(method) else {
        return Incoming::Invalid(Response::failed(id, Failure::new(Code::Invalid, format!("Unknown method “{}”.", message.method.unwrap_or_default()))));
    };
    let mut params = message.params.unwrap_or_default();
    params.since = None;
    Incoming::Request(Request { id, method: m, params: Params { browser: Some(params), ..Default::default() } })
}

/// An answer for the extension: `{id, result}` with the browser part only, or `{id, error}`.
pub fn outgoing(response: &Response) -> Vec<u8> {
    #[derive(Serialize)]
    struct Out<'a> {
        id: i64,
        #[serde(skip_serializing_if = "Option::is_none")]
        result: Option<&'a BrowserResult>,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<&'a Failure>,
    }
    let empty = BrowserResult::default();
    let out = match &response.error {
        Some(e) => Out { id: response.id, result: None, error: Some(e) },
        None => Out { id: response.id, result: Some(response.result.as_ref().and_then(|r| r.browser.as_ref()).unwrap_or(&empty)), error: None },
    };
    serde_json::to_vec(&out).unwrap_or_default()
}

/// A change the extension didn't ask for.
pub fn event(state: &BrowserState) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "event": "state", "state": state })).unwrap_or_default()
}

pub fn answer(result: BrowserResult) -> Answer {
    Answer { browser: Some(result), ..Default::default() }
}

const CODE_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// Six characters both sides show while pairing, from the extension's public key.
pub fn pairing_code(public_key: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"vsp:v1:browser-pair:");
    h.update(public_key);
    let digest = h.finalize();
    let bits = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) >> 2;
    (0..6).map(|i| CODE_ALPHABET[((bits >> (25 - 5 * i)) & 31) as usize] as char).collect()
}

/// "ABC-DEF".
pub fn displayed_code(public_key: &[u8]) -> String {
    let code = pairing_code(public_key);
    format!("{}-{}", &code[..3], &code[3..])
}

pub const UNLOCK_INFO: &str = "vsp:v1:browser-unlock";

pub fn aad(email: &str, nonce: &str) -> String {
    format!("{UNLOCK_INFO}:{email}:{nonce}")
}

/// The extension's X-Wing public key, if the text is one.
pub fn public_key(text: Option<&str>) -> Option<Vec<u8>> {
    let data = URL_SAFE_NO_PAD.decode(text?.trim_end_matches('=').replace('+', "-").replace('/', "_")).ok()?;
    (data.len() == 1216).then_some(data)
}

pub fn b64url(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// The account key for the extension: X-Wing to its public key, then AES-GCM bound to the email and nonce.
pub fn seal(account_key: &[u8], public_key: &[u8], email: &str, nonce: &str) -> Result<(Vec<u8>, Envelope), crate::error::Error> {
    let (secret, ciphertext) = vsp::xwing_encapsulate(public_key)?;
    let key = vsp::hkdf(&secret, UNLOCK_INFO);
    Ok((ciphertext, vsp::seal(&*key, account_key, &aad(email, nonce))?))
}

/// The extension's side of `seal`, for tests.
pub fn open(ciphertext: &[u8], sealed: &Envelope, seed: &[u8; 32], email: &str, nonce: &str) -> Result<zeroize::Zeroizing<Vec<u8>>, crate::error::Error> {
    let secret = vsp::xwing_decapsulate(seed, ciphertext)?;
    let key = vsp::hkdf(&secret, UNLOCK_INFO);
    vsp::open(&*key, sealed, &aad(email, nonce))
}

// ─── Native messaging ────────────────────────────────────────────────────────

pub const MAX_MESSAGE: usize = 1 << 20;

/// Whether vsp was started by a browser for the extension: Chrome passes the caller's origin, Firefox the manifest
/// path and the extension's ID.
pub fn is_invocation(args: &[String]) -> bool {
    if args.first().is_some_and(|a| a.starts_with("chrome-extension://")) {
        return true;
    }
    args.len() >= 2 && args[1] == FIREFOX_EXTENSION_ID && args[0].ends_with(".json")
}

/// Only our own extension, whatever the manifest says.
pub fn is_allowed_caller(args: &[String]) -> bool {
    if let Some(first) = args.first().filter(|a| a.starts_with("chrome-extension://")) {
        return chrome_origins().contains(&first.as_str());
    }
    args.len() >= 2 && args[1] == FIREFOX_EXTENSION_ID
}

/// A message as browsers frame them: 4 bytes of length in native byte order (little-endian here), then the JSON.
pub fn frame(json: &[u8]) -> Vec<u8> {
    let mut out = (json.len() as u32).to_le_bytes().to_vec();
    out.extend_from_slice(json);
    out
}

/// Splits a byte stream into messages.
#[derive(Default)]
pub struct Reader {
    buffer: Vec<u8>,
}

impl Reader {
    /// The complete messages so far; Err with the length if one is too long.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Vec<Vec<u8>>, usize> {
        self.buffer.extend_from_slice(bytes);
        let mut out = vec![];
        while self.buffer.len() >= 4 {
            let length = u32::from_le_bytes([self.buffer[0], self.buffer[1], self.buffer[2], self.buffer[3]]) as usize;
            if length > MAX_MESSAGE {
                return Err(length);
            }
            if self.buffer.len() < 4 + length {
                break;
            }
            out.push(self.buffer[4..4 + length].to_vec());
            self.buffer.drain(..4 + length);
        }
        Ok(out)
    }
}

// ─── Host manifests ──────────────────────────────────────────────────────────

/// A browser that looks for native-messaging hosts in its own folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Target {
    pub name: &'static str,
    /// The browser's own folder under the home folder: it must exist for a manifest to be written.
    pub profile: &'static str,
    pub hosts: &'static str,
    pub firefox: bool,
}

#[cfg(target_os = "macos")]
pub const TARGETS: &[Target] = &[
    Target { name: "Chrome", profile: "Library/Application Support/Google/Chrome", hosts: "NativeMessagingHosts", firefox: false },
    Target { name: "Chrome Beta", profile: "Library/Application Support/Google/Chrome Beta", hosts: "NativeMessagingHosts", firefox: false },
    Target { name: "Chrome Canary", profile: "Library/Application Support/Google/Chrome Canary", hosts: "NativeMessagingHosts", firefox: false },
    Target { name: "Chromium", profile: "Library/Application Support/Chromium", hosts: "NativeMessagingHosts", firefox: false },
    Target { name: "Edge", profile: "Library/Application Support/Microsoft Edge", hosts: "NativeMessagingHosts", firefox: false },
    Target { name: "Brave", profile: "Library/Application Support/BraveSoftware/Brave-Browser", hosts: "NativeMessagingHosts", firefox: false },
    Target { name: "Vivaldi", profile: "Library/Application Support/Vivaldi", hosts: "NativeMessagingHosts", firefox: false },
    Target { name: "Arc", profile: "Library/Application Support/Arc/User Data", hosts: "NativeMessagingHosts", firefox: false },
    Target { name: "Firefox", profile: "Library/Application Support/Mozilla", hosts: "NativeMessagingHosts", firefox: true },
];

#[cfg(not(target_os = "macos"))]
pub const TARGETS: &[Target] = &[
    Target { name: "Chrome", profile: ".config/google-chrome", hosts: "NativeMessagingHosts", firefox: false },
    Target { name: "Chrome Beta", profile: ".config/google-chrome-beta", hosts: "NativeMessagingHosts", firefox: false },
    Target { name: "Chrome Dev", profile: ".config/google-chrome-unstable", hosts: "NativeMessagingHosts", firefox: false },
    Target { name: "Chromium", profile: ".config/chromium", hosts: "NativeMessagingHosts", firefox: false },
    Target { name: "Edge", profile: ".config/microsoft-edge", hosts: "NativeMessagingHosts", firefox: false },
    Target { name: "Brave", profile: ".config/BraveSoftware/Brave-Browser", hosts: "NativeMessagingHosts", firefox: false },
    Target { name: "Vivaldi", profile: ".config/vivaldi", hosts: "NativeMessagingHosts", firefox: false },
    Target { name: "Firefox", profile: ".mozilla", hosts: "native-messaging-hosts", firefox: true },
    Target { name: "LibreWolf", profile: ".librewolf", hosts: "native-messaging-hosts", firefox: true },
];

pub struct HostManifests {
    pub home: PathBuf,
    /// The vsp the browsers start.
    pub host_path: String,
}

impl HostManifests {
    pub fn file(&self, t: &Target) -> PathBuf {
        self.home.join(t.profile).join(t.hosts).join(format!("{HOST_NAME}.json"))
    }

    pub fn manifest(&self, t: &Target) -> Vec<u8> {
        let mut m = serde_json::json!({ "name": HOST_NAME, "description": "VaultSpec Pass", "path": self.host_path, "type": "stdio" });
        if t.firefox {
            m["allowed_extensions"] = serde_json::json!([FIREFOX_EXTENSION_ID]);
        } else {
            m["allowed_origins"] = serde_json::json!(chrome_origins());
        }
        let mut out = serde_json::to_vec_pretty(&m).unwrap_or_default();
        out.push(b'\n');
        out
    }

    /// Writes manifests for the browsers that are installed; their names.
    pub fn install(&self) -> std::io::Result<Vec<String>> {
        let mut written = vec![];
        for t in TARGETS {
            if !self.home.join(t.profile).is_dir() {
                continue;
            }
            let file = self.file(t);
            if let Some(dir) = file.parent() {
                std::fs::create_dir_all(dir)?;
            }
            let data = self.manifest(t);
            if std::fs::read(&file).ok().as_deref() != Some(&data[..]) {
                write_atomic(&file, &data)?;
            }
            written.push(t.name.to_string());
        }
        Ok(written)
    }

    pub fn remove(&self) {
        for t in TARGETS {
            let file = self.file(t);
            // Only ours: another program may use the same name in a browser we don't manage.
            if std::fs::read(&file).ok().is_some_and(|d| String::from_utf8_lossy(&d).contains(&self.host_path)) {
                let _ = std::fs::remove_file(file);
            }
        }
    }

    pub fn installed(&self) -> Vec<String> {
        TARGETS.iter().filter(|t| self.file(t).exists()).map(|t| t.name.to_string()).collect()
    }
}

pub fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let temp = path.with_file_name(format!(".{name}.vsp-{}", crate::encoding::random::<4>().iter().map(|b| format!("{b:02x}")).collect::<String>()));
    std::fs::write(&temp, data)?;
    std::fs::rename(&temp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&temp);
    })
}
