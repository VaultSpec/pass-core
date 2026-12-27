//! Exports, in the same formats as the web app and the Mac (FE/web/src/lib/export.ts, exportCrypto.ts): VaultSpec
//! JSON, which keeps every item type and field and imports back into VaultSpec; a flat CSV most password managers
//! read; and password-protected exports (spec/protocol.md, "Encrypted exports"), a VaultSpec export sealed with a
//! key from a password chosen when exporting, so the file opens on any device or account.

use serde_json::{Map, Value, json};

use crate::encoding::{b64, random, unb64};
use crate::health::Day;
use crate::payload::{ItemType, Payload};
use crate::vsp::{self, Envelope, Kdf, KdfAlg};

pub const FORMAT: &str = "vaultspec-pass-export";
pub const ENCRYPTED_FORMAT: &str = "vaultspec-pass-encrypted-export";
pub const PASSWORD_MIN: usize = 10;

/// A vault to export: its name, icon and items' payloads.
pub struct ExportVault<'a> {
    pub name: &'a str,
    pub icon: &'a str,
    pub items: Vec<&'a Value>,
}

/// "vaultspec-pass-2026-12-06.json", or "…-encrypted.json".
pub fn file_name(kind: &str, encrypted: bool, today: Day) -> String {
    if encrypted { format!("vaultspec-pass-{}-encrypted.json", today.iso()) } else { format!("vaultspec-pass-{}.{kind}", today.iso()) }
}

/// "2026-12-10T00:00:00.000Z" for now.
pub fn now_stamp() -> String {
    let ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0);
    let secs = ms.div_euclid(1000);
    let r = secs.rem_euclid(86_400);
    format!("{}T{:02}:{:02}:{:02}.{:03}Z", Day::from_days(secs.div_euclid(86_400)).iso(), r / 3600, r % 3600 / 60, r % 60, ms.rem_euclid(1000))
}

/// Items grouped by vault. Attachments are listed without their keys, which mean nothing outside VaultSpec; the
/// files themselves aren't included.
pub fn json(vaults: &[ExportVault], stamp: &str) -> Vec<u8> {
    let list: Vec<Value> = vaults
        .iter()
        .map(|v| {
            let mut out = Map::new();
            out.insert("name".into(), v.name.into());
            if !v.icon.is_empty() {
                out.insert("icon".into(), v.icon.into());
            }
            let items: Vec<Value> = v
                .items
                .iter()
                .map(|p| {
                    let mut p = (*p).clone();
                    if let Some(files) = p.get_mut("attachments").and_then(Value::as_array_mut) {
                        for f in files.iter_mut().filter_map(Value::as_object_mut) {
                            f.remove("key");
                        }
                    }
                    p
                })
                .collect();
            out.insert("items".into(), items.into());
            Value::Object(out)
        })
        .collect();
    let export = json!({"format": FORMAT, "version": 1, "exported_at": stamp, "vaults": list});
    serde_json::to_vec_pretty(&export).unwrap_or_default()
}

fn cell(v: &str) -> String {
    if v.contains(['"', ',', '\n', '\r']) { format!("\"{}\"", v.replace('"', "\"\"")) } else { v.to_string() }
}

/// One row per item: folder, type, name, url, username, password, totp, notes, fields, favorite. Other built-in and
/// custom fields go in "fields" as "Label: value" lines.
pub fn csv(vaults: &[ExportVault]) -> Vec<u8> {
    let mut rows = vec!["folder,type,name,url,username,password,totp,notes,fields,favorite".to_string()];
    for v in vaults {
        for raw in &v.items {
            let Some(p) = Payload::from_value((*raw).clone()) else { continue };
            let mut extra: Vec<(String, String)> = vec![];
            if let Some(t) = ItemType::from_wire(p.text("type")) {
                for f in t.fields().iter().filter(|f| !["username", "password", "totp"].contains(&f.key)) {
                    extra.push((f.label.to_string(), p.text(f.key).to_string()));
                }
            }
            for c in p.custom_fields() {
                let label = match c.section.as_deref().filter(|s| !s.is_empty()) {
                    Some(sec) => format!("{sec} / {}", c.label),
                    None => c.label.clone(),
                };
                extra.push((label, c.value));
            }
            let extra: Vec<String> = extra.into_iter().filter(|(_, v)| !v.is_empty()).map(|(l, v)| format!("{l}: {v}")).collect();
            let row = [
                v.name.to_string(),
                p.text("type").to_string(),
                p.display_title(),
                p.urls().join(","),
                p.text("username").to_string(),
                p.text("password").to_string(),
                p.text("totp").to_string(),
                p.notes().to_string(),
                extra.join("\n"),
                if p.favorite() { "1".into() } else { String::new() },
            ];
            rows.push(row.iter().map(|c| cell(c)).collect::<Vec<_>>().join(","));
        }
    }
    (rows.join("\r\n") + "\r\n").into_bytes()
}

// ─── Password-protected exports ──────────────────────────────────────────────

#[derive(Debug, PartialEq, Eq)]
pub enum SealedError {
    WrongPassword,
    Unsupported,
    NotEncrypted,
}

impl SealedError {
    pub fn message(&self) -> &'static str {
        match self {
            SealedError::WrongPassword => "That password doesn’t open this export.",
            SealedError::Unsupported => "This export was made by a newer version of VaultSpec Pass.",
            SealedError::NotEncrypted => "This isn’t a password-protected VaultSpec Pass export.",
        }
    }
}

fn aad(contents: &str) -> String {
    format!("vsp:v1:export:{contents}")
}

fn export_key(password: &str, salt: &[u8], kdf: &Kdf) -> Result<zeroize::Zeroizing<[u8; 32]>, SealedError> {
    let master = vsp::derive_master_key(password, salt, kdf).map_err(|_| SealedError::Unsupported)?;
    Ok(vsp::hkdf(master.as_ref(), "vsp:v1:export"))
}

/// Seals a plain export. Slow on purpose (Argon2id): call off the UI thread.
pub fn seal(plaintext: &[u8], contents: &str, password: &str, kdf: Kdf) -> Vec<u8> {
    let salt: [u8; 16] = random();
    let key = export_key(password, &salt, &kdf).expect("the default settings work");
    let data = vsp::seal(key.as_ref(), plaintext, &aad(contents)).expect("a 32-byte key");
    let file = json!({"format": ENCRYPTED_FORMAT, "version": 1, "kdf": kdf, "salt": b64(&salt), "contents": contents, "data": data});
    serde_json::to_vec(&file).unwrap_or_default()
}

/// True if the data is a password-protected VaultSpec export, by its contents (not its name).
pub fn is_encrypted(data: &[u8]) -> bool {
    serde_json::from_slice::<Value>(data).ok().is_some_and(|v| v.get("format").and_then(Value::as_str) == Some(ENCRYPTED_FORMAT))
}

/// The plain export inside, and whether it's `json` or `zip`. Slow on purpose (Argon2id): call off the UI thread.
pub fn open(data: &[u8], password: &str) -> Result<(String, Vec<u8>), SealedError> {
    if !is_encrypted(data) {
        return Err(SealedError::NotEncrypted);
    }
    let file: Value = serde_json::from_slice(data).map_err(|_| SealedError::Unsupported)?;
    if file.get("version").and_then(Value::as_u64) != Some(1) {
        return Err(SealedError::Unsupported);
    }
    let kdf: Kdf = serde_json::from_value(file["kdf"].clone()).map_err(|_| SealedError::Unsupported)?;
    // Only settings a VaultSpec app could have written, so a crafted file can't stall the device
    if kdf.alg != KdfAlg::Argon2id || !(1024..=262_144).contains(&kdf.m) || !(1..=10).contains(&kdf.t) || !(1..=8).contains(&kdf.p) {
        return Err(SealedError::Unsupported);
    }
    let contents = file.get("contents").and_then(Value::as_str).filter(|c| *c == "json" || *c == "zip").ok_or(SealedError::Unsupported)?;
    let salt = file.get("salt").and_then(Value::as_str).and_then(|s| unb64(s).ok()).ok_or(SealedError::Unsupported)?;
    let envelope: Envelope = serde_json::from_value(file["data"].clone()).map_err(|_| SealedError::Unsupported)?;
    let key = export_key(password, &salt, &kdf)?;
    let plain = vsp::open(key.as_ref(), &envelope, &aad(contents)).map_err(|_| SealedError::WrongPassword)?;
    Ok((contents.to_string(), plain.to_vec()))
}
