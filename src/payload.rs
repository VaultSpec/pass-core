//! What's inside an item (protocol.md §6): its type, title, fields and one-time codes. Mirrors pass-FE
//! `lib/items.ts`, `Model/Item.swift` and `ItemPayload.kt`. The payload stays JSON, so keys this app doesn't know
//! (written by a newer app) are kept as they are when it's saved again.

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldKind {
    Text,
    Concealed,
    Totp,
    Url,
    Email,
    Phone,
    Date,
    MonthYear,
    Multiline,
    Number,
    ConcealedMultiline,
}

impl FieldKind {
    pub fn is_secret(self) -> bool {
        matches!(self, FieldKind::Concealed | FieldKind::ConcealedMultiline)
    }

    /// Unknown kinds read as text, as the other apps do.
    pub fn from_wire(s: &str) -> FieldKind {
        serde_json::from_value(Value::String(s.into())).unwrap_or(FieldKind::Text)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldSpec {
    pub key: &'static str,
    pub label: &'static str,
    pub kind: FieldKind,
}

const fn f(key: &'static str, label: &'static str, kind: FieldKind) -> FieldSpec {
    FieldSpec { key, label, kind }
}

use FieldKind::{Concealed as C, ConcealedMultiline as CM, Date as D, Email as E, Multiline as M, Number as N, Phone as P, Text as T, Totp as O, Url as U};

macro_rules! item_types {
    ($($variant:ident = $wire:literal, $label:literal, [$($field:expr),* $(,)?];)*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum ItemType { $($variant),* }

        impl ItemType {
            pub const ALL: &'static [ItemType] = &[$(ItemType::$variant),*];

            pub fn wire(self) -> &'static str {
                match self { $(ItemType::$variant => $wire),* }
            }

            pub fn label(self) -> &'static str {
                match self { $(ItemType::$variant => $label),* }
            }

            /// The type's own fields, in the order the apps show them.
            pub fn fields(self) -> &'static [FieldSpec] {
                match self { $(ItemType::$variant => { const F: &[FieldSpec] = &[$($field),*]; F }),* }
            }

            pub fn from_wire(s: &str) -> Option<ItemType> {
                match s { $($wire => Some(ItemType::$variant),)* _ => None }
            }
        }
    };
}

item_types! {
    Login = "login", "Login", [f("username", "Username", T), f("password", "Password", C), f("totp", "One-Time Password", O)];
    Password = "password", "Password", [f("password", "Password", C)];
    Note = "note", "Secure Note", [];
    ApiCredential = "api_credential", "API Credential", [f("username", "Username", T), f("credential", "Credential", C), f("key_type", "Type", T), f("hostname", "Hostname", U), f("expires", "Expires", D)];
    Card = "card", "Credit Card", [f("cardholder", "Cardholder Name", T), f("number", "Card Number", C), f("expiry", "Expiry (MM/YY)", T), f("cvv", "Security Code", C), f("pin", "PIN", C), f("card_type", "Card Type", T), f("bank_name", "Bank", T)];
    Identity = "identity", "Identity", [f("full_name", "Full Name", T), f("email", "Email", E), f("phone", "Phone", P), f("company", "Company", T), f("address", "Address", M), f("birthday", "Birthday", D)];
    BankAccount = "bank_account", "Bank Account", [f("bank_name", "Bank", T), f("account_holder", "Account Holder", T), f("account_number", "Account Number", C), f("routing_code", "IFSC / Routing Number", T), f("swift", "SWIFT / BIC", T), f("pin", "PIN", C)];
    Wifi = "wifi", "Wi-Fi", [f("ssid", "Network Name", T), f("password", "Password", C), f("security", "Security", T)];
    SshKey = "ssh_key", "SSH Key", [f("private_key", "Private Key", CM), f("public_key", "Public Key", M), f("passphrase", "Passphrase", C)];
    Database = "database", "Database", [f("db_type", "Type", T), f("hostname", "Server", T), f("port", "Port", N), f("database", "Database", T), f("username", "Username", T), f("password", "Password", C)];
    Server = "server", "Server", [f("url", "URL", U), f("username", "Username", T), f("password", "Password", C)];
    SoftwareLicense = "software_license", "Software License", [f("license_key", "License Key", CM), f("version", "Version", T), f("licensed_to", "Licensed To", T), f("registered_email", "Registered Email", E), f("expires", "Expires", D)];
    CryptoWallet = "crypto_wallet", "Crypto Wallet", [f("network", "Network", T), f("address", "Wallet Address", T), f("recovery_phrase", "Recovery Phrase", CM), f("password", "Password", C)];
    EmailAccount = "email_account", "Email Account", [f("email", "Email", E), f("password", "Password", C), f("imap_server", "IMAP Server", T), f("smtp_server", "SMTP Server", T)];
    Passport = "passport", "Passport", [f("full_name", "Full Name", T), f("passport_number", "Passport Number", T), f("nationality", "Nationality", T), f("issued", "Issued", D), f("expires", "Expires", D)];
    DriverLicense = "driver_license", "Driver License", [f("full_name", "Full Name", T), f("license_number", "License Number", T), f("license_class", "Class", T), f("authority", "Issuing Authority", T), f("expires", "Expires", D)];
    Aadhaar = "aadhaar", "Aadhaar", [f("full_name", "Full Name", T), f("aadhaar_number", "Aadhaar Number", C), f("vid", "Virtual ID (VID)", C), f("birthday", "Date of Birth", D), f("address", "Address", M)];
    Pan = "pan", "PAN Card", [f("full_name", "Full Name", T), f("pan_number", "PAN", T), f("father_name", "Father's Name", T), f("birthday", "Date of Birth", D)];
    Membership = "membership", "Membership", [f("organization", "Organization", T), f("member_name", "Member Name", T), f("member_id", "Member ID", T), f("pin", "PIN", C), f("expires", "Expires", D)];
    OneTimeCode = "one_time_code", "One-Time Code", [f("issuer", "Issuer", T), f("username", "Account", T), f("totp", "One-Time Password", O)];
    Environment = "environment", "Environment", [f("project", "Project", T), f("stage", "Stage", T)];
}

/// A field the person added: `{id, label, kind, value, section?}`, plus any keys a newer app added.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CustomField {
    pub id: String,
    pub label: String,
    pub kind: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// The decrypted item JSON.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Payload(pub Map<String, Value>);

impl Payload {
    pub fn new(kind: ItemType) -> Payload {
        let mut m = Map::new();
        m.insert("type".into(), kind.wire().into());
        m.insert("title".into(), "".into());
        m.insert("favorite".into(), false.into());
        Payload(m)
    }

    pub fn from_value(v: Value) -> Option<Payload> {
        match v {
            Value::Object(m) => Some(Payload(m)),
            _ => None,
        }
    }

    pub fn into_value(self) -> Value {
        Value::Object(self.0)
    }

    /// None for a type from a newer app: show it generically and keep it as it is.
    pub fn item_type(&self) -> Option<ItemType> {
        ItemType::from_wire(self.text("type"))
    }

    pub fn text(&self, key: &str) -> &str {
        self.0.get(key).and_then(Value::as_str).unwrap_or("")
    }

    /// Sets a text field; an empty value removes it.
    pub fn set_text(&mut self, key: &str, value: &str) {
        if value.is_empty() && key != "title" && key != "type" {
            self.0.remove(key);
        } else {
            self.0.insert(key.into(), value.into());
        }
    }

    pub fn title(&self) -> &str {
        self.text("title")
    }

    pub fn notes(&self) -> &str {
        self.text("notes")
    }

    pub fn favorite(&self) -> bool {
        self.0.get("favorite").and_then(Value::as_bool).unwrap_or(false)
    }

    pub fn set_favorite(&mut self, on: bool) {
        self.0.insert("favorite".into(), on.into());
    }

    pub fn urls(&self) -> Vec<&str> {
        self.0.get("urls").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).collect()).unwrap_or_default()
    }

    pub fn set_urls(&mut self, urls: &[&str]) {
        let urls: Vec<Value> = urls.iter().filter(|u| !u.trim().is_empty()).map(|u| Value::from(u.trim())).collect();
        if urls.is_empty() {
            self.0.remove("urls");
        } else {
            self.0.insert("urls".into(), Value::Array(urls));
        }
    }

    /// Files on the item, in display order (protocol §6, Attachments).
    pub fn attachments(&self) -> Vec<crate::attachments::Attachment> {
        self.0
            .get("attachments")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|f| serde_json::from_value(f.clone()).ok()).collect())
            .unwrap_or_default()
    }

    pub fn set_attachments(&mut self, files: &[crate::attachments::Attachment]) {
        if files.is_empty() {
            self.0.remove("attachments");
        } else {
            self.0.insert("attachments".into(), serde_json::to_value(files).unwrap_or(Value::Array(vec![])));
        }
    }

    pub fn custom_fields(&self) -> Vec<CustomField> {
        self.0
            .get("fields")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|f| serde_json::from_value(f.clone()).ok()).collect())
            .unwrap_or_default()
    }

    pub fn set_custom_fields(&mut self, fields: &[CustomField]) {
        if fields.is_empty() {
            self.0.remove("fields");
        } else {
            self.0.insert("fields".into(), serde_json::to_value(fields).unwrap_or(Value::Array(vec![])));
        }
    }

    /// The title, or what stands in for an empty one.
    pub fn display_title(&self) -> String {
        let t = self.title().trim();
        if !t.is_empty() {
            return t.into();
        }
        match self.item_type() {
            Some(ItemType::Login) if !self.urls().is_empty() => host(self.urls()[0]),
            Some(ItemType::OneTimeCode) if !self.text("issuer").is_empty() => self.text("issuer").into(),
            _ => "Untitled".into(),
        }
    }

    /// The line under the title in the list.
    pub fn subtitle(&self) -> String {
        let t = |k| self.text(k).to_string();
        let first = |a: String, b: String| if a.is_empty() { b } else { a };
        let join = |parts: &[String]| parts.iter().filter(|p| !p.is_empty()).cloned().collect::<Vec<_>>().join(" · ");
        match self.item_type() {
            Some(ItemType::Login) => first(t("username"), self.urls().first().map(|u| host(u)).unwrap_or_default()),
            Some(ItemType::Card) => {
                let digits: String = t("number").chars().filter(char::is_ascii_digit).collect();
                if digits.len() >= 4 { format!("•••• {}", &digits[digits.len() - 4..]) } else { t("cardholder") }
            }
            Some(ItemType::Note) => self.notes().lines().next().unwrap_or("").chars().take(80).collect(),
            Some(ItemType::Identity) => first(t("full_name"), t("email")),
            Some(ItemType::BankAccount) => t("bank_name"),
            Some(ItemType::Wifi) => t("ssid"),
            Some(ItemType::SshKey) => first(t("key_type"), t("public_key").split(' ').next().unwrap_or("").into()),
            Some(ItemType::Database) => join(&[t("db_type"), t("hostname")]),
            Some(ItemType::Server) => host(self.text("url")),
            Some(ItemType::EmailAccount) => t("email"),
            Some(ItemType::ApiCredential) => first(t("hostname"), t("username")),
            Some(ItemType::CryptoWallet) => t("network"),
            Some(ItemType::Passport | ItemType::DriverLicense | ItemType::Aadhaar) => t("full_name"),
            Some(ItemType::Pan) => join(&[t("full_name"), t("pan_number")]),
            Some(ItemType::Membership) => t("organization"),
            Some(ItemType::OneTimeCode) => first(t("username"), t("issuer")),
            Some(ItemType::SoftwareLicense) => first(t("version"), t("licensed_to")),
            Some(ItemType::Environment) => t("stage"),
            Some(ItemType::Password) | None => String::new(),
        }
    }

    /// Search: title, notes, websites, and fields that aren't secret.
    pub fn matches(&self, query: &str) -> bool {
        let needle = query.trim().to_lowercase();
        if needle.is_empty() {
            return true;
        }
        let mut hay: Vec<String> = vec![self.title().into(), self.notes().into()];
        hay.extend(self.urls().into_iter().map(String::from));
        for f in self.custom_fields() {
            if !FieldKind::from_wire(&f.kind).is_secret() {
                hay.push(format!("{} {}", f.label, f.value));
            }
        }
        if let Some(t) = self.item_type() {
            for s in t.fields().iter().filter(|s| !s.kind.is_secret() && s.kind != FieldKind::Totp) {
                hay.push(self.text(s.key).into());
            }
        }
        hay.iter().any(|h| h.to_lowercase().contains(&needle))
    }
}

/// The host of a URL without "www.", for titles and matching sites; the input itself if it isn't one.
pub fn host(url: &str) -> String {
    let u = url.trim();
    if u.is_empty() {
        return String::new();
    }
    let rest = u.split_once("://").map(|(_, r)| r).unwrap_or(u);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or("");
    let h = if authority.starts_with('[') {
        authority.split(']').next().map(|s| format!("{s}]")).unwrap_or_default()
    } else {
        authority.split(':').next().unwrap_or("").to_string()
    };
    if h.is_empty() { return u.into() }
    h.to_lowercase().trim_start_matches("www.").to_string()
}

// ─── One-time codes (RFC 6238) ───────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Totp {
    pub secret: Vec<u8>,
    pub digits: u32,
    pub period: u64,
    pub algorithm: TotpAlgorithm,
}

impl std::fmt::Debug for Totp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Totp").field("digits", &self.digits).field("period", &self.period).field("algorithm", &self.algorithm).finish_non_exhaustive()
    }
}

fn base32(s: &str) -> Option<Vec<u8>> {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut bits, mut value, mut out) = (0u32, 0u32, Vec::new());
    for c in s.to_uppercase().bytes().filter(|c| !matches!(c, b' ' | b'\t' | b'\n' | b'=' | b'-')) {
        let i = A.iter().position(|&a| a == c)? as u32;
        value = (value << 5) | i;
        bits += 5;
        if bits >= 8 {
            out.push((value >> (bits - 8)) as u8);
            bits -= 8;
        }
        value &= (1 << bits) - 1;
    }
    (!out.is_empty()).then_some(out)
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                match u8::from_str_radix(&s[i + 1..i + 3], 16) {
                    Ok(v) => { out.push(v); i += 3; continue }
                    Err(_) => out.push(b'%'),
                }
            }
            b'+' => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query(link: &str) -> Vec<(String, String)> {
    link.split_once('?')
        .map(|(_, q)| q.split('#').next().unwrap_or(""))
        .unwrap_or("")
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (percent_decode(k).to_lowercase(), percent_decode(v))
        })
        .collect()
}

impl Totp {
    /// A setup key (base32) or an `otpauth://totp/…` link. Counter-based (HOTP) codes aren't supported.
    pub fn parse(input: &str) -> Option<Totp> {
        let s = input.trim();
        if s.is_empty() {
            return None;
        }
        if s.to_lowercase().starts_with("otpauth://") {
            let rest = &s["otpauth://".len()..];
            if !rest.to_lowercase().starts_with("totp") {
                return None;
            }
            let q = query(s);
            let get = |k: &str| q.iter().find(|(key, _)| key == k).map(|(_, v)| v.as_str());
            let secret = base32(get("secret").unwrap_or(""))?;
            let digits = get("digits").and_then(|d| d.parse::<u32>().ok()).filter(|&d| d > 0).unwrap_or(6).clamp(6, 8);
            let period = get("period").and_then(|p| p.parse::<u64>().ok()).filter(|&p| p > 0).unwrap_or(30);
            let algorithm = match get("algorithm").unwrap_or("SHA1").to_uppercase().as_str() {
                "SHA256" => TotpAlgorithm::Sha256,
                "SHA512" => TotpAlgorithm::Sha512,
                _ => TotpAlgorithm::Sha1,
            };
            return Some(Totp { secret, digits, period, algorithm });
        }
        Some(Totp { secret: base32(s)?, digits: 6, period: 30, algorithm: TotpAlgorithm::Sha1 })
    }

    /// The code at `unix_seconds`.
    pub fn code(&self, unix_seconds: u64) -> String {
        let msg = (unix_seconds / self.period).to_be_bytes();
        let mac = match self.algorithm {
            TotpAlgorithm::Sha1 => hmac_of::<Hmac<sha1::Sha1>>(&self.secret, &msg),
            TotpAlgorithm::Sha256 => hmac_of::<Hmac<sha2::Sha256>>(&self.secret, &msg),
            TotpAlgorithm::Sha512 => hmac_of::<Hmac<sha2::Sha512>>(&self.secret, &msg),
        };
        let o = (mac[mac.len() - 1] & 15) as usize;
        let bin = (u32::from(mac[o] & 127) << 24) | (u32::from(mac[o + 1]) << 16) | (u32::from(mac[o + 2]) << 8) | u32::from(mac[o + 3]);
        format!("{:0width$}", bin % 10u32.pow(self.digits), width = self.digits as usize)
    }

    /// Seconds until the code changes.
    pub fn seconds_left(&self, unix_seconds: u64) -> u64 {
        self.period - unix_seconds % self.period
    }
}

fn hmac_of<M: Mac + KeyInit>(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut m = <M as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    m.update(msg);
    m.finalize().into_bytes().to_vec()
}

/// Why `input` can't be used as a one-time code, or None when it can.
pub fn totp_problem(input: &str) -> Option<&'static str> {
    let s = input.trim().to_lowercase();
    if s.is_empty() {
        return None;
    }
    if s.starts_with("otpauth-migration://") {
        return Some("This is a Google Authenticator export. Export the accounts one at a time instead.");
    }
    if s.starts_with("otpauth://hotp") {
        return Some("Counter-based (HOTP) codes aren't supported. Only time-based codes are.");
    }
    if Totp::parse(input).is_some() { None } else { Some("This isn't a setup key or otpauth:// link.") }
}

/// Issuer and account name from an `otpauth://` link, for filling in a new item.
pub fn otpauth_label(link: &str) -> (String, String) {
    let s = link.trim();
    let Some(rest) = s.split_once("://").map(|(_, r)| r) else { return (String::new(), String::new()) };
    let path = rest.split(['?', '#']).next().unwrap_or("");
    let label = percent_decode(path.split_once('/').map(|(_, p)| p).unwrap_or(""));
    let (a, b) = label.split_once(':').unwrap_or(("", label.as_str()));
    let issuer = query(s).into_iter().find(|(k, _)| k == "issuer").map(|(_, v)| v).unwrap_or_else(|| a.to_string());
    (issuer.trim().into(), b.trim().into())
}
