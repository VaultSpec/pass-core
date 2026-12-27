//! Environment items, `.env` files and secret references (protocol.md §6, Environments), and the random values vsp
//! makes for configuration. A port of the Mac's Environment.swift and SecretKind.swift; vectors in
//! `FE/spec/env-vectors.json`.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Map, Value};

use crate::payload::{FieldKind, ItemType, Payload};

// ─── Variables ───────────────────────────────────────────────────────────────

/// One `KEY=value` pair of an Environment item.
#[derive(Debug, Clone, PartialEq)]
pub struct EnvVariable {
    pub key: String,
    pub value: String,
    pub secret: bool,
    /// Properties from newer apps, kept as they were.
    pub extra: Map<String, Value>,
}

impl EnvVariable {
    /// `secret: None` guesses from the name and value.
    pub fn new(key: &str, value: &str, secret: Option<bool>) -> EnvVariable {
        EnvVariable { key: key.into(), value: value.into(), secret: secret.unwrap_or_else(|| looks_secret(key, value)), extra: Map::new() }
    }

    fn from_raw(raw: &Map<String, Value>) -> Option<EnvVariable> {
        let key = raw.get("key")?.as_str()?.to_string();
        Some(EnvVariable {
            key,
            value: raw.get("value").and_then(Value::as_str).unwrap_or("").into(),
            secret: raw.get("secret").and_then(Value::as_bool).unwrap_or(true),
            extra: raw.iter().filter(|(k, _)| !["key", "value", "secret"].contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect(),
        })
    }

    fn raw(&self) -> Value {
        let mut m = self.extra.clone();
        m.insert("key".into(), self.key.clone().into());
        m.insert("value".into(), self.value.clone().into());
        m.insert("secret".into(), self.secret.into());
        Value::Object(m)
    }
}

/// `[A-Za-z_][A-Za-z0-9_.-]*`
pub fn is_valid_key(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else { return false };
    (first == '_' || first.is_ascii_alphabetic()) && chars.all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
}

/// A shell variable name: `[A-Za-z_][A-Za-z0-9_]*`.
pub fn is_shell_name(key: &str) -> bool {
    is_valid_key(key) && !key.contains(['.', '-'])
}

impl Payload {
    /// An Environment item's variables, in order.
    pub fn variables(&self) -> Vec<EnvVariable> {
        self.0.get("variables").and_then(Value::as_array).map(|a| a.iter().filter_map(|v| v.as_object().and_then(EnvVariable::from_raw)).collect()).unwrap_or_default()
    }

    /// Replaces the variables; later duplicates of a key are dropped.
    pub fn set_variables(&mut self, list: &[EnvVariable]) {
        let mut seen = std::collections::HashSet::new();
        let unique: Vec<Value> = list.iter().filter(|v| !v.key.is_empty() && seen.insert(v.key.clone())).map(EnvVariable::raw).collect();
        if unique.is_empty() {
            self.0.remove("variables");
        } else {
            self.0.insert("variables".into(), Value::Array(unique));
        }
    }

    /// One variable, by exact key.
    pub fn variable(&self, key: &str) -> Option<EnvVariable> {
        self.variables().into_iter().find(|v| v.key == key)
    }

    /// Adds or replaces variables, keeping the position (and unknown properties) of keys already there.
    pub fn update_variables(&mut self, updates: &[EnvVariable]) {
        let mut list = self.variables();
        for update in updates {
            match list.iter().position(|v| v.key == update.key) {
                Some(i) => {
                    let extra = std::mem::take(&mut list[i].extra);
                    list[i] = EnvVariable { extra, ..update.clone() };
                }
                None => list.push(update.clone()),
            }
        }
        self.set_variables(&list);
    }

    /// Built-in fields with a value, in the type's order.
    pub fn filled_fields(&self) -> Vec<(crate::payload::FieldSpec, String)> {
        self.item_type().map(|t| t.fields().iter().filter(|s| !self.text(s.key).is_empty()).map(|s| (*s, self.text(s.key).to_string())).collect()).unwrap_or_default()
    }

    /// The type as written, or "item".
    pub fn type_wire(&self) -> String {
        let t = self.text("type");
        if t.is_empty() { "item".into() } else { t.into() }
    }
}

// ─── .env files ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Default, PartialEq)]
pub struct DotEnv {
    pub variables: Vec<(String, String)>,
    /// 1-based numbers of lines that couldn't be read.
    pub invalid_lines: Vec<usize>,
}

/// Reads a .env file (protocol §6, `.env` files).
pub fn parse_dotenv(text: &str) -> DotEnv {
    let lines: Vec<&str> = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l)).collect();
    let mut out = DotEnv::default();
    let put = |out: &mut DotEnv, key: &str, value: String| match out.variables.iter_mut().find(|(k, _)| k == key) {
        Some(existing) => existing.1 = value,
        None => out.variables.push((key.into(), value)),
    };
    let blank = |c: char| c == ' ' || c == '\t';
    let mut index = 0;
    while index < lines.len() {
        let number = index + 1;
        let mut line = lines[index].trim_start_matches(blank);
        index += 1;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("export ") {
            line = rest.trim_start_matches(blank);
        }
        let Some(eq) = line.find('=') else {
            out.invalid_lines.push(number);
            continue;
        };
        let key = line[..eq].trim_matches(blank);
        if !is_valid_key(key) {
            out.invalid_lines.push(number);
            continue;
        }
        let rest = line[eq + 1..].trim_start_matches(blank);
        let quote = match rest.chars().next() {
            Some(q @ ('"' | '\'')) => q,
            _ => {
                put(&mut out, key, unquoted(rest));
                continue;
            }
        };
        // A quoted value, which may continue on the following lines.
        let mut rest: String = rest[1..].to_string();
        let mut value = String::new();
        let mut closed = false;
        let mut after = String::new();
        'scan: loop {
            let mut chars = rest.char_indices().peekable();
            while let Some((i, c)) = chars.next() {
                if c == quote {
                    closed = true;
                    after = rest[i + c.len_utf8()..].to_string();
                    break 'scan;
                }
                if quote == '"' && c == '\\' {
                    let Some((_, next)) = chars.next() else {
                        value.push('\\');
                        break;
                    };
                    match next {
                        'n' => value.push('\n'),
                        'r' => value.push('\r'),
                        't' => value.push('\t'),
                        '"' => value.push('"'),
                        '\\' => value.push('\\'),
                        '$' => value.push('$'),
                        other => {
                            value.push('\\');
                            value.push(other);
                        }
                    }
                } else {
                    value.push(c);
                }
            }
            if index >= lines.len() {
                break;
            }
            value.push('\n');
            rest = lines[index].to_string();
            index += 1;
        }
        let tail = after.trim_start_matches(blank);
        if closed && (tail.is_empty() || tail.starts_with('#')) {
            put(&mut out, key, value);
        } else {
            out.invalid_lines.push(number);
            if !closed {
                break;
            }
        }
    }
    out
}

fn unquoted(rest: &str) -> String {
    let mut end = rest.len();
    let mut previous = None;
    for (i, c) in rest.char_indices() {
        if c == '#' && matches!(previous, Some(' ' | '\t')) {
            end = i;
            break;
        }
        previous = Some(c);
    }
    rest[..end].trim_end_matches([' ', '\t']).to_string()
}

const PLAIN: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./:@%+,=-";

/// Writes variables as a .env file that `parse_dotenv` reads back unchanged.
pub fn write_dotenv<K: AsRef<str>, V: AsRef<str>>(variables: &[(K, V)], header: &[&str]) -> String {
    let mut out: String = header.iter().map(|h| format!("# {h}\n")).collect();
    for (k, v) in variables {
        out += &format!("{}={}\n", k.as_ref(), quote_dotenv(v.as_ref()));
    }
    out
}

pub fn quote_dotenv(value: &str) -> String {
    if value.chars().all(|c| PLAIN.contains(c)) {
        return value.into();
    }
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '\\' => out += "\\\\",
            '"' => out += "\\\"",
            '\n' => out += "\\n",
            '\r' => out += "\\r",
            '$' => out += "\\$",
            c => out.push(c),
        }
    }
    out + "\""
}

/// Whether an imported variable should be hidden until revealed.
pub fn looks_secret(key: &str, value: &str) -> bool {
    let upper = key.to_uppercase();
    const WORDS: [&str; 9] = ["SECRET", "TOKEN", "PASSWORD", "PASS", "KEY", "PRIVATE", "CREDENTIAL", "AUTH", "DSN"];
    if WORDS.iter().any(|w| upper.contains(w)) {
        return true;
    }
    // A URL with a password in it: scheme://user:password@host
    if upper.ends_with("_URL") || upper.ends_with("URI") {
        if let Some((_, rest)) = value.split_once("://") {
            let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
            if let Some((userinfo, _)) = authority.rsplit_once('@') {
                return userinfo.split_once(':').is_some_and(|(_, pw)| !pw.is_empty());
            }
        }
    }
    false
}

// ─── Secret references ───────────────────────────────────────────────────────

pub const SCHEME: &str = "vs://";

/// `vs://<vault>/<item>/<field>` (protocol §6, Secret references).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SecretRef {
    pub vault: String,
    pub item: String,
    pub field: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefParseError {
    NotAReference,
    WrongShape,
    BadEncoding,
}

impl RefParseError {
    pub fn code(self) -> &'static str {
        match self {
            RefParseError::NotAReference => "not_a_reference",
            RefParseError::WrongShape => "wrong_shape",
            RefParseError::BadEncoding => "bad_encoding",
        }
    }
}

pub fn is_reference(text: &str) -> bool {
    text.trim_matches([' ', '\t']).get(..SCHEME.len()).is_some_and(|p| p.eq_ignore_ascii_case(SCHEME))
}

/// Decodes `%XX`; None if one is malformed or the result isn't UTF-8.
pub fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
            if !hex.chars().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

const PATH_ALLOWED: &str = "!$&'()*+,-.:=@_~ ";

fn percent_encode(part: &str) -> String {
    let mut out = String::new();
    for c in part.chars() {
        if c.is_ascii_alphanumeric() || PATH_ALLOWED.contains(c) {
            out.push(c);
        } else {
            let mut buf = [0u8; 4];
            for b in c.encode_utf8(&mut buf).bytes() {
                out += &format!("%{b:02X}");
            }
        }
    }
    out
}

/// What a reference names, found in the vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub vault_id: String,
    pub item_id: String,
    /// How the field is named in the item: the variable key, the built-in key or the custom field's label.
    pub field_name: String,
    pub value: String,
    pub secret: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveError {
    VaultNotFound(String),
    ItemNotFound(String),
    FieldNotFound(String),
    Ambiguous { what: String, name: String, ids: Vec<String> },
}

impl ResolveError {
    pub fn code(&self) -> &'static str {
        match self {
            ResolveError::VaultNotFound(_) => "vault_not_found",
            ResolveError::ItemNotFound(_) => "item_not_found",
            ResolveError::FieldNotFound(_) => "field_not_found",
            ResolveError::Ambiguous { .. } => "ambiguous",
        }
    }
}

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ResolveError::VaultNotFound(n) => write!(f, "No vault named “{n}”."),
            ResolveError::ItemNotFound(n) => write!(f, "No item named “{n}” in that vault."),
            ResolveError::FieldNotFound(n) => write!(f, "The item has no field “{n}”."),
            ResolveError::Ambiguous { what, name, ids } => write!(f, "More than one {what} is named “{name}”. Use an ID instead: {}.", ids.join(", ")),
        }
    }
}

/// A vault as references see it.
#[derive(Debug, Clone)]
pub struct RefVault<'a> {
    pub id: &'a str,
    pub name: &'a str,
}

/// An item as references see it.
#[derive(Debug, Clone)]
pub struct RefItem<'a> {
    pub id: &'a str,
    pub vault_id: &'a str,
    pub payload: &'a Payload,
}

fn same(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// The first candidate list with any match: exactly one wins, more is ambiguous.
fn pick<T: Clone>(stages: Vec<Vec<T>>, id: impl Fn(&T) -> String, what: &str, name: &str, missing: ResolveError) -> Result<T, ResolveError> {
    for stage in stages {
        match stage.len() {
            0 => continue,
            1 => return Ok(stage[0].clone()),
            _ => return Err(ResolveError::Ambiguous { what: what.into(), name: name.into(), ids: stage.iter().map(&id).collect() }),
        }
    }
    Err(missing)
}

impl SecretRef {
    pub fn new(vault: &str, item: &str, field: &str) -> SecretRef {
        SecretRef { vault: vault.into(), item: item.into(), field: field.into() }
    }

    pub fn parse(text: &str) -> Result<SecretRef, RefParseError> {
        let trimmed = text.trim();
        if !is_reference(trimmed) {
            return Err(RefParseError::NotAReference);
        }
        let parts: Vec<&str> = trimmed[SCHEME.len()..].split('/').collect();
        if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
            return Err(RefParseError::WrongShape);
        }
        let mut decoded = vec![];
        for part in parts {
            match percent_decode(part) {
                Some(v) if !v.is_empty() => decoded.push(v),
                _ => return Err(RefParseError::BadEncoding),
            }
        }
        Ok(SecretRef { vault: decoded[0].clone(), item: decoded[1].clone(), field: decoded[2].clone() })
    }

    /// `vs://vault/item` with each part encoded, for naming an item.
    pub fn item_text(vault: &str, item: &str) -> String {
        format!("{SCHEME}{}/{}", percent_encode(vault), percent_encode(item))
    }

    pub fn resolve(&self, vaults: &[RefVault], items: &[RefItem]) -> Result<Resolved, ResolveError> {
        let v = pick(
            vec![vaults.iter().filter(|v| v.id == self.vault).cloned().collect(), vaults.iter().filter(|v| same(v.name, &self.vault)).cloned().collect()],
            |v| v.id.to_string(),
            "vault",
            &self.vault,
            ResolveError::VaultNotFound(self.vault.clone()),
        )?;
        let in_vault: Vec<RefItem> = items.iter().filter(|i| i.vault_id == v.id).cloned().collect();
        let entry = pick(
            vec![in_vault.iter().filter(|i| i.id == self.item).cloned().collect(), in_vault.iter().filter(|i| same(i.payload.title(), &self.item)).cloned().collect()],
            |i| i.id.to_string(),
            "item",
            &self.item,
            ResolveError::ItemNotFound(self.item.clone()),
        )?;
        let p = entry.payload;
        // (id, name, value, secret)
        type Candidate = (String, String, String, bool);
        let variables: Vec<Candidate> = p.variables().into_iter().map(|v| (v.key.clone(), v.key, v.value, v.secret)).collect();
        let mut built_in: Vec<(&str, &str, Candidate)> = vec![];
        let specs = p.item_type().map(|t| t.fields().to_vec()).unwrap_or_default();
        for spec in specs.iter().map(|s| (s.key, s.label, s.kind)).chain([("notes", "Notes", FieldKind::Text)]) {
            let value = p.text(spec.0);
            if !value.is_empty() {
                built_in.push((spec.0, spec.1, (spec.0.into(), spec.0.into(), value.into(), spec.2.is_secret())));
            }
        }
        let custom: Vec<(String, String, Candidate)> = p
            .custom_fields()
            .into_iter()
            .map(|c| (c.id.clone(), c.label.clone(), (c.id, c.label, c.value, FieldKind::from_wire(&c.kind).is_secret())))
            .collect();
        let f = &self.field;
        let stages: Vec<Vec<Candidate>> = vec![
            variables.iter().filter(|c| &c.1 == f).cloned().collect(),
            variables.iter().filter(|c| same(&c.1, f)).cloned().collect(),
            built_in.iter().filter(|b| b.0 == f).map(|b| b.2.clone()).collect(),
            built_in.iter().filter(|b| same(b.1, f)).map(|b| b.2.clone()).collect(),
            custom.iter().filter(|c| &c.0 == f).map(|c| c.2.clone()).collect(),
            custom.iter().filter(|c| same(&c.1, f)).map(|c| c.2.clone()).collect(),
        ];
        let found = pick(stages, |c| c.0.clone(), "field", f, ResolveError::FieldNotFound(f.clone()))?;
        Ok(Resolved { vault_id: v.id.into(), item_id: entry.id.into(), field_name: found.1, value: found.2, secret: found.3 })
    }
}

impl std::fmt::Display for SecretRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{SCHEME}{}/{}/{}", percent_encode(&self.vault), percent_encode(&self.item), percent_encode(&self.field))
    }
}

/// Only Environment items have variables; other types keep theirs as built-in fields.
pub fn is_environment(p: &Payload) -> bool {
    p.item_type() == Some(ItemType::Environment)
}

// ─── Random values for configuration ─────────────────────────────────────────

/// Values for configuration: passwords, tokens and keys, from the system's secure random generator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretKind {
    Password,
    Alphanumeric,
    Hex,
    Base64,
    Base64Url,
    Uuid,
    JwtSecret,
}

impl SecretKind {
    pub const ALL: [SecretKind; 7] = [SecretKind::Password, SecretKind::Alphanumeric, SecretKind::Hex, SecretKind::Base64, SecretKind::Base64Url, SecretKind::Uuid, SecretKind::JwtSecret];

    pub fn name(self) -> &'static str {
        match self {
            SecretKind::Password => "password",
            SecretKind::Alphanumeric => "alphanumeric",
            SecretKind::Hex => "hex",
            SecretKind::Base64 => "base64",
            SecretKind::Base64Url => "base64url",
            SecretKind::Uuid => "uuid",
            SecretKind::JwtSecret => "jwt-secret",
        }
    }

    pub fn from_name(name: &str) -> Option<SecretKind> {
        let lower = name.to_lowercase();
        SecretKind::ALL.into_iter().find(|k| k.name() == lower)
    }

    pub fn summary(self) -> &'static str {
        match self {
            SecretKind::Password => "password with symbols (length = characters)",
            SecretKind::Alphanumeric => "letters and digits (length = characters)",
            SecretKind::Hex => "hex string (length = bytes)",
            SecretKind::Base64 => "base64 (length = bytes)",
            SecretKind::Base64Url => "URL-safe base64, no padding (length = bytes)",
            SecretKind::Uuid => "UUID v4",
            SecretKind::JwtSecret => "JWT signing secret, 64 bytes base64url",
        }
    }

    pub fn default_length(self) -> usize {
        match self {
            SecretKind::Password => 24,
            SecretKind::Alphanumeric | SecretKind::Hex | SecretKind::Base64 | SecretKind::Base64Url => 32,
            SecretKind::Uuid => 16,
            SecretKind::JwtSecret => 64,
        }
    }

    pub fn generate(self, length: Option<usize>) -> String {
        let n = length.unwrap_or(self.default_length()).clamp(1, 4096);
        let bytes = |count: usize| {
            let mut b = vec![0u8; count];
            getrandom::fill(&mut b).expect("system random numbers");
            b
        };
        let password = |length: usize, symbols: bool| crate::generate::PasswordOptions { length, symbols, avoid_ambiguous: false, ..Default::default() }.generate();
        match self {
            SecretKind::Password => password(n.max(4), true),
            SecretKind::Alphanumeric => password(n.max(3), false),
            SecretKind::Hex => bytes(n).iter().map(|b| format!("{b:02x}")).collect(),
            SecretKind::Base64 => STANDARD.encode(bytes(n)),
            SecretKind::Base64Url => URL_SAFE_NO_PAD.encode(bytes(n)),
            SecretKind::JwtSecret => URL_SAFE_NO_PAD.encode(bytes(64)),
            SecretKind::Uuid => {
                let mut b = bytes(16);
                b[6] = (b[6] & 0x0f) | 0x40;
                b[8] = (b[8] & 0x3f) | 0x80;
                let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
                format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
            }
        }
    }
}

/// Key-pair kinds vsp can make on this system: the private key under KEY and the public key under KEY_PUBLIC.
pub const KEY_PAIR_KINDS: [&str; 1] = ["ed25519"];
