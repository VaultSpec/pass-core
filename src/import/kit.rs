//! Shared pieces of the importers (a port of the Mac's ImportKit, itself a port of FE/web/src/import/util.ts): CSV,
//! ZIP and JSON reading, and building payloads the way the apps write them, with blanks left out.

use std::collections::{BTreeMap, HashMap};

use serde_json::{Map, Value, json};

/// An item payload being built.
pub type P = Map<String, Value>;
/// A CSV row keyed by the lower-cased header.
pub type Row = HashMap<String, String>;

/// A file that can't be imported, with a message for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure(pub String);

impl Failure {
    pub fn new(message: impl Into<String>) -> Failure {
        Failure(message.into())
    }
}

pub type R<T> = Result<T, Failure>;

// ─── CSV ─────────────────────────────────────────────────────────────────────

/// RFC 4180 CSV: quoted fields, doubled quotes, newlines inside quotes, CRLF or LF. Blank rows are left out.
pub fn parse_csv(input: &str) -> Vec<Vec<String>> {
    let chars: Vec<char> = input.strip_prefix('\u{FEFF}').unwrap_or(input).chars().collect();
    let (mut rows, mut row, mut field) = (vec![], vec![], String::new());
    let mut quoted = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if quoted {
            if c == '"' {
                if chars.get(i + 1) == Some(&'"') {
                    field.push('"');
                    i += 1;
                } else {
                    quoted = false;
                }
            } else {
                field.push(c);
            }
        } else if c == '"' && field.is_empty() {
            quoted = true;
        } else if c == ',' {
            row.push(std::mem::take(&mut field));
        } else if c == '\n' || c == '\r' {
            if c == '\r' && chars.get(i + 1) == Some(&'\n') {
                i += 1;
            }
            row.push(std::mem::take(&mut field));
            rows.push(std::mem::take(&mut row));
        } else {
            field.push(c);
        }
        i += 1;
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows.into_iter().filter(|r| r.iter().any(|f| !f.trim().is_empty())).collect()
}

/// CSV with a header row → rows keyed by the lower-cased header (the first column of a name wins).
pub fn csv_records(input: &str) -> Vec<Row> {
    let rows = parse_csv(input);
    let Some(first) = rows.first() else { return vec![] };
    let header: Vec<String> = first.iter().map(|h| h.trim().to_lowercase()).collect();
    rows[1..]
        .iter()
        .map(|r| {
            let mut record = Row::new();
            for (i, h) in header.iter().enumerate() {
                record.entry(h.clone()).or_insert_with(|| r.get(i).map(|v| v.trim().to_string()).unwrap_or_default());
            }
            record
        })
        .collect()
}

pub fn csv_header(input: &str) -> Vec<String> {
    let head: Vec<&str> = input.split('\n').take(5).collect();
    parse_csv(&head.join("\n")).into_iter().next().unwrap_or_default().iter().map(|h| h.trim().to_lowercase()).collect()
}

pub fn require_columns(input: &str, needed: &[&str], source: &str) -> R<()> {
    let header = csv_header(input);
    let missing: Vec<&str> = needed.iter().copied().filter(|n| !header.iter().any(|h| h == n)).collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(Failure(format!(
            "This doesn’t look like a {source} CSV export (missing “{}”). Check that you picked the right file.",
            missing.join("”, “")
        )))
    }
}

/// A column, or "" when the row doesn't have it.
pub fn g<'a>(r: &'a Row, key: &str) -> &'a str {
    r.get(key).map(String::as_str).unwrap_or("")
}

/// A column, or None when the file has no such column (Swift's `r["x"]`).
pub fn opt<'a>(r: &'a Row, key: &str) -> Option<&'a str> {
    r.get(key).map(String::as_str)
}

// ─── JSON ────────────────────────────────────────────────────────────────────

pub fn parse_json(text: &str, source: &str) -> R<Value> {
    serde_json::from_str(text.strip_prefix('\u{FEFF}').unwrap_or(text)).map_err(|_| Failure(format!("This isn’t a valid {source} JSON export.")))
}

/// JavaScript's `String(value ?? '')` for a JSON value: whole numbers without a trailing ".0".
pub fn s(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(t)) => t.clone(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => {
            if n.is_i64() || n.is_u64() {
                n.to_string()
            } else {
                let d = n.as_f64().unwrap_or(0.0);
                if d.round() == d && d.abs() < 1e15 { (d as i64).to_string() } else { n.to_string() }
            }
        }
        Some(_) => String::new(),
    }
}

static EMPTY: std::sync::LazyLock<Map<String, Value>> = std::sync::LazyLock::new(Map::new);

pub fn obj(v: Option<&Value>) -> &Map<String, Value> {
    v.and_then(Value::as_object).unwrap_or(&EMPTY)
}

pub fn list(v: Option<&Value>) -> Vec<&Map<String, Value>> {
    v.and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_object).collect()).unwrap_or_default()
}

/// JavaScript truthiness for JSON: true, non-zero numbers and non-empty strings.
pub fn flag(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0) != 0.0,
        Some(Value::String(t)) => !t.is_empty(),
        _ => false,
    }
}

// ─── ZIP ─────────────────────────────────────────────────────────────────────

/// The files in a ZIP archive (stored or deflated; no ZIP64 or encryption), by path.
pub fn read_zip(data: &[u8]) -> R<BTreeMap<String, Vec<u8>>> {
    let bad = || Failure::new("This file isn’t a readable ZIP archive.");
    let u16_at = |at: usize| if at + 2 <= data.len() { data[at] as usize | (data[at + 1] as usize) << 8 } else { 0 };
    let u32_at = |at: usize| u16_at(at) | u16_at(at + 2) << 16;
    // The end-of-central-directory record is within the last 64 KiB + 22 bytes
    if data.len() < 22 {
        return Err(bad());
    }
    let lowest = data.len().saturating_sub(22 + 65_535);
    let end = (lowest..=data.len() - 22).rev().find(|&at| u32_at(at) == 0x0605_4B50).ok_or_else(bad)?;
    let count = u16_at(end + 10);
    let mut entry = u32_at(end + 16);
    let mut files = BTreeMap::new();
    for _ in 0..count {
        if u32_at(entry) != 0x0201_4B50 {
            return Err(bad());
        }
        let (flags, method) = (u16_at(entry + 8), u16_at(entry + 10));
        let (packed, size) = (u32_at(entry + 20), u32_at(entry + 24));
        let (name_len, extra, comment) = (u16_at(entry + 28), u16_at(entry + 30), u16_at(entry + 32));
        let local = u32_at(entry + 42);
        if entry + 46 + name_len > data.len() || flags & 1 != 0 {
            return Err(bad());
        }
        let name = String::from_utf8_lossy(&data[entry + 46..entry + 46 + name_len]).into_owned();
        entry += 46 + name_len + extra + comment;
        if name.ends_with('/') {
            continue;
        }
        if u32_at(local) != 0x0403_4B50 {
            return Err(bad());
        }
        let start = local + 30 + u16_at(local + 26) + u16_at(local + 28);
        if start + packed > data.len() {
            return Err(bad());
        }
        let body = &data[start..start + packed];
        let content = match method {
            0 => body.to_vec(),
            8 => {
                if size > 512 * 1024 * 1024 {
                    return Err(Failure::new("This archive is too large to import."));
                }
                let out = miniz_oxide::inflate::decompress_to_vec_with_limit(body, size.max(1)).map_err(|_| bad())?;
                if out.len() != size {
                    return Err(bad());
                }
                out
            }
            _ => return Err(bad()),
        };
        files.insert(name, content);
    }
    Ok(files)
}

/// The text of the first file whose path passes `test`, leaving out macOS's resource-fork folder.
pub fn zip_text(files: &BTreeMap<String, Vec<u8>>, test: impl Fn(&str) -> bool) -> Option<String> {
    files.iter().find(|(n, _)| test(n) && !n.starts_with("__MACOSX")).map(|(_, d)| String::from_utf8_lossy(d).into_owned())
}

// ─── Building payloads ───────────────────────────────────────────────────────

/// A new random id, as the apps write them (a lower-case UUID v4).
pub fn uuid() -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("system randomness");
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

/// A custom field, or None when the value is blank. `kind` is the wire name (`text`, `concealed`, …).
pub fn field(label: &str, value: &str, kind: &str, section: Option<&str>) -> Option<Value> {
    let v = value.trim();
    if v.is_empty() {
        return None;
    }
    let name = label.trim();
    let mut f = json!({"id": uuid(), "label": if name.is_empty() { "Field" } else { name }, "kind": kind, "value": v});
    if let Some(sec) = section.filter(|s| !s.is_empty()) {
        f["section"] = sec.into();
    }
    Some(f)
}

/// A text field.
pub fn text_field(label: &str, value: &str) -> Option<Value> {
    field(label, value, "text", None)
}

pub fn looks_like_url(t: &str) -> bool {
    // ^[a-z][a-z0-9+.-]*://
    if let Some(at) = t.find("://") {
        let scheme = &t[..at];
        let mut cs = scheme.chars();
        if cs.next().is_some_and(|c| c.is_ascii_alphabetic()) && cs.all(|c| c.is_ascii_alphanumeric() || "+.-".contains(c)) {
            return true;
        }
    }
    // ^[\w-]+(\.[\w-]+)+(/|$)
    let host = t.split('/').next().unwrap_or("");
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() >= 2 && parts.iter().all(|p| !p.is_empty() && p.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '-'))
}

/// The site's name for a title: the host without "www.".
pub fn host_title(url: &str) -> String {
    let Some(at) = url.find("://") else { return url.to_string() };
    let rest = &url[at + 3..];
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit('@').next().unwrap_or("");
    let host = if host.starts_with('[') { host } else { host.split(':').next().unwrap_or("") };
    if host.is_empty() {
        return url.to_string();
    }
    host.strip_prefix("www.").unwrap_or(host).to_string()
}

#[derive(Default, Clone)]
pub struct Build {
    pub title: String,
    pub notes: String,
    pub favorite: bool,
    pub urls: Vec<String>,
    pub fields: Vec<Option<Value>>,
    pub values: BTreeMap<String, String>,
}

impl Build {
    pub fn new(title: &str, notes: &str) -> Build {
        Build { title: title.into(), notes: notes.into(), ..Default::default() }
    }
    pub fn fav(mut self, favorite: bool) -> Build {
        self.favorite = favorite;
        self
    }
    pub fn urls<S: AsRef<str>>(mut self, urls: impl IntoIterator<Item = S>) -> Build {
        self.urls = urls.into_iter().map(|u| u.as_ref().to_string()).collect();
        self
    }
    pub fn fields(mut self, fields: Vec<Option<Value>>) -> Build {
        self.fields = fields;
        self
    }
    pub fn set(&mut self, key: &str, value: impl Into<String>) {
        self.values.insert(key.into(), value.into());
    }
    pub fn with(mut self, pairs: &[(&str, String)]) -> Build {
        for (k, v) in pairs {
            self.set(k, v.clone());
        }
        self
    }
}

/// A payload with blanks left out, as the apps write it.
pub fn item(kind: &str, b: Build) -> P {
    let mut p = P::new();
    p.insert("type".into(), kind.into());
    p.insert("title".into(), b.title.trim().into());
    p.insert("favorite".into(), b.favorite.into());
    let notes = b.notes.trim();
    if !notes.is_empty() {
        p.insert("notes".into(), notes.into());
    }
    for (k, v) in &b.values {
        let v = v.trim();
        if !v.is_empty() {
            p.insert(k.clone(), v.into());
        }
    }
    if kind == "login" {
        let mut urls: Vec<String> = vec![];
        for u in &b.urls {
            let u = u.trim();
            if !u.is_empty() && u != "http://" && u != "https://" && !urls.iter().any(|x| x == u) {
                urls.push(u.to_string());
            }
        }
        if !urls.is_empty() {
            p.insert("urls".into(), urls.into());
        }
    }
    let fields: Vec<Value> = b.fields.into_iter().flatten().collect();
    if !fields.is_empty() {
        p.insert("fields".into(), fields.into());
    }
    p
}

/// A login, or a note when there's no username, password, one-time password or website.
pub fn login_or_note(mut b: Build, username: &str, password: &str, totp: &str) -> P {
    let has = [username, password, totp].iter().any(|v| !v.trim().is_empty()) || b.urls.iter().any(|u| !u.trim().is_empty());
    if !has {
        return item("note", b);
    }
    b.set("username", username);
    b.set("password", password);
    b.set("totp", totp);
    item("login", b)
}

/// "MM/YY" from a month and a year in any form.
pub fn expiry(month: &str, year: &str) -> String {
    let (m, y) = (month.trim(), year.trim());
    if m.is_empty() && y.is_empty() {
        return String::new();
    }
    let mm = if m.chars().count() >= 2 { m.to_string() } else { format!("{}{m}", "0".repeat(2 - m.chars().count())) };
    let yy = if y.chars().count() == 4 { y.chars().skip(2).collect() } else { y.to_string() };
    format!("{mm}/{yy}")
}

pub fn truthy(v: &str) -> bool {
    ["1", "true", "yes", "y", "x"].contains(&v.trim().to_lowercase().as_str())
}

/// JavaScript's `a || b || c` for strings: the first that isn't blank.
pub fn or(values: &[&str]) -> String {
    values.iter().find(|v| !v.is_empty()).map(|v| v.to_string()).unwrap_or_default()
}

/// Splits on any of `separators`.
pub fn split(t: &str, separators: &str) -> Vec<String> {
    t.split(|c| separators.contains(c)).map(str::to_string).collect()
}

/// Items grouped by the vault or folder they came from, in the order first seen.
#[derive(Default)]
pub struct Collector {
    names: Vec<String>,
    groups: HashMap<String, Vec<Value>>,
    pub skipped: u32,
    pub notes: Vec<String>,
}

impl Collector {
    pub fn add(&mut self, group: &str, payload: Option<P>) {
        let Some(p) = payload else {
            self.skipped += 1;
            return;
        };
        let name = group.trim().to_string();
        if !self.groups.contains_key(&name) {
            self.names.push(name.clone());
        }
        self.groups.entry(name).or_default().push(Value::Object(p));
    }

    pub fn result(mut self) -> R<ImportResult> {
        let groups: Vec<Group> = self.names.iter().map(|n| Group { name: n.clone(), items: self.groups.remove(n).unwrap_or_default() }).collect();
        if !groups.iter().any(|g| !g.items.is_empty()) {
            return Err(Failure::new("No items were found in this file."));
        }
        let mut notes: Vec<String> = vec![];
        for n in self.notes {
            if !notes.contains(&n) {
                notes.push(n);
            }
        }
        Ok(ImportResult { groups, skipped: self.skipped, notes })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Group {
    pub name: String,
    pub items: Vec<Value>,
}

/// What an importer read from a file.
#[derive(Debug, Clone, PartialEq)]
pub struct ImportResult {
    pub groups: Vec<Group>,
    /// Entries of a kind VaultSpec can't hold.
    pub skipped: u32,
    pub notes: Vec<String>,
}

impl ImportResult {
    pub fn total(&self) -> usize {
        self.groups.iter().map(|g| g.items.len()).sum()
    }

    /// Groups with a name: the vaults or folders of the source app.
    pub fn named(&self) -> Vec<&Group> {
        self.groups.iter().filter(|g| !g.name.is_empty() && !g.items.is_empty()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_quotes_newlines_and_blank_rows() {
        let rows = parse_csv("\u{FEFF}a,b\r\n\"x, y\",\"say \"\"hi\"\"\nthere\"\n\n,\n1,2");
        assert_eq!(rows, vec![vec!["a", "b"], vec!["x, y", "say \"hi\"\nthere"], vec!["1", "2"]]);
        let recs = csv_records("Name,URL,name\nA,https://a,B\n");
        assert_eq!(g(&recs[0], "name"), "A");
        assert_eq!(opt(&recs[0], "missing"), None);
        assert_eq!(csv_header("Title , URL\nx,y"), ["title", "url"]);
        assert!(require_columns("a,b\n", &["a", "c"], "Test").unwrap_err().0.contains("“c”"));
    }

    #[test]
    fn helpers() {
        assert_eq!(expiry("8", "2029"), "08/29");
        assert_eq!(expiry("", ""), "");
        assert_eq!(host_title("https://www.example.com/login"), "example.com");
        assert_eq!(host_title("example.com"), "example.com");
        assert!(looks_like_url("https://x") && looks_like_url("a.com/x") && !looks_like_url("hello"));
        assert_eq!(s(Some(&json!(202908.0))), "202908");
        assert_eq!(s(Some(&json!(1.5))), "1.5");
        assert!(flag(Some(&json!(1))) && !flag(Some(&json!(""))) && !flag(None));
        let u = uuid();
        assert_eq!((u.len(), &u[14..15]), (36, "4"));
        let p = login_or_note(Build::new("T", "").urls(["", "  "]), "", " ", "");
        assert_eq!(p["type"], "note");
        let p = login_or_note(Build::new(" T ", " n ").urls(["https://a", "https://a"]), "u", "", "");
        assert_eq!(p["urls"], json!(["https://a"]));
        assert_eq!((p["title"].as_str(), p["notes"].as_str(), p.get("password")), (Some("T"), Some("n"), None));
    }
}
