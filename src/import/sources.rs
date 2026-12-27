//! Readers for other password managers' export files (a port of the Mac's ImportSources, itself a port of
//! FE/web/src/import/sources.ts, with the same formats and rules). Each returns the items grouped by the vault or
//! folder they came from; the import screen decides whether those become separate vaults.
//!
//! Anything a format has that VaultSpec has no built-in field for is kept as a custom field, so nothing is silently
//! dropped. File attachments are not part of these exports and aren't imported.

use serde_json::{Map, Value};

use super::kit::{self, Build, Collector, Failure, ImportResult, P, R, field, g, item, list, login_or_note, obj, opt, or, s, split, text_field};
use crate::health::Day;

/// A file to read: its name (for the extension) and bytes.
pub struct ImportFile<'a> {
    pub name: &'a str,
    pub data: &'a [u8],
}

impl ImportFile<'_> {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(self.data).into_owned()
    }
    fn lower(&self) -> String {
        self.name.to_lowercase()
    }
}

type Reader = Box<dyn Fn(&ImportFile) -> R<ImportResult> + Send + Sync>;

pub struct ImportFormat {
    pub id: &'static str,
    pub label: &'static str,
    /// File name extensions without the dot.
    pub extensions: &'static [&'static str],
    pub steps: Vec<String>,
    read: Reader,
}

impl ImportFormat {
    pub fn parse(&self, file: &ImportFile) -> R<ImportResult> {
        (self.read)(file)
    }
}

pub struct ImportSource {
    pub id: &'static str,
    pub name: &'static str,
    pub monogram: &'static str,
    /// "#rrggbb"
    pub tint: &'static str,
    pub formats: Vec<ImportFormat>,
}

fn fmt(id: &'static str, label: &'static str, extensions: &'static [&'static str], steps: &[&str], read: impl Fn(&ImportFile) -> R<ImportResult> + Send + Sync + 'static) -> ImportFormat {
    ImportFormat { id, label, extensions, steps: steps.iter().map(|s| s.to_string()).collect(), read: Box::new(read) }
}

fn ok<T>(v: Option<T>, message: &str) -> R<T> {
    v.ok_or_else(|| Failure::new(message))
}

// ─── Browsers ────────────────────────────────────────────────────────────────

fn chromium_csv(name: &'static str) -> ImportFormat {
    let steps = [format!("Open {name} and go to Settings → Passwords (or Password Manager)."), "Choose Export passwords and save the .csv file.".to_string()];
    let mut f = fmt("csv", "CSV (.csv)", &["csv"], &[], move |f| {
        let text = f.text();
        kit::require_columns(&text, &["url", "username", "password"], name)?;
        let mut c = Collector::default();
        for r in kit::csv_records(&text) {
            let notes = opt(&r, "note").or(opt(&r, "notes")).unwrap_or("");
            c.add("", Some(login_or_note(Build::new(&or(&[g(&r, "name"), g(&r, "url")]), notes).urls([g(&r, "url")]), g(&r, "username"), g(&r, "password"), "")));
        }
        c.result()
    });
    f.steps = steps.to_vec();
    f
}

fn firefox_csv() -> ImportFormat {
    fmt("csv", "CSV (.csv)", &["csv"], &["Open about:logins in Firefox.", "Click ••• → Export Passwords, then save the .csv file."], |f| {
        let text = f.text();
        kit::require_columns(&text, &["url", "username", "password"], "Firefox")?;
        let mut c = Collector::default();
        for r in kit::csv_records(&text) {
            let raw = g(&r, "url");
            let url = if raw.starts_with("chrome://") { "" } else { raw };
            c.add("", Some(login_or_note(Build::new(&or(&[&kit::host_title(url), g(&r, "httprealm")]), "").urls([url]), g(&r, "username"), g(&r, "password"), "")));
        }
        c.result()
    })
}

fn apple_csv() -> ImportFormat {
    fmt("csv", "CSV (.csv)", &["csv"], &["On Mac, open the Passwords app (or Safari → Settings → Passwords).", "Choose File → Export All Passwords and save the .csv file."], |f| {
        let text = f.text();
        kit::require_columns(&text, &["title", "url", "username", "password"], "Apple Passwords")?;
        let mut c = Collector::default();
        for r in kit::csv_records(&text) {
            c.add("", Some(login_or_note(Build::new(g(&r, "title"), g(&r, "notes")).urls([g(&r, "url")]), g(&r, "username"), g(&r, "password"), g(&r, "otpauth"))));
        }
        c.result()
    })
}

// ─── 1Password ───────────────────────────────────────────────────────────────

fn op_category(id: &str) -> &'static str {
    match id {
        "001" => "login",
        "002" => "card",
        "003" => "note",
        "004" => "identity",
        "005" => "password",
        "100" => "software_license",
        "101" => "bank_account",
        "102" => "database",
        "103" => "driver_license",
        "105" => "membership",
        "106" => "passport",
        "109" => "wifi",
        "110" => "server",
        "111" => "email_account",
        "112" => "api_credential",
        "114" => "ssh_key",
        "115" => "crypto_wallet",
        _ => "note",
    }
}

/// 1Password section field ids → our built-in keys, per type.
fn op_field(kind: &str, id: &str) -> Option<&'static str> {
    let map: &[(&str, &str)] = match kind {
        "card" => &[("cardholder", "cardholder"), ("ccnum", "number"), ("cvv", "cvv"), ("expiry", "expiry"), ("pin", "pin")],
        "identity" => &[("email", "email"), ("defphone", "phone"), ("cellphone", "phone"), ("company", "company"), ("address", "address"), ("birthdate", "birthday")],
        "bank_account" => &[("bankName", "bank_name"), ("owner", "account_holder"), ("accountNo", "account_number"), ("routingNo", "routing_code"), ("swift", "swift"), ("telephonePin", "pin")],
        "database" => &[("database_type", "db_type"), ("hostname", "hostname"), ("port", "port"), ("database", "database"), ("username", "username"), ("password", "password")],
        "driver_license" => &[("fullname", "full_name"), ("number", "license_number"), ("class", "license_class"), ("state", "authority"), ("expiry_date", "expires")],
        "membership" => &[("org_name", "organization"), ("member_name", "member_name"), ("membership_no", "member_id"), ("pin", "pin"), ("expiry_date", "expires")],
        "passport" => &[("fullname", "full_name"), ("number", "passport_number"), ("nationality", "nationality"), ("issue_date", "issued"), ("expiry_date", "expires")],
        "wifi" => &[("network_name", "ssid"), ("wireless_password", "password"), ("wireless_security", "security")],
        "server" => &[("url", "url"), ("username", "username"), ("password", "password")],
        "email_account" => &[("pop_username", "email"), ("pop_password", "password"), ("pop_server", "imap_server"), ("smtp_server", "smtp_server")],
        "api_credential" => &[("username", "username"), ("credential", "credential"), ("type", "key_type"), ("hostname", "hostname"), ("expires", "expires")],
        "software_license" => &[("reg_code", "license_key"), ("product_version", "version"), ("reg_name", "licensed_to"), ("reg_email", "registered_email"), ("expiry_date", "expires")],
        "crypto_wallet" => &[("recoveryPhrase", "recovery_phrase"), ("password", "password"), ("walletAddress", "address")],
        _ => &[],
    };
    map.iter().find(|(k, _)| *k == id).map(|(_, v)| *v)
}

/// A 1Password field value and the kind of custom field it would be.
fn op_value(v: Option<&Value>, for_card: bool) -> Option<(String, &'static str)> {
    let v = v?.as_object()?;
    let (k, raw) = v.iter().next()?;
    if raw.is_null() || (s(Some(raw)).is_empty() && !raw.is_object()) {
        return None;
    }
    let t = || s(Some(raw));
    Some(match k.as_str() {
        "concealed" | "creditCardNumber" => (t(), "concealed"),
        "totp" => (t(), "totp"),
        "url" => (t(), "url"),
        "phone" => (t(), "phone"),
        "email" => (if raw.is_object() { s(obj(Some(raw)).get("email_address")) } else { t() }, "email"),
        "date" => {
            let secs = raw.as_f64().or_else(|| t().parse().ok()).unwrap_or(0.0);
            (Day::from_days((secs / 86_400.0).floor() as i64).iso(), "date")
        }
        "monthYear" => {
            let c: Vec<char> = t().chars().collect();
            if c.len() < 6 {
                return Some((c.iter().collect(), "text"));
            }
            let part = |a: usize, b: usize| c[a..b].iter().collect::<String>();
            if for_card { (format!("{}/{}", part(4, 6), part(2, 4)), "text") } else { (format!("{}-{}", part(0, 4), part(4, 6)), "month_year") }
        }
        "address" => {
            let a = obj(Some(raw));
            let city: Vec<String> = ["city", "state", "zip"].iter().map(|k| s(a.get(*k))).filter(|x| !x.is_empty()).collect();
            let lines: Vec<String> = [s(a.get("street")), city.join(" "), s(a.get("country"))].into_iter().filter(|x| !x.is_empty()).collect();
            (lines.join("\n"), "multiline")
        }
        "sshKey" => (s(obj(Some(raw)).get("privateKey")), "concealed_multiline"),
        "reference" | "file" => return None,
        _ => {
            if raw.is_object() || raw.is_array() {
                return None;
            }
            (t(), "text")
        }
    })
}

fn one_pux_item(it: &Map<String, Value>, c: &mut Collector, group: &str) {
    let (overview, details) = (obj(it.get("overview")), obj(it.get("details")));
    let category = s(it.get("categoryUuid"));
    let kind = op_category(&category);
    let mut b = Build::new(&s(overview.get("title")), &s(details.get("notesPlain"))).fav(it.get("favIndex").and_then(Value::as_f64).unwrap_or(0.0) > 0.0);
    let has = |b: &Build, k: &str| b.values.get(k).is_some_and(|v| !v.is_empty());
    for lf in list(details.get("loginFields")) {
        match s(lf.get("designation")).as_str() {
            "username" if !has(&b, "username") => b.set("username", s(lf.get("value"))),
            "password" if !has(&b, "password") => b.set("password", s(lf.get("value"))),
            _ => {}
        }
    }
    if kind == "password" && kit::flag(details.get("password")) {
        b.set("password", s(details.get("password")));
    }
    let sections = list(details.get("sections"));
    for section in &sections {
        let title = s(section.get("title"));
        for sf in list(section.get("fields")) {
            let id = s(sf.get("id"));
            let Some((value, vkind)) = op_value(sf.get("value"), kind == "card" && id == "expiry") else { continue };
            if let Some(ssh) = obj(sf.get("value")).get("sshKey").and_then(Value::as_object) {
                b.set("private_key", value);
                let public = s(obj(ssh.get("metadata")).get("publicKey"));
                if !public.is_empty() {
                    b.set("public_key", public);
                }
                continue;
            }
            if let Some(key) = op_field(kind, &id)
                && !has(&b, key)
            {
                b.set(key, value);
                continue;
            }
            if vkind == "totp" && kind == "login" && !has(&b, "totp") {
                b.set("totp", value);
                continue;
            }
            if kind == "identity" && (id == "firstname" || id == "lastname") {
                continue;
            }
            b.fields.push(field(&or(&[&s(sf.get("title")), &id, "Field"]), &value, vkind, Some(&title)));
        }
    }
    if kind == "identity" {
        let all: Vec<&Map<String, Value>> = sections.iter().flat_map(|sec| list(sec.get("fields"))).collect();
        let get = |id: &str| all.iter().find(|f| s(f.get("id")) == id).and_then(|f| op_value(f.get("value"), false)).map(|v| v.0).unwrap_or_default();
        let name: Vec<String> = [get("firstname"), get("initial"), get("lastname")].into_iter().filter(|x| !x.is_empty()).collect();
        b.set("full_name", name.join(" "));
    }
    if kind == "login" {
        let mut urls: Vec<String> = list(overview.get("urls")).iter().map(|u| s(u.get("url"))).collect();
        urls.push(s(overview.get("url")));
        b.urls = urls;
    }
    if category == "006" {
        c.notes.push("Documents were imported as notes; their files aren’t included in 1Password exports we can read.".into());
    }
    c.add(group, Some(item(kind, b)));
}

fn one_pux() -> ImportFormat {
    fmt("1pux", "1PUX (.1pux)", &["1pux", "zip"], &["In the 1Password app, choose File → Export and pick your account.", "Choose the 1PUX format, enter your password, and save the file."], |f| {
        let text = ok(kit::zip_text(&kit::read_zip(f.data)?, |n| n.ends_with("export.data")), "This 1PUX file has no export.data inside.")?;
        let data = kit::parse_json(&text, "1Password")?;
        let mut c = Collector::default();
        let accounts = list(data.get("accounts"));
        for account in &accounts {
            for vault in list(account.get("vaults")) {
                let name = or(&[&s(obj(vault.get("attrs")).get("name")), "Vault"]);
                let group = if accounts.len() > 1 { format!("{name} ({})", or(&[&s(obj(account.get("attrs")).get("accountName")), "account"])) } else { name };
                for it in list(vault.get("items")) {
                    if s(it.get("state")) != "trashed" {
                        one_pux_item(it, &mut c, &group);
                    }
                }
            }
        }
        c.result()
    })
}

fn one_password_csv() -> ImportFormat {
    fmt("csv", "CSV (.csv)", &["csv"], &["In the 1Password app, choose File → Export.", "Choose CSV and save the file. CSV includes logins and passwords only; 1PUX keeps everything."], |f| {
        let text = f.text();
        let h = kit::csv_header(&text);
        if !h.iter().any(|x| x == "title") || !h.iter().any(|x| x == "password") {
            return Err(Failure::new("This doesn’t look like a 1Password CSV export."));
        }
        let mut c = Collector::default();
        for r in kit::csv_records(&text) {
            let mut urls = vec![opt(&r, "url").or(opt(&r, "website")).unwrap_or("").to_string()];
            urls.extend(split(g(&r, "urls"), "\n,"));
            c.add("", Some(login_or_note(Build::new(g(&r, "title"), g(&r, "notes")).fav(kit::truthy(g(&r, "favorite"))).urls(urls), g(&r, "username"), g(&r, "password"), g(&r, "otpauth"))));
        }
        c.result()
    })
}

// ─── Bitwarden ───────────────────────────────────────────────────────────────

fn base64_url(t: &str) -> String {
    t.replace('+', "-").replace('/', "_").trim_end_matches('=').to_string()
}

/// Bitwarden stores credential ids as a GUID, or as "b64." + base64url for ids that aren't 16 bytes.
fn bw_credential_id(id: &str) -> Option<String> {
    if let Some(rest) = id.strip_prefix("b64.") {
        return Some(base64_url(rest));
    }
    let hex: String = id.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..16).map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()).collect();
    Some(crate::encoding::b64(&bytes?))
}

/// An ISO 8601 time as JavaScript's toISOString writes it (milliseconds, UTC), or None.
pub fn iso_date(t: &str) -> Option<String> {
    let t = t.trim();
    if t.len() < 20 || t.as_bytes()[10] != b'T' {
        return None;
    }
    let day = Day::parse(&t[..10])?;
    let num = |a: usize, b: usize| t.get(a..b)?.parse::<i64>().ok();
    let (h, m, sec) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    if t.as_bytes()[13] != b':' || t.as_bytes()[16] != b':' || h > 23 || m > 59 || sec > 60 {
        return None;
    }
    let mut rest = &t[19..];
    let mut millis = 0i64;
    if let Some(frac) = rest.strip_prefix('.') {
        let digits: String = frac.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            return None;
        }
        millis = format!("{:0<3}", &digits[..digits.len().min(3)]).parse().ok()?;
        rest = &frac[digits.len()..];
    }
    let offset = match rest {
        "Z" | "z" => 0,
        o if o.len() == 6 && (o.starts_with('+') || o.starts_with('-')) && &o[3..4] == ":" => {
            let v = o[1..3].parse::<i64>().ok()? * 60 + o[4..6].parse::<i64>().ok()?;
            if o.starts_with('-') { -v } else { v }
        }
        _ => return None,
    };
    let total = (day.days() * 86_400 + h * 3600 + m * 60 + sec - offset * 60) * 1000 + millis;
    let (secs, ms) = (total.div_euclid(1000), total.rem_euclid(1000));
    let d = Day::from_days(secs.div_euclid(86_400));
    let r = secs.rem_euclid(86_400);
    Some(format!("{}T{:02}:{:02}:{:02}.{:03}Z", d.iso(), r / 3600, r % 3600 / 60, r % 60, ms))
}

/// Passkeys Bitwarden exported (ES256 only; protocol.md §6, Passkeys).
fn bw_passkeys(v: Option<&Value>) -> Vec<Value> {
    list(v)
        .into_iter()
        .filter_map(|k| {
            let (alg, curve) = (s(k.get("keyAlgorithm")), s(k.get("keyCurve")));
            let credential = bw_credential_id(&s(k.get("credentialId")))?;
            if s(k.get("keyValue")).is_empty() || s(k.get("rpId")).is_empty() || !(alg.is_empty() || alg == "ECDSA") || !(curve.is_empty() || curve == "P-256") {
                return None;
            }
            let mut raw = Map::new();
            raw.insert("id".into(), kit::uuid().into());
            raw.insert("credential_id".into(), credential.into());
            raw.insert("rp_id".into(), s(k.get("rpId")).into());
            raw.insert("user_handle".into(), base64_url(&s(k.get("userHandle"))).into());
            raw.insert("user_name".into(), s(k.get("userName")).into());
            raw.insert("key".into(), base64_url(&s(k.get("keyValue"))).into());
            if !s(k.get("rpName")).is_empty() {
                raw.insert("rp_name".into(), s(k.get("rpName")).into());
            }
            if !s(k.get("userDisplayName")).is_empty() {
                raw.insert("user_display_name".into(), s(k.get("userDisplayName")).into());
            }
            if let Some(created) = iso_date(&s(k.get("creationDate"))) {
                raw.insert("created".into(), created.into());
            }
            Some(Value::Object(raw))
        })
        .collect()
}

fn bw_fields(v: Option<&Value>) -> Vec<Option<Value>> {
    list(v)
        .into_iter()
        .filter(|f| s(f.get("type")) != "3")
        .map(|f| field(&or(&[&s(f.get("name")), "Field"]), &s(f.get("value")), if s(f.get("type")) == "1" { "concealed" } else { "text" }, None))
        .collect()
}

fn bw_item(it: &Map<String, Value>) -> Option<P> {
    let mut base = Build::new(&s(it.get("name")), &s(it.get("notes"))).fav(kit::flag(it.get("favorite"))).fields(bw_fields(it.get("fields")));
    match s(it.get("type")).as_str() {
        "1" => {
            let login = obj(it.get("login"));
            let passkeys = bw_passkeys(login.get("fido2Credentials"));
            base.urls = list(login.get("uris")).iter().map(|u| s(u.get("uri"))).collect();
            let (user, pass, totp) = (s(login.get("username")), s(login.get("password")), s(login.get("totp")));
            if passkeys.is_empty() {
                return Some(login_or_note(base, &user, &pass, &totp));
            }
            let base = base.with(&[("username", user), ("password", pass), ("totp", totp)]);
            let mut p = item("login", base);
            p.insert("passkeys".into(), passkeys.into());
            Some(p)
        }
        "2" => Some(item("note", base)),
        "3" => {
            let card = obj(it.get("card"));
            let mut base = base.with(&[
                ("cardholder", s(card.get("cardholderName"))),
                ("number", s(card.get("number"))),
                ("expiry", kit::expiry(&s(card.get("expMonth")), &s(card.get("expYear")))),
                ("cvv", s(card.get("code"))),
            ]);
            base.fields.push(text_field("Brand", &s(card.get("brand"))));
            Some(item("card", base))
        }
        "4" => {
            let i = obj(it.get("identity"));
            let f = |k: &str| s(i.get(k));
            let join = |parts: &[String], sep: &str| parts.iter().filter(|x| !x.is_empty()).cloned().collect::<Vec<_>>().join(sep);
            let place = join(&[f("city"), f("state"), f("postalCode")], " ");
            let mut base = base.with(&[
                ("full_name", join(&[f("title"), f("firstName"), f("middleName"), f("lastName")], " ")),
                ("email", f("email")),
                ("phone", f("phone")),
                ("company", f("company")),
                ("address", join(&[f("address1"), f("address2"), f("address3"), place, f("country")], "\n")),
            ]);
            base.fields.extend([
                text_field("Username", &f("username")),
                field("SSN", &f("ssn"), "concealed", None),
                text_field("Passport Number", &f("passportNumber")),
                text_field("License Number", &f("licenseNumber")),
            ]);
            Some(item("identity", base))
        }
        "5" => {
            let key = obj(it.get("sshKey"));
            Some(item("ssh_key", base.with(&[("private_key", s(key.get("privateKey"))), ("public_key", s(key.get("publicKey")))])))
        }
        _ => None,
    }
}

fn bitwarden_json() -> ImportFormat {
    fmt("json", "JSON (.json)", &["json"], &["In Bitwarden, go to Tools → Export vault (or Settings → Vault → Export).", "Choose .json, leave it unencrypted, and save the file."], |f| {
        let data = kit::parse_json(&f.text(), "Bitwarden")?;
        if kit::flag(data.get("encrypted")) {
            return Err(Failure::new("This export is password-protected. Export it again from Bitwarden without encryption, import it here, then delete the file."));
        }
        let items = ok(data.get("items").and_then(Value::as_array), "This doesn’t look like a Bitwarden JSON export.")?;
        let names = |key: &str| -> Vec<(String, String)> { list(data.get(key)).iter().map(|x| (s(x.get("id")), s(x.get("name")))).collect() };
        let (folders, collections) = (names("folders"), names("collections"));
        let find = |table: &[(String, String)], id: &str| table.iter().find(|(i, _)| i == id).map(|(_, n)| n.clone());
        let mut c = Collector::default();
        for it in items.iter().filter_map(Value::as_object) {
            let folder = s(it.get("folderId"));
            let collection = it.get("collectionIds").and_then(Value::as_array).and_then(|a| a.first()).map(|v| s(Some(v)));
            let group = if !folder.is_empty() { find(&folders, &folder).unwrap_or_default() } else { collection.and_then(|id| find(&collections, &id)).unwrap_or_default() };
            c.add(&group, bw_item(it));
        }
        c.result()
    })
}

fn bitwarden_csv() -> ImportFormat {
    fmt("csv", "CSV (.csv)", &["csv"], &["In Bitwarden, go to Tools → Export vault.", "Choose .csv and save the file. CSV includes logins and notes only; JSON keeps cards and identities."], |f| {
        let text = f.text();
        kit::require_columns(&text, &["type", "name", "login_password"], "Bitwarden")?;
        let mut c = Collector::default();
        for r in kit::csv_records(&text) {
            let fields: Vec<Option<Value>> = g(&r, "fields")
                .split('\n')
                .map(|line| match line.find(": ") {
                    Some(at) if at > 0 => text_field(&line[..at], &line[at + 2..]),
                    _ => None,
                })
                .collect();
            let base = Build::new(g(&r, "name"), g(&r, "notes")).fav(kit::truthy(g(&r, "favorite"))).fields(fields);
            let p = if g(&r, "type") == "note" {
                item("note", base)
            } else {
                login_or_note(base.urls(split(g(&r, "login_uri"), "\n,")), g(&r, "login_username"), g(&r, "login_password"), g(&r, "login_totp"))
            };
            let group = opt(&r, "folder").map(str::to_string).or_else(|| opt(&r, "collections").map(|c| c.split(',').next().unwrap_or("").to_string())).unwrap_or_default();
            c.add(&group, Some(p));
        }
        c.result()
    })
}

// ─── LastPass ────────────────────────────────────────────────────────────────

fn lp_note_type(kind: &str) -> Option<(&'static str, &'static [(&'static str, &'static str)])> {
    Some(match kind {
        "Credit Card" => ("card", &[("Name on Card", "cardholder"), ("Number", "number"), ("Security Code", "cvv"), ("Expiration Date", "expiry")]),
        "Bank Account" => ("bank_account", &[("Bank Name", "bank_name"), ("Account Number", "account_number"), ("Routing Number", "routing_code"), ("SWIFT Code", "swift"), ("PIN", "pin")]),
        "Address" => ("identity", &[("Email", "email"), ("Phone", "phone"), ("Company", "company"), ("Birthday", "birthday")]),
        "Database" => ("database", &[("Type", "db_type"), ("Hostname", "hostname"), ("Port", "port"), ("Database", "database"), ("Username", "username"), ("Password", "password")]),
        "Server" => ("server", &[("Hostname", "url"), ("Username", "username"), ("Password", "password")]),
        "Wi-Fi Password" => ("wifi", &[("SSID", "ssid"), ("Password", "password"), ("Connection Type", "security")]),
        "Email Account" => ("email_account", &[("Username", "email"), ("Password", "password"), ("Server", "imap_server"), ("SMTP Server", "smtp_server")]),
        "Passport" => ("passport", &[("Name", "full_name"), ("Number", "passport_number"), ("Nationality", "nationality"), ("Issued Date", "issued"), ("Expiration Date", "expires")]),
        "Driver's License" => ("driver_license", &[("Name", "full_name"), ("Number", "license_number"), ("License Class", "license_class"), ("State", "authority"), ("Expiration Date", "expires")]),
        "Membership" => ("membership", &[("Organization", "organization"), ("Member Name", "member_name"), ("Membership Number", "member_id"), ("PIN", "pin"), ("Expiration Date", "expires")]),
        "SSH Key" => ("ssh_key", &[("Private Key", "private_key"), ("Public Key", "public_key"), ("Bit Strength", ""), ("Passphrase", "passphrase")]),
        "Software License" => ("software_license", &[("License Key", "license_key"), ("Version", "version"), ("Licensee", "licensed_to"), ("Email Address", "registered_email"), ("Expiration Date", "expires")]),
        _ => return None,
    })
}

const MONTHS: [&str; 12] = ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december"];

fn last_pass_note(title: &str, extra: &str, favorite: bool) -> P {
    let text = extra.replace("\r\n", "\n");
    let lines: Vec<&str> = text.split('\n').collect();
    let Some(kind) = lines.first().and_then(|l| l.strip_prefix("NoteType:")) else {
        return item("note", Build::new(title, extra).fav(favorite));
    };
    let kind = kind.trim();
    let spec = lp_note_type(kind);
    let mut b = Build::new(title, "").fav(favorite);
    let mut fields: Vec<Option<Value>> = vec![];
    let mut i = 1;
    while i < lines.len() {
        let line = lines[i];
        i += 1;
        let Some(at) = line.find(':') else { continue };
        let (key, value) = (&line[..at], &line[at + 1..]);
        if key == "Notes" {
            let mut rest = vec![value];
            rest.extend(&lines[i..]);
            b.notes = rest.join("\n");
            break;
        }
        if key == "Language" || value.trim().is_empty() {
            continue;
        }
        let ours = spec.and_then(|(_, map)| map.iter().find(|(k, _)| *k == key).map(|(_, v)| *v));
        if let Some(ours) = ours.filter(|o| !o.is_empty()) {
            b.set(ours, value);
        } else if spec.is_some_and(|(t, _)| t == "identity") && ["First Name", "Middle Name", "Last Name"].contains(&key) {
            let name = b.values.get("full_name").cloned().unwrap_or_default();
            b.set("full_name", [name, value.to_string()].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" "));
        } else {
            let lower = key.to_lowercase();
            let secret = ["password", "pin", "code", "number"].iter().any(|w| lower.contains(w));
            fields.push(field(key, value, if secret { "concealed" } else { "text" }, None));
        }
    }
    if spec.is_some_and(|(t, _)| t == "card")
        && let Some(raw) = b.values.get("expiry").cloned().filter(|r| !r.is_empty())
    {
        let parts: Vec<&str> = raw.split(',').collect();
        if let Some(m) = MONTHS.iter().position(|m| *m == parts[0].trim().to_lowercase()) {
            b.set("expiry", kit::expiry(&(m + 1).to_string(), parts.get(1).copied().unwrap_or("")));
        }
    }
    b.fields = if spec.is_some() { fields } else { std::iter::once(text_field("Type", kind)).chain(fields).collect() };
    item(spec.map(|(t, _)| t).unwrap_or("note"), b)
}

fn last_pass_csv() -> ImportFormat {
    fmt("csv", "CSV (.csv)", &["csv"], &["In the LastPass browser extension, open Account → Fix a problem yourself → Advanced → Export.", "Save the export as a .csv file."], |f| {
        let text = f.text();
        kit::require_columns(&text, &["url", "username", "password", "name", "grouping"], "LastPass")?;
        let mut c = Collector::default();
        for r in kit::csv_records(&text) {
            let fav = kit::truthy(g(&r, "fav"));
            let p = if g(&r, "url") == "http://sn" {
                last_pass_note(g(&r, "name"), g(&r, "extra"), fav)
            } else {
                login_or_note(Build::new(g(&r, "name"), g(&r, "extra")).fav(fav).urls([g(&r, "url")]), g(&r, "username"), g(&r, "password"), g(&r, "totp"))
            };
            c.add(&g(&r, "grouping").replace('\\', " / "), Some(p));
        }
        c.result()
    })
}

// ─── Dashlane ────────────────────────────────────────────────────────────────

fn dashlane_credentials(text: &str, c: &mut Collector) {
    for r in kit::csv_records(text) {
        let alternate = if !g(&r, "username2").is_empty() && !g(&r, "username").is_empty() { text_field("Alternate Username", g(&r, "username2")) } else { None };
        let b = Build::new(&or(&[g(&r, "title"), &kit::host_title(g(&r, "url"))]), g(&r, "note")).urls([g(&r, "url")]).fields(vec![alternate, text_field("Category", g(&r, "category"))]);
        c.add("", Some(login_or_note(b, &or(&[g(&r, "username"), g(&r, "username2"), g(&r, "username3")]), g(&r, "password"), &or(&[g(&r, "otpurl"), g(&r, "otpsecret")]))));
    }
}

fn dashlane() -> ImportFormat {
    fmt("csv", "CSV (.csv or .zip)", &["csv", "zip"], &["In the Dashlane web app, go to Settings → Export data.", "Choose CSV and save the file. Dashlane may give you a .zip of several CSV files; pick the .zip."], |f| {
        let mut c = Collector::default();
        if f.lower().ends_with(".zip") {
            let files = kit::read_zip(f.data)?;
            let get = |n: &str| kit::zip_text(&files, |p| p.to_lowercase().ends_with(n));
            let (creds, notes, pay, ids) = (get("credentials.csv"), get("securenotes.csv"), get("payments.csv"), get("ids.csv"));
            if let Some(t) = &creds {
                dashlane_credentials(t, &mut c);
            }
            if let Some(t) = &notes {
                for r in kit::csv_records(t) {
                    c.add("", Some(item("note", Build::new(g(&r, "title"), g(&r, "note")))));
                }
            }
            if let Some(t) = &pay {
                for r in kit::csv_records(t) {
                    let b = Build::new(g(&r, "account_name"), g(&r, "note"));
                    let p = if g(&r, "type") == "bank" {
                        item("bank_account", b.with(&[("bank_name", g(&r, "issuing_bank").into()), ("account_holder", g(&r, "account_holder").into()), ("account_number", g(&r, "account_number").into()), ("routing_code", g(&r, "routing_number").into())]))
                    } else {
                        item("card", b.with(&[("cardholder", g(&r, "account_holder").into()), ("number", g(&r, "cc_number").into()), ("cvv", g(&r, "code").into()), ("expiry", kit::expiry(g(&r, "expiration_month"), g(&r, "expiration_year")))]))
                    };
                    c.add("", Some(p));
                }
            }
            if let Some(t) = &ids {
                for r in kit::csv_records(t) {
                    let b = Build::new(&or(&[g(&r, "name"), g(&r, "type")]), "");
                    let p = match g(&r, "type") {
                        "passport" => item("passport", b.with(&[("full_name", g(&r, "name").into()), ("passport_number", g(&r, "number").into()), ("issued", g(&r, "issue_date").into()), ("expires", g(&r, "expiration_date").into())])),
                        "driver_license" => item("driver_license", b.with(&[("full_name", g(&r, "name").into()), ("license_number", g(&r, "number").into()), ("authority", or(&[g(&r, "state"), g(&r, "place_of_issue")])), ("expires", g(&r, "expiration_date").into())])),
                        _ => item("note", b.fields(vec![text_field("Type", g(&r, "type")), field("Number", g(&r, "number"), "concealed", None)])),
                    };
                    c.add("", Some(p));
                }
            }
            if creds.is_none() && notes.is_none() && pay.is_none() && ids.is_none() {
                return Err(Failure::new("This ZIP has none of Dashlane’s CSV files (credentials.csv, securenotes.csv…)."));
            }
        } else {
            let text = f.text();
            kit::require_columns(&text, &["username", "title", "password"], "Dashlane")?;
            dashlane_credentials(&text, &mut c);
        }
        c.result()
    })
}

// ─── Proton Pass ─────────────────────────────────────────────────────────────

fn proton_item(it: &Map<String, Value>) -> Option<P> {
    let d = obj(it.get("data"));
    let (ct, meta) = (obj(d.get("content")), obj(d.get("metadata")));
    let f = |k: &str| s(ct.get(k));
    let fields: Vec<Option<Value>> = list(d.get("extraFields"))
        .iter()
        .map(|x| {
            let data = obj(x.get("data"));
            let kind = match s(x.get("type")).as_str() {
                "hidden" => "concealed",
                "totp" => "totp",
                _ => "text",
            };
            field(&or(&[&s(x.get("fieldName")), "Field"]), &s(data.get("content").or(data.get("totpUri"))), kind, None)
        })
        .collect();
    let mut base = Build::new(&s(meta.get("name")), &s(meta.get("note"))).fav(kit::flag(it.get("pinned"))).fields(fields);
    let join = |parts: &[String], sep: &str| parts.iter().filter(|x| !x.is_empty()).cloned().collect::<Vec<_>>().join(sep);
    Some(match s(d.get("type")).as_str() {
        "login" => {
            base.urls = ct.get("urls").and_then(Value::as_array).map(|a| a.iter().map(|u| s(Some(u))).collect()).unwrap_or_default();
            if !f("itemUsername").is_empty() && !f("itemEmail").is_empty() {
                base.fields.push(field("Email", &f("itemEmail"), "email", None));
            }
            login_or_note(base, &or(&[&f("itemUsername"), &f("username"), &f("itemEmail")]), &f("password"), &f("totpUri"))
        }
        "note" => item("note", base),
        "alias" => {
            let alias = s(it.get("aliasEmail"));
            base.set("username", alias.clone());
            base.fields.push(field("Alias", &alias, "email", None));
            item("login", base)
        }
        "creditCard" => {
            let exp = f("expirationDate");
            let parts: Vec<&str> = exp.split('-').collect();
            let month = parts.get(1).copied().unwrap_or("");
            let expiry = if month.is_empty() { String::new() } else { kit::expiry(month, parts[0]) };
            item("card", base.with(&[("cardholder", f("cardholderName")), ("number", f("number")), ("cvv", f("verificationNumber")), ("pin", f("pin")), ("expiry", expiry)]))
        }
        "identity" => {
            let place = join(&[f("city"), f("stateOrProvince"), f("zipOrPostalCode")], " ");
            let full = or(&[&f("fullName"), &join(&[f("firstName"), f("middleName"), f("lastName")], " ")]);
            item(
                "identity",
                base.with(&[
                    ("full_name", full),
                    ("email", f("email")),
                    ("phone", f("phoneNumber")),
                    ("company", or(&[&f("company"), &f("organization")])),
                    ("birthday", f("birthdate")),
                    ("address", join(&[f("streetAddress"), place, f("countryOrRegion")], "\n")),
                ]),
            )
        }
        "wifi" => item("wifi", base.with(&[("ssid", f("ssid")), ("password", f("password")), ("security", f("security"))])),
        "sshKey" => item("ssh_key", base.with(&[("private_key", f("privateKey")), ("public_key", f("publicKey"))])),
        _ => item("note", base),
    })
}

fn proton_zip() -> ImportFormat {
    fmt("zip", "ZIP or JSON (.zip, .json)", &["zip", "json"], &["In Proton Pass, go to Settings → Export.", "Choose the unencrypted ZIP (JSON) format and save the file. PGP-encrypted exports can’t be read here."], |f| {
        let text = if f.lower().ends_with(".zip") { kit::zip_text(&kit::read_zip(f.data)?, |n| n.ends_with("data.json")) } else { Some(f.text()) };
        let text = ok(text, "This ZIP has no data.json inside. Export again without PGP encryption.")?;
        let data = kit::parse_json(&text, "Proton Pass")?;
        if kit::flag(data.get("encrypted")) {
            return Err(Failure::new("This export is encrypted. Export again from Proton Pass without PGP encryption."));
        }
        let vaults = ok(data.get("vaults").and_then(Value::as_object), "This doesn’t look like a Proton Pass export.")?;
        let mut sorted: Vec<&Map<String, Value>> = vaults.values().map(|v| obj(Some(v))).collect();
        sorted.sort_by_key(|v| s(v.get("name")));
        let mut c = Collector::default();
        for vault in sorted {
            for it in list(vault.get("items")) {
                if s(it.get("state")) != "2" {
                    c.add(&or(&[&s(vault.get("name")), "Vault"]), proton_item(it));
                }
            }
        }
        c.result()
    })
}

fn proton_csv() -> ImportFormat {
    fmt("csv", "CSV (.csv)", &["csv"], &["In Proton Pass, go to Settings → Export.", "Choose CSV and save the file."], |f| {
        let text = f.text();
        kit::require_columns(&text, &["type", "name", "password", "vault"], "Proton Pass")?;
        let mut c = Collector::default();
        for r in kit::csv_records(&text) {
            let p = if g(&r, "type") == "note" {
                item("note", Build::new(g(&r, "name"), g(&r, "note")))
            } else {
                login_or_note(Build::new(g(&r, "name"), g(&r, "note")).urls(g(&r, "url").split(',')), &or(&[g(&r, "username"), g(&r, "email")]), g(&r, "password"), g(&r, "totp"))
            };
            c.add(g(&r, "vault"), Some(p));
        }
        c.result()
    })
}

// ─── Keeper ──────────────────────────────────────────────────────────────────

/// "$text::Label:1" → "Label" (Keeper's custom field keys).
fn keeper_label(k: &str) -> String {
    let mut t = k;
    if let Some(rest) = t.strip_prefix('$') {
        let word: usize = rest.chars().take_while(|c| c.is_alphanumeric() || *c == '_').map(char::len_utf8).sum();
        if word > 0 && rest[word..].starts_with(':') {
            let after = &rest[word + 1..];
            t = after.strip_prefix(':').unwrap_or(after);
        }
    }
    if let Some(at) = t.rfind(':')
        && at + 1 < t.len()
        && t[at + 1..].chars().all(|c| c.is_ascii_digit())
    {
        t = &t[..at];
    }
    t.to_string()
}

fn keeper_json() -> ImportFormat {
    fmt("json", "JSON (.json)", &["json"], &["In the Keeper web vault, go to Settings → Export.", "Choose JSON and save the file."], |f| {
        let data = kit::parse_json(&f.text(), "Keeper")?;
        let records = ok(data.get("records").and_then(Value::as_array), "This doesn’t look like a Keeper JSON export.")?;
        let mut c = Collector::default();
        for r in records.iter().filter_map(Value::as_object) {
            let custom = obj(r.get("custom_fields"));
            let mut totp = String::new();
            let mut fields = vec![];
            for (k, v) in custom {
                if k.starts_with("$oneTimeCode") {
                    totp = s(Some(v));
                    continue;
                }
                let label = keeper_label(k);
                let value = if v.is_object() || v.is_array() { serde_json::to_string(v).unwrap_or_default() } else { s(Some(v)) };
                fields.push(text_field(if label.is_empty() { k } else { &label }, &value));
            }
            let group = list(r.get("folders"))
                .first()
                .map(|fo| [s(fo.get("shared_folder")), s(fo.get("folder"))].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" / "))
                .unwrap_or_default();
            let b = Build::new(&s(r.get("title")), &s(r.get("notes"))).urls([s(r.get("login_url"))]).fields(fields);
            c.add(&group.replace('\\', " / "), Some(login_or_note(b, &s(r.get("login")), &s(r.get("password")), &totp)));
        }
        c.result()
    })
}

fn keeper_csv() -> ImportFormat {
    fmt("csv", "CSV (.csv)", &["csv"], &["In the Keeper web vault, go to Settings → Export.", "Choose CSV and save the file."], |f| {
        let mut c = Collector::default();
        for r in kit::parse_csv(&f.text()) {
            let at = |i: usize| r.get(i).map(String::as_str).unwrap_or("");
            let rest: Vec<&str> = r.iter().skip(7).map(String::as_str).collect();
            let (mut fields, mut totp) = (vec![], String::new());
            let mut i = 0;
            while i + 1 < rest.len() {
                let lower = rest[i].to_lowercase();
                if lower.starts_with("$onetimecode") || lower.starts_with("tfc:keeper") {
                    totp = rest[i + 1].to_string();
                } else {
                    fields.push(text_field(rest[i], rest[i + 1]));
                }
                i += 2;
            }
            let group = [at(6), at(0)].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" / ").replace('\\', " / ");
            c.add(&group, Some(login_or_note(Build::new(at(1), at(5)).urls([at(4)]).fields(fields), at(2), at(3), &totp)));
        }
        c.result()
    })
}

// ─── NordPass ────────────────────────────────────────────────────────────────

fn nord_pass_csv() -> ImportFormat {
    fmt("csv", "CSV (.csv)", &["csv"], &["In the NordPass app, go to Settings → Export Items.", "Save the .csv file."], |f| {
        let text = f.text();
        kit::require_columns(&text, &["name", "url", "username", "password"], "NordPass")?;
        let mut c = Collector::default();
        for r in kit::csv_records(&text) {
            if g(&r, "type") == "folder" {
                continue;
            }
            let base = Build::new(g(&r, "name"), g(&r, "note"));
            let p = match g(&r, "type") {
                "credit_card" => {
                    let exp = g(&r, "expirydate");
                    let parts: Vec<&str> = exp.split('/').collect();
                    let expiry = if parts[0].is_empty() { String::new() } else { kit::expiry(parts[0], parts.get(1).copied().unwrap_or("")) };
                    let b = base.with(&[("cardholder", g(&r, "cardholdername").into()), ("number", g(&r, "cardnumber").into()), ("cvv", g(&r, "cvc").into()), ("pin", g(&r, "pin").into()), ("expiry", expiry)]);
                    item("card", b.fields(vec![text_field("ZIP Code", g(&r, "zipcode"))]))
                }
                "identity" => {
                    let place = [g(&r, "city"), g(&r, "state"), g(&r, "zipcode")].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" ");
                    let address = [g(&r, "address1"), g(&r, "address2"), &place, g(&r, "country")].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join("\n");
                    item("identity", base.with(&[("full_name", g(&r, "full_name").into()), ("email", g(&r, "email").into()), ("phone", g(&r, "phone_number").into()), ("address", address)]))
                }
                "note" => item("note", base),
                _ => {
                    let mut urls = vec![g(&r, "url").to_string()];
                    urls.extend(split(g(&r, "additional_urls"), "\n,"));
                    login_or_note(base.urls(urls), g(&r, "username"), g(&r, "password"), "")
                }
            };
            c.add(g(&r, "folder"), Some(p));
        }
        c.result()
    })
}

// ─── KeePass ─────────────────────────────────────────────────────────────────

fn keepassxc_csv() -> ImportFormat {
    fmt("csv", "KeePassXC CSV (.csv)", &["csv"], &["In KeePassXC, choose Database → Export → CSV File.", "Save the .csv file."], |f| {
        let text = f.text();
        kit::require_columns(&text, &["group", "title", "username", "password"], "KeePassXC")?;
        let mut c = Collector::default();
        for r in kit::csv_records(&text) {
            let group = g(&r, "group");
            let last = group.rsplit('/').next().unwrap_or("");
            if last.eq_ignore_ascii_case("recycle bin") {
                continue;
            }
            let trimmed = group.strip_prefix("Root").map(|x| x.strip_prefix('/').unwrap_or(x)).unwrap_or(group);
            c.add(&trimmed.replace('/', " / "), Some(login_or_note(Build::new(g(&r, "title"), g(&r, "notes")).urls([g(&r, "url")]), g(&r, "username"), g(&r, "password"), g(&r, "totp"))));
        }
        c.result()
    })
}

fn xml_text(n: roxmltree::Node) -> String {
    n.children().filter(|c| c.is_text()).filter_map(|c| c.text()).collect()
}

fn xml_child<'a, 'i>(n: roxmltree::Node<'a, 'i>, name: &str) -> Option<roxmltree::Node<'a, 'i>> {
    n.children().find(|c| c.is_element() && c.tag_name().name() == name)
}

fn keepass_xml() -> ImportFormat {
    fmt("xml", "KeePass 2 XML (.xml)", &["xml"], &["In KeePass 2, choose File → Export → KeePass XML (2.x).", "Save the .xml file."], |f| {
        let text = f.text();
        let doc = roxmltree::Document::parse_with_options(&text, roxmltree::ParsingOptions { allow_dtd: false, ..Default::default() })
            .map_err(|_| Failure::new("This isn’t a valid XML file."))?;
        let top = doc.root_element();
        let root = if top.tag_name().name() == "KeePassFile" { xml_child(top, "Root").and_then(|r| xml_child(r, "Group")) } else { None };
        let root = ok(root, "This doesn’t look like a KeePass XML export.")?;
        let recycle = xml_child(top, "Meta").and_then(|m| xml_child(m, "RecycleBinUUID")).map(xml_text).unwrap_or_default();
        const KNOWN: [&str; 7] = ["Title", "UserName", "Password", "URL", "Notes", "otp", "TimeOtp-Secret-Base32"];
        let mut c = Collector::default();
        fn walk(group: roxmltree::Node, path: &[String], recycle: &str, c: &mut Collector) {
            if !recycle.is_empty() && xml_child(group, "UUID").map(xml_text).as_deref() == Some(recycle) {
                return;
            }
            for entry in group.children().filter(|n| n.is_element() && n.tag_name().name() == "Entry") {
                let values: Vec<(String, String)> = entry
                    .children()
                    .filter(|n| n.is_element() && n.tag_name().name() == "String")
                    .map(|st| (xml_child(st, "Key").map(xml_text).unwrap_or_default(), xml_child(st, "Value").map(xml_text).unwrap_or_default()))
                    .collect();
                let get = |k: &str| values.iter().rev().find(|(key, _)| key == k).map(|(_, v)| v.clone()).unwrap_or_default();
                let fields = values.iter().filter(|(k, _)| !KNOWN.contains(&k.as_str())).map(|(k, v)| text_field(k, v)).collect();
                let b = Build::new(&get("Title"), &get("Notes")).urls([get("URL")]).fields(fields);
                c.add(&path.join(" / "), Some(login_or_note(b, &get("UserName"), &get("Password"), &or(&[&get("otp"), &get("TimeOtp-Secret-Base32")]))));
            }
            for child in group.children().filter(|n| n.is_element() && n.tag_name().name() == "Group") {
                let mut next = path.to_vec();
                next.push(xml_child(child, "Name").map(xml_text).unwrap_or_else(|| "Group".into()));
                walk(child, &next, recycle, c);
            }
        }
        walk(root, &[], &recycle, &mut c);
        c.result()
    })
}

// ─── Enpass ──────────────────────────────────────────────────────────────────

fn enpass_json() -> ImportFormat {
    fmt("json", "JSON (.json)", &["json"], &["In Enpass, choose File → Export, pick the vault and the .json format.", "Save the file."], |f| {
        let data = kit::parse_json(&f.text(), "Enpass")?;
        let items = ok(data.get("items").and_then(Value::as_array), "This doesn’t look like an Enpass JSON export.")?;
        let folders: Vec<(String, String)> = list(data.get("folders")).iter().map(|x| (s(x.get("uuid")), s(x.get("title")))).collect();
        let mut c = Collector::default();
        for it in items.iter().filter_map(Value::as_object) {
            if kit::flag(it.get("trashed")) {
                continue;
            }
            let mut raw: Vec<&Map<String, Value>> = list(it.get("fields")).into_iter().filter(|x| !kit::flag(x.get("deleted")) && !s(x.get("value")).is_empty()).collect();
            let mut take = |types: &[&str]| -> String {
                match raw.iter().position(|x| types.contains(&s(x.get("type")).as_str())) {
                    Some(i) => s(raw.remove(i).get("value")),
                    None => String::new(),
                }
            };
            let mut base = Build::new(&s(it.get("title")), &s(it.get("note"))).fav(kit::flag(it.get("favorite")));
            let folder = it
                .get("folders")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(|id| folders.iter().find(|(u, _)| *u == s(Some(id))).map(|(_, t)| t.clone())).find(|t| !t.is_empty()))
                .flatten()
                .unwrap_or_default();
            let mut p = match s(it.get("category")).as_str() {
                "creditcard" => {
                    let pairs = [("cardholder", take(&["ccName"])), ("number", take(&["ccNumber"])), ("cvv", take(&["ccCvc"])), ("expiry", take(&["ccExpiry"])), ("pin", take(&["ccPin"]))];
                    item("card", base.with(&pairs))
                }
                "note" => item("note", base),
                _ => {
                    let username = or(&[&take(&["username"]), &take(&["email"])]);
                    let password = take(&["password"]);
                    base.urls = vec![take(&["url"])];
                    let totp = take(&["totp"]);
                    login_or_note(base, &username, &password, &totp)
                }
            };
            let extra: Vec<Value> = raw
                .iter()
                .filter_map(|x| field(&or(&[&s(x.get("label")), "Field"]), &s(x.get("value")), if kit::flag(x.get("sensitive")) { "concealed" } else { "text" }, None))
                .collect();
            let mut all: Vec<Value> = p.get("fields").and_then(Value::as_array).cloned().unwrap_or_default();
            all.extend(extra);
            if all.is_empty() {
                p.remove("fields");
            } else {
                p.insert("fields".into(), all.into());
            }
            c.add(&folder, Some(p));
        }
        c.result()
    })
}

// ─── RoboForm ────────────────────────────────────────────────────────────────

fn robo_form_csv() -> ImportFormat {
    fmt("csv", "CSV (.csv)", &["csv"], &["In RoboForm, open Options → Account & Data → Export.", "Choose CSV and save the file."], |f| {
        let text = f.text();
        kit::require_columns(&text, &["name", "url", "login", "pwd"], "RoboForm")?;
        let mut c = Collector::default();
        for r in kit::csv_records(&text) {
            let folder = g(&r, "folder");
            let folder = folder.strip_prefix('/').unwrap_or(folder);
            c.add(&folder.replace('/', " / "), Some(login_or_note(Build::new(g(&r, "name"), g(&r, "note")).urls([g(&r, "url")]), g(&r, "login"), g(&r, "pwd"), "")));
        }
        c.result()
    })
}

// ─── VaultSpec Pass (round trip) ─────────────────────────────────────────────

pub fn read_vaultspec(f: &ImportFile) -> R<ImportResult> {
    let text = if f.lower().ends_with(".zip") { kit::zip_text(&kit::read_zip(f.data)?, |n| n.ends_with("vaultspec-export.json")) } else { Some(f.text()) };
    let text = ok(text, "This ZIP has no vaultspec-export.json inside.")?;
    let data = kit::parse_json(&text, "VaultSpec")?;
    let format = s(data.get("format"));
    if format == crate::export::ENCRYPTED_FORMAT {
        return Err(Failure::new("This export is password-protected. Enter its password to import it."));
    }
    let vaults = data.get("vaults").and_then(Value::as_array).filter(|_| format == crate::export::FORMAT);
    let vaults = ok(vaults, "This isn’t a VaultSpec Pass export.")?;
    let mut c = Collector::default();
    let mut files = 0;
    for v in vaults.iter().filter_map(Value::as_object) {
        for raw in list(v.get("items")) {
            let mut p = raw.clone();
            if let Some(a) = p.get("attachments").and_then(Value::as_array) {
                files += a.len();
            }
            p.remove("attachments");
            c.add(&s(v.get("name")), Some(p));
        }
    }
    if files > 0 {
        c.notes.push(format!(
            "{files} attached file{} re-uploaded by import. Attach them again from the exported folder if you need them.",
            if files == 1 { " isn’t" } else { "s aren’t" }
        ));
    }
    c.result()
}

fn vaultspec_json() -> ImportFormat {
    fmt(
        "json",
        "VaultSpec export (.json or .zip)",
        &["json", "zip"],
        &["In VaultSpec Pass, choose Export from the main menu (on the web: Settings → Export).", "Choose VaultSpec JSON and save it. If you protected it with a password, you’ll be asked for it."],
        read_vaultspec,
    )
}

// ─── Any CSV ─────────────────────────────────────────────────────────────────

const GENERIC: [(&str, &[&str]); 7] = [
    ("title", &["title", "name", "account", "item name", "entry"]),
    ("username", &["username", "user name", "login", "user", "email", "login_username", "email address"]),
    ("password", &["password", "pass", "pwd", "login_password"]),
    ("url", &["url", "website", "web site", "uri", "login_uri", "login url", "site", "address"]),
    ("notes", &["notes", "note", "extra", "comments", "comment", "description"]),
    ("totp", &["totp", "otp", "otpauth", "one-time password", "2fa", "login_totp"]),
    ("group", &["folder", "group", "grouping", "vault", "category", "collection"]),
];

/// "security question" → "Security Question"; only the first letter of each word changes.
fn capitalized_words(t: &str) -> String {
    let mut out = String::new();
    let mut start = true;
    for ch in t.chars() {
        if start {
            out.extend(ch.to_uppercase());
        } else {
            out.push(ch);
        }
        start = ch.is_whitespace();
    }
    out
}

fn generic_csv() -> ImportFormat {
    fmt("csv", "CSV (.csv)", &["csv"], &["Export your passwords from your current app as a CSV file with a header row.", "Columns like Title, Username, Password, URL, Notes and Folder are recognised; the rest become custom fields."], |f| {
        let text = f.text();
        let header = kit::csv_header(&text);
        let cols: Vec<(&str, Option<String>)> = GENERIC.iter().map(|(k, names)| (*k, header.iter().find(|h| names.contains(&h.as_str())).cloned())).collect();
        let col = |k: &str| cols.iter().find(|(c, _)| *c == k).and_then(|(_, v)| v.clone());
        if col("password").is_none() && col("username").is_none() {
            return Err(Failure::new("No Username or Password column was found. Make sure the first row has column names."));
        }
        let used: Vec<String> = cols.iter().filter_map(|(_, v)| v.clone()).collect();
        let mut c = Collector::default();
        for r in kit::csv_records(&text) {
            let get = |k: &str| col(k).map(|h| g(&r, &h).to_string()).unwrap_or_default();
            let url = get("url");
            let fields = header.iter().filter(|h| !used.contains(h)).map(|h| text_field(&capitalized_words(h), g(&r, h))).collect();
            let b = Build::new(&or(&[&get("title"), &kit::host_title(&url)]), &get("notes")).urls([if kit::looks_like_url(&url) { url.as_str() } else { "" }]).fields(fields);
            c.add(&get("group"), Some(login_or_note(b, &get("username"), &get("password"), &get("totp"))));
        }
        c.result()
    })
}

// ─── The list ────────────────────────────────────────────────────────────────

fn src(id: &'static str, name: &'static str, monogram: &'static str, tint: &'static str, formats: Vec<ImportFormat>) -> ImportSource {
    ImportSource { id, name, monogram, tint, formats }
}

pub fn all() -> Vec<ImportSource> {
    vec![
        src("1password", "1Password", "1P", "#3b6fd8", vec![one_pux(), one_password_csv()]),
        src("bitwarden", "Bitwarden", "Bw", "#175ddc", vec![bitwarden_json(), bitwarden_csv()]),
        src("lastpass", "LastPass", "Lp", "#d32d27", vec![last_pass_csv()]),
        src("dashlane", "Dashlane", "Da", "#3aa59c", vec![dashlane()]),
        src("proton", "Proton Pass", "Pr", "#6d4aff", vec![proton_zip(), proton_csv()]),
        src("keeper", "Keeper", "Ke", "#c49a00", vec![keeper_json(), keeper_csv()]),
        src("nordpass", "NordPass", "Np", "#1b9e8a", vec![nord_pass_csv()]),
        src("enpass", "Enpass", "En", "#2a6bd1", vec![enpass_json()]),
        src("keepass", "KeePass / KeePassXC", "Kp", "#4a8a3c", vec![keepass_xml(), keepassxc_csv()]),
        src("roboform", "RoboForm", "Rf", "#2f8f2f", vec![robo_form_csv()]),
        src("chrome", "Google Chrome", "Ch", "#1a73e8", vec![chromium_csv("Chrome")]),
        src("edge", "Microsoft Edge", "Ed", "#0c7bd6", vec![chromium_csv("Edge")]),
        src("brave", "Brave", "Br", "#e2522e", vec![chromium_csv("Brave")]),
        src("opera", "Opera / Vivaldi / Arc", "Op", "#c8202f", vec![chromium_csv("your browser")]),
        src("firefox", "Firefox", "Ff", "#e66000", vec![firefox_csv()]),
        src("apple", "Apple Passwords / Safari", "Ap", "#9aa0aa", vec![apple_csv()]),
        src("vaultspec", "VaultSpec Pass", "VS", "#d83a16", vec![vaultspec_json()]),
        src("other", "Other (CSV)", "CSV", "#6e6e76", vec![generic_csv()]),
    ]
}

/// The reader for a source and format (the source's first format when `format` is empty or unknown).
pub fn parse(source: &str, format: &str, file: &ImportFile) -> R<ImportResult> {
    let sources = all();
    let s = ok(sources.iter().find(|s| s.id == source), "Choose the app this file came from.")?;
    let f = s.formats.iter().find(|f| f.id == format).or(s.formats.first()).expect("every source has a format");
    f.parse(file)
}

/// Which app and format a file most likely came from, by its name and contents; None if unknown.
pub fn detect(file: &ImportFile) -> Option<(&'static str, &'static str)> {
    let name = file.lower();
    if name.ends_with(".1pux") {
        return Some(("1password", "1pux"));
    }
    if name.ends_with(".xml") {
        return Some(("keepass", "xml"));
    }
    if name.ends_with(".zip") {
        let files = kit::read_zip(file.data).ok()?;
        let has = |suffix: &str| files.keys().any(|n| n.to_lowercase().ends_with(suffix));
        return if has("export.data") {
            Some(("1password", "1pux"))
        } else if has("vaultspec-export.json") {
            Some(("vaultspec", "json"))
        } else if has("data.json") {
            Some(("proton", "zip"))
        } else if has("credentials.csv") || has("securenotes.csv") {
            Some(("dashlane", "csv"))
        } else {
            None
        };
    }
    if name.ends_with(".json") {
        let data = kit::parse_json(&file.text(), "").ok()?;
        let format = s(data.get("format"));
        if format == crate::export::FORMAT || format == crate::export::ENCRYPTED_FORMAT {
            return Some(("vaultspec", "json"));
        }
        if data.get("vaults").is_some_and(Value::is_object) {
            return Some(("proton", "zip"));
        }
        if data.get("records").is_some_and(Value::is_array) {
            return Some(("keeper", "json"));
        }
        if data.get("items").is_some_and(Value::is_array) {
            return Some(if list(data.get("items")).iter().any(|i| i.contains_key("category")) { ("enpass", "json") } else { ("bitwarden", "json") });
        }
        return None;
    }
    if !name.ends_with(".csv") {
        return None;
    }
    let h = kit::csv_header(&file.text());
    let has = |cols: &[&str]| cols.iter().all(|c| h.iter().any(|x| x == c));
    Some(if has(&["login_password", "type", "name"]) {
        ("bitwarden", "csv")
    } else if has(&["grouping", "url", "username", "password", "name"]) {
        ("lastpass", "csv")
    } else if has(&["vault", "type", "name", "password"]) {
        ("proton", "csv")
    } else if has(&["group", "title", "username", "password"]) {
        ("keepass", "csv")
    } else if has(&["login", "pwd"]) {
        ("roboform", "csv")
    } else if has(&["additional_urls", "username", "password"]) {
        ("nordpass", "csv")
    } else if has(&["username2", "title", "password"]) {
        ("dashlane", "csv")
    } else if has(&["httprealm", "url", "username", "password"]) {
        ("firefox", "csv")
    } else if has(&["title", "url", "username", "password", "otpauth"]) {
        ("apple", "csv")
    } else if has(&["name", "url", "username", "password"]) && h.len() <= 5 {
        ("chrome", "csv")
    } else {
        ("other", "csv")
    })
}
