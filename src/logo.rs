//! What an item shows as its picture, the same on every app (spec/protocol.md § Website icons; the Mac's
//! `ItemIcons.swift`, `BrandIconPack.swift`, `CardInfo.swift` and `SiteIcons.swift`):
//! VaultSpec's own logo for its domains; a bundled brand logo (Simple Icons, CC0) for logins; card network and bank
//! marks for cards and bank accounts; the site's own icon, fetched only from the item's website; else its initial.

use std::collections::HashMap;
use std::path::Path;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime};

use crate::payload::{host, ItemType, Payload};

// MARK: - Brand logos

/// One bundled brand: its colour and SVG path in a 24 × 24 viewport.
pub struct Brand {
    pub slug: &'static str,
    pub rgb: u32,
    pub path: &'static str,
}

struct Pack {
    brands: HashMap<&'static str, Brand>,
    /// Other names for a brand ("protonmail" for "proton"), first one wins.
    names: HashMap<&'static str, &'static str>,
}

const PACK: &str = include_str!("../assets/brand-icons.tsv");

fn pack() -> &'static Pack {
    static P: OnceLock<Pack> = OnceLock::new();
    P.get_or_init(|| {
        let mut brands = HashMap::with_capacity(4096);
        let mut names = HashMap::with_capacity(1024);
        for line in PACK.lines() {
            let mut parts = line.splitn(4, '\t');
            let (Some(slug), Some(rgb), Some(aliases), Some(path)) = (parts.next(), parts.next(), parts.next(), parts.next()) else { continue };
            let Ok(rgb) = u32::from_str_radix(rgb, 16) else { continue };
            for name in aliases.split('|').filter(|n| !n.is_empty()) {
                names.entry(name).or_insert(slug);
            }
            brands.insert(slug, Brand { slug, rgb, path });
        }
        Pack { brands, names }
    })
}

/// A bundled brand by its slug.
pub fn brand(slug: &str) -> Option<&'static Brand> {
    pack().brands.get(slug)
}

const GENERIC_LABELS: &[&str] = &["www", "my", "app", "accounts", "account", "login", "auth", "id", "co", "com", "https", "http"];

fn normalize(text: &str) -> String {
    text.chars().filter(|c| c.is_alphanumeric()).collect()
}

fn lookup(key: &str) -> Option<&'static Brand> {
    if key.is_empty() {
        return None;
    }
    let p = pack();
    p.brands.get(key).or_else(|| p.names.get(key).and_then(|s| p.brands.get(s)))
}

/// Domain-like runs in text ("github.com", "mail.proton.me").
fn domains(text: &str) -> Vec<&str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-'))
        .map(|t| t.trim_matches('.'))
        .filter(|t| t.contains('.') && t.split('.').all(|l| !l.is_empty()))
        .collect()
}

/// The bundled brand for a name, domain or URL: the whole text, then its domain's labels right to left (skipping
/// generic ones), then its leading words, longest first.
pub fn brand_for(query: &str) -> Option<&'static Brand> {
    let lower = query.trim().to_lowercase();
    if let Some(hit) = lookup(&normalize(&lower)) {
        return Some(hit);
    }
    for domain in domains(&lower) {
        let labels: Vec<&str> = domain.split('.').collect();
        for label in labels[..labels.len() - 1].iter().rev().filter(|l| !GENERIC_LABELS.contains(l)) {
            if let Some(hit) = lookup(&normalize(label)) {
                return Some(hit);
            }
        }
    }
    let words: Vec<&str> = lower.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).collect();
    if words.len() >= 2 {
        for n in (1..words.len()).rev() {
            let key = words[..n].concat();
            if key.chars().count() >= 3 {
                if let Some(hit) = lookup(&key) {
                    return Some(hit);
                }
            }
        }
    }
    None
}

// MARK: - Cards and banks

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    Visa,
    Mastercard,
    Rupay,
    Amex,
    Discover,
    Diners,
    Jcb,
}

const NETWORKS: [Network; 7] = [Network::Visa, Network::Mastercard, Network::Rupay, Network::Amex, Network::Discover, Network::Diners, Network::Jcb];

/// The networks a card's type can be picked from.
pub fn networks() -> &'static [Network] {
    &NETWORKS
}

/// The banks a card's or account's bank can be picked from.
pub fn banks() -> &'static [Bank] {
    BANKS
}

impl Network {
    /// What `card_type` holds for it.
    pub fn name(self) -> &'static str {
        match self {
            Network::Visa => "Visa",
            Network::Mastercard => "Mastercard",
            Network::Rupay => "RuPay",
            Network::Amex => "American Express",
            Network::Discover => "Discover",
            Network::Diners => "Diners Club",
            Network::Jcb => "JCB",
        }
    }

    pub fn short_name(self) -> &'static str {
        if self == Network::Amex { "Amex" } else { self.name() }
    }

    /// Its bundled logo; RuPay has none and is drawn as a wordmark.
    pub fn slug(self) -> Option<&'static str> {
        match self {
            Network::Visa => Some("visa"),
            Network::Mastercard => Some("mastercard"),
            Network::Amex => Some("americanexpress"),
            Network::Discover => Some("discover"),
            Network::Diners => Some("dinersclub"),
            Network::Jcb => Some("jcb"),
            Network::Rupay => None,
        }
    }

    pub fn rgb(self) -> u32 {
        match self {
            Network::Visa => 0x1A1F71,
            Network::Mastercard => 0xEB001B,
            Network::Rupay => 0xF37021,
            Network::Amex => 0x2E77BC,
            Network::Discover => 0xFF6000,
            Network::Diners => 0x004C97,
            Network::Jcb => 0x0B4EA2,
        }
    }

    fn aliases(self) -> &'static [&'static str] {
        match self {
            Network::Visa => &["visa", "visa debit", "visa credit", "visa electron"],
            Network::Mastercard => &["mastercard", "master card"],
            Network::Rupay => &["rupay", "ru pay"],
            Network::Amex => &["american express", "americanexpress", "amex"],
            Network::Discover => &["discover", "discover card"],
            Network::Diners => &["diners club", "diners", "dinersclub", "diners club international"],
            Network::Jcb => &["jcb"],
        }
    }

    /// The network a `card_type` value names, ignoring case, spacing and punctuation.
    pub fn named(text: &str) -> Option<Network> {
        let letters: String = text.to_lowercase().chars().filter(|c| c.is_alphabetic() || *c == ' ').collect();
        let key = letters.split_whitespace().collect::<Vec<_>>().join(" ");
        if key.is_empty() {
            return None;
        }
        NETWORKS.into_iter().find(|n| n.aliases().contains(&key.as_str()))
    }

    /// The network from a card number's leading digits (IIN ranges). Reads at most six digits.
    pub fn detect(number: &str) -> Option<Network> {
        let digits: String = number.chars().filter(|c| c.is_ascii_digit()).take(6).collect();
        if digits.is_empty() {
            return None;
        }
        let prefix = |n: usize| if digits.len() >= n { digits[..n].parse::<u32>().ok() } else { None };
        let starts = |s: &str| digits.starts_with(s);
        let within = |n: usize, lo: u32, hi: u32| prefix(n).is_some_and(|p| (lo..=hi).contains(&p));
        if starts("4") {
            return Some(Network::Visa);
        }
        if starts("34") || starts("37") {
            return Some(Network::Amex);
        }
        if within(2, 51, 55) || within(4, 2221, 2720) {
            return Some(Network::Mastercard);
        }
        if within(4, 3528, 3589) {
            return Some(Network::Jcb);
        }
        if starts("36") || starts("38") || starts("39") || within(3, 300, 305) || prefix(3) == Some(309) {
            return Some(Network::Diners);
        }
        if starts("6011") || within(6, 622126, 622925) || within(3, 644, 649) {
            return Some(Network::Discover);
        }
        if prefix(4) == Some(6521) || prefix(4) == Some(6522) {
            return Some(Network::Rupay);
        }
        if starts("65") {
            return Some(Network::Discover);
        }
        if starts("60") || starts("81") || starts("82") || starts("508") {
            return Some(Network::Rupay);
        }
        None
    }
}

/// Indian banks with a logo or monogram, for a card's or bank account's `bank_name`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bank {
    pub name: &'static str,
    pub monogram: &'static str,
    pub slug: Option<&'static str>,
    pub rgb: u32,
    names: &'static [&'static str],
    title_words: &'static [&'static str],
}

const BANKS: &[Bank] = &[
    Bank { name: "State Bank of India", monogram: "SBI", slug: None, rgb: 0x22409A, names: &["sbi", "statebankofindia", "statebank", "sbicard", "sbicards"], title_words: &["sbi"] },
    Bank { name: "HDFC Bank", monogram: "HDFC", slug: Some("hdfcbank"), rgb: 0x004B8D, names: &["hdfc", "hdfcbank"], title_words: &["hdfc"] },
    Bank { name: "ICICI Bank", monogram: "ICICI", slug: Some("icicibank"), rgb: 0xAE282E, names: &["icici", "icicibank"], title_words: &["icici"] },
    Bank { name: "Axis Bank", monogram: "AXIS", slug: Some("axisbank"), rgb: 0x971A4D, names: &["axis", "axisbank"], title_words: &["axis"] },
    Bank { name: "Kotak Mahindra Bank", monogram: "kotak", slug: None, rgb: 0xED1C24, names: &["kotak", "kotakmahindra", "kotakmahindrabank", "kotakbank"], title_words: &["kotak"] },
    Bank { name: "Punjab National Bank", monogram: "PNB", slug: None, rgb: 0xA6192E, names: &["pnb", "punjabnationalbank"], title_words: &["pnb"] },
    Bank { name: "Bank of Baroda", monogram: "BoB", slug: None, rgb: 0xF15A22, names: &["bob", "bankofbaroda", "baroda", "bobcard", "bobfinancial"], title_words: &["baroda"] },
    Bank { name: "Canara Bank", monogram: "CB", slug: None, rgb: 0x0091D5, names: &["canara", "canarabank"], title_words: &["canara"] },
    Bank { name: "Union Bank of India", monogram: "UBI", slug: None, rgb: 0x1C4DA1, names: &["union", "unionbank", "unionbankofindia", "ubi"], title_words: &[] },
    Bank { name: "IDFC First Bank", monogram: "IDFC", slug: None, rgb: 0x9C1D26, names: &["idfc", "idfcfirst", "idfcfirstbank", "idfcbank"], title_words: &["idfc"] },
    Bank { name: "Yes Bank", monogram: "YES", slug: None, rgb: 0x0047BA, names: &["yes", "yesbank"], title_words: &[] },
    Bank { name: "IndusInd Bank", monogram: "IIB", slug: None, rgb: 0x8B1D41, names: &["indusind", "indusindbank", "indus"], title_words: &["indusind"] },
    Bank { name: "Federal Bank", monogram: "FB", slug: None, rgb: 0x0B3C7D, names: &["federal", "federalbank"], title_words: &[] },
];

impl Bank {
    /// The bank a `bank_name` value names.
    pub fn named(text: &str) -> Option<Bank> {
        let key = normalize(&text.to_lowercase());
        if key.is_empty() {
            return None;
        }
        BANKS.iter().copied().find(|b| b.names.contains(&key.as_str()))
    }

    /// A bank named by an item's title ("HDFC Millennia").
    pub fn mentioned(title: &str) -> Option<Bank> {
        if let Some(b) = Bank::named(title) {
            return Some(b);
        }
        let lower = title.to_lowercase();
        let words: Vec<&str> = lower.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).collect();
        BANKS.iter().copied().find(|b| b.title_words.iter().any(|t| words.contains(t)))
    }
}

/// Labels of imported custom fields that hold a card's network ("type: Visa" from other password managers).
const CARD_TYPE_LABELS: &[&str] = &["type", "card type", "cardtype", "brand", "card brand", "network", "card network", "scheme", "card scheme"];

/// A card's network: its `card_type` (or an imported type field), else its number.
pub fn card_network(p: &Payload) -> Option<Network> {
    if p.item_type() != Some(ItemType::Card) {
        return None;
    }
    let mut stated = p.text("card_type").to_string();
    if stated.is_empty() {
        let legacy = p.custom_fields().into_iter().find(|f| {
            let label = f.label.trim().to_lowercase();
            let secret = crate::payload::FieldKind::from_wire(&f.kind).is_secret();
            CARD_TYPE_LABELS.contains(&label.as_str()) && !secret && if label == "type" { Network::named(f.value.trim()).is_some() } else { !f.value.trim().is_empty() }
        });
        stated = legacy.map(|f| f.value).unwrap_or_default();
    }
    Network::named(&stated).or_else(|| Network::detect(p.text("number")))
}

/// The Indian bank of a card or bank account: its `bank_name`, else a card's title.
pub fn indian_bank(p: &Payload) -> Option<Bank> {
    if !matches!(p.item_type(), Some(ItemType::Card) | Some(ItemType::BankAccount)) {
        return None;
    }
    Bank::named(p.text("bank_name")).or_else(|| Bank::mentioned(p.title()))
}

// MARK: - VaultSpec's own sites

/// vaultspec.me, pass.vaultspec.in, vaultspec.co.in: any `*.vaultspec.<tld>` or `.vaultspec.<co|com|…>.<cc>`.
pub fn is_vaultspec_domain(url_or_host: &str) -> bool {
    let h = host(url_or_host).to_lowercase();
    let labels: Vec<&str> = h.split('.').collect();
    if labels.len() < 2 || labels.iter().any(|l| l.is_empty()) {
        return false;
    }
    let Some(index) = labels.iter().rposition(|l| *l == "vaultspec") else { return false };
    let suffix = &labels[index + 1..];
    let tld = |l: &str| l.len() >= 2 && l.chars().all(|c| c.is_ascii_alphabetic());
    match suffix {
        [one] => tld(one),
        [second, last] => ["co", "com", "org", "net", "ac", "gov", "edu"].contains(second) && tld(last),
        _ => false,
    }
}

fn is_vaultspec_item(p: &Payload) -> bool {
    let sites: Vec<&str> = match p.item_type() {
        Some(ItemType::Server) => vec![p.text("url")],
        Some(ItemType::ApiCredential) => vec![p.text("hostname")],
        _ => p.urls(),
    };
    sites.into_iter().any(is_vaultspec_domain)
}

// MARK: - The picture

/// Initial and hue for an item without a logo; the hash is the Mac's and Android's (5381 × 33), so all apps agree.
pub fn monogram(name: &str) -> (String, u32) {
    let hash = name.to_lowercase().chars().fold(5381i64, |h, c| h.wrapping_mul(33).wrapping_add(c as i64));
    let letter = name.chars().next().map(|c| c.to_uppercase().collect()).unwrap_or_default();
    (letter, (hash.unsigned_abs() % 360) as u32)
}

/// What an item shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Logo {
    /// Its type's glyph.
    Type,
    /// VaultSpec's own logo.
    VaultSpec,
    Brand(&'static str),
    /// Its initial; `site` is the host whose own icon may replace it.
    Initial { letter: String, hue: u32, site: Option<String> },
    Card { network: Option<Network>, bank: Option<Bank> },
    Bank(Bank),
}

pub fn logo(p: &Payload) -> Logo {
    if is_vaultspec_item(p) {
        return Logo::VaultSpec;
    }
    match p.item_type() {
        Some(ItemType::Login) => {
            let urls = p.urls();
            let title = p.title().to_string();
            let queries = urls.iter().map(|u| u.trim()).chain(std::iter::once(title.trim())).filter(|q| q.chars().count() >= 2);
            for q in queries {
                if let Some(b) = brand_for(q) {
                    return Logo::Brand(b.slug);
                }
            }
            let (letter, hue) = monogram(&p.display_title());
            Logo::Initial { letter, hue, site: urls.iter().find_map(|u| site_host(u)) }
        }
        Some(ItemType::Card) => match (card_network(p), indian_bank(p)) {
            (None, None) => Logo::Type,
            (network, bank) => Logo::Card { network, bank },
        },
        Some(ItemType::BankAccount) => indian_bank(p).map(Logo::Bank).unwrap_or(Logo::Type),
        _ => Logo::Type,
    }
}

// MARK: - Site icons

/// The host to fetch an icon from: a URL's or a bare domain's, never a plain name, and nothing on the local network.
pub fn site_host(query: &str) -> Option<String> {
    let text = query.trim().to_lowercase();
    if text.is_empty() || text.contains(' ') {
        return None;
    }
    if let Some((scheme, _)) = text.split_once("://") {
        if scheme != "http" && scheme != "https" {
            return None;
        }
    }
    let h = host(&text);
    if !h.contains('.') || h.starts_with('[') || h.chars().all(|c| c.is_ascii_digit() || c == '.' || c == ':') {
        return None;
    }
    if ["local", "internal", "lan", "home", "localhost"].iter().any(|s| h.ends_with(&format!(".{s}"))) {
        return None;
    }
    let tld = h.rsplit('.').next().unwrap_or("");
    if tld.len() < 2 || !tld.chars().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    Some(h)
}

const FOUND_DAYS: u64 = 30;
const MISS_DAYS: u64 = 7;
const MAX_ICON: u64 = 1_000_000;

/// PNG, ICO, JPEG, GIF or WebP, by their first bytes; the app decodes it.
fn looks_like_image(b: &[u8]) -> bool {
    b.starts_with(b"\x89PNG\r\n\x1a\n")
        || b.starts_with(&[0, 0, 1, 0])
        || b.starts_with(&[0xFF, 0xD8, 0xFF])
        || b.starts_with(b"GIF8")
        || (b.len() > 12 && b.starts_with(b"RIFF") && &b[8..12] == b"WEBP")
}

fn agent() -> ureq::Agent {
    // No cookie store (ureq has none unless asked) and no Referer: only the site sees the request, and learns nothing.
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(8))
        .timeout(Duration::from_secs(15))
        .redirects(5)
        .user_agent(concat!("vaultspec-pass-core/", env!("CARGO_PKG_VERSION")))
        .build()
}

fn get_image(agent: &ureq::Agent, url: &str) -> Option<Vec<u8>> {
    if !url.starts_with("https://") {
        return None;
    }
    let res = agent.get(url).set("accept", "image/avif,image/webp,image/png,image/*;q=0.8,*/*;q=0.2").call().ok()?;
    if res.status() != 200 {
        return None;
    }
    let mut data = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(res.into_reader(), MAX_ICON + 1), &mut data).ok()?;
    (data.len() as u64 <= MAX_ICON && looks_like_image(&data)).then_some(data)
}

/// The home page up to its `</head>` (at most 256 kB), and where it ended up after redirects.
fn get_head(agent: &ureq::Agent, url: &str) -> Option<(String, String)> {
    let res = agent.get(url).set("accept", "text/html").call().ok()?;
    if res.status() != 200 {
        return None;
    }
    let base = res.get_url().to_string();
    let mut data = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(res.into_reader(), 256_000), &mut data).ok()?;
    let text = String::from_utf8_lossy(&data).into_owned();
    let end = text.to_lowercase().find("</head>").map(|i| i + 7).unwrap_or(text.len());
    Some((text[..end].to_string(), base))
}

fn attribute(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_lowercase();
    let mut from = 0;
    while let Some(i) = lower[from..].find(name) {
        let at = from + i;
        from = at + name.len();
        let before_ok = at == 0 || !lower.as_bytes()[at - 1].is_ascii_alphanumeric() && lower.as_bytes()[at - 1] != b'-';
        let rest = lower[from..].trim_start();
        if !before_ok || !rest.starts_with('=') {
            continue;
        }
        let value_start = tag.len() - rest.len() + 1;
        let value = tag[value_start..].trim_start();
        let v = match value.chars().next()? {
            q @ ('"' | '\'') => value[1..].split(q).next().unwrap_or(""),
            _ => value.split(|c: char| c.is_whitespace() || c == '>').next().unwrap_or(""),
        };
        return Some(v.replace("&amp;", "&"));
    }
    None
}

/// Joins a link's href onto the page's address (absolute, scheme-relative, root-relative or relative).
fn resolve(base: &str, href: &str) -> Option<String> {
    let href = href.trim();
    if href.starts_with("https://") || href.starts_with("http://") {
        return Some(href.to_string());
    }
    let (scheme, rest) = base.split_once("://")?;
    if let Some(h) = href.strip_prefix("//") {
        return Some(format!("{scheme}://{h}"));
    }
    let origin_end = rest.find('/').unwrap_or(rest.len());
    let origin = format!("{scheme}://{}", &rest[..origin_end]);
    if href.starts_with('/') {
        return Some(format!("{origin}{href}"));
    }
    let path = rest[origin_end..].split(['?', '#']).next().unwrap_or("");
    let dir = path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    Some(format!("{origin}{dir}/{href}"))
}

/// `<link rel="…icon…">` targets from a page's head, best first: apple-touch-icon, then larger sizes; no SVG.
pub fn icon_links(html: &str, base: &str) -> Vec<String> {
    let lower = html.to_lowercase();
    let mut found: Vec<(u32, String)> = Vec::new();
    let mut from = 0;
    while let Some(i) = lower[from..].find("<link") {
        let start = from + i;
        let end = lower[start..].find('>').map(|e| start + e + 1).unwrap_or(lower.len());
        from = end;
        let tag = &html[start..end];
        let Some(rel) = attribute(tag, "rel").map(|r| r.to_lowercase()) else { continue };
        if !rel.contains("icon") || rel.contains("mask") || attribute(tag, "type").is_some_and(|t| t.contains("svg")) {
            continue;
        }
        let Some(url) = attribute(tag, "href").and_then(|h| resolve(base, &h)) else { continue };
        if !url.starts_with("https://") || url.split(['?', '#']).next().unwrap_or("").to_lowercase().ends_with(".svg") {
            continue;
        }
        let size = attribute(tag, "sizes").and_then(|s| s.to_lowercase().split('x').next().and_then(|n| n.trim().parse::<u32>().ok())).unwrap_or(32);
        let rank = if rel.contains("apple-touch-icon") { 1000 + size } else { size.min(512) };
        found.push((rank, url));
    }
    found.sort_by(|a, b| b.0.cmp(&a.0));
    found.into_iter().map(|(_, u)| u).collect()
}

/// The cache folder, readable only by this user (it says which sites the vault has logins for).
fn private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn fresh(path: &Path, days: u64) -> Option<bool> {
    let modified = std::fs::metadata(path).and_then(|m| m.modified()).ok()?;
    let age = SystemTime::now().duration_since(modified).unwrap_or_default();
    if age > Duration::from_secs(days * 86_400) {
        let _ = std::fs::remove_file(path);
        return Some(false);
    }
    Some(true)
}

/// The site's own icon: apple-touch-icon, then up to three the home page links to, then /favicon.ico. Cached in
/// `cache` (found for 30 days, "none" for 7). Blocking; `host` must come from [`site_host`].
pub fn site_icon(host: &str, cache: &Path) -> Option<Vec<u8>> {
    let host = site_host(host)?;
    let found = cache.join(&host);
    let miss = cache.join(format!("{host}.none"));
    if fresh(&found, FOUND_DAYS) == Some(true) {
        return std::fs::read(&found).ok();
    }
    if fresh(&miss, MISS_DAYS) == Some(true) {
        return None;
    }
    let agent = agent();
    let root = format!("https://{host}/");
    let data = get_image(&agent, &format!("{root}apple-touch-icon.png"))
        .or_else(|| {
            let (html, base) = get_head(&agent, &root)?;
            icon_links(&html, &base).iter().take(3).find_map(|u| get_image(&agent, u))
        })
        .or_else(|| get_image(&agent, &format!("{root}favicon.ico")));
    if private_dir(cache).is_ok() {
        let _ = match &data {
            Some(d) => std::fs::write(&found, d),
            None => std::fs::write(&miss, b""),
        };
    }
    data
}
