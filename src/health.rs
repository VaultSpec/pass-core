//! Password health (protocol §10): weak and reused passwords, credentials about to expire, and a breach check
//! against Have I Been Pwned that sends only the first five characters of each password's SHA-1.

use std::collections::{BTreeMap, HashMap};

use rand08::seq::SliceRandom;
use sha1::{Digest, Sha1};

use crate::generate::Strength;
use crate::payload::Payload;

/// Have I Been Pwned's range API.
pub const PWNED_API: &str = "https://api.pwnedpasswords.com";

/// A calendar day.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Day {
    pub year: i32,
    pub month: u32,
    pub day: u32,
}

impl Day {
    /// `2026-12-31` (anything after the first ten characters is ignored); None if it isn't a real date.
    pub fn parse(text: &str) -> Option<Day> {
        let head: String = text.trim().chars().take(10).collect();
        let parts: Vec<&str> = head.split('-').collect();
        if parts.len() != 3 {
            return None;
        }
        let (year, month, day) = (parts[0].parse::<i32>().ok()?, parts[1].parse::<u32>().ok()?, parts[2].parse::<u32>().ok()?);
        if year <= 1900 || !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
            return None;
        }
        Some(Day { year, month, day })
    }

    /// Today, in UTC.
    pub fn today() -> Day {
        let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        Day::from_days((secs / 86_400) as i64)
    }

    /// Days since 1970-01-01.
    pub fn days(self) -> i64 {
        // Howard Hinnant's days_from_civil.
        let y = self.year as i64 - if self.month <= 2 { 1 } else { 0 };
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let m = self.month as i64;
        let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + self.day as i64 - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }

    pub fn from_days(z: i64) -> Day {
        let z = z + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
        let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
        let year = (yoe + era * 400 + if month <= 2 { 1 } else { 0 }) as i32;
        Day { year, month, day }
    }

    pub fn iso(self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Passwords people choose. Keys and tokens are made by services, so they aren't judged.
pub fn passwords(p: &Payload) -> Vec<String> {
    match p.text("type") {
        "login" | "password" | "email_account" | "wifi" | "database" | "server" => {
            let pw = p.text("password");
            if pw.is_empty() { vec![] } else { vec![pw.to_string()] }
        }
        _ => vec![],
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expiry {
    pub id: String,
    pub title: String,
    pub date: Day,
}

/// Something to change, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    pub id: String,
    /// How often its password was seen in breaches; 0 if it wasn't, or wasn't checked.
    pub breached: u64,
    /// The other items with the same password.
    pub reused_with: Vec<String>,
    pub weak: bool,
}

/// What needs attention. Item IDs only: no password is kept.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Health {
    pub weak: Vec<String>,
    /// Items that share a password, by group.
    pub reused: Vec<Vec<String>>,
    pub expiring: Vec<Expiry>,
    /// Items with a password, in the order given.
    pub checked: Vec<String>,
}

impl Health {
    /// `items` as (id, payload); credentials that end within `within` days of `today` (or already have) count as expiring.
    pub fn new<'a>(items: impl IntoIterator<Item = (&'a str, &'a Payload)>, today: Day, within: u32) -> Health {
        let mut h = Health::default();
        let mut by_password: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let limit = today.days() + within as i64;
        for (id, p) in items {
            let mut pws = passwords(p);
            if !pws.is_empty() {
                h.checked.push(id.to_string());
            }
            pws.sort();
            pws.dedup();
            for pw in pws {
                let group = by_password.entry(pw.clone()).or_default();
                if !group.iter().any(|g| g == id) {
                    group.push(id.to_string());
                }
                if Strength::of(&pw) == Strength::Weak && !h.weak.iter().any(|w| w == id) {
                    h.weak.push(id.to_string());
                }
            }
            // Cards and passports end too, but there's nothing to rotate.
            if matches!(p.text("type"), "api_credential" | "software_license")
                && let Some(date) = Day::parse(p.text("expires"))
                && date.days() <= limit
            {
                h.expiring.push(Expiry { id: id.to_string(), title: p.display_title(), date });
            }
        }
        h.reused = by_password
            .into_values()
            .filter(|g| g.len() > 1)
            .map(|mut g| {
                g.sort();
                g
            })
            .collect();
        h.reused.sort();
        h.expiring.sort_by(|a, b| a.date.cmp(&b.date).then_with(|| a.id.cmp(&b.id)));
        h
    }

    /// Items to change, worst first: found in a breach, then reused, then weak.
    pub fn problems(&self, breached: &HashMap<String, u64>) -> Vec<Problem> {
        let mut found: HashMap<&str, Problem> = HashMap::new();
        let blank = |id: &str| Problem { id: id.to_string(), breached: 0, reused_with: vec![], weak: false };
        for id in &self.weak {
            found.entry(id).or_insert_with(|| blank(id)).weak = true;
        }
        for group in &self.reused {
            for id in group {
                found.entry(id).or_insert_with(|| blank(id)).reused_with = group.iter().filter(|g| *g != id).cloned().collect();
            }
        }
        for id in &self.checked {
            if let Some(&n) = breached.get(id)
                && n > 0
            {
                found.entry(id).or_insert_with(|| blank(id)).breached = n;
            }
        }
        let rank = |p: &Problem| if p.breached > 0 { 0 } else if p.reused_with.is_empty() { 2 } else { 1 };
        let list: Vec<Problem> = self.checked.iter().filter_map(|id| found.remove(id.as_str())).collect();
        let mut out = vec![];
        for r in 0..=2 {
            out.extend(list.iter().filter(|p| rank(p) == r).cloned());
        }
        out
    }

    /// Share of passwords that need nothing, 0–100; None with none to check.
    pub fn score(&self, problems: &[Problem]) -> Option<u32> {
        let n = self.checked.len();
        (n > 0).then(|| ((n - problems.len().min(n)) * 100 / n) as u32)
    }

    pub fn word(score: u32) -> &'static str {
        match score {
            100 => "Excellent",
            80.. => "Good",
            50.. => "Needs work",
            _ => "At risk",
        }
    }
}

/// The SHA-1 of a password, as Have I Been Pwned writes it: 40 upper-case hex characters.
pub fn sha1_hex(password: &str) -> String {
    Sha1::digest(password.as_bytes()).iter().map(|b| format!("{b:02X}")).collect()
}

/// The request for one hash prefix: only these five characters leave the device.
pub fn range_url(base: &str, prefix: &str) -> String {
    format!("{}/range/{prefix}", base.trim_end_matches('/'))
}

#[derive(Debug, PartialEq, Eq)]
pub enum BreachError {
    /// Have I Been Pwned didn't answer, or not with a list.
    Unavailable,
    /// The caller stopped it.
    Stopped,
}

/// Item ID → how many times its password has been seen in breaches.
///
/// `fetch` gets each range URL and returns the body (Err if it couldn't); `progress` gets the share done after each
/// request and returns false to stop. Prefixes are asked in a random order, so the order doesn't follow the vault's.
pub fn breach_check<'a>(
    items: impl IntoIterator<Item = (&'a str, &'a Payload)>,
    base: &str,
    mut fetch: impl FnMut(&str) -> Result<String, ()>,
    mut progress: impl FnMut(f64) -> bool,
) -> Result<HashMap<String, u64>, BreachError> {
    let mut by_prefix: HashMap<String, Vec<(String, String)>> = HashMap::new();
    for (id, p) in items {
        for pw in passwords(p) {
            let hash = sha1_hex(&pw);
            by_prefix.entry(hash[..5].to_string()).or_default().push((hash[5..].to_string(), id.to_string()));
        }
    }
    let mut entries: Vec<_> = by_prefix.into_iter().collect();
    entries.shuffle(&mut rand08::thread_rng());
    let total = entries.len();
    let mut found: HashMap<String, u64> = HashMap::new();
    for (i, (prefix, wants)) in entries.into_iter().enumerate() {
        let body = fetch(&range_url(base, &prefix)).map_err(|_| BreachError::Unavailable)?;
        for line in body.lines() {
            let Some((suffix, count)) = line.trim().split_once(':') else { continue };
            // A count of 0 is padding.
            let Ok(count) = count.trim().parse::<u64>() else { continue };
            if count == 0 {
                continue;
            }
            let suffix = suffix.trim().to_uppercase();
            for (want, id) in &wants {
                if *want == suffix {
                    let e = found.entry(id.clone()).or_insert(0);
                    *e = (*e).max(count);
                }
            }
        }
        if !progress((i + 1) as f64 / total as f64) {
            return Err(BreachError::Stopped);
        }
    }
    Ok(found)
}

/// Asks Have I Been Pwned over HTTPS, with padded answers so their size says nothing.
pub fn fetch_range(url: &str) -> Result<String, ()> {
    let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(20)).build();
    match agent.get(url).set("Add-Padding", "true").set("User-Agent", "password-manager").call() {
        Ok(r) if r.status() == 200 => r.into_string().map_err(|_| ()),
        _ => Err(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn item(kind: &str, title: &str, fields: serde_json::Value) -> Payload {
        let mut v = json!({"type": kind, "title": title});
        for (k, val) in fields.as_object().unwrap() {
            v[k] = val.clone();
        }
        Payload::from_value(v).unwrap()
    }

    #[test]
    fn days_round_trip() {
        for text in ["1970-01-01", "2000-02-29", "2026-12-31", "2027-03-01"] {
            let d = Day::parse(text).unwrap();
            assert_eq!(Day::from_days(d.days()), d);
            assert_eq!(d.iso(), text);
        }
        assert_eq!(Day::parse("1970-01-02").unwrap().days(), 1);
        assert_eq!(Day::parse("2026-13-01"), None);
        assert_eq!(Day::parse("2026-02-30"), None);
        assert_eq!(Day::parse("12/2026"), None);
        assert_eq!(Day::parse(""), None);
        assert_eq!(Day::parse("2026-12-31T10:00:00Z").unwrap().iso(), "2026-12-31");
    }

    #[test]
    fn finds_weak_reused_and_expiring() {
        let strong = "kT9#vQ2!mZ7@xL4$w";
        let items = [
            ("a", item("login", "a", json!({"password": "abc"}))),
            ("b", item("login", "b", json!({"password": strong}))),
            ("c", item("wifi", "c", json!({"password": strong}))),
            ("d", item("login", "d", json!({}))),
            ("key", item("api_credential", "key", json!({"credential": "abc"}))),
            ("soon", item("api_credential", "Soon", json!({"expires": "2026-12-31"}))),
            ("past", item("api_credential", "Past", json!({"expires": "2026-01-01"}))),
            ("later", item("software_license", "Later", json!({"expires": "2027-01-01"}))),
            ("card", item("card", "Card", json!({"expires": "2026-12-05"}))),
        ];
        let today = Day::parse("2026-12-01").unwrap();
        let h = Health::new(items.iter().map(|(id, p)| (*id, p)), today, 30);
        assert_eq!(h.weak, ["a"]);
        assert_eq!(h.reused, [vec!["b".to_string(), "c".to_string()]]);
        assert_eq!(h.checked, ["a", "b", "c"]);
        assert_eq!(h.expiring.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(), ["past", "soon"]);
        assert_eq!(h.expiring[1].title, "Soon");

        let none = h.problems(&HashMap::new());
        assert_eq!(none.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(), ["b", "c", "a"], "reused before weak");
        assert_eq!(none[0].reused_with, ["c"]);
        assert_eq!(h.score(&none), Some(0));

        let breached = HashMap::from([("a".to_string(), 7), ("key".to_string(), 9)]);
        let with = h.problems(&breached);
        assert_eq!(with[0], Problem { id: "a".into(), breached: 7, reused_with: vec![], weak: true }, "breaches first; only checked items");
        assert_eq!(with.len(), 3);

        assert_eq!(Health::new(std::iter::empty(), today, 30).score(&[]), None);
        assert_eq!(Health::word(100), "Excellent");
        assert_eq!(Health::word(80), "Good");
        assert_eq!(Health::word(50), "Needs work");
        assert_eq!(Health::word(49), "At risk");
    }

    /// Only five characters of a hash ever leave.
    #[test]
    fn the_breach_check_sends_only_a_prefix() {
        let secret = "correct horse";
        let hash = sha1_hex(secret);
        assert_eq!(sha1_hex("password"), "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8");
        let pad = sha1_hex("padding!");
        let items = [
            ("hit", item("login", "hit", json!({"password": secret}))),
            ("miss", item("login", "miss", json!({"password": "padding!"}))),
            ("key", item("api_credential", "key", json!({"credential": secret}))),
        ];
        let mut sent = vec![];
        let mut steps = vec![];
        let found = breach_check(
            items.iter().map(|(id, p)| (*id, p)),
            "https://pwned.test/",
            |url| {
                sent.push(url.to_string());
                Ok(format!("0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n{}:42\r\n{}:0\r\n", hash[5..].to_lowercase(), &pad[5..]))
            },
            |p| {
                steps.push(p);
                true
            },
        )
        .unwrap();
        assert_eq!(found, HashMap::from([("hit".to_string(), 42)]), "a padding line isn't a breach");
        assert_eq!(sent.len(), 2);
        for url in &sent {
            let last = url.rsplit('/').next().unwrap();
            assert!(url.starts_with("https://pwned.test/range/") && last.len() == 5 && !url.contains('?'));
            assert!(!url.contains(&hash[5..]));
        }
        assert_eq!(steps, [0.5, 1.0]);

        let one = [("x", item("login", "x", json!({"password": "p"})))];
        assert_eq!(breach_check(one.iter().map(|(i, p)| (*i, p)), PWNED_API, |_| Err(()), |_| true), Err(BreachError::Unavailable));
        assert_eq!(breach_check(one.iter().map(|(i, p)| (*i, p)), PWNED_API, |_| Ok(String::new()), |_| false), Err(BreachError::Stopped));
    }
}
