//! Passwords, usernames and PINs from the system CSPRNG, password strength, and the service directory used to
//! suggest a login's name and website. Same rules and word lists as the Mac and web apps.

use rand08::Rng;
use rand08::seq::SliceRandom;

/// Options for a random password; at least one character of each chosen kind is included.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasswordOptions {
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub avoid_ambiguous: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self { length: 20, uppercase: true, lowercase: true, digits: true, symbols: true, avoid_ambiguous: true }
    }
}

const AMBIGUOUS: &str = "0O1lI|";

impl PasswordOptions {
    fn sets(&self) -> Vec<Vec<char>> {
        let raw = [
            (self.uppercase, "ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
            (self.lowercase, "abcdefghijklmnopqrstuvwxyz"),
            (self.digits, "0123456789"),
            (self.symbols, "!@#$%^&*()-_=+[]{};:,.?/"),
        ];
        raw.iter()
            .filter(|(on, _)| *on)
            .map(|(_, s)| s.chars().filter(|c| !self.avoid_ambiguous || !AMBIGUOUS.contains(*c)).collect())
            .collect()
    }

    pub fn generate(&self) -> String {
        let mut rng = rand08::rngs::OsRng;
        let mut sets = self.sets();
        if sets.is_empty() {
            sets = vec!["abcdefghijklmnopqrstuvwxyz".chars().collect()];
        }
        let all: Vec<char> = sets.iter().flatten().copied().collect();
        let mut chars: Vec<char> = sets.iter().map(|s| *s.choose(&mut rng).expect("set")).collect();
        while chars.len() < self.length.max(sets.len()) {
            chars.push(*all.choose(&mut rng).expect("chars"));
        }
        chars.shuffle(&mut rng);
        chars.into_iter().collect()
    }

    /// Bits of entropy for this configuration.
    pub fn entropy(&self) -> f64 {
        let pool = self.sets().iter().flatten().count().max(2);
        self.length as f64 * (pool as f64).log2()
    }
}

/// Rough strength from length and character variety (protocol §10).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strength {
    Weak,
    Fair,
    Good,
    Strong,
}

const COMMON: [&str; 19] = [
    "password", "passw0rd", "p@ssword", "p@ssw0rd", "iloveyou", "football", "sunshine", "princess", "letmein", "welcome", "qwerty", "asdfgh",
    "zxcvbn", "monkey", "dragon", "master", "secret", "admin", "login",
];

impl Strength {
    pub fn of(password: &str) -> Strength {
        let mut pool = 0;
        if password.chars().any(char::is_lowercase) {
            pool += 26;
        }
        if password.chars().any(char::is_uppercase) {
            pool += 26;
        }
        if password.chars().any(|c| c.is_ascii_digit()) {
            pool += 10;
        }
        if password.chars().any(|c| !c.is_alphanumeric()) {
            pool += 32;
        }
        let bits = guess_length(password) as f64 * (pool.max(1) as f64).log2();
        if bits < 45.0 {
            Strength::Weak
        } else if bits < 60.0 {
            Strength::Fair
        } else if bits < 80.0 {
            Strength::Good
        } else {
            Strength::Strong
        }
    }

    pub fn label(self) -> &'static str {
        ["Weak", "Fair", "Good", "Strong"][self as usize]
    }
}

/// Length for guessing: a common word, or a run like "aaa", "abc" or "321", counts as one character.
pub fn guess_length(password: &str) -> usize {
    let mut text = password.to_lowercase();
    for w in COMMON {
        text = text.replace(w, "\0");
    }
    let c: Vec<i64> = text.chars().map(|ch| ch as i64).collect();
    let (mut i, mut length) = (0, 0);
    while i < c.len() {
        let mut j = i + 1;
        if j < c.len() && (c[j] - c[i]).abs() <= 1 {
            let step = c[j] - c[i];
            while j < c.len() && c[j] - c[j - 1] == step {
                j += 1;
            }
        }
        i = if j - i >= 3 { j } else { i + 1 };
        length += 1;
    }
    length
}

/// Memorable usernames like NeonFalcon42 or silent_quantum_otter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsernameOptions {
    /// 2 or 3.
    pub words: u8,
    /// "", "_", "." or "-".
    pub separator: String,
    pub capitalize: bool,
    pub digits: bool,
}

impl Default for UsernameOptions {
    fn default() -> Self {
        Self { words: 2, separator: String::new(), capitalize: true, digits: true }
    }
}

pub const ADJECTIVES: [&str; 85] = [
    "amber", "arctic", "astral", "atomic", "azure", "blazing", "bold", "brave", "brisk", "cobalt", "cosmic", "crimson", "crystal", "cyber",
    "dapper", "daring", "dusky", "electric", "ember", "epic", "feral", "fierce", "frosty", "fuzzy", "galactic", "gilded", "glitchy",
    "golden", "hidden", "hyper", "icy", "indigo", "iron", "jade", "jolly", "kinetic", "lucky", "lunar", "magnetic", "mellow", "midnight",
    "mighty", "mystic", "neon", "nimble", "noble", "nova", "obsidian", "orbital", "pixel", "plasma", "polar", "prism", "quantum", "quiet",
    "radiant", "rapid", "retro", "rogue", "royal", "rusty", "savage", "scarlet", "shadow", "silent", "silver", "sly", "solar", "sonic",
    "spicy", "stellar", "stormy", "swift", "teal", "thunder", "turbo", "twilight", "ultra", "velvet", "vivid", "wild", "wired", "witty",
    "zen", "zesty",
];

pub const NOUNS: [&str; 77] = [
    "alpaca", "anchor", "arrow", "badger", "beacon", "bison", "blade", "bolt", "cactus", "cipher", "comet", "condor", "coyote", "cobra",
    "dragon", "drift", "echo", "falcon", "ferret", "fox", "galaxy", "gecko", "ghost", "glacier", "griffin", "harbor", "hawk", "heron",
    "jaguar", "jet", "koala", "kraken", "lynx", "mango", "meteor", "monk", "moose", "nebula", "ninja", "nomad", "octopus", "orbit", "otter",
    "owl", "panda", "panther", "parrot", "phoenix", "pilot", "pixel", "puma", "quasar", "raccoon", "ranger", "raven", "rocket", "ronin",
    "sage", "samurai", "shark", "sparrow", "specter", "sphinx", "squid", "storm", "tiger", "titan", "toucan", "vertex", "viper", "voyager",
    "walrus", "wizard", "wolf", "yeti", "zebra", "zephyr",
];

impl UsernameOptions {
    pub fn generate(&self) -> String {
        let mut rng = rand08::rngs::OsRng;
        let three = self.words == 3;
        loop {
            let picked: Vec<&str> = if three {
                vec![*ADJECTIVES.choose(&mut rng).unwrap(), *ADJECTIVES.choose(&mut rng).unwrap(), *NOUNS.choose(&mut rng).unwrap()]
            } else {
                vec![*ADJECTIVES.choose(&mut rng).unwrap(), *NOUNS.choose(&mut rng).unwrap()]
            };
            let mut unique = picked.clone();
            unique.sort();
            unique.dedup();
            if unique.len() != picked.len() {
                continue;
            }
            let cased: Vec<String> = picked
                .iter()
                .map(|w| if self.capitalize { w[..1].to_uppercase() + &w[1..] } else { w.to_string() })
                .collect();
            let mut name = cased.join(&self.separator);
            if self.digits {
                let n: u32 = if three { rng.gen_range(10..=99) } else { rng.gen_range(100..=999) };
                if !self.separator.is_empty() && !self.capitalize {
                    name.push_str(&self.separator);
                }
                name.push_str(&n.to_string());
            }
            return name;
        }
    }
}

pub const PIN_LENGTHS: std::ops::RangeInclusive<usize> = 3..=16;

const COMMON_PINS: [&str; 26] = [
    "1212", "1004", "2000", "6969", "1122", "1313", "2001", "1010", "2580", "0852", "1379", "9731", "5683", "121212", "112233", "123123",
    "159753", "147258", "258369", "102030", "696969", "131313", "252525", "520520", "789456", "000007",
];

/// True for repeats (0000), runs (1234, 9876, 8901), repeated halves (4545), common PINs and 4-digit years.
pub fn pin_is_weak(pin: &str) -> bool {
    let d: Vec<i32> = pin.chars().filter_map(|c| c.to_digit(10).map(|d| d as i32)).collect();
    if d.len() != pin.chars().count() || d.is_empty() {
        return true;
    }
    let mut distinct = d.clone();
    distinct.sort();
    distinct.dedup();
    if distinct.len() <= (pin.len() / 3).max(1) {
        return true;
    }
    let steps: Vec<i32> = d.windows(2).map(|w| (w[1] - w[0] + 10) % 10).collect();
    if steps.iter().all(|s| *s == 1) || steps.iter().all(|s| *s == 9) {
        return true;
    }
    if COMMON_PINS.contains(&pin) {
        return true;
    }
    if pin.len() % 2 == 0 && pin[..pin.len() / 2] == pin[pin.len() / 2..] {
        return true;
    }
    pin.len() == 4 && (pin.starts_with("19") || pin.starts_with("20"))
}

pub fn generate_pin(length: usize) -> String {
    let n = length.clamp(*PIN_LENGTHS.start(), *PIN_LENGTHS.end());
    let mut rng = rand08::rngs::OsRng;
    loop {
        let pin: String = (0..n).map(|_| char::from(b'0' + rng.gen_range(0..10u8))).collect();
        if n < 4 || !pin_is_weak(&pin) {
            return pin;
        }
    }
}

/// A known service: its name and domain (from 2FA Directory, MIT).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Service {
    pub name: String,
    pub domain: String,
}

impl Service {
    /// What goes in the login's website field.
    pub fn website(&self) -> String {
        format!("https://{}", self.domain)
    }
}

static DIRECTORY: &str = include_str!("../assets/service-directory.tsv");

fn normalize(text: &str) -> String {
    text.to_lowercase().chars().filter(|c| c.is_alphanumeric()).collect()
}

/// Services whose name (or website) starts with what's typed, best first: whole name, then a word of the name,
/// then the website; shorter names first within each. Nothing typed leaves the device.
pub fn search_services(query: &str, limit: usize) -> Vec<Service> {
    let q = normalize(query);
    if q.chars().count() < 2 {
        return vec![];
    }
    let lower = query.to_lowercase();
    let mut ranked: Vec<(u8, usize, &str, &str)> = vec![];
    for line in DIRECTORY.lines() {
        let Some((name, domain)) = line.split_once('\t') else { continue };
        let key = normalize(name);
        let labels: Vec<&str> = domain.split('.').collect();
        let domain_key = if labels.len() >= 2 { labels[labels.len() - 2] } else { domain };
        let rank = if key == q {
            0
        } else if key.starts_with(&q) {
            1
        } else if name.to_lowercase().split(|c: char| !c.is_alphanumeric()).any(|w| !w.is_empty() && w.starts_with(&q)) {
            2
        } else if domain_key.starts_with(&q) || domain.starts_with(&lower) {
            3
        } else {
            continue;
        };
        ranked.push((rank, name.chars().count(), name, domain));
    }
    ranked.sort();
    ranked.into_iter().take(limit).map(|(_, _, n, d)| Service { name: n.into(), domain: d.into() }).collect()
}
