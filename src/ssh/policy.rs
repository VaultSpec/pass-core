//! What you've decided about the agent's keys, and the approvals you've given (the Mac's SSHAgentSettings and
//! SSHApprovals).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// How long approving a key for an app lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Approval {
    EveryTime,
    Minutes(u32),
    /// Until the app that asked quits.
    UntilAppQuits,
    UntilLocked,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeySetting {
    #[serde(default)]
    pub off: bool,
    /// None: as for every other key.
    #[serde(default)]
    pub approval: Option<Approval>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    pub approval: Approval,
    #[serde(default)]
    pub keys: BTreeMap<String, KeySetting>,
    /// Vaults whose keys the agent doesn't offer.
    #[serde(default)]
    pub hidden_vaults: BTreeSet<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { approval: Approval::UntilLocked, keys: BTreeMap::new(), hidden_vaults: BTreeSet::new() }
    }
}

impl Settings {
    pub fn offers(&self, item: &str, vault: &str) -> bool {
        !self.hidden_vaults.contains(vault) && !self.keys.get(item).is_some_and(|k| k.off)
    }

    pub fn approval_for(&self, item: &str) -> Approval {
        self.keys.get(item).and_then(|k| k.approval).unwrap_or(self.approval)
    }

    /// Whether these settings offer no key that `old` didn't and no approval lasts longer: such a change needs no
    /// password.
    pub fn no_looser_than(&self, old: &Settings) -> bool {
        let lasting = |a: Approval| match a {
            Approval::EveryTime => 0,
            Approval::Minutes(n) => u64::from(n.max(1)),
            Approval::UntilAppQuits => u64::MAX - 1,
            Approval::UntilLocked => u64::MAX,
        };
        old.hidden_vaults.is_subset(&self.hidden_vaults)
            && lasting(self.approval) <= lasting(old.approval)
            && old.keys.keys().chain(self.keys.keys()).all(|k| {
                (!old.keys.get(k).is_some_and(|x| x.off) || self.keys.get(k).is_some_and(|x| x.off))
                    && lasting(self.approval_for(k)) <= lasting(old.approval_for(k))
            })
    }
}

/// The app that asked: a name alone could be another program's.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct App {
    pub name: String,
    pub pid: i32,
    /// When it started: PIDs are reused.
    pub started: u64,
}

/// Approvals given, per key and app. Locking forgets them.
#[derive(Default)]
pub struct Approvals {
    given: HashMap<(String, App), (Instant, Approval)>,
}

impl Approvals {
    /// Forwarded connections always ask: what's asking is on another computer.
    pub fn covers(&self, item: &str, app: &App, forwarded: bool, now: Instant, running: impl Fn(&App) -> bool) -> bool {
        if forwarded {
            return false;
        }
        let Some((at, lasts)) = self.given.get(&(item.to_string(), app.clone())) else { return false };
        if *lasts == Approval::EveryTime || !running(app) {
            return false;
        }
        match lasts {
            Approval::Minutes(n) => now >= *at && now < *at + Duration::from_secs(u64::from(*n) * 60),
            _ => true,
        }
    }

    pub fn record(&mut self, item: &str, app: &App, lasting: Approval, now: Instant) {
        let k = (item.to_string(), app.clone());
        if lasting == Approval::EveryTime {
            self.given.remove(&k);
        } else {
            self.given.insert(k, (now, lasting));
        }
    }

    pub fn end_all(&mut self) {
        self.given.clear();
    }
}

/// An agent request, for the activity log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// ISO 8601, UTC.
    pub date: String,
    pub key_name: String,
    pub client: String,
    pub purpose: String,
    pub allowed: bool,
}

pub const MAX_EVENTS: usize = 500;

/// What's kept on this device, sealed with the rest of the cache.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Saved {
    #[serde(default)]
    pub settings: Settings,
    #[serde(default)]
    pub activity: Vec<Event>,
}

/// Text from another program for a prompt: no control characters, at most `max` characters.
pub fn clean(text: &str, max: usize) -> String {
    let t: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let t = t.split_whitespace().collect::<Vec<_>>().join(" ");
    if t.chars().count() > max { format!("{}…", t.chars().take(max.saturating_sub(1)).collect::<String>()) } else { t }
}
