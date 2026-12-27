//! Quick Access, the pop-up opened by a shortcut from any app: which items it lists and in what order, which it
//! suggests for the app or website in front, and what typing a login into that app sends. The apps draw the
//! pop-up and own the system hooks; this decides. Checked against `tests/vectors/quick-vectors.json`.

use crate::payload::{ItemType, Payload, host};

/// How many rows the pop-up lists.
pub const LIMIT: usize = 50;
/// How many suggestions lead the list.
pub const MAX_SUGGESTED: usize = 5;

/// What's in front when the pop-up opens. Empty strings where the platform can't tell (Wayland gives no window).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Context {
    /// "firefox", "org.gnome.Terminal", "slack": the window's class, app ID or process name.
    pub app_id: String,
    pub window_title: String,
    /// The browser tab's address, from the window or the Pass extension.
    pub url: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Group {
    /// For the app or site in front.
    Suggested,
    Recent,
    Favorite,
    Other,
    /// While searching: one ranked list.
    Match,
}

impl Group {
    pub fn wire(self) -> &'static str {
        match self {
            Group::Suggested => "suggested",
            Group::Recent => "recent",
            Group::Favorite => "favorite",
            Group::Other => "other",
            Group::Match => "match",
        }
    }
}

/// One item to rank: its ID, payload and vault's name.
pub struct Candidate<'a> {
    pub id: &'a str,
    pub payload: &'a Payload,
    pub vault: &'a str,
}

/// A search split into its filters (`v:work`, `t:login`) and the words left over.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Query {
    pub text: String,
    pub vault: Option<String>,
    pub kind: Option<String>,
}

impl Query {
    pub fn parse(input: &str) -> Query {
        let mut q = Query::default();
        let mut words = vec![];
        for w in input.split_whitespace() {
            let lower = w.to_lowercase();
            if let Some(v) = lower.strip_prefix("v:").filter(|v| !v.is_empty()) {
                q.vault = Some(v.into());
            } else if let Some(t) = lower.strip_prefix("t:").filter(|t| !t.is_empty()) {
                q.kind = Some(t.into());
            } else {
                words.push(w);
            }
        }
        q.text = words.join(" ");
        q
    }

    fn admits(&self, c: &Candidate) -> bool {
        if let Some(v) = &self.vault
            && !c.vault.to_lowercase().starts_with(v.as_str())
        {
            return false;
        }
        if let Some(k) = &self.kind {
            let wire = c.payload.text("type").to_lowercase();
            let label = c.payload.item_type().map(|t| t.label().to_lowercase()).unwrap_or_default();
            if !wire.starts_with(k.as_str()) && !label.starts_with(k.as_str()) && !label.replace(' ', "").starts_with(k.as_str()) {
                return false;
            }
        }
        true
    }
}

/// The list for the pop-up: `(index into candidates, group)`, in order, at most [`LIMIT`].
///
/// Without search words: suggestions for the context, then recent items (most recent first), favourites, and the
/// rest by title. With them: one list, best match first.
pub fn rank(candidates: &[Candidate], query: &str, context: &Context, recents: &[String]) -> Vec<(usize, Group)> {
    let q = Query::parse(query);
    let admitted: Vec<usize> = (0..candidates.len()).filter(|i| q.admits(&candidates[*i])).collect();
    let by_title = |a: &usize, b: &usize| {
        let (x, y) = (&candidates[*a], &candidates[*b]);
        x.payload.display_title().to_lowercase().cmp(&y.payload.display_title().to_lowercase()).then_with(|| x.id.cmp(y.id))
    };
    if !q.text.trim().is_empty() {
        let mut scored: Vec<(u8, usize)> = admitted.iter().filter_map(|i| match_score(candidates[*i].payload, &q.text).map(|s| (s, *i))).collect();
        scored.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| by_title(&a.1, &b.1)));
        return scored.into_iter().take(LIMIT).map(|(_, i)| (i, Group::Match)).collect();
    }
    let mut out: Vec<(usize, Group)> = vec![];
    let mut taken = std::collections::HashSet::new();
    let mut suggested: Vec<(u8, usize)> = admitted.iter().filter_map(|i| suggest(candidates[*i].payload, context).map(|s| (s, *i))).collect();
    suggested.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| by_title(&a.1, &b.1)));
    for (_, i) in suggested.into_iter().take(MAX_SUGGESTED) {
        taken.insert(i);
        out.push((i, Group::Suggested));
    }
    for id in recents {
        if let Some(i) = admitted.iter().copied().find(|i| candidates[*i].id == id)
            && taken.insert(i)
        {
            out.push((i, Group::Recent));
        }
    }
    let mut favorites: Vec<usize> = admitted.iter().copied().filter(|i| candidates[*i].payload.favorite() && !taken.contains(i)).collect();
    favorites.sort_by(by_title);
    for i in favorites {
        taken.insert(i);
        out.push((i, Group::Favorite));
    }
    let mut rest: Vec<usize> = admitted.into_iter().filter(|i| !taken.contains(i)).collect();
    rest.sort_by(by_title);
    out.extend(rest.into_iter().map(|i| (i, Group::Other)));
    out.truncate(LIMIT);
    out
}

/// How well an item matches search words, lower is better: the title starts with them (0), a word of the title does
/// (1), a website's host does or contains them (2), anything else search covers (3).
pub fn match_score(p: &Payload, text: &str) -> Option<u8> {
    let needle = text.trim().to_lowercase();
    if needle.is_empty() {
        return Some(3);
    }
    let title = p.display_title().to_lowercase();
    if title.starts_with(&needle) {
        return Some(0);
    }
    if title.split(|c: char| !c.is_alphanumeric()).any(|w| !w.is_empty() && w.starts_with(&needle)) {
        return Some(1);
    }
    if p.urls().iter().any(|u| host(u).to_lowercase().contains(&needle)) {
        return Some(2);
    }
    p.matches(&needle).then_some(3)
}

/// Whether an item belongs to what's in front, lower is better: the tab's site exactly (0), the same site under
/// another name (1), the app by the item's "apps" list (2), or the item's title named in the window title (3).
pub fn suggest(p: &Payload, context: &Context) -> Option<u8> {
    let tab = host(&context.url).to_lowercase();
    if !tab.is_empty() && context.url.contains('.') {
        let mut best = None;
        for u in p.urls() {
            let h = host(u).to_lowercase();
            if h.is_empty() {
                continue;
            }
            if h == tab {
                return Some(0);
            }
            if site(&h) == site(&tab) {
                best = Some(1);
            }
        }
        if best.is_some() {
            return best;
        }
    }
    let app = context.app_id.trim().to_lowercase();
    if !app.is_empty() && apps(p).iter().any(|a| app == *a || app.rsplit('.').next() == Some(a.as_str())) {
        return Some(2);
    }
    let window = context.window_title.to_lowercase();
    let title = p.display_title().to_lowercase();
    if title.chars().count() >= 3 && title != "untitled" && contains_words(&window, &title) {
        return Some(3);
    }
    None
}

/// The apps an item is for (its optional `apps` list), lower case.
pub fn apps(p: &Payload) -> Vec<String> {
    p.0.get("apps").and_then(serde_json::Value::as_array).map(|a| a.iter().filter_map(|v| v.as_str()).map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty()).collect()).unwrap_or_default()
}

/// Whether `phrase` appears in `text` as whole words.
fn contains_words(text: &str, phrase: &str) -> bool {
    let mut from = 0;
    while let Some(at) = text[from..].find(phrase) {
        let start = from + at;
        let end = start + phrase.len();
        let before = text[..start].chars().next_back().is_none_or(|c| !c.is_alphanumeric());
        let after = text[end..].chars().next().is_none_or(|c| !c.is_alphanumeric());
        if before && after {
            return true;
        }
        from = start + phrase.len().max(1);
        if from >= text.len() {
            break;
        }
    }
    false
}

/// Second-level names under which a site sits one label deeper (`example.co.uk`).
const SHARED_SUFFIXES: &[&str] = &["co.uk", "org.uk", "ac.uk", "gov.uk", "co.in", "org.in", "net.in", "gov.in", "ac.in", "com.au", "net.au", "org.au", "co.nz", "co.jp", "com.br", "com.mx", "co.za", "com.sg", "com.tr", "com.cn"];

/// The site a host belongs to: `gist.github.com` → `github.com`, `www.bbc.co.uk` → `bbc.co.uk`. IP addresses and
/// single names stay as they are.
pub fn site(h: &str) -> String {
    let h = h.trim_end_matches('.').to_lowercase();
    if h.parse::<std::net::IpAddr>().is_ok() || h.starts_with('[') {
        return h;
    }
    let labels: Vec<&str> = h.split('.').collect();
    if labels.len() <= 2 {
        return h;
    }
    let last_two = labels[labels.len() - 2..].join(".");
    let keep = if SHARED_SUFFIXES.contains(&last_two.as_str()) { 3 } else { 2 };
    labels[labels.len().saturating_sub(keep)..].join(".")
}

// ─── Typing a login ──────────────────────────────────────────────────────────

/// One step of typing into the app in front.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// A field's value, by key: `username`, `password`, `totp` (the current code), a type field, or `field:<label>`.
    Field(String),
    /// Literal text from the item's own sequence.
    Text(String),
    Tab,
    Enter,
    /// A pause, in milliseconds (at most 10 s).
    Delay(u32),
}

/// What typing a login sends, and whether the window in front belongs to the item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FillPlan {
    pub steps: Vec<Step>,
    /// The front window matches the item's website, app or title. If not, the app asks before typing.
    pub window_matches: bool,
}

/// The sequence for an item: its own `autotype` field if it has one (KeePass style, like
/// `{USERNAME}{TAB}{PASSWORD}{ENTER}`), else username, Tab, password, Enter, leaving out what the item lacks. None
/// for an item with nothing to type.
pub fn fill_plan(p: &Payload, context: &Context) -> Option<FillPlan> {
    let custom = p.text("autotype").trim();
    let steps = if !custom.is_empty() {
        parse_sequence(custom)
    } else {
        let user_key = match p.item_type() {
            Some(ItemType::EmailAccount) if p.text("username").is_empty() => "email",
            _ => "username",
        };
        let has = |k: &str| !p.text(k).is_empty();
        let mut steps = vec![];
        if has(user_key) {
            steps.push(Step::Field(user_key.into()));
            if has("password") {
                steps.push(Step::Tab);
            }
        }
        if has("password") {
            steps.push(Step::Field("password".into()));
        }
        if steps.is_empty() && has("totp") {
            steps.push(Step::Field("totp".into()));
        }
        if !steps.is_empty() {
            steps.push(Step::Enter);
        }
        steps
    };
    if steps.iter().all(|s| matches!(s, Step::Tab | Step::Enter | Step::Delay(_))) {
        return None;
    }
    Some(FillPlan { steps, window_matches: suggest(p, context).is_some() })
}

/// `{USERNAME}{TAB}{PASSWORD}{ENTER}`, `{TOTP}`, `{DELAY 500}`, `{FIELD:PIN}`, `{{}` / `{}}` for braces; anything
/// else is typed as it stands.
pub fn parse_sequence(text: &str) -> Vec<Step> {
    let mut steps = vec![];
    let mut literal = String::new();
    let mut rest = text;
    let flush = |literal: &mut String, steps: &mut Vec<Step>| {
        if !literal.is_empty() {
            steps.push(Step::Text(std::mem::take(literal)));
        }
    };
    while let Some(open) = rest.find('{') {
        literal.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        // {{} and {}} are braces
        let close = if after.starts_with('{') || after.starts_with('}') { after[1..].find('}').map(|c| c + 1) } else { after.find('}') };
        let Some(close) = close else {
            literal.push_str(&rest[open..]);
            rest = "";
            break;
        };
        let token = &after[..close];
        rest = &after[close + 1..];
        let upper = token.trim().to_uppercase();
        let step = match upper.as_str() {
            "{" => {
                literal.push('{');
                continue;
            }
            "}" => {
                literal.push('}');
                continue;
            }
            "USERNAME" | "USER" => Step::Field("username".into()),
            "PASSWORD" => Step::Field("password".into()),
            "EMAIL" => Step::Field("email".into()),
            "TOTP" | "OTP" => Step::Field("totp".into()),
            "TAB" => Step::Tab,
            "ENTER" => Step::Enter,
            _ if upper.starts_with("DELAY") => Step::Delay(upper[5..].trim().trim_start_matches('=').trim().parse::<u32>().unwrap_or(300).min(10_000)),
            _ if upper.starts_with("FIELD:") => Step::Field(format!("field:{}", token.trim()[6..].trim())),
            _ => {
                literal.push('{');
                literal.push_str(token);
                literal.push('}');
                continue;
            }
        };
        flush(&mut literal, &mut steps);
        steps.push(step);
    }
    literal.push_str(rest);
    flush(&mut literal, &mut steps);
    steps
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn payload(v: Value) -> Payload {
        Payload::from_value(v).unwrap()
    }

    #[test]
    fn sites_and_sequences() {
        assert_eq!(site("gist.github.com"), "github.com");
        assert_eq!(site("www.bbc.co.uk"), "bbc.co.uk");
        assert_eq!(site("192.168.1.1"), "192.168.1.1");
        assert_eq!(site("localhost"), "localhost");
        assert_eq!(
            parse_sequence("{USERNAME}{TAB}{DELAY 200}{PASSWORD}{ENTER}"),
            vec![Step::Field("username".into()), Step::Tab, Step::Delay(200), Step::Field("password".into()), Step::Enter]
        );
        assert_eq!(parse_sequence("a{{}b{}}{FIELD:PIN}{nope}"), vec![Step::Text("a{b}".into()), Step::Field("field:PIN".into()), Step::Text("{nope}".into())]);
        assert!(contains_words("github · mozilla firefox", "github"));
        assert!(!contains_words("githubber", "github"));
    }

    #[test]
    fn plans_leave_out_what_an_item_lacks() {
        let ctx = Context { url: "https://github.com/login".into(), ..Default::default() };
        let login = payload(json!({"type": "login", "title": "GitHub", "username": "alex", "password": "pw", "urls": ["https://github.com"]}));
        assert_eq!(fill_plan(&login, &ctx).unwrap(), FillPlan { steps: vec![Step::Field("username".into()), Step::Tab, Step::Field("password".into()), Step::Enter], window_matches: true });
        let pin_only = payload(json!({"type": "login", "title": "Router", "password": "pw"}));
        assert_eq!(fill_plan(&pin_only, &ctx).unwrap(), FillPlan { steps: vec![Step::Field("password".into()), Step::Enter], window_matches: false });
        assert!(fill_plan(&payload(json!({"type": "note", "title": "n"})), &ctx).is_none());
    }

    /// The shared vectors: the same items, searches and windows give the same order on every app.
    #[test]
    fn vectors() {
        let v: Value = serde_json::from_str(include_str!("../tests/vectors/quick-vectors.json")).unwrap();
        let items: Vec<(String, Payload, String)> = v["items"].as_array().unwrap().iter().map(|i| (i["id"].as_str().unwrap().to_string(), payload(i["payload"].clone()), i["vault"].as_str().unwrap().to_string())).collect();
        let candidates: Vec<Candidate> = items.iter().map(|(id, p, vault)| Candidate { id, payload: p, vault }).collect();
        for case in v["rank"].as_array().unwrap() {
            let ctx = Context {
                app_id: case["context"]["app_id"].as_str().unwrap_or("").into(),
                window_title: case["context"]["window_title"].as_str().unwrap_or("").into(),
                url: case["context"]["url"].as_str().unwrap_or("").into(),
            };
            let recents: Vec<String> = case["recents"].as_array().map(|a| a.iter().map(|r| r.as_str().unwrap().to_string()).collect()).unwrap_or_default();
            let got: Vec<String> = rank(&candidates, case["query"].as_str().unwrap(), &ctx, &recents).iter().map(|(i, g)| format!("{}:{}", g.wire(), candidates[*i].id)).collect();
            let want: Vec<String> = case["expect"].as_array().unwrap().iter().map(|e| e.as_str().unwrap().to_string()).collect();
            assert_eq!(got, want, "{}", case["name"]);
        }
        for case in v["fill"].as_array().unwrap() {
            let p = &items.iter().find(|(id, ..)| id == case["item"].as_str().unwrap()).unwrap().1;
            let ctx = Context { app_id: case["context"]["app_id"].as_str().unwrap_or("").into(), window_title: case["context"]["window_title"].as_str().unwrap_or("").into(), url: case["context"]["url"].as_str().unwrap_or("").into() };
            let plan = fill_plan(p, &ctx);
            let got: Value = match plan {
                None => Value::Null,
                Some(plan) => json!({
                    "steps": plan.steps.iter().map(|s| match s { Step::Field(k) => format!("field:{k}").replace("field:field:", "field:"), Step::Text(t) => format!("text:{t}"), Step::Tab => "tab".into(), Step::Enter => "enter".into(), Step::Delay(ms) => format!("delay:{ms}") }).collect::<Vec<_>>(),
                    "window_matches": plan.window_matches,
                }),
            };
            assert_eq!(got, case["expect"], "{}", case["name"]);
        }
    }
}
