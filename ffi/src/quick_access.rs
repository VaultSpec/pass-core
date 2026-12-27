//! Quick Access for the apps: the pop-up's list, an item's preview, a field's value to copy, and the keystrokes for
//! typing a login. The order and suggestions come from `pass_core::quickaccess`, so every app lists the same items
//! the same way. Recent items are kept here, in memory, and forgotten on lock.

use pass_core::payload::{FieldKind, Payload, host};
use pass_core::quickaccess::{self as qa, Candidate, Context, Group, Step};

use crate::share::ItemUse;
use crate::{ItemSummary, PassApp, PassError, R, State, locked, summary, totp_code};

/// How many recent items Quick Access remembers.
const RECENTS: usize = 20;
/// How long a browser's report of its active tab counts, in seconds.
const TAB_SECONDS: u64 = 10 * 60;

/// What's in front when the pop-up opens; empty strings where the system can't tell.
#[derive(uniffi::Record, Clone, Debug, Default, PartialEq, Eq)]
pub struct QuickContext {
    /// The window's class, app ID or process name: "firefox", "org.gnome.Terminal".
    pub app_id: String,
    pub window_title: String,
    /// The browser tab's address, if the app knows it. Empty: the Pass extension's last report is used.
    pub url: String,
}

#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuickGroup {
    Suggested,
    Recent,
    Favorite,
    Other,
    /// While searching.
    Match,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct QuickRow {
    pub item: ItemSummary,
    pub group: QuickGroup,
    pub vault_name: String,
}

#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuickFieldKind {
    Text,
    /// Hidden until copied or shown in large type.
    Concealed,
    Url,
    /// The one-time code: copy reads the current code.
    Code,
}

/// A field the preview shows, with its action key for [`PassApp::quick_value`].
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct QuickField {
    /// `username`, `password`, `totp`, a type field's key, `url:0`, or `field:<id>` for a custom field.
    pub key: String,
    pub label: String,
    /// The value to show; None for concealed fields and codes.
    pub value: Option<String>,
    pub kind: QuickFieldKind,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct QuickDetail {
    pub item: ItemSummary,
    pub vault_name: String,
    pub fields: Vec<QuickField>,
    /// The item has something to type (a username, password or code).
    pub can_fill: bool,
}

#[derive(uniffi::Enum, Clone, Debug, PartialEq, Eq)]
pub enum QuickStep {
    Text { text: String },
    Tab,
    Enter,
    Delay { ms: u32 },
}

/// The keystrokes for typing a login, values filled in.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct QuickFill {
    pub steps: Vec<QuickStep>,
    /// The window in front belongs to the item. If not, ask before typing.
    pub window_matches: bool,
}

const BROWSERS: &[&str] = &["firefox", "librewolf", "waterfox", "zen", "chrome", "google-chrome", "chromium", "brave", "brave-browser", "microsoft-edge", "msedge", "vivaldi", "opera", "epiphany", "falkon", "safari"];

fn is_browser(app_id: &str) -> bool {
    let a = app_id.to_lowercase();
    let last = a.rsplit(['.', '/', '\\']).next().unwrap_or(&a).trim_end_matches(".exe").to_string();
    BROWSERS.iter().any(|b| last == *b || last.starts_with(&format!("{b}-")))
}

fn vault_name(s: &State, vault_id: &str) -> String {
    s.opened.vaults.iter().find(|v| v.id == vault_id).and_then(|v| v.metadata["name"].as_str()).map(str::trim).filter(|n| !n.is_empty()).unwrap_or("Vault").into()
}

fn group(g: Group) -> QuickGroup {
    match g {
        Group::Suggested => QuickGroup::Suggested,
        Group::Recent => QuickGroup::Recent,
        Group::Favorite => QuickGroup::Favorite,
        Group::Other => QuickGroup::Other,
        Group::Match => QuickGroup::Match,
    }
}

/// The preview's fields, in the item type's order, then websites, then custom fields.
fn fields_of(p: &Payload) -> Vec<QuickField> {
    let mut out = vec![];
    if let Some(t) = p.item_type() {
        for spec in t.fields() {
            let value = p.text(spec.key);
            if value.trim().is_empty() {
                continue;
            }
            let kind = match spec.kind {
                FieldKind::Totp => QuickFieldKind::Code,
                k if k.is_secret() => QuickFieldKind::Concealed,
                FieldKind::Url => QuickFieldKind::Url,
                _ => QuickFieldKind::Text,
            };
            let shown = matches!(kind, QuickFieldKind::Text | QuickFieldKind::Url).then(|| value.to_string());
            out.push(QuickField { key: spec.key.into(), label: spec.label.into(), value: shown, kind });
        }
    }
    for (i, u) in p.urls().iter().enumerate() {
        out.push(QuickField { key: format!("url:{i}"), label: if i == 0 { "Website".into() } else { format!("Website {}", i + 1) }, value: Some(u.to_string()), kind: QuickFieldKind::Url });
    }
    for f in p.custom_fields() {
        if f.value.trim().is_empty() {
            continue;
        }
        let k = FieldKind::from_wire(&f.kind);
        let kind = match k {
            FieldKind::Totp => QuickFieldKind::Code,
            k if k.is_secret() => QuickFieldKind::Concealed,
            FieldKind::Url => QuickFieldKind::Url,
            _ => QuickFieldKind::Text,
        };
        let shown = matches!(kind, QuickFieldKind::Text | QuickFieldKind::Url).then(|| f.value.clone());
        out.push(QuickField { key: format!("field:{}", f.id), label: f.label.clone(), value: shown, kind });
    }
    out
}

/// A field's value by its action key; the current code for a one-time code field.
fn value_of(p: &Payload, key: &str) -> Option<String> {
    let code = |secret: &str| totp_code(secret.into()).map(|c| c.code);
    if let Some(i) = key.strip_prefix("url:") {
        return p.urls().get(i.parse::<usize>().ok()?).map(|u| u.to_string());
    }
    if let Some(rest) = key.strip_prefix("field:") {
        let f = p.custom_fields().into_iter().find(|f| f.id == rest || f.label.eq_ignore_ascii_case(rest))?;
        return if FieldKind::from_wire(&f.kind) == FieldKind::Totp { code(&f.value) } else { Some(f.value) };
    }
    let kind = p.item_type().and_then(|t| t.fields().iter().find(|s| s.key == key).map(|s| s.kind));
    let raw = p.text(key);
    if raw.is_empty() {
        return None;
    }
    if key == "totp" || kind == Some(FieldKind::Totp) { code(raw) } else { Some(raw.into()) }
}

impl PassApp {
    /// The context with the browser's tab filled in when the app couldn't tell and a browser may be in front.
    fn quick_context(&self, c: &QuickContext) -> Context {
        let mut url = c.url.trim().to_string();
        if url.is_empty() && (c.app_id.trim().is_empty() || is_browser(&c.app_id))
            && let Some((tab, when)) = self.control.active_tab()
            && pass_core::control::now().saturating_sub(when) <= TAB_SECONDS
        {
            url = tab;
        }
        Context { app_id: c.app_id.trim().into(), window_title: c.window_title.trim().into(), url }
    }

    fn note_use(&self, item_id: &str) {
        let mut s = self.guard();
        s.recents.retain(|r| r != item_id);
        s.recents.insert(0, item_id.into());
        s.recents.truncate(RECENTS);
        drop(s);
        self.report_item_use(item_id.into(), ItemUse::Copied);
    }

    fn quick_item(&self, item_id: &str) -> R<(pass_core::store::OpenItem, Payload, String)> {
        let s = self.guard();
        locked(&s)?;
        let item = s.opened.items.iter().find(|i| i.id == item_id).ok_or(PassError::NotFound { what: "item".into() })?.clone();
        let p = Payload::from_value(item.payload.clone()).ok_or(PassError::NotFound { what: "item".into() })?;
        let vault = vault_name(&s, &item.vault_id);
        Ok((item, p, vault))
    }
}

#[uniffi::export]
impl PassApp {
    /// The pop-up's list: suggestions for what's in front, recent items, favourites, then the rest; or, with search
    /// words, the best matches. `v:` and `t:` filter by vault and type. At most 50 rows.
    pub fn quick_results(&self, query: String, context: QuickContext) -> R<Vec<QuickRow>> {
        let ctx = self.quick_context(&context);
        let s = self.guard();
        locked(&s)?;
        let items: Vec<(&pass_core::store::OpenItem, Payload, String)> =
            s.opened.items.iter().filter_map(|i| Some((i, Payload::from_value(i.payload.clone())?, vault_name(&s, &i.vault_id)))).collect();
        let candidates: Vec<Candidate> = items.iter().map(|(i, p, v)| Candidate { id: &i.id, payload: p, vault: v }).collect();
        Ok(qa::rank(&candidates, &query, &ctx, &s.recents)
            .into_iter()
            .map(|(i, g)| QuickRow { item: summary(items[i].0, &items[i].1), group: group(g), vault_name: items[i].2.clone() })
            .collect())
    }

    /// What the preview shows for an item. Concealed values are left out until copied.
    pub fn quick_detail(&self, item_id: String) -> R<QuickDetail> {
        let (item, p, vault_name) = self.quick_item(&item_id)?;
        let can_fill = qa::fill_plan(&p, &Context::default()).is_some();
        Ok(QuickDetail { item: summary(&item, &p), vault_name, fields: fields_of(&p), can_fill })
    }

    /// A field's value to copy, by a [`QuickField`]'s key (the current code for `totp`). Counts as using the item.
    pub fn quick_value(&self, item_id: String, key: String) -> R<String> {
        let (_, p, _) = self.quick_item(&item_id)?;
        let value = value_of(&p, &key).ok_or(PassError::NotFound { what: "field".into() })?;
        self.note_use(&item_id);
        Ok(value)
    }

    /// The keystrokes for typing the item's login into the window in front, values filled in; None if it has
    /// nothing to type. Check `window_matches` before typing. Counts as using the item.
    pub fn quick_fill(&self, item_id: String, context: QuickContext) -> R<Option<QuickFill>> {
        let ctx = self.quick_context(&context);
        let (_, p, _) = self.quick_item(&item_id)?;
        let Some(plan) = qa::fill_plan(&p, &ctx) else { return Ok(None) };
        let mut steps = vec![];
        for step in plan.steps {
            steps.push(match step {
                Step::Field(key) => QuickStep::Text { text: value_of(&p, &key).ok_or(PassError::NotFound { what: format!("the item's {key}") })? },
                Step::Text(text) => QuickStep::Text { text },
                Step::Tab => QuickStep::Tab,
                Step::Enter => QuickStep::Enter,
                Step::Delay(ms) => QuickStep::Delay { ms },
            });
        }
        self.note_use(&item_id);
        Ok(Some(QuickFill { steps, window_matches: plan.window_matches }))
    }

    /// The main window used an item (copied, opened a website): it moves to Recent in Quick Access too.
    pub fn note_item_used(&self, item_id: String) {
        if self.guard().unlocked.is_some() {
            let mut s = self.guard();
            s.recents.retain(|r| r != &item_id);
            s.recents.insert(0, item_id);
            s.recents.truncate(RECENTS);
        }
    }

    /// The host Quick Access would match for a context, for showing "Suggested for github.com".
    pub fn quick_context_site(&self, context: QuickContext) -> Option<String> {
        let ctx = self.quick_context(&context);
        let h = host(&ctx.url);
        (!h.is_empty() && ctx.url.contains('.')).then_some(h)
    }
}
