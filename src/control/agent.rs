//! Coding agents through `vsp mcp`: what you've shared with them, how long an approval lasts, and what each request
//! would touch (a port of the Mac's AgentAccess and AgentRequests). Nothing is visible to an agent until a grant says
//! so, and SSH private keys and one-time-code setups never leave Pass this way.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::env::{self, EnvVariable, SecretKind, SecretRef};
use crate::payload::{FieldKind, ItemType};

use super::data::{ControlData, Item, resolve_failure};
use super::{Answer, Code, Failure, Method, Params, Resolved, Variable, clean};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentParams {
    /// The agent's stated reason: shown as a quote, never used to decide anything.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keys: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub length: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replace: Option<bool>,
    /// For create_env: keys to generate, and their kinds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generate: Option<BTreeMap<String, String>>,
    /// For runs and file writes: what vsp will do with the values, shown in the prompt.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purpose: Option<Purpose>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    Read,
    File,
    Run,
}

/// An item as `list_secrets` shows it: names, never values.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentItem {
    #[serde(rename = "ref")]
    pub reference: String,
    pub title: String,
    pub vault: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub fields: Vec<String>,
    /// "read" or "read-write".
    pub access: String,
}

/// The program that started `vsp mcp`, worked out by the app from the processes, never from what it says.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AgentClient {
    /// What a grant names: "agent:claude", or "path:/usr/bin/…" for other programs.
    pub key: String,
    pub name: String,
    /// A coding agent Pass recognises by its program. Linux has no code signatures, so this is about the program's
    /// name and path only.
    pub verified: bool,
    pub detail: String,
}

/// How long approving an agent's request lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum AgentApproval {
    /// Asks every time.
    Each,
    /// Until the agent's MCP connection ends. The default.
    Session,
    Hours { hours: u32 },
    /// Never asks while Pass is unlocked. Only honoured in vaults marked as development vaults.
    WhileUnlocked,
}

/// Access you've given agents to one vault or one item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentGrant {
    pub id: String,
    pub vault_id: String,
    /// None: every item in the vault.
    #[serde(default)]
    pub item_id: Option<String>,
    /// Client keys; None is any client.
    #[serde(default)]
    pub clients: Option<BTreeSet<String>>,
    #[serde(default)]
    pub write: bool,
    #[serde(default = "session")]
    pub approval: AgentApproval,
}

fn session() -> AgentApproval {
    AgentApproval::Session
}

impl AgentGrant {
    pub fn allows(&self, client: &AgentClient) -> bool {
        self.clients.as_ref().is_none_or(|c| c.contains(&client.key))
    }
}

/// Everything you've decided about agents. Nothing is visible until a grant says so.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentState {
    pub grants: Vec<AgentGrant>,
    pub development_vaults: BTreeSet<String>,
    /// Clients that have connected, so a grant can name them.
    pub clients: Vec<AgentClient>,
}

impl AgentState {
    /// The grant that applies to an item. Grants on the item itself decide alone, so they can narrow a vault's; with
    /// several, read and write wins.
    pub fn grant_for(&self, item: &Item, client: &AgentClient) -> Option<&AgentGrant> {
        let own: Vec<&AgentGrant> = self.grants.iter().filter(|g| g.item_id.as_deref() == Some(item.id.as_str()) && g.vault_id == item.vault_id).collect();
        if !own.is_empty() {
            return best(own.into_iter().filter(|g| g.allows(client)));
        }
        self.grant_for_vault(&item.vault_id, client)
    }

    pub fn grant_for_vault(&self, id: &str, client: &AgentClient) -> Option<&AgentGrant> {
        best(self.grants.iter().filter(|g| g.item_id.is_none() && g.vault_id == id && g.allows(client)))
    }

    /// `while_unlocked` outside a development vault falls back to once per session.
    pub fn approval(&self, grant: &AgentGrant) -> AgentApproval {
        if grant.approval == AgentApproval::WhileUnlocked && !self.development_vaults.contains(&grant.vault_id) { AgentApproval::Session } else { grant.approval }
    }

    /// The vault as this client may see it: everything else is as if it didn't exist.
    pub fn visible(&self, data: &ControlData, client: &AgentClient) -> ControlData {
        let items: Vec<Item> = data.items.iter().filter(|i| self.grant_for(i, client).is_some()).cloned().collect();
        let ids: HashSet<&str> = items.iter().map(|i| i.vault_id.as_str()).collect();
        let vaults = data.vaults.iter().filter(|v| ids.contains(v.id.as_str()) || self.grant_for_vault(&v.id, client).is_some()).cloned().collect();
        ControlData { vaults, items }
    }

    /// Remembers a client that connected (at most 50).
    pub fn note_client(&mut self, client: &AgentClient) -> bool {
        if self.clients.contains(client) {
            return false;
        }
        self.clients.retain(|c| c.key != client.key);
        self.clients.push(client.clone());
        let over = self.clients.len().saturating_sub(50);
        self.clients.drain(..over);
        true
    }
}

fn best<'a>(grants: impl Iterator<Item = &'a AgentGrant>) -> Option<&'a AgentGrant> {
    let all: Vec<&AgentGrant> = grants.collect();
    all.iter().find(|g| g.write).or(all.first()).copied()
}

/// Approvals given so far, in memory only. Keyed by item and by read or write, so approving one item or a read never
/// covers another item or a write.
#[derive(Debug, Default)]
pub struct AgentApprovals {
    sessions: HashSet<(u64, String, bool)>,
    timed: HashMap<(String, String, bool), u64>,
    denials: HashMap<u64, u32>,
}

pub const MAX_DENIALS: u32 = 3;

impl AgentApprovals {
    pub fn covers(&self, target: &str, write: bool, approval: AgentApproval, client: &AgentClient, connection: u64, now: u64) -> bool {
        match approval {
            AgentApproval::Each => false,
            AgentApproval::Session => self.sessions.contains(&(connection, target.into(), write)),
            AgentApproval::Hours { .. } => self.timed.get(&(client.key.clone(), target.into(), write)).is_some_and(|until| *until > now),
            AgentApproval::WhileUnlocked => true,
        }
    }

    pub fn record(&mut self, target: &str, write: bool, approval: AgentApproval, client: &AgentClient, connection: u64, now: u64) {
        self.denials.remove(&connection);
        match approval {
            AgentApproval::Each | AgentApproval::WhileUnlocked => {}
            AgentApproval::Session => {
                self.sessions.insert((connection, target.into(), write));
            }
            AgentApproval::Hours { hours } => {
                self.timed.insert((client.key.clone(), target.into(), write), now + u64::from(hours.clamp(1, 24)) * 3600);
            }
        }
    }

    /// After a few refusals in a row a connection can't prompt any more, so an agent can't wear you down.
    pub fn denied(&mut self, connection: u64) {
        *self.denials.entry(connection).or_default() += 1;
    }

    pub fn blocked(&self, connection: u64) -> bool {
        self.denials.get(&connection).is_some_and(|n| *n >= MAX_DENIALS)
    }

    pub fn end(&mut self, connection: u64) {
        self.sessions.retain(|s| s.0 != connection);
        self.denials.remove(&connection);
    }

    pub fn end_all(&mut self) {
        *self = AgentApprovals::default();
    }
}

/// One line of the activity log. Names only, never a value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentEvent {
    pub date: String,
    pub client: String,
    pub action: String,
    pub item: String,
    pub fields: Vec<String>,
    pub allowed: bool,
}

pub const MAX_EVENTS: usize = 500;

/// What an agent's request would touch: the facts for the prompt, the grant check and the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// What approvals are kept by: an item ID, or "new:<vault>" for a new item.
    pub key: String,
    pub name: String,
    pub vault: String,
    pub fields: Vec<String>,
    pub approval: AgentApproval,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentPlan {
    pub verb: String,
    pub targets: Vec<Target>,
    pub write: bool,
    /// Asks whatever was approved before.
    pub always_asks: bool,
    /// Needs no approval: names or public keys only.
    pub free: bool,
}

impl AgentPlan {
    /// The prompt: facts first, then the agent's words as a quote. Reads after "VaultSpec Pass wants to ".
    pub fn prompt(&self, client: &AgentClient, reason: Option<&str>, detail: Option<&str>) -> String {
        let what = self
            .targets
            .iter()
            .map(|t| {
                let names = t.fields.iter().take(3).map(|f| clean(f, 40)).collect::<Vec<_>>().join(", ");
                let more = if t.fields.len() > 3 { format!(" and {} more", t.fields.len() - 3) } else { String::new() };
                let lead = if names.is_empty() { String::new() } else { format!("{names}{more} in ") };
                format!("{lead}“{}” ({})", clean(&t.name, 50), clean(&t.vault, 30))
            })
            .collect::<Vec<_>>()
            .join("; ");
        let who = if client.key == "unknown" {
            "an unknown program".to_string()
        } else if client.verified {
            clean(&client.name, 40)
        } else {
            format!("{} (a program Pass doesn't recognise)", clean(&client.name, 40))
        };
        let mut text = format!("let {who} {} {what}", self.verb);
        if let Some(d) = detail.filter(|d| !d.is_empty()) {
            text += &format!(": {}", clean(d, 200));
        }
        if let Some(r) = reason.filter(|r| !r.is_empty()) {
            text += &format!(".\n\nThe agent says: “{}”", clean(r, 140));
        }
        text
    }
}

/// What to do once a request is approved.
#[derive(Debug, Clone)]
pub enum Outcome {
    Answer(Answer),
    /// Save this payload (in place of `existing`, or new in `vault_id`), then answer with the saved item's row.
    Save { existing: Option<Item>, vault_id: String, payload: crate::payload::Payload, answer: Answer },
}

type R<T> = Result<T, Failure>;

fn invalid(m: impl Into<String>) -> Failure {
    Failure::new(Code::Invalid, m)
}

/// Answers agent requests from what the client may see. Plans first (for the prompt), then, after approval, is asked
/// again against the vault as it is by then.
pub struct AgentData<'a> {
    pub state: &'a AgentState,
    pub client: &'a AgentClient,
    pub data: ControlData,
}

impl<'a> AgentData<'a> {
    pub fn new(state: &'a AgentState, client: &'a AgentClient, all: &ControlData) -> AgentData<'a> {
        AgentData { state, client, data: state.visible(all, client) }
    }

    /// Values that never leave Pass this way, whatever the grant: SSH private keys and one-time-code setups.
    pub fn withheld(item: &Item, field: &str) -> bool {
        let p = &item.payload;
        if p.item_type() == Some(ItemType::SshKey) {
            return field != "public_key";
        }
        if let Some(spec) = p.item_type().and_then(|t| t.fields().iter().find(|s| s.key == field)) {
            return spec.kind == FieldKind::Totp;
        }
        p.custom_fields().iter().any(|c| (c.label == field || c.id == field) && FieldKind::from_wire(&c.kind) == FieldKind::Totp)
    }

    fn grant(&self, item: &Item, write: bool) -> R<&AgentGrant> {
        let grant = self.state.grant_for(item, self.client).ok_or_else(|| Failure::new(Code::NotFound, "No item like that is shared with this agent."))?;
        if write && !grant.write {
            return Err(Failure::new(Code::ReadOnly, format!("Agents can only read “{}”. Allow changes in Pass ▸ Settings ▸ Developer.", item.payload.display_title())));
        }
        Ok(grant)
    }

    fn target(&self, item: &Item, fields: Vec<String>, write: bool) -> R<Target> {
        let grant = self.grant(item, write)?;
        Ok(Target { key: item.id.clone(), name: item.payload.display_title(), vault: self.data.vault_name(&item.vault_id), fields, approval: self.state.approval(grant) })
    }

    fn item(&self, params: &Params) -> R<&Item> {
        let name = params.item.as_deref().ok_or_else(|| invalid("Name an item: vs://vault/item."))?;
        self.data.item(params.vault.as_deref(), name)
    }

    fn environment(&self, params: &Params) -> R<&Item> {
        let item = self.item(params)?;
        if !env::is_environment(&item.payload) {
            return Err(invalid(format!("“{}” isn't an Environment item. Use get_secret for it.", item.payload.display_title())));
        }
        Ok(item)
    }

    pub fn list(&self) -> Vec<AgentItem> {
        let mut out: Vec<AgentItem> = self
            .data
            .items
            .iter()
            .map(|item| {
                let p = &item.payload;
                let mut names: Vec<String> = if env::is_environment(p) { p.variables().into_iter().map(|v| v.key).collect() } else { vec![] };
                names.extend(p.filled_fields().into_iter().map(|(s, _)| s.key.to_string()));
                names.extend(p.custom_fields().into_iter().map(|c| if c.label.is_empty() { c.id } else { c.label }));
                if !p.notes().is_empty() {
                    names.push("notes".into());
                }
                let vault = self.data.vault_name(&item.vault_id);
                AgentItem {
                    reference: SecretRef::item_text(&vault, p.title()),
                    title: p.display_title(),
                    kind: p.type_wire(),
                    fields: names.into_iter().filter(|n| !Self::withheld(item, n)).collect(),
                    access: if self.state.grant_for(item, self.client).is_some_and(|g| g.write) { "read-write".into() } else { "read".into() },
                    vault,
                }
            })
            .collect();
        out.sort_by(|a, b| (&a.vault, a.title.to_lowercase()).cmp(&(&b.vault, b.title.to_lowercase())));
        out
    }

    /// Exactly the items the references name, with the fields. Withheld fields are refused here.
    fn locate(&self, refs: &[String]) -> R<Vec<(Item, String, String, env::Resolved)>> {
        let (vaults, items) = self.data.ref_parts();
        let mut out = vec![];
        for text in refs {
            let parsed = SecretRef::parse(text).map_err(|_| invalid(format!("“{text}” isn't a reference like vs://vault/item/field.")))?;
            let found = parsed.resolve(&vaults, &items).map_err(|e| resolve_failure(&e))?;
            let item = self.data.items.iter().find(|i| i.id == found.item_id).ok_or_else(|| Failure::new(Code::NotFound, "No such item."))?;
            // Checked by the name the field resolved to, and against the stored seed, however it was asked for.
            let seed = item.payload.text("totp");
            if Self::withheld(item, &found.field_name) || (!seed.is_empty() && found.value == seed) {
                return Err(Failure::new(Code::NotAllowed, "Pass never gives agents SSH private keys or one-time code setups. Use ssh_public_key or get_totp."));
            }
            out.push((item.clone(), found.field_name.clone(), text.clone(), found));
        }
        Ok(out)
    }

    fn keys(item: &Item, wanted: Option<&Vec<String>>) -> R<Vec<String>> {
        let all: Vec<String> = item.payload.variables().into_iter().map(|v| v.key).collect();
        let Some(wanted) = wanted.filter(|w| !w.is_empty()) else { return Ok(all) };
        let missing: Vec<&String> = wanted.iter().filter(|k| !all.contains(k)).collect();
        if !missing.is_empty() {
            return Err(Failure::new(Code::NotFound, format!("“{}” has no {}.", item.payload.display_title(), missing.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "))));
        }
        Ok(all.into_iter().filter(|k| wanted.contains(k)).collect())
    }

    fn kind(name: Option<&str>) -> R<SecretKind> {
        SecretKind::from_name(name.unwrap_or("password")).ok_or_else(|| {
            let all: Vec<&str> = SecretKind::ALL.iter().map(|k| k.name()).chain(env::KEY_PAIR_KINDS).collect();
            invalid(format!("Unknown kind. Use {}.", all.join(", ")))
        })
    }

    fn is_key_pair(kind: Option<&str>) -> bool {
        kind.is_some_and(|k| env::KEY_PAIR_KINDS.contains(&k.to_lowercase().as_str()))
    }

    /// A key pair also stores its public key, under KEY_PUBLIC.
    fn generated_keys(agent: &AgentParams) -> R<Vec<String>> {
        let key = agent.key.as_deref().filter(|k| env::is_valid_key(k)).ok_or_else(|| invalid("Give a valid key name."))?;
        if Self::is_key_pair(agent.kind.as_deref()) {
            return Ok(vec![key.into(), format!("{key}_PUBLIC")]);
        }
        if let Some(k) = agent.kind.as_deref()
            && ["ecdsa", "ecdsa-p384", "ecdsa-p521", "rsa"].contains(&k.to_lowercase().as_str())
        {
            return Err(invalid("Pass on Linux makes ed25519 key pairs only. Use kind ed25519."));
        }
        Self::kind(agent.kind.as_deref())?;
        Ok(vec![key.into()])
    }

    fn dry_set(&self, item: &Item, keys: &[String]) -> R<()> {
        let params = Params { vault: Some(item.vault_id.clone()), item: Some(item.id.clone()), variables: Some(keys.iter().map(|k| Variable::new(k, "x", None)).collect()), ..Default::default() };
        self.data.env_set(&params).map(|_| ())
    }

    pub fn plan(&self, method: Method, params: &Params) -> R<AgentPlan> {
        let agent = params.agent.clone().unwrap_or_default();
        let plan = |verb: &str, targets: Vec<Target>, write: bool, always: bool, free: bool| AgentPlan { verb: verb.into(), targets, write, always_asks: always, free };
        match method {
            Method::AgentList => Ok(plan("list", vec![], false, false, true)),
            Method::AgentGetEnv => {
                let item = self.environment(params)?;
                let keys = Self::keys(item, agent.keys.as_ref())?;
                let verb = if agent.purpose == Some(Purpose::File) { "write to a file" } else { "read" };
                Ok(plan(verb, vec![self.target(item, keys, false)?], false, false, false))
            }
            Method::AgentResolve => {
                let refs = params.refs.clone().unwrap_or_default();
                if refs.is_empty() {
                    return Err(invalid("Give at least one reference."));
                }
                let mut order: Vec<Item> = vec![];
                let mut fields: HashMap<String, Vec<String>> = HashMap::new();
                for (item, field, _, _) in self.locate(&refs)? {
                    if !fields.contains_key(&item.id) {
                        order.push(item.clone());
                    }
                    fields.entry(item.id.clone()).or_default().push(field);
                }
                let targets = order.iter().map(|i| self.target(i, fields.remove(&i.id).unwrap_or_default(), false)).collect::<R<Vec<_>>>()?;
                let run = agent.purpose == Some(Purpose::Run);
                Ok(plan(if run { "run a command with" } else { "read" }, targets, false, run, false))
            }
            Method::AgentTotp => {
                let item = self.item(params)?;
                self.data.totp(params, super::now())?;
                Ok(plan("get a one-time code for", vec![self.target(item, vec![], false)?], false, true, false))
            }
            Method::AgentSshKey => {
                let item = self.item(params)?;
                if item.payload.item_type() != Some(ItemType::SshKey) {
                    return Err(invalid("That isn't an SSH key."));
                }
                Ok(plan("read the public key of", vec![self.target(item, vec![], false)?], false, false, true))
            }
            Method::AgentSet => {
                let (item, _) = self.data.env_set(params)?;
                let keys = params.variables.iter().flatten().map(|v| v.key.clone()).collect();
                Ok(plan("change", vec![self.target(&item, keys, true)?], true, false, false))
            }
            Method::AgentGenerate => {
                let item = self.environment(params)?;
                let keys = Self::generated_keys(&agent)?;
                let taken: Vec<&String> = keys.iter().filter(|k| item.payload.variable(k).is_some()).collect();
                if !taken.is_empty() && agent.replace != Some(true) {
                    return Err(invalid(format!("{} already has a value. Pass replace: true to replace it.", taken.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "))));
                }
                self.dry_set(item, &keys)?;
                Ok(plan(if taken.is_empty() { "generate" } else { "replace" }, vec![self.target(item, keys, true)?], true, false, false))
            }
            Method::AgentDeleteKey => {
                let item = self.environment(params)?;
                let key = agent.key.clone().unwrap_or_default();
                Self::keys(item, Some(&vec![key.clone()]))?;
                self.dry_set(item, std::slice::from_ref(&key))?;
                Ok(plan("delete", vec![self.target(item, vec![key], true)?], true, true, false))
            }
            Method::AgentCreate => {
                let name = params.vault.as_deref().ok_or_else(|| invalid("Name the vault to create it in."))?;
                let vault = self.data.vault(name)?;
                let grant = self.state.grant_for_vault(&vault.id, self.client).filter(|g| g.write);
                let Some(grant) = grant else {
                    return Err(Failure::new(Code::ReadOnly, format!("Agents can't add items to “{}”. Allow it in Pass ▸ Settings ▸ Developer.", vault.name)));
                };
                // Checked against what's visible; performing checks titles against everything in the vault.
                let keys: Vec<String> = agent.generate.as_ref().map(|g| g.keys().cloned().collect()).unwrap_or_default();
                let dry = self.data.env_create(&Params {
                    vault: Some(vault.id.clone()),
                    variables: Some(keys.iter().map(|k| Variable::new(k, "x", None)).collect()),
                    title: params.title.clone(),
                    project: params.project.clone(),
                    stage: params.stage.clone(),
                    ..Default::default()
                })?;
                for kind in agent.generate.iter().flat_map(|g| g.values()) {
                    Self::kind(Some(kind))?;
                }
                let target = Target { key: format!("new:{}", vault.id), name: dry.1.title().into(), vault: vault.name.clone(), fields: keys, approval: self.state.approval(grant) };
                Ok(plan("create", vec![target], true, false, false))
            }
            _ => Err(Failure::new(Code::NotAllowed, "Agents can't do that.")),
        }
    }

    /// `everything` is the whole vault, only for rules that must hold across it (duplicate titles).
    pub fn perform(&self, method: Method, params: &Params, everything: &ControlData) -> R<Outcome> {
        self.plan(method, params)?;
        let agent = params.agent.clone().unwrap_or_default();
        match method {
            Method::AgentList => {
                let query = params.query.as_deref().unwrap_or("").to_lowercase();
                let items = self
                    .list()
                    .into_iter()
                    .filter(|i| query.is_empty() || [&i.title, &i.vault, &i.kind].into_iter().chain(i.fields.iter()).any(|t| t.to_lowercase().contains(&query)))
                    .collect();
                Ok(Outcome::Answer(Answer { agent_items: Some(items), ..Default::default() }))
            }
            Method::AgentGetEnv => {
                let item = self.environment(params)?;
                let keys = Self::keys(item, agent.keys.as_ref())?;
                let variables = keys.iter().filter_map(|k| item.payload.variable(k).map(|v| Variable::new(k, &v.value, Some(v.secret)))).collect();
                Ok(Outcome::Answer(Answer { variables: Some(variables), ..Default::default() }))
            }
            Method::AgentResolve => {
                let resolved = self
                    .locate(&params.refs.clone().unwrap_or_default())?
                    .into_iter()
                    .map(|(_, _, text, found)| Resolved { reference: text, value: Some(found.value), secret: Some(found.secret), error: None })
                    .collect();
                Ok(Outcome::Answer(Answer { resolved: Some(resolved), ..Default::default() }))
            }
            Method::AgentTotp => Ok(Outcome::Answer(Answer { totp: Some(self.data.totp(params, super::now())?), ..Default::default() })),
            Method::AgentSshKey => {
                let item = self.item(params)?;
                Ok(Outcome::Answer(Answer { ssh_keys: Some(self.data.ssh_keys().into_iter().filter(|k| k.row.id == item.id).collect()), ..Default::default() }))
            }
            Method::AgentSet => {
                let (existing, payload) = self.data.env_set(params)?;
                Ok(Outcome::Save { vault_id: existing.vault_id.clone(), existing: Some(existing), payload, answer: Answer::default() })
            }
            Method::AgentGenerate => {
                let item = self.environment(params)?;
                let keys = Self::generated_keys(&agent)?;
                let values = if Self::is_key_pair(agent.kind.as_deref()) {
                    let (private, public) = crate::ssh::key::generate_ed25519(&item.payload.display_title());
                    vec![Variable::new(&keys[0], &private, Some(true)), Variable::new(&keys[1], &public, Some(false))]
                } else {
                    vec![Variable::new(&keys[0], &Self::kind(agent.kind.as_deref())?.generate(agent.length), Some(true))]
                };
                let (existing, payload) = self.data.env_set(&Params { vault: Some(item.vault_id.clone()), item: Some(item.id.clone()), variables: Some(values.clone()), ..Default::default() })?;
                Ok(Outcome::Save { vault_id: existing.vault_id.clone(), existing: Some(existing), payload, answer: Answer { variables: Some(values), ..Default::default() } })
            }
            Method::AgentDeleteKey => {
                let item = self.environment(params)?;
                let mut payload = item.payload.clone();
                let left: Vec<EnvVariable> = payload.variables().into_iter().filter(|v| Some(&v.key) != agent.key.as_ref()).collect();
                payload.set_variables(&left);
                Ok(Outcome::Save { existing: Some(item.clone()), vault_id: item.vault_id.clone(), payload, answer: Answer::default() })
            }
            Method::AgentCreate => {
                let vault = self.data.vault(params.vault.as_deref().unwrap_or(""))?;
                let mut values = vec![];
                for (key, kind) in agent.generate.iter().flatten() {
                    values.push(Variable::new(key, &Self::kind(Some(kind))?.generate(None), Some(true)));
                }
                let (vault_id, payload) = everything.env_create(&Params {
                    vault: Some(vault.id.clone()),
                    variables: Some(values.clone()),
                    title: params.title.clone(),
                    project: params.project.clone(),
                    stage: params.stage.clone(),
                    ..Default::default()
                })?;
                Ok(Outcome::Save { existing: None, vault_id, payload, answer: Answer { variables: Some(values), ..Default::default() } })
            }
            _ => Err(Failure::new(Code::NotAllowed, "Agents can't do that.")),
        }
    }
}
