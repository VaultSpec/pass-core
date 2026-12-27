//! Answers to vsp's requests from the unlocked vault's contents. No approvals and no saving here: the app does those,
//! so this part can be tested on its own (a port of the Mac's ControlData).

use crate::env::{self, EnvVariable, RefItem, RefVault, ResolveError, SecretRef};
use crate::payload::{FieldKind, ItemType, Payload, Totp as TotpSetup};

use super::{Answer, Code, Failure, Field, ItemDetail, ItemRow, Params, Resolved, SshKeyRow, Totp, Variable, VaultRow};

#[derive(Debug, Clone, PartialEq)]
pub struct VaultInfo {
    pub id: String,
    pub name: String,
    pub can_edit: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    pub id: String,
    pub vault_id: String,
    pub payload: Payload,
}

#[derive(Debug, Clone, Default)]
pub struct ControlData {
    pub vaults: Vec<VaultInfo>,
    pub items: Vec<Item>,
}

type R<T> = Result<T, Failure>;

fn invalid(message: impl Into<String>) -> Failure {
    Failure::new(Code::Invalid, message)
}

pub(crate) fn resolve_failure(e: &ResolveError) -> Failure {
    Failure::new(if matches!(e, ResolveError::Ambiguous { .. }) { Code::Ambiguous } else { Code::NotFound }, e.to_string())
}

fn same(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// Types `item_create` makes.
pub fn creatable() -> impl Iterator<Item = ItemType> {
    ItemType::ALL.iter().copied()
}

/// Keys `item_create` and `item_edit` accept for a type: its built-in fields, plus notes.
pub fn editable_keys(t: ItemType) -> Vec<&'static str> {
    t.fields().iter().map(|f| f.key).chain(["notes"]).collect()
}

pub fn find_type(name: &str) -> Option<ItemType> {
    let lower = name.to_lowercase();
    creatable().find(|t| t.wire() == lower || t.label().to_lowercase() == lower)
}

impl ControlData {
    pub fn vault_name(&self, id: &str) -> String {
        self.vaults.iter().find(|v| v.id == id).map(|v| v.name.clone()).unwrap_or_else(|| id.into())
    }

    pub fn row(&self, item: &Item) -> ItemRow {
        ItemRow {
            id: item.id.clone(),
            vault_id: item.vault_id.clone(),
            vault: self.vault_name(&item.vault_id),
            title: item.payload.display_title(),
            kind: item.payload.type_wire(),
            subtitle: item.payload.subtitle(),
        }
    }

    pub fn vault_rows(&self) -> Vec<VaultRow> {
        let mut rows: Vec<VaultRow> = self.vaults.iter().map(|v| VaultRow { id: v.id.clone(), name: v.name.clone(), can_edit: v.can_edit }).collect();
        rows.sort_by_key(|r| r.name.to_lowercase());
        rows
    }

    pub(crate) fn ref_parts(&self) -> (Vec<RefVault<'_>>, Vec<RefItem<'_>>) {
        (
            self.vaults.iter().map(|v| RefVault { id: &v.id, name: &v.name }).collect(),
            self.items.iter().map(|i| RefItem { id: &i.id, vault_id: &i.vault_id, payload: &i.payload }).collect(),
        )
    }

    // ── Finding

    /// A vault by ID or name.
    pub fn vault(&self, name: &str) -> R<&VaultInfo> {
        for stage in [self.vaults.iter().filter(|v| v.id == name).collect::<Vec<_>>(), self.vaults.iter().filter(|v| same(&v.name, name)).collect()] {
            match stage.len() {
                0 => continue,
                1 => return Ok(stage[0]),
                _ => return Err(resolve_failure(&ResolveError::Ambiguous { what: "vault".into(), name: name.into(), ids: stage.iter().map(|v| v.id.clone()).collect() })),
            }
        }
        Err(resolve_failure(&ResolveError::VaultNotFound(name.into())))
    }

    /// An item by ID or title, in one vault or in all of them.
    pub fn item(&self, vault: Option<&str>, name: &str) -> R<&Item> {
        let vault_id = match vault {
            Some(v) => Some(self.vault(v)?.id.clone()),
            None => None,
        };
        let pool: Vec<&Item> = self.items.iter().filter(|i| vault_id.as_ref().is_none_or(|v| &i.vault_id == v)).collect();
        for stage in [pool.iter().filter(|i| i.id == name).copied().collect::<Vec<_>>(), pool.iter().filter(|i| same(i.payload.title(), name)).copied().collect()] {
            match stage.len() {
                0 => continue,
                1 => return Ok(stage[0]),
                _ => {
                    let ids = stage.iter().map(|i| format!("{}/{}", self.vault_name(&i.vault_id), i.id)).collect();
                    return Err(resolve_failure(&ResolveError::Ambiguous { what: "item".into(), name: name.into(), ids }));
                }
            }
        }
        Err(resolve_failure(&ResolveError::ItemNotFound(name.into())))
    }

    fn named(&self, params: &Params) -> R<&Item> {
        let name = params.item.as_deref().ok_or_else(|| invalid("Name an item."))?;
        self.item(params.vault.as_deref(), name)
    }

    // ── Answers

    pub fn item_rows(&self, params: &Params) -> R<Vec<ItemRow>> {
        let vault_id = match &params.vault {
            Some(v) => Some(self.vault(v)?.id.clone()),
            None => None,
        };
        let kind = params.kind.as_deref().map(str::to_lowercase).filter(|k| !k.is_empty());
        let query = params.query.as_deref().filter(|q| !q.is_empty());
        let mut rows: Vec<ItemRow> = self
            .items
            .iter()
            .filter(|i| vault_id.as_ref().is_none_or(|v| &i.vault_id == v))
            .filter(|i| kind.as_ref().is_none_or(|k| &i.payload.type_wire() == k || i.payload.item_type().is_some_and(|t| &t.label().to_lowercase() == k)))
            .filter(|i| query.is_none_or(|q| i.payload.matches(q)))
            .map(|i| self.row(i))
            .collect();
        rows.sort_by(|a, b| (&a.vault, a.title.to_lowercase()).cmp(&(&b.vault, b.title.to_lowercase())));
        Ok(rows)
    }

    pub fn detail_of(&self, item: &Item) -> ItemDetail {
        let p = &item.payload;
        let mut fields: Vec<Field> =
            p.filled_fields().into_iter().map(|(spec, value)| Field { name: spec.key.into(), label: spec.label.into(), value, secret: spec.kind.is_secret(), kind: kind_wire(spec.kind) }).collect();
        for c in p.custom_fields() {
            let kind = FieldKind::from_wire(&c.kind);
            fields.push(Field { name: if c.label.is_empty() { c.id.clone() } else { c.label.clone() }, label: c.label, value: c.value, secret: kind.is_secret(), kind: kind_wire(kind) });
        }
        if !p.notes().is_empty() {
            fields.push(Field { name: "notes".into(), label: "Notes".into(), value: p.notes().into(), secret: false, kind: "multiline".into() });
        }
        let variables = env::is_environment(p).then(|| p.variables().into_iter().map(|v| Variable { key: v.key, value: v.value, secret: Some(v.secret) }).collect());
        ItemDetail { row: self.row(item), fields, variables, urls: p.urls().into_iter().map(String::from).collect() }
    }

    pub fn detail(&self, params: &Params) -> R<ItemDetail> {
        Ok(self.detail_of(self.named(params)?))
    }

    pub fn resolve(&self, refs: &[String]) -> Vec<Resolved> {
        let (vaults, items) = self.ref_parts();
        refs.iter()
            .map(|text| match SecretRef::parse(text) {
                Err(_) => Resolved { reference: text.clone(), value: None, secret: None, error: Some(invalid(format!("“{text}” isn't a reference like vs://vault/item/field."))) },
                Ok(r) => match r.resolve(&vaults, &items) {
                    Ok(found) => Resolved { reference: text.clone(), value: Some(found.value), secret: Some(found.secret), error: None },
                    Err(e) => Resolved { reference: text.clone(), value: None, secret: None, error: Some(resolve_failure(&e)) },
                },
            })
            .collect()
    }

    pub fn totp(&self, params: &Params, unix: u64) -> R<Totp> {
        let item = self.named(params)?;
        let setup = item.payload.text("totp");
        let code = TotpSetup::parse(setup).ok_or_else(|| Failure::new(Code::NotFound, format!("“{}” has no one-time code.", item.payload.display_title())))?;
        Ok(Totp { code: code.code(unix), seconds_left: code.seconds_left(unix) })
    }

    /// The items whose secrets an answer gives away, for their organisation's activity log.
    pub fn handed_over(&self, params: &Params, answer: &Answer) -> Vec<String> {
        let (vaults, items) = self.ref_parts();
        let mut ids: Vec<String> = vec![];
        for found in answer.resolved.iter().flatten() {
            if found.value.is_some() && found.secret == Some(true) {
                if let Ok(r) = SecretRef::parse(&found.reference).map(|r| r.resolve(&vaults, &items)) {
                    if let Ok(r) = r {
                        ids.push(r.item_id);
                    }
                }
            }
        }
        if let Some(item) = &answer.item {
            let secret_field = item.fields.iter().any(|f| f.secret && !f.value.is_empty());
            let secret_var = item.variables.iter().flatten().any(|v| v.secret == Some(true) && !v.value.is_empty());
            if secret_field || secret_var {
                ids.push(item.row.id.clone());
            }
        }
        if answer.totp.is_some() || answer.variables.as_ref().is_some_and(|v| !v.is_empty()) {
            if let Ok(item) = self.named(params) {
                ids.push(item.id.clone());
            }
        }
        ids.sort();
        ids.dedup();
        ids
    }

    // ── Writing

    fn editable_vault(&self, id: &str) -> R<&VaultInfo> {
        let vault = self.vaults.iter().find(|v| v.id == id).ok_or_else(|| Failure::new(Code::NotFound, format!("No vault {id}.")))?;
        if !vault.can_edit {
            return Err(Failure::new(Code::ReadOnly, format!("You can't change items in “{}”.", vault.name)));
        }
        Ok(vault)
    }

    fn checked(variables: Option<&Vec<Variable>>) -> R<Vec<EnvVariable>> {
        let variables = variables.filter(|v| !v.is_empty()).ok_or_else(|| invalid("Give at least one KEY=value."))?;
        variables
            .iter()
            .map(|v| {
                if !env::is_valid_key(&v.key) {
                    return Err(invalid(format!("“{}” isn't a valid name. Use letters, digits and _ . -, not starting with a digit.", v.key)));
                }
                Ok(EnvVariable::new(&v.key, &v.value, v.secret))
            })
            .collect()
    }

    /// The Environment item with these variables added or changed, ready to save.
    pub fn env_set(&self, params: &Params) -> R<(Item, Payload)> {
        let name = params.item.as_deref().ok_or_else(|| invalid("Name an Environment item."))?;
        let item = self.item(params.vault.as_deref(), name)?;
        if !env::is_environment(&item.payload) {
            return Err(invalid(format!("“{}” isn't an Environment item.", item.payload.display_title())));
        }
        self.editable_vault(&item.vault_id)?;
        let mut payload = item.payload.clone();
        let mut updates = Self::checked(params.variables.as_ref())?;
        // Changing a value keeps whether it's secret, unless the request says.
        for (i, update) in updates.iter_mut().enumerate() {
            if params.variables.as_ref().and_then(|v| v[i].secret).is_none() {
                if let Some(old) = payload.variable(&update.key) {
                    update.secret = old.secret;
                }
            }
        }
        payload.update_variables(&updates);
        Ok((item.clone(), payload))
    }

    fn target_vault(&self, name: Option<&str>) -> R<&VaultInfo> {
        let vault = match name {
            Some(n) => self.vault(n)?,
            None => self.vaults.iter().find(|v| v.can_edit).ok_or_else(|| Failure::new(Code::ReadOnly, "There's no vault you can add to."))?,
        };
        if !vault.can_edit {
            return Err(Failure::new(Code::ReadOnly, format!("You can't add items to “{}”.", vault.name)));
        }
        Ok(vault)
    }

    fn title_taken(&self, vault_id: &str, title: &str, except: Option<&str>) -> bool {
        self.items.iter().any(|i| i.vault_id == vault_id && Some(i.id.as_str()) != except && same(i.payload.title(), title))
    }

    /// A new Environment item, ready to save in the vault returned.
    pub fn env_create(&self, params: &Params) -> R<(String, Payload)> {
        let title = params.title.as_deref().map(str::trim).filter(|t| !t.is_empty()).ok_or_else(|| invalid("Give the Environment a title."))?;
        let vault = self.target_vault(params.vault.as_deref())?;
        if self.title_taken(&vault.id, title, None) {
            return Err(invalid(format!("“{}” already has an item named “{title}”.", vault.name)));
        }
        let mut payload = Payload::new(ItemType::Environment);
        payload.set_text("title", title);
        payload.set_text("project", params.project.as_deref().unwrap_or(""));
        payload.set_text("stage", params.stage.as_deref().unwrap_or(""));
        if params.variables.as_ref().is_some_and(|v| !v.is_empty()) {
            payload.set_variables(&Self::checked(params.variables.as_ref())?);
        }
        Ok((vault.id.clone(), payload))
    }

    fn apply(fields: Option<&std::collections::BTreeMap<String, String>>, urls: Option<&Vec<String>>, payload: &mut Payload) -> R<()> {
        let t = payload.item_type().ok_or_else(|| invalid("That item's type can't be changed here."))?;
        let allowed = editable_keys(t);
        for (key, value) in fields.into_iter().flatten() {
            if !allowed.contains(&key.as_str()) {
                return Err(invalid(format!("{} items have no field “{key}”. Fields: {}.", t.label(), allowed.join(", "))));
            }
            if let Some(spec) = t.fields().iter().find(|s| s.key == key)
                && spec.kind == FieldKind::Totp
                && !value.is_empty()
                && let Some(problem) = crate::payload::totp_problem(value)
            {
                return Err(invalid(problem));
            }
            payload.set_text(key, value);
        }
        if let Some(urls) = urls {
            if t != ItemType::Login && !urls.is_empty() {
                return Err(invalid("Only Login items have websites."));
            }
            let list: Vec<&str> = urls.iter().map(|u| u.trim()).filter(|u| !u.is_empty()).collect();
            payload.set_urls(&list);
        }
        Ok(())
    }

    /// A new item, ready to save in the vault returned.
    pub fn item_create(&self, params: &Params) -> R<(String, Payload)> {
        let types = creatable().map(|t| t.wire()).collect::<Vec<_>>().join(", ");
        let wire = params.kind.as_deref().filter(|k| !k.is_empty()).ok_or_else(|| invalid(format!("Give a --type. Types: {types}.")))?;
        let t = find_type(wire).ok_or_else(|| invalid(format!("Unknown type “{wire}”. Types: {types}.")))?;
        let title = params.title.as_deref().map(str::trim).filter(|t| !t.is_empty()).ok_or_else(|| invalid("Give the item a --title."))?;
        let vault = self.target_vault(params.vault.as_deref())?;
        if self.title_taken(&vault.id, title, None) {
            return Err(invalid(format!("“{}” already has an item named “{title}”.", vault.name)));
        }
        let mut payload = Payload::new(t);
        payload.set_text("title", title);
        Self::apply(params.fields.as_ref(), params.urls.as_ref(), &mut payload)?;
        Ok((vault.id.clone(), payload))
    }

    /// The item with these changes, ready to save.
    pub fn item_edit(&self, params: &Params) -> R<(Item, Payload)> {
        let item = self.named(params)?;
        let vault = self.editable_vault(&item.vault_id)?;
        let mut payload = item.payload.clone();
        if let Some(title) = params.title.as_deref().map(str::trim) {
            if title.is_empty() {
                return Err(invalid("A title can't be empty."));
            }
            if self.title_taken(&vault.id, title, Some(&item.id)) {
                return Err(invalid(format!("“{}” already has an item named “{title}”.", vault.name)));
            }
            payload.set_text("title", title);
        }
        Self::apply(params.fields.as_ref(), params.urls.as_ref(), &mut payload)?;
        if payload == item.payload {
            return Err(invalid("Nothing to change."));
        }
        Ok((item.clone(), payload))
    }

    /// The item to delete, if it may be.
    pub fn item_delete(&self, params: &Params) -> R<Item> {
        let item = self.named(params)?;
        self.editable_vault(&item.vault_id)?;
        Ok(item.clone())
    }

    pub fn ssh_keys(&self) -> Vec<SshKeyRow> {
        let mut rows: Vec<SshKeyRow> = self
            .items
            .iter()
            .filter(|i| i.payload.item_type() == Some(ItemType::SshKey))
            .filter_map(|i| {
                let key = i.payload.text("public_key").trim().to_string();
                let fingerprint = crate::sshkey::fingerprint(&key)?;
                Some(SshKeyRow { row: self.row(i), key_type: crate::sshkey::describe(&key).unwrap_or_default(), public_key: key, fingerprint })
            })
            .collect();
        rows.sort_by(|a, b| (&a.row.vault, a.row.title.to_lowercase()).cmp(&(&b.row.vault, b.row.title.to_lowercase())));
        rows
    }
}

fn kind_wire(k: FieldKind) -> String {
    serde_json::to_value(k).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_else(|| "text".into())
}
