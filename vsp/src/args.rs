//! A small argument parser: `--name value`, `--name=value`, `-n value`, flags, and `--` ending options.

use std::collections::{HashMap, HashSet};

use pass_core::control::Params;
use pass_core::env::{self, SCHEME};

use crate::console::{R, VspError};

#[derive(Debug, Default)]
pub struct Arguments {
    pub positional: Vec<String>,
    options: HashMap<String, Vec<String>>,
    flags: HashSet<String>,
    /// Everything after `--`.
    pub rest: Option<Vec<String>>,
}

impl Arguments {
    /// `valued` names take a value; `flags` don't. Names without dashes; `aliases` maps "o" to "out-file".
    pub fn new(args: &[String], valued: &[&str], flags: &[&str], aliases: &[(&str, &str)]) -> R<Arguments> {
        let mut a = Arguments::default();
        let mut i = 0;
        while i < args.len() {
            let arg = &args[i];
            i += 1;
            if arg == "--" {
                a.rest = Some(args[i..].to_vec());
                break;
            }
            let numeric = arg.len() > 1 && arg[1..].chars().all(|c| c.is_ascii_digit());
            if !arg.starts_with('-') || arg.len() == 1 || numeric {
                a.positional.push(arg.clone());
                continue;
            }
            let mut name = arg.trim_start_matches('-').to_string();
            let mut inline = None;
            if let Some(eq) = name.find('=') {
                inline = Some(name[eq + 1..].to_string());
                name.truncate(eq);
            }
            if let Some((_, to)) = aliases.iter().find(|(from, _)| *from == name) {
                name = to.to_string();
            }
            if valued.contains(&name.as_str()) {
                let value = match inline {
                    Some(v) => v,
                    None => {
                        let v = args.get(i).ok_or_else(|| VspError::usage(format!("--{name} needs a value.")))?.clone();
                        i += 1;
                        v
                    }
                };
                a.options.entry(name).or_default().push(value);
            } else if flags.contains(&name.as_str()) {
                if inline.is_some() {
                    return Err(VspError::usage(format!("--{name} doesn't take a value.")));
                }
                a.flags.insert(name);
            } else {
                return Err(VspError::usage(format!("Unknown option {arg}. See `vsp help`.")));
            }
        }
        Ok(a)
    }

    pub fn value(&self, name: &str) -> Option<String> {
        self.options.get(name).and_then(|v| v.last().cloned())
    }

    pub fn values(&self, name: &str) -> Vec<String> {
        self.options.get(name).cloned().unwrap_or_default()
    }

    pub fn flag(&self, name: &str) -> bool {
        self.flags.contains(name)
    }

    pub fn int(&self, name: &str) -> R<Option<usize>> {
        match self.value(name) {
            None => Ok(None),
            Some(t) => t.parse::<usize>().ok().filter(|n| *n > 0).map(Some).ok_or_else(|| VspError::usage(format!("--{name} must be a positive number."))),
        }
    }

    pub fn expect(&self, count: std::ops::RangeInclusive<usize>, usage: &str) -> R<()> {
        if count.contains(&self.positional.len()) { Ok(()) } else { Err(VspError::usage(format!("Usage: {usage}"))) }
    }
}

/// "Work/Stripe", "vs://Work/Stripe", "Stripe" or an item ID, as the app's item locator.
pub fn locate(text: &str) -> R<Params> {
    let mut body = text.trim();
    if env::is_reference(body) {
        body = &body[SCHEME.len()..];
    }
    let parts: Vec<String> = body.split('/').map(|p| env::percent_decode(p).unwrap_or_else(|| p.to_string())).collect();
    let (vault, item) = match parts.as_slice() {
        [item] if !item.is_empty() => (None, item.clone()),
        [vault, item] if !vault.is_empty() && !item.is_empty() => (Some(vault.clone()), item.clone()),
        _ => return Err(VspError::usage(format!("Name an item as Vault/Item, Item, or its ID (got “{text}”). Encode a / in a name as %2F."))),
    };
    Ok(Params { vault, item: Some(item), ..Default::default() })
}
