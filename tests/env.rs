//! Environment items, .env files and secret references, against FE/spec/env-vectors.json.

use pass_core::env::{self, EnvVariable, RefItem, RefVault, SecretKind, SecretRef};
use pass_core::payload::Payload;
use serde_json::Value;

fn vectors() -> Value {
    let path = format!("{}/tests/vectors/env-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn pairs(v: &Value) -> Vec<(String, String)> {
    v.as_array().unwrap().iter().map(|p| (p[0].as_str().unwrap().to_string(), p[1].as_str().unwrap().to_string())).collect()
}

#[test]
fn dotenv_parse_and_write() {
    let v = vectors();
    for case in v["dotenv_parse"].as_array().unwrap() {
        let parsed = env::parse_dotenv(case["input"].as_str().unwrap());
        assert_eq!(parsed.variables, pairs(&case["variables"]), "{}", case["name"]);
        let lines: Vec<usize> = case["invalid_lines"].as_array().unwrap().iter().map(|n| n.as_u64().unwrap() as usize).collect();
        assert_eq!(parsed.invalid_lines, lines, "{}", case["name"]);
    }
    for case in v["dotenv_write"].as_array().unwrap() {
        let vars = pairs(&case["variables"]);
        let out = env::write_dotenv(&vars, &[]);
        assert_eq!(out, case["output"].as_str().unwrap());
        assert_eq!(env::parse_dotenv(&out).variables, vars, "reads back");
    }
    for case in v["looks_secret"].as_array().unwrap() {
        assert_eq!(env::looks_secret(case[0].as_str().unwrap(), case[1].as_str().unwrap()), case[2].as_bool().unwrap(), "{case}");
    }
}

#[test]
fn references_parse_write_and_resolve() {
    let v = vectors();
    for case in v["references"].as_array().unwrap() {
        let text = case["ref"].as_str().unwrap();
        match case.get("error") {
            Some(e) => assert_eq!(SecretRef::parse(text).unwrap_err().code(), e.as_str().unwrap(), "{text}"),
            None => {
                let r = SecretRef::parse(text).unwrap();
                assert_eq!((r.vault.as_str(), r.item.as_str(), r.field.as_str()), (case["vault"].as_str().unwrap(), case["item"].as_str().unwrap(), case["field"].as_str().unwrap()));
            }
        }
    }
    for case in v["reference_writing"].as_array().unwrap() {
        let p = &case[0];
        let r = SecretRef::new(p[0].as_str().unwrap(), p[1].as_str().unwrap(), p[2].as_str().unwrap());
        assert_eq!(r.to_string(), case[1].as_str().unwrap());
        assert_eq!(SecretRef::parse(&r.to_string()).unwrap(), r);
    }
    let r = &v["resolve"];
    let vaults: Vec<(String, String)> = r["vaults"].as_array().unwrap().iter().map(|v| (v["id"].as_str().unwrap().into(), v["name"].as_str().unwrap().into())).collect();
    let items: Vec<(String, String, Payload)> =
        r["items"].as_array().unwrap().iter().map(|i| (i["id"].as_str().unwrap().into(), i["vault"].as_str().unwrap().into(), Payload::from_value(i["payload"].clone()).unwrap())).collect();
    let ref_vaults: Vec<RefVault> = vaults.iter().map(|(id, name)| RefVault { id, name }).collect();
    let ref_items: Vec<RefItem> = items.iter().map(|(id, vault_id, payload)| RefItem { id, vault_id, payload }).collect();
    for case in r["cases"].as_array().unwrap() {
        let text = case["ref"].as_str().unwrap();
        let got = SecretRef::parse(text).unwrap().resolve(&ref_vaults, &ref_items);
        match case.get("error") {
            Some(e) => {
                let err = got.unwrap_err();
                assert_eq!(err.code(), e.as_str().unwrap(), "{text}");
                if let (Some(ids), env::ResolveError::Ambiguous { ids: got, .. }) = (case.get("ids"), &err) {
                    let want: Vec<&str> = ids.as_array().unwrap().iter().map(|i| i.as_str().unwrap()).collect();
                    assert_eq!(got, &want, "{text}");
                }
            }
            None => {
                let got = got.unwrap();
                assert_eq!(got.value, case["value"].as_str().unwrap(), "{text}");
                assert_eq!(got.field_name, case["field"].as_str().unwrap(), "{text}");
                assert_eq!(got.secret, case["secret"].as_bool().unwrap(), "{text}");
            }
        }
    }
}

#[test]
fn variables_and_kinds() {
    let mut p = Payload::new(pass_core::payload::ItemType::Environment);
    p.update_variables(&[EnvVariable::new("A", "1", None), EnvVariable::new("API_TOKEN", "x", None)]);
    assert!(p.variable("API_TOKEN").unwrap().secret && !p.variable("A").unwrap().secret);
    p.update_variables(&[EnvVariable::new("A", "2", Some(true))]);
    assert_eq!(p.variables().iter().map(|v| v.key.as_str()).collect::<Vec<_>>(), ["A", "API_TOKEN"]);
    assert_eq!(p.variable("A").unwrap().value, "2");
    assert!(env::is_valid_key("foo.bar-baz") && !env::is_valid_key("1BAD") && !env::is_shell_name("a.b"));
    for kind in SecretKind::ALL {
        let value = kind.generate(None);
        assert!(!value.is_empty(), "{}", kind.name());
        assert_eq!(SecretKind::from_name(kind.name()), Some(kind));
    }
    assert_eq!(SecretKind::Hex.generate(Some(4)).len(), 8);
    assert_eq!(SecretKind::Uuid.generate(None).len(), 36);
}
