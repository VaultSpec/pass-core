//! SSH key type and fingerprint against ssh-vectors.json (BE/scripts/gen-ssh-vectors.py).

use pass_core::sshkey::{describe, fingerprint};

#[test]
fn fingerprints_and_types_match_the_vectors() {
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/ssh-vectors.json")).unwrap();
    let mut n = 0;
    for case in v["generate"].as_array().unwrap() {
        let public = case["public_key"].as_str().unwrap();
        assert_eq!(fingerprint(public).as_deref(), case["fingerprint"].as_str(), "{public}");
        let kind = case["key_type"].as_str().unwrap();
        let shown = describe(public).unwrap();
        match kind {
            "ssh-ed25519" => assert_eq!(shown, "Ed25519"),
            "ssh-rsa" => assert!(shown.starts_with("RSA ") && shown[4..].parse::<u32>().unwrap() >= 1024, "{shown}"),
            k if k.starts_with("ecdsa") => assert!(shown.starts_with("ECDSA P-"), "{shown}"),
            _ => {}
        }
        n += 1;
    }
    assert!(n >= 2);
}

#[test]
fn rejects_what_isnt_a_key_line() {
    for bad in ["", "ssh-ed25519", "ssh-ed25519 not-base64!", "ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIAOhB7/zzhC+HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4"] {
        assert_eq!(fingerprint(bad), None, "{bad}");
        assert_eq!(describe(bad), None, "{bad}");
    }
}
