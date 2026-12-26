use pass_core::payload::{host, otpauth_label, totp_problem, CustomField, FieldKind, ItemType, Payload, Totp, TotpAlgorithm};
use serde_json::json;

fn b32(bytes: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let (mut bits, mut value) = (0u32, 0u32);
    for &b in bytes {
        value = (value << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            out.push(A[((value >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(A[((value << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// RFC 6238 Appendix B.
#[test]
fn rfc6238_vectors() {
    let secrets = [
        (TotpAlgorithm::Sha1, "SHA1", b"12345678901234567890".to_vec()),
        (TotpAlgorithm::Sha256, "SHA256", b"12345678901234567890123456789012".to_vec()),
        (TotpAlgorithm::Sha512, "SHA512", b"1234567890123456789012345678901234567890123456789012345678901234".to_vec()),
    ];
    let table: [(u64, [&str; 3]); 6] = [
        (59, ["94287082", "46119246", "90693936"]),
        (1111111109, ["07081804", "68084774", "25091201"]),
        (1111111111, ["14050471", "67062674", "99943326"]),
        (1234567890, ["89005924", "91819424", "93441116"]),
        (2000000000, ["69279037", "90698825", "38618901"]),
        (20000000000, ["65353130", "77737706", "47863826"]),
    ];
    for (i, (alg, name, secret)) in secrets.iter().enumerate() {
        let link = format!("otpauth://totp/Example:alex?secret={}&digits=8&algorithm={name}&period=30", b32(secret));
        let t = Totp::parse(&link).unwrap();
        assert_eq!(t.algorithm, *alg);
        assert_eq!((t.digits, t.period), (8, 30));
        for (time, codes) in &table {
            assert_eq!(t.code(*time), codes[i], "{name} at {time}");
        }
    }
}

#[test]
fn setup_keys_and_links() {
    let t = Totp::parse("jbsw y3dp ehpk 3pxp").unwrap();
    assert_eq!((t.digits, t.period, t.algorithm), (6, 30, TotpAlgorithm::Sha1));
    assert_eq!(t.secret, b"Hello!\xde\xad\xbe\xef");
    assert_eq!(t.code(59).len(), 6);
    assert_eq!(t.seconds_left(59), 1);
    assert!(Totp::parse("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP").is_none());
    assert!(Totp::parse("not base32 !").is_none());
    assert!(Totp::parse("").is_none());
    assert_eq!(Totp::parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=12").unwrap().digits, 8);
    assert!(totp_problem("otpauth-migration://offline?data=abc").unwrap().contains("Google Authenticator"));
    assert!(totp_problem("otpauth://hotp/x?secret=AAAA").unwrap().contains("HOTP"));
    assert!(totp_problem("JBSWY3DPEHPK3PXP").is_none());
    let link = "otpauth://totp/GitHub:alex%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub%20Inc";
    assert_eq!(otpauth_label(link), ("GitHub Inc".into(), "alex@example.com".into()));
    assert_eq!(otpauth_label("otpauth://totp/Acme:bo?secret=A"), ("Acme".into(), "bo".into()));
    // Secrets never appear when a code is logged
    assert!(!format!("{t:?}").contains("Hello"));
}

#[test]
fn item_types_match_the_other_apps() {
    assert_eq!(ItemType::ALL.len(), 21);
    assert_eq!(ItemType::from_wire("ssh_key"), Some(ItemType::SshKey));
    assert_eq!(ItemType::SshKey.fields()[0].kind, FieldKind::ConcealedMultiline);
    assert_eq!(ItemType::Login.label(), "Login");
    assert_eq!(ItemType::from_wire("hologram"), None);
    assert_eq!(FieldKind::from_wire("month_year"), FieldKind::MonthYear);
    assert_eq!(FieldKind::from_wire("future_kind"), FieldKind::Text);
    for t in ItemType::ALL {
        assert_eq!(ItemType::from_wire(t.wire()), Some(*t));
        assert_eq!(serde_json::to_value(t).unwrap(), json!(t.wire()));
    }
}

#[test]
fn payloads_keep_what_they_dont_know() {
    let raw = json!({
        "type": "login", "title": "", "urls": ["https://www.github.com/login"], "username": "alex",
        "password": "hunter2", "future": { "keep": [1, 2] },
        "fields": [{ "id": "f1", "label": "PIN", "kind": "concealed", "value": "1234", "hint": "new" },
                   { "id": "f2", "label": "Team", "kind": "text", "value": "Platform", "section": "Work" }]
    });
    let mut p = Payload::from_value(raw.clone()).unwrap();
    assert_eq!(p.item_type(), Some(ItemType::Login));
    assert_eq!(p.display_title(), "github.com");
    assert_eq!(p.subtitle(), "alex");
    assert!(p.matches("PLATFORM") && p.matches("github") && !p.matches("1234") && !p.matches("hunter2"));

    let fields = p.custom_fields();
    assert_eq!(fields[0].extra.get("hint"), Some(&json!("new")));
    p.set_custom_fields(&fields);
    p.set_text("title", "GitHub");
    p.set_text("username", "");
    p.set_favorite(true);
    let back = p.into_value();
    assert_eq!(back["future"], raw["future"]);
    assert_eq!(back["fields"], raw["fields"]);
    assert_eq!(back["title"], "GitHub");
    assert!(back.get("username").is_none());
    assert_eq!(back["favorite"], true);

    let mut card = Payload::new(ItemType::Card);
    card.set_text("number", "4111 1111 1111 1234");
    assert_eq!(card.subtitle(), "•••• 1234");
    assert_eq!(card.display_title(), "Untitled");
    let unknown = Payload::from_value(json!({ "type": "hologram", "title": "Mystery" })).unwrap();
    assert_eq!((unknown.item_type(), unknown.display_title(), unknown.subtitle()), (None, "Mystery".into(), String::new()));
    let _ = CustomField { id: "x".into(), label: "x".into(), kind: "text".into(), value: "x".into(), section: None, extra: Default::default() };
}

#[test]
fn hosts() {
    assert_eq!(host("https://WWW.Example.com:8443/a?b#c"), "example.com");
    assert_eq!(host("example.org/path"), "example.org");
    assert_eq!(host("ssh://git@github.com"), "github.com");
    assert_eq!(host("http://[::1]:8080/"), "[::1]");
    assert_eq!(host(""), "");
}
