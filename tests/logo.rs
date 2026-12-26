//! Item pictures: the same answers as the Mac app's ItemIcons, BrandIconPack, CardInfo and SiteIcons.

use pass_core::logo::{self, brand_for, icon_links, is_vaultspec_domain, site_host, Bank, Logo, Network};
use pass_core::payload::Payload;
use serde_json::json;

fn payload(v: serde_json::Value) -> Payload {
    Payload::from_value(v).unwrap()
}

#[test]
fn brands_match_names_domains_and_leading_words() {
    assert_eq!(brand_for("GitHub").unwrap().slug, "github");
    assert_eq!(brand_for("https://github.com/login").unwrap().slug, "github");
    assert_eq!(brand_for("accounts.google.com").unwrap().slug, "google");
    assert_eq!(brand_for("www.netflix.com").unwrap().slug, "netflix");
    assert_eq!(brand_for("GitHub work account").unwrap().slug, "github");
    assert!(brand_for("my private notes xyz").is_none());
    let gh = logo::brand("github").unwrap();
    assert_eq!(gh.rgb, 0x181717);
    assert!(gh.path.starts_with("M12"));
    assert!(logo::brand("not-a-brand").is_none());
}

#[test]
fn logins_get_a_brand_or_initial_with_their_site() {
    let p = payload(json!({"type": "login", "title": "GitHub", "username": "a"}));
    assert_eq!(logo::logo(&p), Logo::Brand("github"));
    let p = payload(json!({"type": "login", "title": "Zqxw Portal", "urls": ["https://portal.zqxw-example.in/login"]}));
    match logo::logo(&p) {
        Logo::Initial { letter, site, .. } => {
            assert_eq!(letter, "Z");
            assert_eq!(site.as_deref(), Some("portal.zqxw-example.in"));
        }
        other => panic!("{other:?}"),
    }
    // The title is never used to fetch an icon
    let p = payload(json!({"type": "login", "title": "zqxw-example.in"}));
    assert!(matches!(logo::logo(&p), Logo::Initial { site: None, .. }));
    let p = payload(json!({"type": "login", "title": "Pass", "urls": ["https://pass.vaultspec.in"]}));
    assert_eq!(logo::logo(&p), Logo::VaultSpec);
    let p = payload(json!({"type": "note", "title": "GitHub"}));
    assert_eq!(logo::logo(&p), Logo::Type);
}

#[test]
fn monogram_hash_is_the_mac_and_android_one() {
    // 5381 * 33 + scalar, over the lowercased name, |h| % 360
    let expect = |s: &str| (s.to_lowercase().chars().fold(5381i64, |h, c| h.wrapping_mul(33).wrapping_add(c as i64)).unsigned_abs() % 360) as u32;
    assert_eq!(logo::monogram("Acme"), ("A".into(), expect("acme")));
    assert_eq!(logo::monogram("acme").1, logo::monogram("ACME").1);
    assert_eq!(logo::monogram("").0, "");
}

#[test]
fn card_networks_and_banks() {
    assert_eq!(Network::detect("4111 1111 1111 1111"), Some(Network::Visa));
    assert_eq!(Network::detect("5500 0000 0000 0004"), Some(Network::Mastercard));
    assert_eq!(Network::detect("2221000000000009"), Some(Network::Mastercard));
    assert_eq!(Network::detect("378282246310005"), Some(Network::Amex));
    assert_eq!(Network::detect("6011111111111117"), Some(Network::Discover));
    assert_eq!(Network::detect("6521000000000000"), Some(Network::Rupay));
    assert_eq!(Network::detect("6070000000000000"), Some(Network::Rupay));
    assert_eq!(Network::detect("3530111333300000"), Some(Network::Jcb));
    assert_eq!(Network::detect("30569309025904"), Some(Network::Diners));
    assert_eq!(Network::named("VISA Debit"), Some(Network::Visa));
    assert_eq!(Network::named("Ru-Pay"), Some(Network::Rupay));
    assert_eq!(Bank::named("HDFC Bank").unwrap().slug, Some("hdfcbank"));
    assert_eq!(Bank::mentioned("HDFC Millennia").unwrap().monogram, "HDFC");
    assert_eq!(Bank::mentioned("Bank of Baroda Eterna").unwrap().monogram, "BoB");
    assert!(Bank::mentioned("Yes, my card").is_none());

    let card = payload(json!({"type": "card", "title": "SBI SimplyCLICK", "number": "4111111111111111"}));
    match logo::logo(&card) {
        Logo::Card { network, bank } => {
            assert_eq!(network, Some(Network::Visa));
            assert_eq!(bank.unwrap().monogram, "SBI");
        }
        other => panic!("{other:?}"),
    }
    // An imported "type: Visa" field counts as the network
    let card = payload(json!({"type": "card", "title": "Card", "fields": [{"id": "1", "label": "Type", "kind": "text", "value": "Visa"}]}));
    assert_eq!(logo::logo(&card), Logo::Card { network: Some(Network::Visa), bank: None });
    assert_eq!(logo::logo(&payload(json!({"type": "card", "title": "Card"}))), Logo::Type);
    assert!(matches!(logo::logo(&payload(json!({"type": "bank_account", "title": "Salary", "bank_name": "ICICI"}))), Logo::Bank(b) if b.monogram == "ICICI"));
}

#[test]
fn vaultspec_domains() {
    for yes in ["vaultspec.me", "https://pass.vaultspec.in/x", "vaultspec.co.in", "a.b.vaultspec.com"] {
        assert!(is_vaultspec_domain(yes), "{yes}");
    }
    for no in ["vaultspec.evil.com", "notvaultspec.com", "vaultspec", "vaultspec.x.y.z", "vaultspec.c0m"] {
        assert!(!is_vaultspec_domain(no), "{no}");
    }
}

#[test]
fn site_hosts_skip_names_and_the_local_network() {
    assert_eq!(site_host("https://Mail.Example.com/inbox").as_deref(), Some("mail.example.com"));
    assert_eq!(site_host("amazon.in").as_deref(), Some("amazon.in"));
    for no in ["Netflix", "my bank", "192.168.1.1", "http://10.0.0.2:8080", "nas.local", "router.lan", "printer.home", "x.internal", "ftp://example.com", "[::1]", "example.c0"] {
        assert_eq!(site_host(no), None, "{no}");
    }
}

#[test]
fn icon_links_best_first_without_svg() {
    let html = r#"<html><head>
        <link rel="icon" href="/favicon-16.png" sizes="16x16">
        <LINK REL="icon" type="image/png" href='/icons/192.png' sizes="192x192">
        <link rel="apple-touch-icon" href="https://cdn.example.com/touch.png?v=2&amp;x=1">
        <link rel="mask-icon" href="/mask.svg">
        <link rel="icon" href="/logo.svg">
        <link rel="icon" type="image/svg+xml" href="/logo2">
        <link rel="icon" href="//static.example.com/f.ico">
        <link rel="icon" href="rel/32.png">
        <link rel="stylesheet" href="/a.css">
    </head>"#;
    let links = icon_links(html, "https://www.example.com/start/page.html");
    assert_eq!(links, vec![
        "https://cdn.example.com/touch.png?v=2&x=1",
        "https://www.example.com/icons/192.png",
        "https://static.example.com/f.ico",
        "https://www.example.com/start/rel/32.png",
        "https://www.example.com/favicon-16.png",
    ]);
}
