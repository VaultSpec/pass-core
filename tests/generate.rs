use pass_core::generate::*;

#[test]
fn passwords_have_each_kind_and_skip_look_alikes() {
    let o = PasswordOptions::default();
    for _ in 0..200 {
        let p = o.generate();
        assert_eq!(p.chars().count(), 20);
        assert!(p.chars().any(|c| c.is_ascii_uppercase()));
        assert!(p.chars().any(|c| c.is_ascii_lowercase()));
        assert!(p.chars().any(|c| c.is_ascii_digit()));
        assert!(p.chars().any(|c| !c.is_alphanumeric()));
        assert!(!p.chars().any(|c| "0O1lI|".contains(c)));
    }
    let digits_only = PasswordOptions { length: 8, uppercase: false, lowercase: false, symbols: false, ..Default::default() };
    assert!(digits_only.generate().chars().all(|c| c.is_ascii_digit()));
    assert!(o.entropy() > 120.0);
}

#[test]
fn strength_matches_the_mac_rules() {
    assert_eq!(Strength::of("password123"), Strength::Weak);
    assert_eq!(Strength::of("abcdefgh"), Strength::Weak);
    assert_eq!(Strength::of("kQ7mVx2p"), Strength::Fair);
    assert_eq!(Strength::of("Tr0ub4dor&3x"), Strength::Good);
    assert_eq!(Strength::of("correct-Horse-battery-st4ple"), Strength::Strong);
    assert_eq!(guess_length("aaaa1234"), 2);
    assert_eq!(guess_length("passwordX"), 2);
}

#[test]
fn usernames_and_pins() {
    for _ in 0..100 {
        let u = UsernameOptions::default().generate();
        assert!(u.chars().next().unwrap().is_uppercase());
        assert!(u.chars().rev().take(3).all(|c| c.is_ascii_digit()));
        let u3 = UsernameOptions { words: 3, separator: "_".into(), capitalize: false, digits: false }.generate();
        assert_eq!(u3.split('_').count(), 3);
        let pin = generate_pin(6);
        assert_eq!(pin.len(), 6);
        assert!(!pin_is_weak(&pin));
    }
    for weak in ["0000", "1234", "9876", "8901", "4545", "1990", "2580", "123123"] {
        assert!(pin_is_weak(weak), "{weak}");
    }
    assert!(!pin_is_weak("4829"));
    assert_eq!(generate_pin(1).len(), 3);
}

#[test]
fn services_rank_whole_name_first() {
    let found = search_services("git", 5);
    assert!(found.iter().any(|s| s.name == "GitHub" && s.domain == "github.com"), "{found:?}");
    assert_eq!(search_services("netflix", 1)[0].website(), "https://netflix.com");
    assert!(search_services("g", 5).is_empty());
    let words = search_services("drive", 10);
    assert!(!words.is_empty());
}
