//! The importers, with the same cases as the Mac's ImportTests (and FE/web/src/import/sources.test.ts), the exports
//! read back, and password-protected exports against spec/export-vectors.json from the web app.

use std::collections::BTreeMap;

use pass_core::export::{self, ExportVault, SealedError};
use pass_core::import::{self, ImportFile, ImportResult, kit};
use pass_core::vsp::{Kdf, KdfAlg};
use serde_json::{Value, json};

fn parse(source: &str, format: &str, name: &str, data: &[u8]) -> Result<ImportResult, String> {
    import::parse(source, format, &ImportFile { name, data }).map_err(|f| f.0)
}

fn text(source: &str, format: &str, name: &str, t: &str) -> ImportResult {
    parse(source, format, name, t.as_bytes()).unwrap()
}

fn all(r: &ImportResult) -> Vec<Value> {
    r.groups.iter().flat_map(|g| g.items.clone()).collect()
}

fn groups(r: &ImportResult) -> BTreeMap<String, usize> {
    let mut m = BTreeMap::new();
    for g in &r.groups {
        *m.entry(g.name.clone()).or_default() += g.items.len();
    }
    m
}

fn gmap(pairs: &[(&str, usize)]) -> BTreeMap<String, usize> {
    pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
}

fn field(p: &Value, label: &str) -> Option<String> {
    p["fields"].as_array()?.iter().find(|f| f["label"] == label).and_then(|f| f["value"].as_str()).map(str::to_string)
}

/// A ZIP archive: deflated entries, as `zip -9` writes (the reader doesn't check CRCs).
fn zip(files: &[(&str, &str)], deflate: bool) -> Vec<u8> {
    let (mut out, mut central) = (vec![], vec![]);
    let u16le = |v: usize| (v as u16).to_le_bytes();
    let u32le = |v: usize| (v as u32).to_le_bytes();
    for (name, content) in files {
        let body = if deflate { miniz_oxide::deflate::compress_to_vec(content.as_bytes(), 9) } else { content.as_bytes().to_vec() };
        let method = if deflate { 8 } else { 0 };
        let offset = out.len();
        out.extend(u32le(0x0403_4B50));
        out.extend(u16le(20));
        out.extend(u16le(0));
        out.extend(u16le(method));
        out.extend([0u8; 8]); // time, date, crc
        out.extend(u32le(body.len()));
        out.extend(u32le(content.len()));
        out.extend(u16le(name.len()));
        out.extend(u16le(0));
        out.extend(name.as_bytes());
        out.extend(&body);
        central.extend(u32le(0x0201_4B50));
        central.extend(u16le(20));
        central.extend(u16le(20));
        central.extend(u16le(0));
        central.extend(u16le(method));
        central.extend([0u8; 8]);
        central.extend(u32le(body.len()));
        central.extend(u32le(content.len()));
        central.extend(u16le(name.len()));
        central.extend([0u8; 12]); // extra, comment, disk, internal and external attrs
        central.extend(u32le(offset));
        central.extend(name.as_bytes());
    }
    let start = out.len();
    out.extend(&central);
    out.extend(u32le(0x0605_4B50));
    out.extend([0u8; 4]);
    out.extend(u16le(files.len()));
    out.extend(u16le(files.len()));
    out.extend(u32le(central.len()));
    out.extend(u32le(start));
    out.extend(u16le(0));
    out
}

#[test]
fn chrome() {
    let r = text("chrome", "", "c.csv", "name,url,username,password,note\nGitHub,https://github.com/login,alex,pw1,hello\n");
    assert_eq!(
        all(&r),
        [json!({"type": "login", "title": "GitHub", "favorite": false, "notes": "hello", "username": "alex", "password": "pw1", "urls": ["https://github.com/login"]})]
    );
    assert!(parse("chrome", "", "c.csv", b"foo,bar\n1,2\n").unwrap_err().contains("doesn’t look like"));
}

#[test]
fn firefox_and_apple() {
    let r = text("firefox", "", "f.csv", "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\n\"https://www.example.com\",\"bob\",\"s3cret\",,\"https://www.example.com\",\"{x}\",\"1\",\"2\",\"3\"\n");
    let p = &all(&r)[0];
    assert_eq!((p["type"].as_str(), p["title"].as_str(), p["username"].as_str(), p["password"].as_str()), (Some("login"), Some("example.com"), Some("bob"), Some("s3cret")));
    let r = text("apple", "", "a.csv", "Title,URL,Username,Password,Notes,OTPAuth\nBank,https://bank.com,me,pw,,otpauth://totp/x?secret=JBSWY3DPEHPK3PXP\n");
    assert_eq!(all(&r)[0]["totp"], "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP");
}

#[test]
fn bitwarden_json_with_folders_becomes_several_groups() {
    let data = json!({
        "encrypted": false,
        "folders": [{"id": "f1", "name": "Work"}, {"id": "f2", "name": "Home"}],
        "items": [
            {"type": 1, "name": "Jira", "folderId": "f1", "favorite": true, "login": {"username": "a", "password": "b", "uris": [{"uri": "https://jira.com"}]}, "fields": [{"name": "PIN", "value": "1234", "type": 1}]},
            {"type": 2, "name": "Wi-Fi", "folderId": "f2", "notes": "pass: x"},
            {"type": 3, "name": "Visa", "card": {"cardholderName": "A B", "number": "4111111111111111", "expMonth": "8", "expYear": "2029", "code": "123", "brand": "Visa"}},
            {"type": 4, "name": "Me", "identity": {"firstName": "Alex", "lastName": "Doe", "email": "a@x.com", "address1": "1 Main", "city": "Pune"}},
            {"type": 5, "name": "Server key", "sshKey": {"privateKey": "-----BEGIN OPENSSH PRIVATE KEY-----", "publicKey": "ssh-ed25519 AAAA"}},
            {"type": 9, "name": "Unknown"},
        ],
    });
    let r = parse("bitwarden", "json", "b.json", data.to_string().as_bytes()).unwrap();
    assert_eq!(groups(&r), gmap(&[("Work", 1), ("Home", 1), ("", 3)]));
    assert_eq!(r.skipped, 1);
    let items = all(&r);
    assert!(items[0]["type"] == "login" && items[0]["favorite"] == true && items[0]["urls"] == json!(["https://jira.com"]));
    let pin = &items[0]["fields"][0];
    assert_eq!((pin["label"].as_str(), pin["kind"].as_str(), pin["value"].as_str()), (Some("PIN"), Some("concealed"), Some("1234")));
    let card = items.iter().find(|i| i["type"] == "card").unwrap();
    assert!(card["expiry"] == "08/29" && card["cvv"] == "123" && field(card, "Brand").as_deref() == Some("Visa"));
    let me = items.iter().find(|i| i["type"] == "identity").unwrap();
    assert!(me["full_name"] == "Alex Doe" && me["address"] == "1 Main\nPune");
    assert_eq!(items.iter().find(|i| i["type"] == "ssh_key").unwrap()["public_key"], "ssh-ed25519 AAAA");
}

#[test]
fn bitwarden_passkeys_come_along_on_their_logins() {
    let pk = json!({"credentialId": "00112233-4455-6677-8899-aabbccddeeff", "keyType": "public-key", "keyAlgorithm": "ECDSA", "keyCurve": "P-256",
                    "keyValue": "MIGHAgEAMBMG", "rpId": "github.com", "rpName": "GitHub", "userHandle": "dXNlcg", "userName": "alex", "creationDate": "2025-04-01T10:00:00Z"});
    let mut p384 = pk.clone();
    p384["keyCurve"] = "P-384".into();
    let mut other = pk.clone();
    other["credentialId"] = "b64.AAEC+/8=".into();
    other["rpId"] = "x.com".into();
    let data = json!({"encrypted": false, "items": [
        {"type": 1, "name": "GitHub", "login": {"uris": [{"uri": "https://github.com"}], "fido2Credentials": [pk, p384]}},
        {"type": 1, "name": "Other", "login": {"fido2Credentials": [other]}},
    ]});
    let items = all(&parse("bitwarden", "json", "b.json", data.to_string().as_bytes()).unwrap());
    let gh = items[0]["passkeys"].as_array().unwrap();
    assert_eq!(gh.len(), 1);
    let mut k = gh[0].as_object().unwrap().clone();
    k.remove("id");
    assert_eq!(
        Value::Object(k),
        json!({"credential_id": "ABEiM0RVZneImaq7zN3u_w", "rp_id": "github.com", "rp_name": "GitHub", "user_handle": "dXNlcg",
               "user_name": "alex", "key": "MIGHAgEAMBMG", "created": "2025-04-01T10:00:00.000Z"})
    );
    assert!(items[1]["type"] == "login" && items[1]["passkeys"][0]["credential_id"] == "AAEC-_8" && items[1]["passkeys"][0]["rp_id"] == "x.com");
    assert!(parse("bitwarden", "json", "b.json", br#"{"encrypted":true,"items":[]}"#).unwrap_err().contains("password-protected"));
}

#[test]
fn bitwarden_csv() {
    let r = text("bitwarden", "csv", "b.csv", "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nSocial,1,login,X,,\"Recovery: abc\",0,https://x.com,me,pw,\n,,note,Secret,body,,,,,,\n");
    assert_eq!(groups(&r), gmap(&[("Social", 1), ("", 1)]));
    assert!(all(&r)[0]["favorite"] == true && field(&all(&r)[0], "Recovery").as_deref() == Some("abc"));
}

#[test]
fn last_pass_including_a_structured_card_note() {
    let csv = "url,username,password,totp,extra,name,grouping,fav\n".to_string()
        + "https://a.com,u,p,,,A,Work\\Dev,1\n"
        + "http://sn,,,,\"NoteType:Credit Card\nLanguage:en-US\nName on Card:Alex\nType:Visa\nNumber:4111\nSecurity Code:999\nStart Date:,\nExpiration Date:August,2029\nNotes:my card\nline 2\",Card,Finance,0\n";
    let r = text("lastpass", "", "l.csv", &csv);
    assert_eq!(groups(&r), gmap(&[("Work / Dev", 1), ("Finance", 1)]));
    let card = &all(&r)[1];
    assert!(card["type"] == "card" && card["cardholder"] == "Alex" && card["number"] == "4111" && card["cvv"] == "999");
    assert!(card["expiry"] == "08/29" && card["notes"] == "my card\nline 2" && field(card, "Type").as_deref() == Some("Visa"));
}

#[test]
fn one_password_keeps_vaults_and_maps_categories() {
    let data = json!({"accounts": [{
        "attrs": {"accountName": "Me"},
        "vaults": [
            {"attrs": {"name": "Private"}, "items": [
                {"categoryUuid": "001", "favIndex": 1, "state": "active", "overview": {"title": "GitHub", "urls": [{"url": "https://github.com"}]},
                 "details": {"loginFields": [{"designation": "username", "value": "alex"}, {"designation": "password", "value": "pw"}], "notesPlain": "n",
                             "sections": [{"title": "", "fields": [{"title": "one-time password", "id": "TOTP_1", "value": {"totp": "otpauth://totp/a?secret=AAAA"}}]}]}},
                {"categoryUuid": "002", "state": "active", "overview": {"title": "Visa"}, "details": {"sections": [{"title": "", "fields": [
                    {"id": "cardholder", "title": "cardholder name", "value": {"string": "Alex"}},
                    {"id": "ccnum", "title": "number", "value": {"creditCardNumber": "4111"}},
                    {"id": "expiry", "title": "expiry date", "value": {"monthYear": 202908}},
                    {"id": "bank", "title": "issuing bank", "value": {"string": "HDFC"}},
                ]}]}},
            ]},
            {"attrs": {"name": "Work"}, "items": [
                {"categoryUuid": "003", "state": "active", "overview": {"title": "Notes"}, "details": {"notesPlain": "hi"}},
                {"categoryUuid": "001", "state": "trashed", "overview": {"title": "Old"}, "details": {}},
            ]},
        ],
    }]});
    let file = zip(&[("export.data", &data.to_string()), ("export.attributes", "{}")], true);
    let r = parse("1password", "1pux", "x.1pux", &file).unwrap();
    assert_eq!(groups(&r), gmap(&[("Private", 2), ("Work", 1)]));
    let (login, card) = (&all(&r)[0], &all(&r)[1]);
    assert!(login["type"] == "login" && login["username"] == "alex" && login["password"] == "pw" && login["totp"] == "otpauth://totp/a?secret=AAAA");
    assert!(login["favorite"] == true && login["urls"] == json!(["https://github.com"]));
    assert!(card["type"] == "card" && card["cardholder"] == "Alex" && card["number"] == "4111" && card["expiry"] == "08/29");
    assert!(card["fields"][0]["label"] == "issuing bank" && card["fields"][0]["value"] == "HDFC");
}

#[test]
fn proton_pass_zip_and_dashlane_zip() {
    let data = json!({"encrypted": false, "vaults": {
        "a": {"name": "Personal", "items": [
            {"state": 1, "pinned": true, "data": {"type": "login", "metadata": {"name": "Mail", "note": ""}, "content": {"itemEmail": "a@p.me", "itemUsername": "", "password": "x", "urls": ["https://proton.me"], "totpUri": ""}, "extraFields": []}},
            {"state": 2, "data": {"type": "note", "metadata": {"name": "trashed"}, "content": {}}},
        ]},
        "b": {"name": "Work", "items": [
            {"state": 1, "data": {"type": "creditCard", "metadata": {"name": "Amex"}, "content": {"cardholderName": "A", "number": "37", "verificationNumber": "1", "expirationDate": "2030-01", "pin": ""}}},
        ]},
    }});
    let r = parse("proton", "zip", "p.zip", &zip(&[("Proton Pass/data.json", &data.to_string())], true)).unwrap();
    assert_eq!(groups(&r), gmap(&[("Personal", 1), ("Work", 1)]));
    assert!(all(&r)[0]["username"] == "a@p.me" && all(&r)[0]["favorite"] == true);
    assert!(all(&r)[1]["type"] == "card" && all(&r)[1]["expiry"] == "01/30");

    let file = zip(
        &[
            ("credentials.csv", "username,username2,username3,title,password,note,url,category,otpSecret\nme,,,Site,pw,,https://s.com,,\n"),
            ("securenotes.csv", "title,note\nN,body\n"),
            ("payments.csv", "type,account_name,account_holder,cc_number,code,expiration_month,expiration_year,routing_number,account_number,country,issuing_bank,note\npayment_card,Visa,Alex,4111,123,8,2029,,,,,\n"),
        ],
        true,
    );
    let r = parse("dashlane", "", "d.zip", &file).unwrap();
    assert_eq!(all(&r).iter().map(|p| p["type"].as_str().unwrap().to_string()).collect::<Vec<_>>(), ["login", "note", "card"]);
}

#[test]
fn nord_pass_keepass_keeper_enpass_and_generic() {
    let r = text("nordpass", "", "n.csv", "name,url,additional_urls,username,password,note,cardholdername,cardnumber,cvc,pin,expirydate,zipcode,folder,full_name,phone_number,email,address1,address2,city,country,state,type,custom_fields\nWork,,,,,,,,,,,,,,,,,,,,,folder,\nSlack,https://slack.com,,me,pw,,,,,,,,Work,,,,,,,,,password,\nCard,,,,,,Alex,4111,123,,08/29,,,,,,,,,,,credit_card,\n");
    assert_eq!(groups(&r), gmap(&[("Work", 1), ("", 1)]));
    assert!(all(&r)[1]["type"] == "card" && all(&r)[1]["expiry"] == "08/29");

    let r = text("keepass", "csv", "k.csv", "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\",\"Last Modified\",\"Created\"\n\"Root/Email\",\"Gmail\",\"me\",\"pw\",\"https://gmail.com\",\"\",\"\",\"0\",\"\",\"\"\n\"Root/Recycle Bin\",\"Gone\",\"x\",\"y\",\"\",\"\",\"\",\"0\",\"\",\"\"\n\"Root\",\"Top\",\"a\",\"b\",\"\",\"\",\"\",\"0\",\"\",\"\"\n");
    assert_eq!(groups(&r), gmap(&[("Email", 1), ("", 1)]));

    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<KeePassFile><Meta><RecycleBinUUID>BIN</RecycleBinUUID></Meta><Root><Group><UUID>ROOT</UUID><Name>Root</Name>
  <Entry><String><Key>Title</Key><Value>Top</Value></String><String><Key>UserName</Key><Value>a</Value></String>
    <String><Key>Password</Key><Value>b &amp; c</Value></String><String><Key>Recovery</Key><Value>xyz</Value></String></Entry>
  <Group><UUID>G1</UUID><Name>Email</Name><Entry><String><Key>Title</Key><Value>Gmail</Value></String>
    <String><Key>UserName</Key><Value>me</Value></String><String><Key>URL</Key><Value>https://gmail.com</Value></String></Entry></Group>
  <Group><UUID>BIN</UUID><Name>Recycle Bin</Name><Entry><String><Key>Title</Key><Value>Gone</Value></String>
    <String><Key>Password</Key><Value>x</Value></String></Entry></Group>
</Group></Root></KeePassFile>"#;
    let r = text("keepass", "xml", "k.xml", xml);
    assert_eq!(groups(&r), gmap(&[("", 1), ("Email", 1)]));
    assert!(all(&r)[0]["password"] == "b & c" && field(&all(&r)[0], "Recovery").as_deref() == Some("xyz"));
    assert_eq!(all(&r)[1]["urls"], json!(["https://gmail.com"]));
    assert!(parse("keepass", "xml", "k.xml", b"<!DOCTYPE x [<!ENTITY a 'b'>]><KeePassFile/>").is_err(), "no DTDs");

    let r = text("keeper", "csv", "k.csv", "Work,AWS,me,pw,https://aws.amazon.com,notes,,Account ID,1234,TFC:Keeper,otpauth://totp/x?secret=AAAA\n");
    assert!(all(&r)[0]["totp"] == "otpauth://totp/x?secret=AAAA" && field(&all(&r)[0], "Account ID").as_deref() == Some("1234"));
    let r = parse("keeper", "json", "k.json", json!({"records": [{"title": "T", "login": "u", "password": "p", "custom_fields": {"$text:Account:1": "42", "$oneTimeCode": "otpauth://x"}}]}).to_string().as_bytes()).unwrap();
    assert!(all(&r)[0]["totp"] == "otpauth://x" && field(&all(&r)[0], "Account").as_deref() == Some("42"));

    let data = json!({"folders": [{"uuid": "f", "title": "Bank"}], "items": [
        {"title": "HDFC", "category": "login", "folders": ["f"], "favorite": 1, "fields": [
            {"label": "Username", "type": "username", "value": "me"}, {"label": "Password", "type": "password", "value": "pw", "sensitive": 1},
            {"label": "Website", "type": "url", "value": "https://hdfc.com"}, {"label": "Customer ID", "type": "text", "value": "42"},
        ]},
    ]});
    let r = parse("enpass", "", "e.json", data.to_string().as_bytes()).unwrap();
    assert_eq!(groups(&r), gmap(&[("Bank", 1)]));
    let p = &all(&r)[0];
    assert!(p["username"] == "me" && p["password"] == "pw" && p["favorite"] == true && p["fields"].as_array().unwrap().len() == 1);
    assert_eq!(p["fields"][0]["label"], "Customer ID");

    let r = text("other", "", "g.csv", "Account,Login,Pass,Website,Folder,Security question\nBank,me,pw,bank.com,Money,Pet name\n");
    assert_eq!(groups(&r), gmap(&[("Money", 1)]));
    let p = &all(&r)[0];
    assert!(p["title"] == "Bank" && p["username"] == "me" && p["password"] == "pw" && p["urls"] == json!(["bank.com"]));
    assert_eq!(field(p, "Security Question").as_deref(), Some("Pet name"));
}

#[test]
fn vaultspec_round_trip_drops_file_references() {
    let data = json!({"format": "vaultspec-pass-export", "version": 1, "exported_at": "", "vaults": [
        {"name": "A", "items": [{"type": "note", "title": "x", "attachments": [{"id": "1", "name": "f.pdf", "mime": "application/pdf", "size": 3}]}]},
        {"name": "B", "items": [{"type": "login", "title": "y", "username": "u"}]},
    ]});
    let r = parse("vaultspec", "", "v.json", data.to_string().as_bytes()).unwrap();
    assert_eq!(groups(&r), gmap(&[("A", 1), ("B", 1)]));
    assert!(all(&r)[0].get("attachments").is_none());
    assert!(r.notes[0].contains("1 attached file"));
}

#[test]
fn zips_with_stored_files_read() {
    let files = kit::read_zip(&zip(&[("a.txt", "hello")], false)).unwrap();
    assert_eq!(files["a.txt"], b"hello");
    assert!(kit::read_zip(b"not a zip").is_err());
    // Made by `zip -r -9`
    let real = kit::read_zip(include_bytes!("vectors/zip9.zip")).unwrap();
    assert_eq!(real["a.txt"], b"hello");
    assert!(String::from_utf8_lossy(&real["sub/data.json"]).starts_with("{\"x\":1}{"));
    assert!(parse("1password", "1pux", "x.1pux", &zip(&[("other.txt", "x")], true)).unwrap_err().contains("no export.data"));
}

#[test]
fn drops_are_matched_to_their_app() {
    let detect = |name: &str, data: &[u8]| import::detect(&ImportFile { name, data }).map(|(s, f)| format!("{s}/{f}"));
    assert_eq!(detect("Passwords.csv", b"Title,URL,Username,Password,Notes,OTPAuth\n").as_deref(), Some("apple/csv"));
    assert_eq!(detect("Chrome Passwords.csv", b"name,url,username,password,note\n").as_deref(), Some("chrome/csv"));
    assert_eq!(detect("bw.csv", b"folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n").as_deref(), Some("bitwarden/csv"));
    assert_eq!(detect("x.csv", b"Account,Login,Pass\n").as_deref(), Some("other/csv"));
    assert_eq!(detect("b.json", br#"{"encrypted":false,"items":[]}"#).as_deref(), Some("bitwarden/json"));
    assert_eq!(detect("v.json", br#"{"format":"vaultspec-pass-export","vaults":[]}"#).as_deref(), Some("vaultspec/json"));
    assert_eq!(detect("export.1pux", b"").as_deref(), Some("1password/1pux"));
    assert_eq!(detect("p.zip", &zip(&[("Proton Pass/data.json", "{}")], true)).as_deref(), Some("proton/zip"));
    assert_eq!(detect("notes.txt", b"hi"), None);
    assert_eq!(import::all().len(), 18);
}

fn sample() -> (Value, Value) {
    let login = json!({"type": "login", "title": "GitHub", "favorite": true, "username": "alex", "password": "p,w\"1", "urls": ["https://github.com"],
                       "notes": "line 1\nline 2", "fields": [{"id": "f1", "label": "PIN", "kind": "text", "value": "1234"}],
                       "attachments": [{"id": "a1", "name": "x.pdf", "key": "secret-file-key"}]});
    let card = json!({"type": "card", "title": "Visa", "favorite": false, "number": "4111", "expiry": "08/29"});
    (login, card)
}

#[test]
fn json_export_imports_back_and_csv_reads_back_as_generic_csv() {
    let (login, card) = sample();
    let vaults = [ExportVault { name: "Personal", icon: "house", items: vec![&login] }, ExportVault { name: "Work", icon: "", items: vec![&card] }];
    let data = export::json(&vaults, "2026-12-27T00:00:00.000Z");
    assert!(!String::from_utf8_lossy(&data).contains("secret-file-key"), "file keys stay behind");
    let r = parse("vaultspec", "", "x.json", &data).unwrap();
    assert_eq!(groups(&r), gmap(&[("Personal", 1), ("Work", 1)]));
    let mut back = login.clone();
    back.as_object_mut().unwrap().remove("attachments");
    assert_eq!(all(&r)[0], back);
    assert_eq!(import::detect(&ImportFile { name: "x.json", data: &data }), Some(("vaultspec", "json")));

    let csv = export::csv(&vaults);
    let rows = kit::parse_csv(&String::from_utf8(csv.clone()).unwrap());
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0], ["folder", "type", "name", "url", "username", "password", "totp", "notes", "fields", "favorite"]);
    assert_eq!(rows[1], ["Personal", "login", "GitHub", "https://github.com", "alex", "p,w\"1", "", "line 1\nline 2", "PIN: 1234", "1"]);
    assert!(rows[2][8].contains("Card Number: 4111") && rows[2][8].contains("Expiry (MM/YY): 08/29"));
    let back = parse("other", "", "x.csv", &csv).unwrap();
    assert_eq!(groups(&back), gmap(&[("Personal", 1), ("Work", 1)]));
    assert_eq!(export::file_name("csv", false, pass_core::health::Day::parse("2026-12-06").unwrap()), "vaultspec-pass-2026-12-06.csv");
}

#[test]
fn password_protected_exports_match_the_web_apps() {
    let path = format!("{}/tests/vectors/export-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let root: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let v = &root["vectors"][0];
    let file = serde_json::to_vec(&v["file"]).unwrap();
    assert!(export::is_encrypted(&file));
    for password in [v["password"].as_str().unwrap(), v["password_nfd"].as_str().unwrap()] {
        let (contents, plain) = export::open(&file, password).unwrap();
        assert_eq!(contents, "json");
        assert_eq!(String::from_utf8(plain).unwrap(), v["plaintext"].as_str().unwrap());
    }
    assert_eq!(export::open(&file, "not the password"), Err(SealedError::WrongPassword));
    let mut changed = v["file"].clone();
    changed["contents"] = "zip".into();
    assert_eq!(export::open(&serde_json::to_vec(&changed).unwrap(), v["password"].as_str().unwrap()), Err(SealedError::WrongPassword));
    changed["contents"] = "json".into();
    changed["kdf"] = json!({"alg": "argon2id", "m": 4_000_000, "t": 3, "p": 4});
    assert_eq!(export::open(&serde_json::to_vec(&changed).unwrap(), v["password"].as_str().unwrap()), Err(SealedError::Unsupported));
    assert_eq!(export::open(v["plaintext"].as_str().unwrap().as_bytes(), "x"), Err(SealedError::NotEncrypted));

    // Round trip: fresh salt and nonce each time, nothing readable, and it imports like a plain one
    let fast = Kdf { alg: KdfAlg::Argon2id, m: 1024, t: 2, p: 1 };
    let plain = v["plaintext"].as_str().unwrap().as_bytes();
    let (a, b) = (export::seal(plain, "json", "export password 1", fast), export::seal(plain, "json", "export password 1", fast));
    assert_ne!(a, b);
    assert!(!String::from_utf8_lossy(&a).contains("Example"));
    let (_, opened) = export::open(&a, "export password 1").unwrap();
    let r = parse("vaultspec", "", "vaultspec-export.json", &opened).unwrap();
    assert_eq!(all(&r)[0]["title"], "Example");
    assert_eq!(import::detect(&ImportFile { name: "x-encrypted.json", data: &a }), Some(("vaultspec", "json")));
    assert!(parse("vaultspec", "", "x.json", &a).unwrap_err().contains("password-protected"));
}

#[test]
fn iso_dates_as_javascript_writes_them() {
    use pass_core::import::sources::iso_date;
    assert_eq!(iso_date("2025-04-01T10:00:00Z").as_deref(), Some("2025-04-01T10:00:00.000Z"));
    assert_eq!(iso_date("2025-04-01T10:00:00.5+05:30").as_deref(), Some("2025-04-01T04:30:00.500Z"));
    assert_eq!(iso_date("2025-01-01T00:30:00-01:00").as_deref(), Some("2025-01-01T01:30:00.000Z"));
    assert_eq!(iso_date("yesterday"), None);
}
