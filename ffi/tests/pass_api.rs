//! PassApi, the transport Android uses while it moves onto the core.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use vaultspec_pass_ffi::{ApiCallError, PassApi, SessionKeeper};
use serde_json::{Value, json};

#[derive(Default)]
struct Kept(Mutex<Vec<Option<String>>>);

impl SessionKeeper for Kept {
    fn refresh_token_changed(&self, token: Option<String>) {
        self.0.lock().unwrap().push(token);
    }
}

/// A Pass API: refresh token "r1" works once, and only access token "a1" is accepted.
fn server(refreshes: Arc<AtomicU32>) -> String {
    let http = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let url = format!("http://{}", http.server_addr().to_ip().unwrap());
    let http = Arc::new(http);
    for _ in 0..4 {
        let http = http.clone();
        let refreshes = refreshes.clone();
        std::thread::spawn(move || {
            for mut req in http.incoming_requests() {
                let mut body = String::new();
                let _ = req.as_reader().read_to_string(&mut body);
                let auth = req.headers().iter().find(|h| h.field.equiv("authorization")).map(|h| h.value.to_string());
                let (status, answer, extra) = match req.url() {
                    "/auth/refresh" => {
                        let token = serde_json::from_str::<Value>(&body).unwrap()["refresh_token"].as_str().unwrap_or("").to_string();
                        std::thread::sleep(std::time::Duration::from_millis(50));
                        if token == "r1" && refreshes.fetch_add(1, Ordering::SeqCst) == 0 {
                            (200, json!({"access_token": "a1", "refresh_token": "r2"}), None)
                        } else {
                            (401, json!({"error": "unauthorized", "message": "used twice"}), None)
                        }
                    }
                    "/items" if auth.as_deref() == Some("Bearer a1") => (200, json!({"ok": true}), None),
                    "/conflict" => (409, json!({"error": "version_conflict", "message": "changed"}), Some(("X-Current-Version", "7"))),
                    "/wrong-password" => (401, json!({"error": "invalid_credentials", "message": "Incorrect password."}), None),
                    "/empty" if auth.as_deref() == Some("Bearer a1") => (204, Value::Null, None),
                    "/cloud" if auth.as_deref() == Some("Bearer c1") => (200, json!({"echo": serde_json::from_str::<Value>(&body).unwrap()}), None),
                    _ => (401, json!({"error": "unauthorized", "message": "no"}), None),
                };
                let text = if answer.is_null() { String::new() } else { answer.to_string() };
                let mut res = tiny_http::Response::from_string(text).with_status_code(status);
                if let Some((k, v)) = extra {
                    res = res.with_header(tiny_http::Header::from_bytes(k, v).unwrap());
                }
                let _ = req.respond(res);
            }
        });
    }
    url
}

#[test]
fn parallel_calls_spend_the_refresh_token_once() {
    let refreshes = Arc::new(AtomicU32::new(0));
    let url = server(refreshes.clone());
    let kept = Arc::new(Kept::default());
    let api = PassApi::new(url.clone(), url, "Android".into(), Some("r1".into()), kept.clone());
    let calls: Vec<_> = (0..8)
        .map(|_| {
            let api = api.clone();
            std::thread::spawn(move || api.call("GET".into(), "/items".into(), None))
        })
        .collect();
    for c in calls {
        assert_eq!(c.join().unwrap().unwrap(), r#"{"ok":true}"#);
    }
    assert_eq!(refreshes.load(Ordering::SeqCst), 1);
    assert_eq!(*kept.0.lock().unwrap(), vec![Some("r2".to_string())]);
    assert_eq!(api.refresh_token().as_deref(), Some("r2"));

    // A wrong password isn't the end of the session
    match api.call("DELETE".into(), "/wrong-password".into(), Some("{}".into())) {
        Err(ApiCallError::Server { status: 401, code, .. }) => assert_eq!(code, "invalid_credentials"),
        other => panic!("{other:?}"),
    }
    assert_eq!(api.refresh_token().as_deref(), Some("r2"));

    // An empty answer reads as empty text
    assert_eq!(api.call("DELETE".into(), "/empty".into(), None).unwrap(), "");
}

#[test]
fn errors_keep_what_the_app_branches_on() {
    let url = server(Arc::new(AtomicU32::new(1)));
    let kept = Arc::new(Kept::default());
    let api = PassApi::new(url.clone(), url, "Android".into(), None, kept.clone());

    match api.open_call("PUT".into(), "/conflict".into(), Some("{}".into())) {
        Err(ApiCallError::Server { status: 409, code, current_version: Some(7), .. }) => assert_eq!(code, "version_conflict"),
        other => panic!("{other:?}"),
    }
    let echoed = api.cloud_call("POST".into(), "/cloud".into(), Some(r#"{"a":1}"#.into()), Some("c1".into())).unwrap();
    assert_eq!(serde_json::from_str::<Value>(&echoed).unwrap(), json!({"echo": {"a": 1}}));

    // A refused refresh ends the session here too
    api.adopt("stale".into(), "r1".into());
    assert!(matches!(api.call("GET".into(), "/items".into(), None), Err(ApiCallError::SignedOut)));
    assert_eq!(api.refresh_token(), None);
    assert_eq!(kept.0.lock().unwrap().last(), Some(&None));

    assert!(matches!(api.open_call("GET".into(), "/x".into(), None).map(|_| ()), Err(ApiCallError::Server { status: 401, .. })));
    let offline = PassApi::new("http://127.0.0.1:9".into(), "http://127.0.0.1:9".into(), "Android".into(), None, kept);
    assert!(matches!(offline.open_call("GET".into(), "/x".into(), None), Err(ApiCallError::Offline)));
}
