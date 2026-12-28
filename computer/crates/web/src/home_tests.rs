//! The home server: its own address, and devices that were let in with a code.
use axum::{
    Router,
    body::Body,
    http::{Request, Response, StatusCode},
};
use fud_types::{Value, json};
use http_body_util::BodyExt;
use std::sync::Arc;
use tower::ServiceExt;

use crate::{App, Devices, Home, sessions::Sessions, tests::Fake};

const HOST: &str = "fud.example.ts.net";
const OWN: &str = "https://fud.example.ts.net";

struct Server {
    app: Router,
    devices: Devices,
    folder: tempfile::TempDir,
}

fn server() -> Server {
    let folder = tempfile::tempdir().unwrap();
    let devices = || Devices::new(folder.path().join("devices.json"));
    let fake = Arc::new(Fake(tokio::sync::broadcast::channel(4).0));
    let app = crate::router(App {
        diary: fake.clone(),
        ai: fake,
        sessions: Arc::new(Sessions::open(None)),
        port: 4877,
        home: Some(Arc::new(Home::new(OWN, devices()).unwrap())),
    });
    Server {
        app,
        devices: devices(),
        folder,
    }
}

impl Server {
    async fn post(&self, path: &str, headers: &[(&str, &str)], body: Value) -> Response<Body> {
        let mut request = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json");
        if !headers.iter().any(|(name, _)| *name == "host") {
            request = request.header("host", HOST);
        }
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request.body(Body::from(body.to_string())).unwrap();
        self.app.clone().oneshot(request).await.unwrap()
    }

    async fn view(&self, headers: &[(&str, &str)]) -> StatusCode {
        let body = json!({ "name": "home" });
        self.post("/api/view", headers, body).await.status()
    }
}

async fn value(response: Response<Body>) -> Value {
    let body = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn the_phone_app_is_let_in_with_a_code() {
    let server = server();
    assert_eq!(server.view(&[]).await, StatusCode::UNAUTHORIZED);
    let code = server.devices.new_code().unwrap();
    // As people type it.
    let typed = code.to_lowercase().replace('-', " ");
    let pair = || {
        let body = json!({ "code": typed, "name": "My phone" });
        server.post("/api/pair", &[], body)
    };
    let answer = pair().await;
    assert!(!answer.headers().contains_key("set-cookie"));
    let token = value(answer).await["token"].as_str().unwrap().to_owned();
    let bearer = format!("Bearer {token}");
    assert_eq!(
        server.view(&[("authorization", &bearer)]).await,
        StatusCode::OK
    );
    // A code works once.
    assert_eq!(pair().await.status(), StatusCode::BAD_REQUEST);
    let saved = std::fs::read_to_string(server.folder.path().join("devices.json")).unwrap();
    assert!(!saved.contains(&token) && saved.contains("My phone"));

    // Removed from another program, while the server runs.
    let id = server.devices.list()[0]["id"].as_str().unwrap().to_owned();
    assert!(server.devices.remove(&id).unwrap());
    assert_eq!(
        server.view(&[("authorization", &bearer)]).await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn a_browser_gets_a_cookie_that_other_sites_cannot_use() {
    let server = server();
    let body = json!({ "code": server.devices.new_code().unwrap(), "name": "Firefox" });
    let answer = server.post("/api/pair", &[("origin", OWN)], body).await;
    let set = answer.headers()["set-cookie"].to_str().unwrap().to_owned();
    for part in ["HttpOnly", "SameSite=Strict", "Secure"] {
        assert!(set.contains(part), "{set}");
    }
    // The page never sees the secret.
    assert_eq!(value(answer).await, json!({ "ok": true }));
    let cookie = set.split(';').next().unwrap();
    assert_eq!(
        server.view(&[("cookie", cookie), ("origin", OWN)]).await,
        StatusCode::OK
    );
    for wrong in [
        vec![("cookie", cookie), ("origin", "https://evil.example")],
        vec![("cookie", cookie)],
        vec![("sec-fetch-site", "cross-site")],
        vec![("host", "evil.example"), ("origin", OWN)],
        vec![("host", "127.0.0.1:4877")],
    ] {
        assert_eq!(
            server.view(&wrong).await,
            StatusCode::FORBIDDEN,
            "{wrong:?}"
        );
    }
}

#[tokio::test]
async fn guessing_ends_the_code() {
    let server = server();
    let code = server.devices.new_code().unwrap();
    for _ in 0..10 {
        let body = json!({ "code": "AAAA-AAAA" });
        let answer = server.post("/api/pair", &[], body).await;
        assert_eq!(value(answer).await["error"], "bad_code");
    }
    let answer = server.post("/api/pair", &[], json!({ "code": code })).await;
    assert_eq!(answer.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_device_can_let_in_and_remove_another() {
    let server = server();
    let code = server.devices.new_code().unwrap();
    let token = server.devices.pair(&code, "One").unwrap().unwrap();
    let bearer = format!("Bearer {token}");
    for path in ["/api/devices/code", "/api/devices/remove"] {
        let answer = server.post(path, &[], json!({ "id": "x" })).await;
        assert_eq!(answer.status(), StatusCode::UNAUTHORIZED);
    }
    let own = [("authorization", bearer.as_str())];
    let made = value(server.post("/api/devices/code", &own, json!({})).await).await;
    let code = made["code"].as_str().unwrap();
    assert!(server.devices.pair(code, "Two").unwrap().is_some());
    let two = server.devices.list()[1]["id"].clone();
    let gone = server
        .post("/api/devices/remove", &own, json!({ "id": two }))
        .await;
    assert_eq!(value(gone).await["ok"], true);
    assert_eq!(server.devices.list().len(), 1);
}

#[test]
fn only_safe_addresses() {
    let home = |address: &str| Home::new(address, Devices::new("unused".into()));
    assert_eq!(home("https://Fud.Example.ts.net/").unwrap().origin, OWN);
    assert_eq!(home("https://fud.example.ts.net:443").unwrap().origin, OWN);
    assert!(home("http://localhost:4877").is_ok());
    for wrong in [
        "http://192.168.1.5:4877",
        "http://localhost.evil.example",
        "https://",
        "https://a/b",
        "fud.example.ts.net",
    ] {
        assert!(home(wrong).is_err(), "{wrong}");
    }
}
