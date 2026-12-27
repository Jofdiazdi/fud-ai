//! Signing in with ChatGPT against a made-up OpenAI, which checks what the real one asks for.
use std::sync::{Arc, Mutex};

use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use fud_types::{Assistant, Value, json};
use reqwest::Url;
use ring::{
    rand::SystemRandom,
    rsa::PublicKeyComponents,
    signature::{RSA_PKCS1_SHA256, RsaKeyPair},
};

use crate::{
    assistant::Ai,
    chatgpt::SITE,
    tests::{Answer, Asked, JSON, Server, Setup, egg, everything_in, say, stream, with_photo},
};

/// Only signs the made-up answers here.
const KEY: &[u8] = include_bytes!("../testdata/made-up-openai.pk8");

#[derive(Clone)]
struct OpenAi {
    nonce: String,
    subject: &'static str,
    /// How long new tokens last.
    seconds: i64,
    refuses_renewal: bool,
    scope: &'static str,
    /// What `/responses` says instead of an answer.
    trouble: Option<(u16, Value)>,
    renewed: usize,
}

type Shared = Arc<Mutex<OpenAi>>;

fn encode(data: impl AsRef<[u8]>) -> String {
    BASE64_URL_SAFE_NO_PAD.encode(data)
}

fn signed(claims: &Value) -> String {
    let key = RsaKeyPair::from_pkcs8(KEY).unwrap();
    let text = format!(
        "{}.{}",
        encode(json!({ "alg": "RS256", "kid": "k" }).to_string()),
        encode(claims.to_string())
    );
    let mut signature = vec![0; key.public().modulus_len()];
    key.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        text.as_bytes(),
        &mut signature,
    )
    .unwrap();
    format!("{text}.{}", encode(signature))
}

fn form(asked: &Asked, name: &str) -> String {
    let text = String::from_utf8(asked.raw.clone()).unwrap();
    part(&format!("http://x/?{text}"), name)
}

fn part(url: &str, name: &str) -> String {
    let url = Url::parse(url).unwrap();
    url.query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
        .unwrap_or_default()
}

fn answer(openai: &Shared, asked: &Asked) -> Answer {
    let mut openai = openai.lock().unwrap();
    let ok = |body: Value| (200, JSON, body.to_string());
    match asked.line.as_str() {
        "GET /.well-known/jwks.json" => {
            let key = RsaKeyPair::from_pkcs8(KEY).unwrap();
            let public = PublicKeyComponents::<Vec<u8>>::from(key.public());
            ok(
                json!({ "keys": [{ "kty": "RSA", "kid": "k", "n": encode(public.n), "e": encode(public.e) }] }),
            )
        }
        "POST /api/accounts/oauth/token" => {
            assert_eq!(form(asked, "client_id"), "oaiapp_1");
            assert_eq!(form(asked, "resource"), "https://api.openai.com/v1");
            if form(asked, "grant_type") == "refresh_token" {
                let last = format!("refresh-{}", openai.renewed);
                if openai.refuses_renewal || form(asked, "refresh_token") != last {
                    return (400, JSON, json!({ "error": "invalid_grant" }).to_string());
                }
                openai.renewed += 1;
                return ok(json!({
                    "access_token": format!("access-{}", openai.renewed), "refresh_token": format!("refresh-{}", openai.renewed),
                    "expires_in": 3600, "scope": openai.scope,
                }));
            }
            assert_eq!(form(asked, "grant_type"), "authorization_code");
            assert_eq!(form(asked, "code"), "the-code");
            assert!(form(asked, "code_verifier").len() >= 43);
            assert!(form(asked, "redirect_uri").starts_with("http://127.0.0.1:"));
            openai.renewed = 0;
            let id = signed(&json!({
                "iss": format!("http://{}", asked.header("host").unwrap()), "aud": ["oaiapp_1"], "sub": openai.subject,
                "exp": chrono::Utc::now().timestamp() + 600, "nonce": openai.nonce,
            }));
            ok(json!({
                "access_token": "access-0", "refresh_token": "refresh-0", "id_token": id, "token_type": "Bearer",
                "expires_in": openai.seconds, "scope": openai.scope,
            }))
        }
        "POST /api/accounts/oauth/revoke" => ok(json!({})),
        "GET /v1/models" => ok(json!({ "models": [
            { "slug": "gpt-hidden", "display_name": "Hidden", "visibility": "hide" },
            { "slug": "gpt-6.3-astra", "display_name": "GPT-6.3 Astra", "visibility": "list" },
            { "slug": "gpt-6-luna", "display_name": "GPT-6 Luna", "visibility": "list" },
        ] })),
        "POST /v1/responses" => {
            let body = asked.body();
            assert_eq!(
                (&body["store"], &body["stream"]),
                (&json!(false), &json!(true))
            );
            for forbidden in ["max_output_tokens", "temperature", "previous_response_id"] {
                assert!(body.get(forbidden).is_none(), "{forbidden}");
            }
            if let Some((status, body)) = &openai.trouble {
                return if *status == 200 {
                    stream(std::slice::from_ref(body))
                } else {
                    (*status, JSON, body.to_string())
                };
            }
            // As with nothing stored: the end doesn't repeat the answer.
            stream(&[
                json!({ "type": "response.output_text.delta", "delta": egg() }),
                json!({ "type": "response.output_item.done", "item": { "type": "message", "role": "assistant", "content": [{ "type": "output_text", "text": egg() }] } }),
                json!({ "type": "response.completed", "response": { "status": "completed", "error": null, "output": [] } }),
            ])
        }
        other => panic!("{other}"),
    }
}

async fn made_up() -> (Shared, Server, Setup) {
    let openai: Shared = Arc::new(Mutex::new(OpenAi {
        nonce: String::new(),
        subject: "person-1",
        seconds: 3600,
        refuses_renewal: false,
        scope: "openid offline_access resource.invoke chatgpt.tokens.use.direct",
        trouble: None,
        renewed: 0,
    }));
    let server = Server::start({
        let openai = openai.clone();
        move |asked| answer(&openai, asked)
    })
    .await;
    let setup = Setup::new()
        .at(SITE, &server.url)
        .at("chatgpt", format!("{}/v1", server.url));
    (openai, server, setup)
}

/// Goes through the browser part; gives the address that was opened and the answer.
async fn sign_in(openai: &Shared, ai: &Ai, issued: &str) -> (String, Value) {
    let started = ai
        .connect(json!({ "provider": "chatgpt", "signIn": "start" }))
        .await;
    let url = started["signIn"]["url"].as_str().unwrap().to_owned();
    openai.lock().unwrap().nonce = part(&url, "nonce");
    let back = format!(
        "{}?code=the-code&state={}{issued}",
        part(&url, "redirect_uri"),
        part(&url, "state")
    );
    let answer = ai
        .connect(json!({ "provider": "chatgpt", "code": back }))
        .await;
    (url, answer)
}

const ISSUED: &str = "&client_id=oaiapp_1&scope=openid";

#[tokio::test]
async fn signs_in_and_answers() {
    let (openai, server, setup) = made_up().await;
    let ai = Arc::new(setup.open());
    let started = ai
        .connect(json!({ "provider": "chatgpt", "signIn": "start" }))
        .await;
    let url = started["signIn"]["url"].as_str().unwrap().to_owned();
    assert!(url.starts_with(&format!("{}/api/accounts/authorize?", server.url)));
    assert_eq!(part(&url, "client_id"), "dynamic_agent_client");
    assert_eq!(part(&url, "agent_name_hint"), "Fud AI");
    assert_eq!(part(&url, "code_challenge_method"), "S256");
    assert!(part(&url, "ext_agent_host_id").starts_with("urn:uuid:"));
    assert!(part(&url, "scope").ends_with("chatgpt.tokens.use.direct"));
    openai.lock().unwrap().nonce = part(&url, "nonce");

    let waiting = tokio::spawn({
        let ai = ai.clone();
        async move {
            ai.connect(json!({ "provider": "chatgpt", "signIn": "wait" }))
                .await
        }
    });
    let back = part(&url, "redirect_uri");
    assert!(back.starts_with("http://127.0.0.1:") && back.ends_with("/auth/callback"));
    // Neither another state nor none.
    for wrong in ["?code=evil&state=wrong", "?code=evil"] {
        let page = reqwest::get(format!("{back}{wrong}")).await.unwrap();
        assert_eq!(page.status().as_u16(), 404);
    }
    let page = reqwest::get(format!(
        "{back}?code=the-code&state={}{ISSUED}",
        part(&url, "state")
    ))
    .await
    .unwrap();
    assert!(page.text().await.unwrap().contains("signed in"));
    let answer = waiting.await.unwrap();
    // The small model, though the list starts with another.
    assert_eq!(
        (&answer["ok"], &answer["model"], &answer["selected"]),
        (&json!(true), &json!("gpt-6-luna"), &json!(true)),
        "{answer}"
    );
    assert!(!answer.to_string().contains("access-0"));

    for request in [say("an egg"), with_photo()] {
        let food = ai.analyze_food(request, None).await;
        assert_eq!(food["foods"][0]["name"], "Egg", "{food}");
        assert_eq!(food["provider"], "chatgpt");
    }
    let asked = server.asked();
    let last = asked.last().unwrap();
    assert_eq!(last.header("authorization"), Some("Bearer access-0"));
    assert!(last.body().to_string().contains("input_image"));

    let all = ai.providers().await;
    let chatgpt = all["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|one| one["id"] == "chatgpt")
        .unwrap()
        .clone();
    assert_eq!(
        (&chatgpt["kind"], &chatgpt["ready"], &chatgpt["needsKey"]),
        (&json!("plan"), &json!(true), &json!(false))
    );
    let models: Vec<&Value> = chatgpt["models"]
        .as_array()
        .unwrap()
        .iter()
        .map(|model| &model["id"])
        .collect();
    assert_eq!(models, ["gpt-6.3-astra", "gpt-6-luna"]);
    assert!(!all.to_string().contains("access-0"));
    let settings = std::fs::read_to_string(setup.home().join("ai.json")).unwrap();
    assert!(!settings.contains("access-0") && !settings.contains("refresh-0"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file = std::fs::metadata(setup.home().join("chatgpt.json")).unwrap();
        assert_eq!(file.permissions().mode() & 0o777, 0o600);
    }

    // Disconnecting ends it at OpenAI too, and keeps nothing that lets anyone in.
    let gone = ai.disconnect("chatgpt").await;
    assert_eq!(
        (&gone["ok"], &gone["warning"]),
        (&json!(true), &json!(null))
    );
    let asked = server.asked();
    let last = asked.last().unwrap();
    assert_eq!(last.line, "POST /api/accounts/oauth/revoke");
    assert_eq!(form(last, "token"), "refresh-0");
    let left = everything_in(&setup.home());
    assert!(!left.contains("access-0") && !left.contains("refresh-0"));

    // The next time, this computer is known already.
    let (again, answer) = sign_in(&openai, &ai, "").await;
    assert_eq!(answer["ok"], true, "{answer}");
    assert_eq!(part(&again, "client_id"), "oaiapp_1");
    assert_eq!(part(&again, "agent_name_hint"), "");
    assert_eq!(
        part(&again, "ext_agent_host_id"),
        part(&url, "ext_agent_host_id")
    );
}

#[tokio::test]
async fn renews_once_for_every_window() {
    let (openai, _server, setup) = made_up().await;
    openai.lock().unwrap().seconds = 60;
    let ai = setup.open();
    let (_, answer) = sign_in(&openai, &ai, ISSUED).await;
    assert_eq!(answer["ok"], true, "{answer}");
    // The web and the terminal app at the same time: a token used twice would be refused.
    let other = setup.open();
    let (one, two) = tokio::join!(
        ai.analyze_food(say("an egg"), None),
        other.analyze_food(say("an egg"), None)
    );
    assert_eq!((&one["ok"], &two["ok"]), (&json!(true), &json!(true)));
    assert_eq!(openai.lock().unwrap().renewed, 1);
}

#[tokio::test]
async fn an_ended_sign_in_asks_for_a_new_one() {
    let (openai, _server, setup) = made_up().await;
    let ai = setup.open();
    let (_, answer) = sign_in(&openai, &ai, ISSUED).await;
    assert_eq!(answer["ok"], true, "{answer}");
    // As if an hour went by.
    let file = setup.home().join("chatgpt.json");
    let mut saved: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    saved["expiresAt"] = 1.into();
    std::fs::write(&file, saved.to_string()).unwrap();
    openai.lock().unwrap().refuses_renewal = true;
    let food = ai.analyze_food(say("an egg"), None).await;
    assert_eq!(food["error"], "signed_out", "{food}");
    assert_eq!(ai.status().await["ready"], false);
}

#[tokio::test]
async fn refuses_what_is_not_an_answer_to_this_sign_in() {
    let (openai, _server, setup) = made_up().await;
    let ai = setup.open();
    let started = ai
        .connect(json!({ "provider": "chatgpt", "signIn": "start" }))
        .await;
    let url = started["signIn"]["url"].as_str().unwrap().to_owned();
    let only_code = ai
        .connect(json!({ "provider": "chatgpt", "code": "the-code" }))
        .await;
    assert_eq!(only_code["error"], "bad_code");
    // The ID token was made for another sign-in.
    openai.lock().unwrap().nonce = "other".into();
    let back = format!(
        "{}?code=the-code&state={}{ISSUED}",
        part(&url, "redirect_uri"),
        part(&url, "state")
    );
    let answer = ai
        .connect(json!({ "provider": "chatgpt", "code": back }))
        .await;
    assert_eq!(answer["error"], "unreadable", "{answer}");

    // Signed in, but without letting Fud AI use the plan.
    openai.lock().unwrap().scope = "openid profile email";
    let (_, answer) = sign_in(&openai, &ai, ISSUED).await;
    assert_eq!(answer["error"], "refused", "{answer}");
    assert!(!everything_in(&setup.home()).contains("access-0"));
}

#[tokio::test]
async fn another_account_gets_an_id_of_its_own() {
    let (openai, _server, setup) = made_up().await;
    let ai = setup.open();
    assert_eq!(sign_in(&openai, &ai, ISSUED).await.1["ok"], true);
    openai.lock().unwrap().subject = "person-2";
    let (_, answer) = sign_in(&openai, &ai, "").await;
    assert_eq!(answer["error"], "other_account", "{answer}");
    let (url, answer) = sign_in(&openai, &ai, ISSUED).await;
    assert_eq!(answer["ok"], true, "{answer}");
    assert_eq!(part(&url, "client_id"), "dynamic_agent_client");
}

#[tokio::test]
async fn says_what_is_wrong_with_the_plan() {
    let (openai, server, setup) = made_up().await;
    let ai = setup.open();
    let used_up =
        json!({ "error": { "code": "subscription_sharing_usage_limit_exceeded", "message": "x" } });
    let cases = [
        (429, used_up.clone(), "quota"),
        // The same after the answer started.
        (
            200,
            json!({ "type": "response.failed", "response": { "error": used_up["error"] } }),
            "quota",
        ),
        (
            403,
            json!({ "error": { "code": "subscription_sharing_user_not_eligible" } }),
            "refused",
        ),
        (403, json!({ "detail": "no" }), "refused"),
        (
            401,
            json!({ "error": { "code": "subscription_sharing_invalid_user" } }),
            "signed_out",
        ),
    ];
    assert_eq!(sign_in(&openai, &ai, ISSUED).await.1["ok"], true);
    for (status, body, error) in cases {
        openai.lock().unwrap().trouble = Some((status, body));
        let before = server.asked().len();
        let food = ai.analyze_food(say("an egg"), None).await;
        assert_eq!(food["error"], error, "{food}");
        assert_eq!(server.asked().len(), before + 1, "asked again for {error}");
    }
}
