//! "Continue with ChatGPT": the person lets Fud AI use their own ChatGPT plan (OAuth with PKCE,
//! <https://developers.openai.com/siwc/token-sharing-open-source/sign-in>). The browser comes back
//! to this computer, and the tokens never leave it except to OpenAI.
use std::{
    fs::File,
    path::{Path, PathBuf},
    time::Duration,
};

use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use chrono::Utc;
use reqwest::{Client, Url};
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    config::write_private,
    error::{AiError, Kind, Result},
    http,
    signin::{Back, Callback, random},
};

pub const ID: &str = "chatgpt";
pub const USAGE: &str = "https://chatgpt.com/settings/usage";
pub const SITE: &str = "https://auth.openai.com";
/// Only asks for a client ID of our own. It is never kept.
const NEW_CLIENT: &str = "dynamic_agent_client";
const RESOURCE: &str = "https://api.openai.com/v1";
const USE_PLAN: &str = "chatgpt.tokens.use.direct";
const SCOPES: &str =
    "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct";
const PATH: &str = "/auth/callback";
const USUAL_PORT: u16 = 1455;
/// A token with less left than this is renewed before it is used.
const SPARE_SECONDS: i64 = 300;
const PATIENCE: Duration = Duration::from_secs(30);

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Saved {
    /// This computer, the same at every sign-in. Not a secret.
    host_id: String,
    /// What OpenAI calls this Fud AI, and whose account it belongs to. Both outlive signing out.
    client_id: String,
    subject: String,
    /// Tells OpenAI at the next sign-in who it is.
    id_token: String,
    access_token: String,
    refresh_token: String,
    expires_at: i64,
}

impl Saved {
    fn has_time(&self, spare: i64) -> bool {
        !self.access_token.is_empty() && self.expires_at - spare > Utc::now().timestamp()
    }

    fn sign_out(&mut self) {
        self.id_token.clear();
        self.access_token.clear();
        self.refresh_token.clear();
        self.expires_at = 0;
    }

    fn forget_client(&mut self) {
        self.sign_out();
        self.client_id.clear();
        self.subject.clear();
    }

    /// `false` when the answer isn't one.
    fn take_tokens(&mut self, answer: &mut Value) -> bool {
        let Value::String(access) = answer["access_token"].take() else {
            return false;
        };
        self.access_token = access;
        if let Value::String(refresh) = answer["refresh_token"].take() {
            self.refresh_token = refresh;
        }
        let seconds = answer["expires_in"].as_i64().unwrap_or(3600);
        self.expires_at = Utc::now().timestamp() + seconds;
        true
    }
}

/// A sign-in the person hasn't finished yet.
pub struct Pending {
    pub url: String,
    verifier: String,
    nonce: String,
    redirect: String,
    /// Empty at the first sign-in.
    client_id: String,
    callback: Callback,
}

impl Pending {
    pub async fn wait(&self) -> Result<Back> {
        self.callback.wait().await
    }

    /// The address of the page the browser ended on, copied by the person.
    pub fn read(&self, address: &str) -> Result<Back> {
        let url = Url::parse(address.trim()).map_err(|_| Kind::Unreadable)?;
        self.callback.read(&url).ok_or(Kind::Unreadable)?
    }
}

/// How a request for tokens failed.
enum Refusal {
    /// The sign-in is over.
    Over,
    /// OpenAI doesn't know this client.
    Client,
    Other(AiError),
}

pub struct ChatGpt {
    file: PathBuf,
    site: String,
    client: Client,
}

impl ChatGpt {
    pub fn new(folder: &Path, site: Option<&String>, client: Client) -> Self {
        ChatGpt {
            file: folder.join("chatgpt.json"),
            site: site.map_or(SITE, String::as_str).to_owned(),
            client,
        }
    }

    fn load(&self) -> Saved {
        std::fs::read(&self.file)
            .ok()
            .and_then(|text| serde_json::from_slice(&text).ok())
            .unwrap_or_default()
    }

    fn save(&self, saved: &Saved) -> Result<()> {
        serde_json::to_vec(saved)
            .map_err(std::io::Error::from)
            .and_then(|text| write_private(&self.file, &text))
            .map_err(|_| Kind::NotSaved.into())
    }

    /// Whether there is a sign-in, without asking OpenAI.
    pub fn is_signed_in(&self) -> bool {
        let saved = self.load();
        !saved.refresh_token.is_empty() || saved.has_time(0)
    }

    /// One at a time, also among the web, the terminal app and commands: a renewal ends the token
    /// it was made with, so two at once would sign the person out.
    async fn alone(&self) -> Result<File> {
        if let Some(folder) = self.file.parent() {
            std::fs::create_dir_all(folder).map_err(|_| Kind::NotSaved)?;
        }
        let file = self.file.with_extension("lock");
        let work = tokio::task::spawn_blocking(move || {
            let file = File::options()
                .create(true)
                .truncate(false)
                .write(true)
                .open(file)?;
            file.lock()?;
            Ok::<_, std::io::Error>(file)
        });
        work.await
            .ok()
            .and_then(std::result::Result::ok)
            .ok_or_else(|| Kind::NotSaved.into())
    }

    pub async fn start(&self) -> Result<Pending> {
        let saved = {
            let _alone = self.alone().await?;
            let mut saved = self.load();
            if saved.host_id.is_empty() {
                saved.host_id = format!("urn:uuid:{}", uuid::Uuid::new_v4());
                self.save(&saved)?;
            }
            saved
        };
        let callback = Callback::listen(USUAL_PORT, PATH).await?;
        let redirect = format!("http://127.0.0.1:{}{PATH}", callback.port()?);
        let (verifier, nonce) = (random() + &random(), random());
        let challenge = BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let is_new = saved.client_id.is_empty();
        let mut url = Url::parse(&format!("{}/api/accounts/authorize", self.site))
            .map_err(|_| Kind::Address)?;
        {
            let mut query = url.query_pairs_mut();
            query.extend_pairs([
                (
                    "client_id",
                    if is_new { NEW_CLIENT } else { &saved.client_id },
                ),
                ("ext_agent_host_id", &saved.host_id),
                ("response_type", "code"),
                ("redirect_uri", &redirect),
                ("scope", SCOPES),
                ("resource", RESOURCE),
                ("state", callback.state()),
                ("nonce", &nonce),
                ("code_challenge_method", "S256"),
                ("code_challenge", &challenge),
            ]);
            if is_new {
                query.append_pair("agent_name_hint", "Fud AI");
            } else if !saved.id_token.is_empty() {
                query.append_pair("id_token_hint", &saved.id_token);
            }
        }
        Ok(Pending {
            url: url.into(),
            verifier,
            nonce,
            redirect,
            client_id: saved.client_id,
            callback,
        })
    }

    /// Trades the code for tokens and keeps them.
    pub async fn finish(&self, pending: &Pending, back: Back) -> Result<()> {
        let client_id = match (back.client_id, pending.client_id.as_str()) {
            (Some(new), "") if new != NEW_CLIENT => new,
            (None, known) if !known.is_empty() => known.to_owned(),
            (Some(same), known) if same == known => same,
            _ => return Err(Kind::Unreadable.into()),
        };
        let answer = self
            .tokens(&[
                ("grant_type", "authorization_code"),
                ("client_id", &client_id),
                ("code", &back.code),
                ("code_verifier", &pending.verifier),
                ("redirect_uri", &pending.redirect),
                ("resource", RESOURCE),
            ])
            .await;
        let mut answer = match answer {
            Ok(answer) => answer,
            Err(Refusal::Client) => {
                // The next sign-in starts from the beginning.
                self.change(|saved| saved.forget_client()).await?;
                return Err(Kind::Refused.into());
            }
            Err(Refusal::Over) => return Err(Kind::Refused.into()),
            Err(Refusal::Other(error)) => return Err(error),
        };
        let id_token = answer["id_token"].as_str().unwrap_or_default().to_owned();
        let subject = self.subject(&id_token, &client_id, &pending.nonce).await?;
        let may_use_plan = answer["scope"]
            .as_str()
            .is_some_and(|scopes| scopes.split([' ', '+']).any(|scope| scope == USE_PLAN));
        if !may_use_plan {
            return Err(Kind::Refused.into());
        }

        let _alone = self.alone().await?;
        let mut saved = self.load();
        if !pending.client_id.is_empty() && saved.subject != subject {
            // The client ID belongs to the other account, so this one gets its own next time.
            saved.forget_client();
            self.save(&saved)?;
            return Err(Kind::OtherAccount.into());
        }
        if !saved.take_tokens(&mut answer) {
            return Err(Kind::Unreadable.into());
        }
        saved.client_id = client_id;
        saved.subject = subject;
        saved.id_token = id_token;
        self.save(&saved)
    }

    /// A token that works now, renewed when it is about to end.
    pub async fn token(&self) -> Result<String> {
        let saved = self.load();
        if saved.has_time(SPARE_SECONDS) {
            return Ok(saved.access_token);
        }
        let _alone = self.alone().await?;
        // Another window may have renewed it meanwhile.
        let mut saved = self.load();
        if saved.has_time(SPARE_SECONDS) {
            return Ok(saved.access_token);
        }
        if saved.refresh_token.is_empty() {
            return if saved.has_time(0) {
                Ok(saved.access_token)
            } else {
                Err(Kind::SignedOut.into())
            };
        }
        let answer = self
            .tokens(&[
                ("grant_type", "refresh_token"),
                ("client_id", &saved.client_id),
                ("refresh_token", &saved.refresh_token),
                ("resource", RESOURCE),
            ])
            .await;
        match answer {
            Ok(mut answer) => {
                if !saved.take_tokens(&mut answer) {
                    return Err(Kind::Unreadable.into());
                }
                self.save(&saved)?;
                Ok(saved.access_token)
            }
            Err(Refusal::Over) => {
                // The ID token stays: it saves choosing the account again.
                let id_token = std::mem::take(&mut saved.id_token);
                saved.sign_out();
                saved.id_token = id_token;
                self.save(&saved)?;
                Err(Kind::SignedOut.into())
            }
            Err(Refusal::Client) => {
                saved.forget_client();
                self.save(&saved)?;
                Err(Kind::SignedOut.into())
            }
            Err(Refusal::Other(_)) if saved.has_time(0) => Ok(saved.access_token),
            Err(Refusal::Other(error)) => Err(error),
        }
    }

    /// Ends the sign-in here and at OpenAI. `false` when OpenAI couldn't be told.
    pub async fn sign_out(&self) -> Result<bool> {
        let _alone = self.alone().await?;
        let mut saved = self.load();
        let told = saved.refresh_token.is_empty() || self.revoke(&saved).await;
        if self.file.exists() {
            saved.sign_out();
            self.save(&saved)?;
        }
        Ok(told)
    }

    async fn revoke(&self, saved: &Saved) -> bool {
        let form = [
            ("token", saved.refresh_token.as_str()),
            ("token_type_hint", "refresh_token"),
            ("client_id", &saved.client_id),
        ];
        for wait in [Some(1), None] {
            let sent = self
                .client
                .post(format!("{}/api/accounts/oauth/revoke", self.site))
                .header("content-type", "application/x-www-form-urlencoded")
                .body(encoded(&form))
                .timeout(Duration::from_secs(10))
                .send()
                .await;
            match (sent, wait) {
                (Ok(answer), _) if !answer.status().is_server_error() => {
                    return answer.status().is_success();
                }
                (_, Some(seconds)) => tokio::time::sleep(Duration::from_secs(seconds)).await,
                _ => {}
            }
        }
        false
    }

    async fn change(&self, change: impl FnOnce(&mut Saved)) -> Result<()> {
        let _alone = self.alone().await?;
        let mut saved = self.load();
        change(&mut saved);
        self.save(&saved)
    }

    async fn tokens(&self, form: &[(&str, &str)]) -> std::result::Result<Value, Refusal> {
        let answer = self
            .client
            .post(format!("{}/api/accounts/oauth/token", self.site))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(encoded(form))
            .timeout(PATIENCE)
            .send()
            .await
            .map_err(|error| Refusal::Other(http::network(&error)))?;
        let status = answer.status();
        if status.is_success() {
            return http::read_json(answer).await.map_err(Refusal::Other);
        }
        let text = answer.text().await.unwrap_or_default();
        const OVER: [&str; 6] = [
            "invalid_grant",
            "invalid_refresh_token",
            "token_expired",
            "refresh_token_expired",
            "refresh_token_invalidated",
            "refresh_token_reused",
        ];
        Err(match code(&text).as_str() {
            code if OVER.contains(&code) => Refusal::Over,
            "invalid_client" => Refusal::Client,
            _ => Refusal::Other(crate::error::classify(status.as_u16(), &text).for_plan()),
        })
    }

    /// Who signed in, once the ID token proved to be OpenAI's answer to this sign-in.
    async fn subject(&self, token: &str, client_id: &str, nonce: &str) -> Result<String> {
        let request = self
            .client
            .get(format!("{}/.well-known/jwks.json", self.site))
            .timeout(PATIENCE);
        let keys = http::read_json(http::send(request, false, &[]).await?).await?;
        let claims = verified(token, &keys).ok_or(Kind::Unreadable)?;
        let for_us = match &claims["aud"] {
            Value::String(audience) => audience == client_id,
            Value::Array(all) => all.iter().any(|audience| audience == client_id),
            _ => false,
        };
        let lasts = claims["exp"]
            .as_i64()
            .is_some_and(|end| end > Utc::now().timestamp());
        let subject = claims["sub"].as_str().filter(|subject| !subject.is_empty());
        match subject {
            Some(subject)
                if for_us
                    && lasts
                    && claims["iss"] == self.site.as_str()
                    && claims["nonce"] == nonce =>
            {
                Ok(subject.to_owned())
            }
            _ => Err(Kind::Unreadable.into()),
        }
    }
}

fn encoded(form: &[(&str, &str)]) -> String {
    // Only its query is used.
    let mut url = Url::parse("http://localhost").expect("a plain address");
    url.query_pairs_mut().extend_pairs(form);
    url.query().unwrap_or_default().to_owned()
}

/// `{"error":"…"}` or `{"error":{"code":"…"}}`
fn code(text: &str) -> String {
    let answer: Value = serde_json::from_str(text).unwrap_or_default();
    [
        &answer["error"]["code"],
        &answer["error"],
        &answer["code"],
        &answer["error"]["type"],
    ]
    .into_iter()
    .find_map(Value::as_str)
    .unwrap_or_default()
    .to_owned()
}

/// The claims of a token signed with one of these keys. OpenAI signs with RS256 only.
fn verified(token: &str, keys: &Value) -> Option<Value> {
    let decode = |text: &str| BASE64_URL_SAFE_NO_PAD.decode(text).ok();
    let (signed, signature) = token.rsplit_once('.')?;
    let (head, claims) = signed.split_once('.')?;
    let head: Value = serde_json::from_slice(&decode(head)?).ok()?;
    if head["alg"] != "RS256" {
        return None;
    }
    let key = keys["keys"]
        .as_array()?
        .iter()
        .find(|key| key["kty"] == "RSA" && (head["kid"].is_null() || key["kid"] == head["kid"]))?;
    let key = RsaPublicKeyComponents {
        n: decode(key["n"].as_str()?)?,
        e: decode(key["e"].as_str()?)?,
    };
    key.verify(
        &RSA_PKCS1_2048_8192_SHA256,
        signed.as_bytes(),
        &decode(signature)?,
    )
    .ok()?;
    serde_json::from_slice(&decode(claims)?).ok()
}
