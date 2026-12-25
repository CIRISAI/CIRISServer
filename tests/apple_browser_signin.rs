//! Apple's sign-in in a browser (CIRISServer#981), through the real router with
//! a played Apple: the way out, the form that comes back, and everybody who
//! tries it without being entitled to.
//!
//! What only the real Apple can show is not here: its page, its signature, and
//! the return page at `auth.ciris.ai`.
//!
//! One test, one process: the address this node is bound to is process-wide.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use axum::Router;
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::prelude::{Engine, LocalSigner};
use ciris_persist::wa_cert::{TokenType, WaCert, WaRole};
use ciris_server::auth::oauth::{self, OAuthIdentity, ProviderClient};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt as _;
use tower::ServiceExt as _;

/// A token here is `<sub>|<audience>|<nonce>`: what Apple would sign.
struct PlayedApple;

#[async_trait::async_trait]
impl ProviderClient for PlayedApple {
    fn authorize_url(&self, _: &str, _: &str, state: &str, _: &str, _: &str) -> String {
        format!("https://stub.invalid/authorize?state={state}")
    }
    async fn exchange_code(&self, p: &str, _: &str, _: &str, _: &str, _: &str, _: &str) -> Result<OAuthIdentity, String> {
        panic!("a code of {p} was exchanged: there is no key for that")
    }
    async fn verify_native(&self, _: &str, _: &str, _: &[String]) -> Result<OAuthIdentity, String> {
        Err("not asked here".into())
    }
    async fn verify_browser_token(&self, provider: &str, id_token: &str, audience: &str, nonce: &str) -> Result<OAuthIdentity, String> {
        assert_eq!((provider, audience), ("apple", "ai.ciris.node.web"));
        let t: Vec<&str> = id_token.split('|').collect();
        match t[..] {
            [sub, aud, n] if aud == audience && n == nonce => Ok(OAuthIdentity {
                provider: "apple".into(),
                external_id: sub.into(),
                email: Some(format!("{sub}@example.com")),
                name: None,
                id_token: Some(id_token.into()),
            }),
            _ => Err("signed for somebody else".into()),
        }
    }
}

async fn engine(seed: u8) -> Arc<Engine> {
    let pqc = Arc::new(MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "ciris-server-pqc".to_string()).expect("seed"));
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed ^ 1; 32]),
        "ciris-server".to_string(),
        Some(pqc),
        Some("ciris-server-pqc".to_string()),
    ));
    Arc::new(Engine::with_signer(signer, "sqlite::memory:").await.expect("engine"))
}

/// The node has an owner, who signs in with Apple account `sub-owner`.
async fn claimed(e: &Engine) {
    let now = chrono::Utc::now();
    let cert = WaCert {
        wa_id: "wa-root-apple".into(),
        name: "root:wa-root-apple".into(),
        role: WaRole::Root,
        pubkey: "system-of:wa-root-apple".into(),
        jwt_kid: "kid-wa-root-apple".into(),
        password_hash: None,
        api_key_hash: None,
        oauth_provider: Some("apple".into()),
        oauth_external_id: Some("sub-owner".into()),
        oauth_links: None,
        veilid_id: None,
        auto_minted: false,
        adapter_id: None,
        adapter_name: None,
        adapter_metadata: None,
        scopes: serde_json::json!([]),
        custom_permissions: None,
        token_type: TokenType::Standard,
        parent_wa_id: None,
        parent_signature: None,
        created: now,
        last_login: None,
        active: true,
    };
    ciris_server::auth::store::upsert(e, cert).await.expect("claim");
}

const HERE: [u8; 4] = [127, 0, 0, 1];
const AWAY: [u8; 4] = [203, 0, 113, 7];

async fn get(app: &Router, uri: &str, from: [u8; 4]) -> axum::response::Response {
    let r = Request::get(uri).header("accept", "application/json").extension(ConnectInfo(SocketAddr::from((from, 51423))));
    app.clone().oneshot(r.body(Body::empty()).unwrap()).await.unwrap()
}

async fn json(r: axum::response::Response) -> serde_json::Value {
    let b = r.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&b).unwrap_or_else(|_| panic!("no JSON: {}", String::from_utf8_lossy(&b)))
}

fn field(url: &str, name: &str) -> String {
    let u = reqwest::Url::parse(url).unwrap();
    u.query_pairs().find(|(k, _)| k == name).unwrap_or_else(|| panic!("no {name} in {url}")).1.into_owned()
}

/// Press "Sign in with Apple": the state and the nonce Apple is sent.
async fn begin(app: &Router, query: &str) -> (String, String) {
    let r = get(app, &format!("/v1/auth/oauth/apple/login{query}"), HERE).await;
    assert_eq!(r.status(), StatusCode::TEMPORARY_REDIRECT, "{query}");
    let to = r.headers()["location"].to_str().unwrap().to_owned();
    assert!(to.starts_with("https://appleid.apple.com/auth/authorize?"), "{to}");
    assert_eq!(field(&to, "client_id"), "ai.ciris.node.web");
    assert_eq!(field(&to, "redirect_uri"), "https://auth.ciris.ai/apple/callback");
    assert_eq!((field(&to, "response_type"), field(&to, "response_mode")), ("code id_token".into(), "form_post".into()));
    (field(&to, "state"), field(&to, "nonce"))
}

/// The form as the return page sends it on: a browser that names no origin.
async fn form(app: &Router, provider: &str, fields: &[(&str, &str)]) -> axum::response::Response {
    let body = fields.iter().map(|(k, v)| format!("{k}={}", urlencoding::encode(v))).collect::<Vec<_>>().join("&");
    let r = Request::post(format!("/v1/auth/oauth/{provider}/callback"))
        .header("content-type", "application/x-www-form-urlencoded")
        .header("origin", "null")
        .header("accept", "application/json")
        .extension(ConnectInfo(SocketAddr::from((HERE, 51424))));
    app.clone().oneshot(r.body(Body::from(body)).unwrap()).await.unwrap()
}

async fn handed_over(app: &Router, app_nonce: &str) -> (StatusCode, serde_json::Value) {
    let r = get(app, &format!("/v1/auth/oauth/handoff?app_nonce={app_nonce}"), HERE).await;
    let st = r.status();
    (st, if st == StatusCode::NO_CONTENT { serde_json::Value::Null } else { json(r).await })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apple_signs_in_by_way_of_the_return_page_and_nobody_else_does() {
    let app_of = |e| oauth::router_with_client(e, "http://127.0.0.1:4243".into(), Arc::new(PlayedApple));
    let e = engine(0xA1).await;
    let app = app_of(e);

    // Before this node serves, nobody could come back to it: not offered.
    let s = json(get(&app, "/v1/auth/signin-state", HERE).await).await;
    assert_eq!((&s["web_hold"], &s["web_login"]), (&serde_json::json!([]), &serde_json::json!([])), "{s}");
    assert_eq!(get(&app, "/v1/auth/oauth/apple/login?app_nonce=n0", HERE).await.status(), StatusCode::NOT_FOUND);

    ciris_server::node_control::arm("0.0.0.0:4263".parse().unwrap());
    let s = json(get(&app, "/v1/auth/signin-state", HERE).await).await;
    assert_eq!((&s["web_hold"], &s["web_login"]), (&serde_json::json!(["apple"]), &serde_json::json!(["apple"])), "{s}");
    // Over the network the return page would send them to their own device.
    let s = json(get(&app, "/v1/auth/signin-state", AWAY).await).await;
    assert_eq!((&s["web_hold"], &s["web_login"]), (&serde_json::json!([]), &serde_json::json!([])), "{s}");
    assert_eq!(get(&app, "/v1/auth/oauth/apple/login?app_nonce=n0", AWAY).await.status(), StatusCode::NOT_FOUND);

    // ── First run: held until the wizard's Apply ──
    let (state, nonce) = begin(&app, "?app_nonce=first&intent=hold").await;
    let (port, token) = state.split_once('.').unwrap();
    assert_eq!((port, token.len()), ("4263", 43), "the return page's contract");
    assert_ne!(nonce, token);
    let good = format!("sub-new|ai.ciris.node.web|{nonce}");
    let user = r#"{"name":{"firstName":"Ada","lastName":"L."},"email":"not-signed@example.com"}"#;
    let r = form(&app, "apple", &[("code", "c"), ("state", &state), ("id_token", &good), ("user", user)]).await;
    assert_eq!(r.status(), StatusCode::OK);
    let (st, held) = handed_over(&app, "first").await;
    assert_eq!((st, &held["held"], &held["provider"], &held["external_id"]), (StatusCode::OK, &true.into(), &"apple".into(), &"sub-new".into()), "{held}");
    assert_eq!((&held["name"], &held["email"]), (&"Ada L.".into(), &"sub-new@example.com".into()), "the name is for showing, the e-mail is the signed one");

    // The same form again: the state is used up.
    let again = form(&app, "apple", &[("state", &state), ("id_token", &good)]).await;
    assert_eq!((again.status(), json(again).await["reason_id"].clone()), (StatusCode::BAD_REQUEST, "auth.oauth.state_invalid".into()));

    // ── What a stranger might send ──
    // Another sign-in's genuine token, one for another app, one with none.
    for (n, token) in [("sub-owner|ai.ciris.node.web|another", "replayed"), ("sub-owner|ai.ciris.mobile|", "of the iOS app"), ("", "none")] {
        let app_nonce = format!("bad-{}", token.replace(' ', "-"));
        let (state, nonce) = begin(&app, &format!("?app_nonce={app_nonce}&intent=hold")).await;
        let t = if n.ends_with("mobile|") { format!("{n}{nonce}") } else { n.to_owned() };
        let r = form(&app, "apple", &[("state", &state), ("id_token", &t)]).await;
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY, "a token {token}");
        let (_, f) = handed_over(&app, &app_nonce).await;
        assert_eq!((&f["status"], &f["reason_id"]), (&"failed".into(), &"auth.oauth.exchange_failed".into()), "the app hears it at once: {f}");
    }
    // Stopped at Apple: a token beside an error counts for nothing.
    let (state, nonce) = begin(&app, "?app_nonce=stopped&intent=hold").await;
    let t = format!("sub-new|ai.ciris.node.web|{nonce}");
    let r = form(&app, "apple", &[("state", &state), ("error", "user_cancelled_authorize"), ("id_token", &t)]).await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let (_, f) = handed_over(&app, "stopped").await;
    assert_eq!((&f["status"], &f["reason_id"]), (&"failed".into(), &"auth.oauth.cancelled".into()), "{f}");
    // A state this node never drew, in every shape; a form for another provider.
    let drawn = format!("4263.{}", "A".repeat(43));
    for state in ["", "4263", ".", "4263.short", "x.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", &drawn] {
        let r = form(&app, "apple", &[("state", state), ("id_token", "sub-owner|ai.ciris.node.web|")]).await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST, "state {state:?}");
    }
    let (state, nonce) = begin(&app, "?app_nonce=other&intent=hold").await;
    let t = format!("sub-new|ai.ciris.node.web|{nonce}");
    assert_eq!(form(&app, "google", &[("state", &state), ("id_token", &t)]).await.status(), StatusCode::NOT_FOUND);
    // An Apple state at the door where codes are exchanged: refused, used up.
    let token = state.split_once('.').unwrap().1;
    let r = get(&app, &format!("/v1/auth/oauth/google/callback?code=c&state={token}"), HERE).await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST, "and no code was exchanged");
    assert_eq!(form(&app, "apple", &[("state", &state), ("id_token", &t)]).await.status(), StatusCode::BAD_REQUEST);
    // A form far larger than Apple's.
    let big = "x".repeat(40 * 1024);
    let r = form(&app, "apple", &[("state", &state), ("id_token", &big)]).await;
    assert!(r.status().is_client_error(), "{}", r.status());

    // ── A node with an owner: the login ──
    let e = engine(0xB2).await;
    claimed(&e).await;
    let app = app_of(e);
    let (state, nonce) = begin(&app, "?app_nonce=login").await;
    let t = format!("sub-owner|ai.ciris.node.web|{nonce}");
    assert_eq!(form(&app, "apple", &[("state", &state), ("id_token", &t)]).await.status(), StatusCode::OK);
    let (st, s) = handed_over(&app, "login").await;
    assert_eq!((st, &s["provider"]), (StatusCode::OK, &"apple".into()), "{s}");
    assert!(s["access_token"].as_str().is_some_and(|t| !t.is_empty()), "the app has its session: {s}");
    // Somebody else with an Apple account of their own.
    let (state, nonce) = begin(&app, "?app_nonce=stranger").await;
    let t = format!("sub-stranger|ai.ciris.node.web|{nonce}");
    let r = form(&app, "apple", &[("state", &state), ("id_token", &t)]).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let (_, f) = handed_over(&app, "stranger").await;
    assert_eq!((&f["status"], &f["reason_id"]), (&"failed".into(), &"auth.oauth.no_local_identity".into()), "{f}");
    ciris_server::node_control::disarm();
}
