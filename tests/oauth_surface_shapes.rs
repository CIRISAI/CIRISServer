//! **Every OAuth surface answers in ITS OWN shape** (CIRISServer#429/#424/#425).
//!
//! One responder (`finish_oauth_login`) served two callers with opposite
//! contracts: the NATIVE token exchange (SDK code decoding JSON) and the
//! provider CALLBACK (a human's browser needing a page). The fusion shipped
//! the hand-off PAGE to the Apple decoder (#429), JSON walls to humans (#424),
//! and a hand-off slot that could not say "failed" (#425).
//!
//! These tests drive the REAL router — `oauth::router_with_client` with a stub
//! [`ProviderClient`], tower oneshot — over a CLAIMED node (the
//! `tests/session_token_is_verified.rs` fixture shape: `resolve_oauth_user`
//! only refuses when the node is claimed AND unmanaged, so an unclaimed
//! fixture would test nothing).
//!
//! The stub's `exchange_code` can be GATED (two `Notify`s) so the
//! consume→park window — THE race — is held open deterministically while the
//! hand-off is polled.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::prelude::{Engine, LocalSigner};
use ciris_persist::wa_cert::{TokenType, WaCert, WaRole};
use ciris_server::auth::oauth::{self, OAuthIdentity, ProviderClient};
use ciris_server::auth::store;
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt as _;
use tokio::sync::Notify;
use tower::ServiceExt as _; // for `oneshot`

const OWNER_SUB: &str = "sub-owner";

async fn engine() -> Arc<Engine> {
    let pqc = Arc::new(
        MlDsa65SoftwareSigner::from_seed_bytes(&[0xF2; 32], "ciris-server-pqc".to_string())
            .expect("seed"),
    );
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0xF1; 32]),
        "ciris-server".to_string(),
        Some(pqc),
        Some("ciris-server-pqc".to_string()),
    ));
    Arc::new(
        Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("in-memory engine"),
    )
}

/// CLAIM the node: an owner ROOT carrying the (google, sub-owner) sign-in pair
/// — the state after a real wizard claim, and the state in which
/// `resolve_oauth_user` resolves the owner and refuses strangers.
async fn claimed_owner(e: &Engine) {
    let now = chrono::Utc::now();
    let wa_id = "wa-root-surface-owner";
    store::upsert(
        e,
        WaCert {
            wa_id: wa_id.to_string(),
            name: format!("root:{wa_id}"),
            role: WaRole::Root,
            pubkey: format!("system-of:{wa_id}"),
            jwt_kid: format!("kid-{wa_id}"),
            password_hash: None,
            api_key_hash: None,
            oauth_provider: Some("google".to_string()),
            oauth_external_id: Some(OWNER_SUB.to_string()),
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
        },
    )
    .await
    .expect("claim the node");
}

/// The provider seam, scripted by the CODE / ID_TOKEN value:
/// `ok-owner`/`good-owner` → the owner's identity; `ok-unknown`/`good-unknown`
/// → a stranger; `fail` → an upstream error string. `gate` holds
/// `exchange_code` open between `entered` and `release` for the race test.
struct StubProvider {
    gate: Option<(Arc<Notify>, Arc<Notify>)>,
}

/// The stub answers the way Google does: an ID token arrives in the SAME
/// response as the access token (CIRISServer#434), so any hop that drops it
/// between the exchange and the app is visible end-to-end.
fn ident(sub: &str) -> OAuthIdentity {
    OAuthIdentity {
        provider: "google".to_string(),
        external_id: sub.to_string(),
        email: Some(format!("{sub}@example.com")),
        name: Some(sub.to_string()),
        id_token: Some(format!("stub-id-token-for-{sub}")),
    }
}

/// A provider that issues NO ID token — an OAuth2-only seam like GitHub. The
/// sign-in must still succeed; absence is a fact about the provider, not a
/// failure of the flow.
fn ident_without_id_token(sub: &str) -> OAuthIdentity {
    OAuthIdentity {
        id_token: None,
        ..ident(sub)
    }
}

#[async_trait::async_trait]
impl ProviderClient for StubProvider {
    /// Echoes the `redirect_uri` back, which is what makes the node's resolved
    /// callback base observable from OUTSIDE the process (CIRISServer#435) —
    /// exactly as a real provider console sees it, and exactly the value that
    /// mismatches when the node guessed loopback.
    fn authorize_url(
        &self,
        _provider: &str,
        _client_id: &str,
        state: &str,
        redirect_uri: &str,
        _code_challenge: &str,
    ) -> String {
        format!("https://stub.invalid/authorize?state={state}&redirect_uri={redirect_uri}")
    }
    async fn exchange_code(
        &self,
        _provider: &str,
        _cfg_client_id: &str,
        _cfg_client_secret: &str,
        code: &str,
        _redirect_uri: &str,
        _code_verifier: &str,
    ) -> Result<OAuthIdentity, String> {
        if let Some((entered, release)) = &self.gate {
            entered.notify_one();
            release.notified().await;
        }
        match code {
            "ok-owner" => Ok(ident(OWNER_SUB)),
            "ok-no-id-token" => Ok(ident_without_id_token(OWNER_SUB)),
            "ok-unknown" => Ok(ident("sub-stranger")),
            other => Err(format!(
                "stub upstream refused code {other:?}: 502 from provider"
            )),
        }
    }
    async fn verify_native(
        &self,
        _provider: &str,
        id_token: &str,
        _allowed_audiences: &[String],
    ) -> Result<OAuthIdentity, String> {
        match id_token {
            "good-owner" => Ok(ident(OWNER_SUB)),
            "good-unknown" => Ok(ident("sub-stranger")),
            _ => Err("Google could not verify this ID token.".to_string()),
        }
    }
}

/// A claimed node's router with the stub seam, provider pre-configured.
async fn app_with(gate: Option<(Arc<Notify>, Arc<Notify>)>) -> axum::Router {
    app_with_callback_base(gate, "http://127.0.0.1:4243").await
}

/// [`app_with`] with the stored `auth.oauth_callback_base_url` chosen by the
/// caller — `""` is the UNCLAIMED node that has never been able to write one.
async fn app_with_callback_base(
    gate: Option<(Arc<Notify>, Arc<Notify>)>,
    callback_base: &str,
) -> axum::Router {
    let e = engine().await;
    claimed_owner(&e).await;
    let app = oauth::router_with_client(
        e,
        callback_base.to_string(),
        Arc::new(StubProvider { gate }),
    );
    // Configure the provider the way an operator (or the manager) does.
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/oauth/providers")
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 51423))))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "provider": "google",
                        "client_id": "cid",
                        "client_secret": "sec",
                    })
                    .to_string(),
                ))
                .expect("request"),
        )
        .await
        .expect("configure provider");
    assert_eq!(r.status(), StatusCode::OK, "provider configuration failed");
    app
}

/// Start a flow; return the one-use `state` parsed out of the authorize
/// redirect the stub built.
async fn start_flow(app: &axum::Router, query: &str) -> String {
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/auth/oauth/google/login{query}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("login call");
    assert_eq!(
        r.status(),
        StatusCode::TEMPORARY_REDIRECT,
        "the login leg must redirect to the provider"
    );
    let loc = r
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .expect("authorize redirect");
    loc.split("state=")
        .nth(1)
        .expect("state in the authorize URL")
        .split('&')
        .next()
        .expect("state value")
        .to_string()
}

/// [`start_flow`] but returning the WHOLE authorize URL — the redirect_uri the
/// provider is handed is the subject of the #435 test, not just the state.
async fn start_flow_url(app: &axum::Router, query: &str) -> String {
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/auth/oauth/google/login{query}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("login call");
    assert_eq!(r.status(), StatusCode::TEMPORARY_REDIRECT);
    r.headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .expect("authorize redirect")
        .to_string()
}

fn callback_req(code: &str, state: &str, accept: Option<&str>) -> Request<Body> {
    let mut b = Request::builder().method("GET").uri(format!(
        "/v1/auth/oauth/google/callback?code={code}&state={state}"
    ));
    if let Some(a) = accept {
        b = b.header("accept", a);
    }
    b.body(Body::empty()).expect("request")
}

/// The hand-off is loopback-gated; oneshot has no socket, so the ConnectInfo
/// the gate reads is supplied as an extension — the same value the real
/// listener injects.
fn handoff_req(nonce: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(format!("/v1/auth/oauth/handoff?app_nonce={nonce}"))
        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 51423))))
        .body(Body::empty())
        .expect("request")
}

async fn body_json(r: axum::response::Response) -> serde_json::Value {
    let b = r.into_body().collect().await.expect("body").to_bytes();
    serde_json::from_slice(&b).expect("json body")
}

async fn body_text(r: axum::response::Response) -> String {
    let b = r.into_body().collect().await.expect("body").to_bytes();
    String::from_utf8_lossy(&b).to_string()
}

fn content_type(r: &axum::response::Response) -> String {
    r.headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string()
}

/// #429, the success half: a native exchange on a CLAIMED node answers 200
/// `application/json` carrying every field the published spec requires —
/// never the hand-off page.
#[tokio::test]
async fn a_native_exchange_answers_json_with_every_required_field() {
    let app = app_with(None).await;
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/native/google")
                .header("content-type", "application/json")
                // `Accept: */*` — the default every HTTP client sends, and the
                // exact header under which #429 served HTML.
                .header("accept", "*/*")
                .body(Body::from(
                    serde_json::json!({"id_token": "good-owner"}).to_string(),
                ))
                .expect("request"),
        )
        .await
        .expect("native call");
    assert_eq!(r.status(), StatusCode::OK);
    assert!(
        content_type(&r).starts_with("application/json"),
        "the native exchange must be JSON under Accept: */* — this is #429"
    );
    let v = body_json(r).await;
    for field in [
        "access_token",
        "expires_in",
        "user_id",
        "role",
        "token_type",
    ] {
        assert!(
            v.get(field).is_some_and(|x| !x.is_null()),
            "native response is missing `{field}` — the generated client's decode dies here"
        );
    }
    assert_eq!(v.get("token_type").and_then(|x| x.as_str()), Some("Bearer"));
    assert!(
        v.get("email").is_some() && v.get("name").is_some(),
        "email/name are emitted always (null when absent)"
    );
}

/// #429, the refusal half: an unknown identity on a claimed node is a 403 in
/// JSON — including when the caller's Accept header asks for HTML, because
/// the native surface does not negotiate (D1).
#[tokio::test]
async fn a_native_refusal_is_json_even_when_the_caller_asks_for_html() {
    let app = app_with(None).await;
    for accept in ["*/*", "text/html"] {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/auth/native/google")
                    .header("content-type", "application/json")
                    .header("accept", accept)
                    .body(Body::from(
                        serde_json::json!({"id_token": "good-unknown"}).to_string(),
                    ))
                    .expect("request"),
            )
            .await
            .expect("native call");
        assert_eq!(
            r.status(),
            StatusCode::FORBIDDEN,
            "claimed + unknown identity is the typed 403"
        );
        assert!(
            content_type(&r).starts_with("application/json"),
            "native refusals are JSON regardless of Accept ({accept}) — D1"
        );
        let v = body_json(r).await;
        assert_eq!(
            v.get("reason_id").and_then(|x| x.as_str()),
            Some("auth.oauth.no_local_identity")
        );
    }
}

/// The browser callback's SUCCESS is a human page (no redirect requested), and
/// the parked session is collectable over the loopback hand-off with the
/// additive `"status": "complete"`.
#[tokio::test]
async fn a_callback_success_is_a_page_and_the_handoff_completes() {
    let app = app_with(None).await;
    let state = start_flow(&app, "?app_nonce=n-page").await;

    let r = app
        .clone()
        .oneshot(callback_req("ok-owner", &state, None))
        .await
        .expect("callback");
    assert_eq!(r.status(), StatusCode::OK);
    assert!(
        content_type(&r).starts_with("text/html"),
        "the provider callback is reached by a BROWSER — it answers with a page"
    );
    let page = body_text(r).await;
    assert!(page.contains("You're signed in"), "the hand-off page");

    let h = app
        .clone()
        .oneshot(handoff_req("n-page"))
        .await
        .expect("handoff poll");
    assert_eq!(h.status(), StatusCode::OK);
    let v = body_json(h).await;
    assert_eq!(v.get("status").and_then(|x| x.as_str()), Some("complete"));
    assert!(
        v.get("access_token").is_some_and(|x| x.is_string()),
        "the flattened session payload, exactly as before the status member"
    );
}

/// **The ID token survives every hop from the provider to the app**
/// (CIRISServer#434).
///
/// The desktop client cannot see the provider's response — its only view is
/// the hand-off. So CIRIS_PROXY, whose `api_key` IS a Google ID token, told
/// users signed in with Google that Google sign-in was required, and the mode
/// could not be selected at all. The native clients were fine because they
/// supply the ID token themselves as the login credential.
///
/// Driven END TO END deliberately. A struct-level check passes while any
/// middle hop drops the field — verified: nulling it in `resolve_login` left
/// the serialization test green, and only this test caught it. Same lesson
/// this file's `serde_json::to_value(&p)` assertion already recorded.
#[tokio::test]
async fn the_id_token_reaches_the_app_through_the_whole_browser_flow() {
    let app = app_with(None).await;
    let state = start_flow(&app, "?app_nonce=n-idtok").await;

    let r = app
        .clone()
        .oneshot(callback_req("ok-owner", &state, None))
        .await
        .expect("callback");
    assert_eq!(r.status(), StatusCode::OK);

    let v = body_json(
        app.clone()
            .oneshot(handoff_req("n-idtok"))
            .await
            .expect("handoff poll"),
    )
    .await;
    assert_eq!(v.get("status").and_then(|x| x.as_str()), Some("complete"));
    assert_eq!(
        v.get("id_token").and_then(|x| x.as_str()),
        Some(format!("stub-id-token-for-{OWNER_SUB}").as_str()),
        "the ID token the provider issued must reach the app VERBATIM — it is \
         a signed credential, so any hop that re-encodes or drops it breaks \
         desktop CIRIS_PROXY"
    );
    // It rides ALONGSIDE the session, not instead of it.
    assert!(
        v.get("access_token").is_some_and(|x| x.is_string()),
        "the flattened session grant is unchanged"
    );
}

/// A provider that issues no ID token still signs the user in, and the key is
/// ABSENT rather than null or empty (CIRISServer#434).
///
/// The distinct-zero half: a client must be able to tell "this provider issues
/// none" from "one arrived and was empty".
#[tokio::test]
async fn a_provider_with_no_id_token_still_signs_in_and_omits_the_key() {
    let app = app_with(None).await;
    let state = start_flow(&app, "?app_nonce=n-noid").await;

    let r = app
        .clone()
        .oneshot(callback_req("ok-no-id-token", &state, None))
        .await
        .expect("callback");
    assert_eq!(
        r.status(),
        StatusCode::OK,
        "no ID token is not a sign-in failure"
    );

    let v = body_json(
        app.clone()
            .oneshot(handoff_req("n-noid"))
            .await
            .expect("handoff poll"),
    )
    .await;
    assert_eq!(v.get("status").and_then(|x| x.as_str()), Some("complete"));
    assert!(
        v.get("access_token").is_some_and(|x| x.is_string()),
        "the session is issued regardless"
    );
    assert!(
        v.get("id_token").is_none(),
        "absent, never null and never empty string — got {v:?}"
    );
}

/// **What the provider is actually told the callback is** (CIRISServer#435).
///
/// A fresh deployment could not write `auth.oauth_callback_base_url`: doing so
/// needs an owner session, getting an owner session needs signing in, and
/// signing in is what the key configures. The node fell back to
/// `127.0.0.1:4243`, no provider console has that registered, and the flow died
/// at the provider with `redirect_uri_mismatch`.
///
/// Asserted through the AUTHORIZE REDIRECT because that is where the value
/// leaves the node — the same string the provider compares against its
/// allow-list. A test of the resolver alone leaves the wiring uncovered
/// (verified: making env beat stored config passed every other test here).
#[tokio::test]
async fn the_callback_base_reaching_the_provider_prefers_config_then_env() {
    fn clear() {
        std::env::remove_var("CIRIS_OAUTH_CALLBACK_BASE_URL");
        std::env::remove_var("OAUTH_CALLBACK_BASE_URL");
    }
    // Serialized in one test: these mutate PROCESS environment, and the other
    // tests in this binary run on sibling threads.
    clear();

    // A node with a STORED value ignores the environment completely. An
    // operator who set this at runtime meant it, and a stale deployment
    // variable must never silently override them.
    std::env::set_var("CIRIS_OAUTH_CALLBACK_BASE_URL", "https://env.example");
    let app = app_with_callback_base(None, "https://stored.example").await;
    let url = start_flow_url(&app, "?app_nonce=n-cfg").await;
    assert!(
        url.contains("redirect_uri=https://stored.example/"),
        "stored config must win over the environment, got {url}"
    );

    // The boot hole: nothing stored — the deployment's declaration is used
    // instead of a loopback address no provider console has ever seen.
    let app = app_with_callback_base(None, "").await;
    let url = start_flow_url(&app, "?app_nonce=n-env").await;
    assert!(
        url.contains("redirect_uri=https://env.example/"),
        "an unclaimed node must use the declared base, got {url}"
    );

    // Nothing stored and nothing declared: the loopback default, unchanged.
    clear();
    let app = app_with_callback_base(None, "").await;
    let url = start_flow_url(&app, "?app_nonce=n-def").await;
    assert!(
        url.contains("redirect_uri=http://127.0.0.1:4243/"),
        "the last-resort default is unchanged for local development, got {url}"
    );
}

/// **A WEB sign-in comes back with something the page can redeem**
/// (CIRISServer#439).
///
/// The web branch used to redirect to the destination carrying NOTHING. The
/// sign-in had succeeded and the session was parked on a loopback-only route a
/// remote browser cannot reach, so the page saw no token and no `error` — and
/// CIRISGUI's bare `else` reported `oauth_failed` on a SUCCESSFUL sign-in.
/// "No session came back" and "the provider refused" were one branch.
///
/// What this must NOT become is the old contract. A live bearer in the redirect
/// lands in history, in `Referer`, and in every proxy log on the path, which is
/// why it was removed. So the assertions below are two-sided: a code IS
/// present, and the session is NOT.
#[tokio::test]
async fn a_web_signin_redirect_carries_a_redemption_code_and_never_the_session() {
    let app = app_with(None).await;
    let state = start_flow(&app, "?app_nonce=n-web&redirect_uri=/dashboard").await;

    let r = app
        .clone()
        .oneshot(callback_req("ok-owner", &state, None))
        .await
        .expect("callback");
    assert_eq!(r.status(), StatusCode::SEE_OTHER, "D3: 303 to the page");
    let loc = r
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .expect("redirect location")
        .to_string();

    assert!(
        loc.starts_with("/dashboard"),
        "still the caller's own destination: {loc}"
    );
    assert!(
        loc.contains("ciris_code="),
        "the page must receive a redemption code or it cannot tell success from \
         refusal — that is the whole defect: {loc}"
    );
    // THE HALF THAT MUST NEVER REGRESS.
    for forbidden in ["access_token", "token_type", "user_id=", "sess:"] {
        assert!(
            !loc.contains(forbidden),
            "`{forbidden}` is back in the redirect URL — a bearer in a URL is \
             the unsafe contract this replaced: {loc}"
        );
    }

    // Redeem it: the session arrives in the BODY, once.
    let code = loc
        .split("ciris_code=")
        .nth(1)
        .expect("code present")
        .split('&')
        .next()
        .expect("code value")
        .to_string();
    let ex = |c: &str| {
        Request::builder()
            .method("POST")
            .uri("/v1/auth/oauth/exchange")
            .header("content-type", "application/json")
            .body(Body::from(format!(r#"{{"code":"{c}"}}"#)))
            .expect("request")
    };

    let first = app.clone().oneshot(ex(&code)).await.expect("exchange");
    assert_eq!(first.status(), StatusCode::OK);
    let v = body_json(first).await;
    assert!(
        v.get("access_token").is_some_and(|x| x.is_string()),
        "the session rides the BODY: {v:?}"
    );
    assert_eq!(v.get("provider").and_then(|x| x.as_str()), Some("google"));

    // ONE redemption. A code recovered from history later is spent.
    let second = app
        .clone()
        .oneshot(ex(&code))
        .await
        .expect("exchange again");
    assert_eq!(
        second.status(),
        StatusCode::UNAUTHORIZED,
        "a redeemed code must not issue a second session"
    );
    let v2 = body_json(second).await;
    assert_eq!(
        v2.get("reason_id").and_then(|x| x.as_str()),
        Some("auth.oauth.exchange_code_invalid")
    );
}

/// An unknown code and a spent code are the SAME refusal — telling them apart
/// confirms a real code to whoever is probing, and no page can act on it.
#[tokio::test]
async fn an_unknown_exchange_code_is_refused_indistinguishably() {
    let app = app_with(None).await;
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/oauth/exchange")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"code":"never-existed"}"#))
                .expect("request"),
        )
        .await
        .expect("exchange");
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let v = body_json(r).await;
    assert_eq!(
        v.get("reason_id").and_then(|x| x.as_str()),
        Some("auth.oauth.exchange_code_invalid"),
        "same id as a SPENT code — see the other test: {v:?}"
    );
}

/// **The node states its deployment shape** (CIRISServer#439 finding 2).
///
/// CIRISGUI decided "managed" with `hostname === 'agents.ciris.ai'`, so every
/// other hosted node — scout included — was classified unmanaged and built its
/// API base URL wrong. A client cannot derive this; the node knows it at boot.
#[tokio::test]
async fn the_providers_endpoint_states_the_nodes_deployment_shape() {
    // A bare origin. Deliberately NOT a real deployment's hostname: this
    // asserts the SHAPE rule, and naming a live host here would read as a claim
    // about how that host is actually deployed.
    let app = app_with_callback_base(None, "https://node.example").await;
    let v = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/v1/auth/oauth/providers")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("providers"),
    )
    .await;

    assert_eq!(
        v.get("callback_base").and_then(|x| x.as_str()),
        Some("https://node.example"),
        "the node must state the base its redirects resolve against: {v:?}"
    );
    assert_eq!(
        v.get("web_signin").and_then(|x| x.as_bool()),
        Some(true),
        "a page needs to know whether the browser flow is served at all"
    );
    // `managed` is stated, and it is an AUTH-POLICY fact — whether this node
    // admits MULTIPLE logins — not a statement about its URL. See the
    // dedicated test below for the property that matters.
    assert!(
        v.get("managed").is_some_and(|x| x.is_boolean()),
        "the node must state its managed posture: {v:?}"
    );
    assert_eq!(
        v.get("exchange_query_key").and_then(|x| x.as_str()),
        Some("ciris_code"),
        "the key is read from the node, not spelled a second time in the client"
    );
}

/// **`managed` is an AUTH-POLICY fact and must NOT move with the URL** (#439).
///
/// A first draft derived it from whether the callback base carried a path — a
/// ROUTING question wearing the name of a policy one, which is this repo's own
/// axis-fusion class. `managed` means the deployment admits MULTIPLE logins:
/// CIRIS Manager provisions people ahead of time, so a stranger signing in gets
/// an observer default rather than the `NoLocalIdentity` refusal a personal
/// node gives. scout is managed because it allows many users, not because of
/// how it is addressed.
///
/// So the property under test is an INDEPENDENCE, not a value: four callback
/// bases of deliberately different shapes must all report the SAME posture,
/// because none of them says anything about who may log in. The path-derived
/// draft fails this — it answers true for two of them and false for two.
#[tokio::test]
async fn managed_is_an_auth_policy_and_does_not_move_with_the_callback_base() {
    async fn managed_for(base: &str) -> bool {
        let app = app_with_callback_base(None, base).await;
        let v = body_json(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri("/v1/auth/oauth/providers")
                        .body(Body::empty())
                        .expect("request"),
                )
                .await
                .expect("providers"),
        )
        .await;
        v.get("managed")
            .and_then(|x| x.as_bool())
            .expect("managed is stated")
    }

    let bare = managed_for("https://node.example").await;
    let prefixed = managed_for("https://gateway.example/api/scout").await;
    let loopback = managed_for("http://127.0.0.1:4243").await;
    let deep = managed_for("https://gateway.example/a/b/c").await;

    assert_eq!(
        [bare, prefixed, loopback, deep],
        [bare; 4],
        "managed moved with the callback base — it is a statement about who may \
         LOG IN, and a URL says nothing about that. (bare={bare}, \
         prefixed={prefixed}, loopback={loopback}, deep={deep})"
    );

    // And it is the SAME predicate the admission gate uses, so what a client is
    // told cannot drift from what the node does. Under the test harness no
    // managed indicator is present, so this is the personal-node answer.
    assert!(
        !bare,
        "a test process is not a managed deployment — if this flips, \
         `deployment::is_managed()` has started reading something the harness \
         happens to satisfy, and every client would be told a node admits \
         strangers when it refuses them"
    );
}

/// **The node can say what will happen BEFORE you walk into it**
/// (CIRISServer#439 / signin-state).
///
/// Sign-in has ten distinct outcomes across desktop, browser, mobile, managed
/// and personal nodes, and no client could ask which one it was in. Every
/// surface guessed and guessed differently — the GUI pattern-matched a
/// hostname, the desktop client asked the BRAIN about a fact only the node
/// holds. The refusals were all correct; what was missing was any way to see
/// the state first.
#[tokio::test]
async fn the_node_states_what_a_new_identity_would_get() {
    let app = app_with(None).await;
    let v = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/v1/auth/signin-state")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("signin-state"),
    )
    .await;

    // The fixture node is CLAIMED (an owner ROOT carrying the google/sub-owner
    // pair) and the test process is not a managed deployment — so a stranger is
    // refused, which is the arm the field report walked into.
    assert_eq!(v.get("claimed").and_then(|x| x.as_bool()), Some(true));
    assert_eq!(v.get("managed").and_then(|x| x.as_bool()), Some(false));

    let ni = v.get("new_identity").expect("new_identity block");
    assert_eq!(
        ni.get("outcome").and_then(|x| x.as_str()),
        Some("refused"),
        "a claimed, unmanaged node refuses a stranger: {v:?}"
    );
    // THE ID MUST BE THE ONE THE FLOW ACTUALLY EMITS. A second, prettier
    // spelling here would be a description of the behaviour rather than the
    // behaviour, and the two would drift.
    assert_eq!(
        ni.get("reason_id").and_then(|x| x.as_str()),
        Some("auth.oauth.no_local_identity")
    );

    // THE REMEDY MUST BE PERFORMABLE. #432 leaves both OAuth-link surfaces
    // dead, so telling the user to link an identity from settings dead-ends
    // them — the ProviderUnavailable mistake this codebase already paid for.
    let remedy = ni.get("remedy").and_then(|x| x.as_str()).unwrap_or("");
    assert!(!remedy.is_empty(), "a refusal must carry a remedy: {v:?}");
    for impossible in ["link", "settings"] {
        assert!(
            !remedy.to_lowercase().contains(impossible),
            "the remedy points at `{impossible}`, which #432 makes impossible: {remedy}"
        );
    }
}

/// **The same node answers a loopback app and a remote browser differently**
/// (CIRISServer#439).
///
/// The hand-off is loopback-gated because it hands over a bearer for the
/// asking; the exchange code may cross the network because the code IS the
/// authorisation. A caller told the wrong one waits forever on a route it
/// cannot reach — which is the original defect, and collapsing the two answers
/// here would reproduce it in the endpoint built to prevent it.
#[tokio::test]
async fn signin_state_answers_for_the_caller_not_in_the_abstract() {
    let app = app_with(None).await;
    let ask = |ci: Option<SocketAddr>| {
        let app = app.clone();
        async move {
            let mut r = Request::builder()
                .method("GET")
                .uri("/v1/auth/signin-state")
                .body(Body::empty())
                .expect("request");
            if let Some(a) = ci {
                r.extensions_mut().insert(ConnectInfo(a));
            }
            body_json(app.oneshot(r).await.expect("signin-state")).await
        }
    };

    let local = ask(Some(SocketAddr::from(([127, 0, 0, 1], 51423)))).await;
    assert_eq!(
        local.get("session_delivery").and_then(|x| x.as_str()),
        Some("loopback_handoff"),
        "a desktop app on the node's own host collects over the hand-off: {local:?}"
    );
    assert_eq!(
        local.get("caller_is_loopback").and_then(|x| x.as_bool()),
        Some(true)
    );

    let remote = ask(Some(SocketAddr::from(([203, 0, 113, 7], 44100)))).await;
    assert_eq!(
        remote.get("session_delivery").and_then(|x| x.as_str()),
        Some("exchange_code"),
        "a remote browser CANNOT reach the loopback hand-off and must be told \
         to redeem a code: {remote:?}"
    );
    assert_eq!(
        remote.get("caller_is_loopback").and_then(|x| x.as_bool()),
        Some(false)
    );

    // Unknown address reads as NOT loopback — the permissive direction would
    // point a caller at a bearer-dispensing route we could not place.
    let unknown = ask(None).await;
    assert_eq!(
        unknown.get("session_delivery").and_then(|x| x.as_str()),
        Some("exchange_code"),
        "an unplaceable caller is not treated as local: {unknown:?}"
    );

    // The node-wide facts must NOT move with the caller — only the delivery
    // route does. `managed` and `claimed` are properties of the node.
    for k in ["claimed", "managed", "web_signin"] {
        assert_eq!(
            local.get(k),
            remote.get(k),
            "`{k}` is a fact about the NODE and must not vary by caller"
        );
    }
}

/// The refusal arm must AGREE with the gate that produces it — this is one
/// predicate reported, not a second copy of the rule.
///
/// A fresh (unclaimed) node claims on first sign-in, and `signin-state` must
/// say so rather than reporting the claimed node's answer.
#[tokio::test]
async fn signin_state_tracks_the_claim_gate_rather_than_restating_it() {
    // UNCLAIMED: engine with no owner cert at all.
    let e = engine().await;
    let app = oauth::router_with_client(
        e,
        "http://127.0.0.1:4243".to_string(),
        Arc::new(StubProvider { gate: None }),
    );
    let v = body_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/v1/auth/signin-state")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("signin-state"),
    )
    .await;

    assert_eq!(
        v.get("claimed").and_then(|x| x.as_bool()),
        Some(false),
        "a node with no owner is not claimed: {v:?}"
    );
    let ni = v.get("new_identity").expect("new_identity");
    assert_eq!(
        ni.get("outcome").and_then(|x| x.as_str()),
        Some("claims_this_node"),
        "on a fresh node the first sign-in CLAIMS it — the desktop happy path"
    );
    assert!(
        ni.get("reason_id").is_none() || ni.get("reason_id").unwrap().is_null(),
        "a non-refusal carries no reason_id: {ni:?}"
    );
}

/// D3: a flow that asked for `redirect_uri=/dashboard` gets a 303 See Other to
/// it — and the session STILL travels only via the hand-off (no token in the
/// redirect).
#[tokio::test]
async fn a_callback_success_with_a_post_login_redirect_303s_to_it() {
    let app = app_with(None).await;
    let state = start_flow(&app, "?app_nonce=n-redir&redirect_uri=/dashboard").await;

    let r = app
        .clone()
        .oneshot(callback_req("ok-owner", &state, None))
        .await
        .expect("callback");
    assert_eq!(
        r.status(),
        StatusCode::SEE_OTHER,
        "the flow asked for a destination — 303, the redirect-after-completion shape"
    );
    let loc = r
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .expect("location");
    // The DESTINATION is still the caller's, unchanged. What is appended is a
    // single-use redemption code (CIRISServer#439) — the page previously got
    // nothing at all and could not tell a successful sign-in from a refusal.
    assert!(
        loc.starts_with("/dashboard"),
        "the caller's own destination, not the node's: {loc}"
    );
    // THE PROPERTY THIS TEST WAS WRITTEN FOR, unchanged and now stated more
    // strongly. D3's "web token delivery is out of scope" has been answered —
    // but answered with a code, never with the bearer. A token in a URL lands
    // in history, `Referer`, and every proxy log on the path.
    for forbidden in ["sess:", "access_token", "token_type"] {
        assert!(
            !loc.contains(forbidden),
            "`{forbidden}` may never ride the redirect: {loc}"
        );
    }

    let h = app
        .clone()
        .oneshot(handoff_req("n-redir"))
        .await
        .expect("handoff poll");
    assert_eq!(h.status(), StatusCode::OK, "the session is still parked");
}

/// #424: a claimed node refusing an unknown browser identity answers with a
/// PAGE — reason_id in small print, the D2 remedy line, no JSON wall — and
/// with `{error, reason_id}` JSON when the caller explicitly asks.
#[tokio::test]
async fn a_callback_refusal_is_a_page_for_humans_and_json_on_request() {
    let app = app_with(None).await;

    // Browser leg.
    let state = start_flow(&app, "?app_nonce=n-html").await;
    let r = app
        .clone()
        .oneshot(callback_req("ok-unknown", &state, None))
        .await
        .expect("callback");
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert!(
        content_type(&r).starts_with("text/html"),
        "a human hit this refusal — it must be a page (#424)"
    );
    let page = body_text(r).await;
    assert!(
        page.contains("auth.oauth.no_local_identity"),
        "reason_id in small print, so a screenshot is diagnosable"
    );
    assert!(
        page.contains("Sign in with your local username and password."),
        "the D2 remedy line, exactly — no OAuth-linking suggestion (no client can complete one)"
    );

    // Programmatic leg: same refusal, explicit Accept → JSON.
    let state = start_flow(&app, "?app_nonce=n-json").await;
    let r = app
        .clone()
        .oneshot(callback_req("ok-unknown", &state, Some("application/json")))
        .await
        .expect("callback");
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert!(content_type(&r).starts_with("application/json"));
    let v = body_json(r).await;
    assert_eq!(
        v.get("reason_id").and_then(|x| x.as_str()),
        Some("auth.oauth.no_local_identity")
    );
}

/// #425: the hand-off's verdicts in sequence — pending (204) while the human
/// is at the provider, a one-time `"status":"failed"` once the exchange dies,
/// then 410 expired; and a nonce nothing ever knew waits out a short grace.
#[tokio::test]
async fn the_handoff_reports_pending_then_failure_then_expired() {
    let app = app_with(None).await;

    // Nothing anywhere: a nonce can be polled before the browser reaches the
    // start route, so it waits out a short grace, not for ever. The grace and its
    // end are `in_unseen_grace`'s unit tests; the 410 is below.
    let h = app
        .clone()
        .oneshot(handoff_req("n-never-issued"))
        .await
        .expect("poll");
    assert_eq!(
        h.status(),
        StatusCode::NO_CONTENT,
        "a nonce polled before its flow starts gets the grace"
    );

    // A started flow is PENDING while unconsumed.
    let state = start_flow(&app, "?app_nonce=n-seq").await;
    let h = app
        .clone()
        .oneshot(handoff_req("n-seq"))
        .await
        .expect("poll");
    assert_eq!(
        h.status(),
        StatusCode::NO_CONTENT,
        "human still at the provider ⇒ 204 keep-waiting"
    );

    // The exchange fails → the failure is parked, observable ONCE.
    let r = app
        .clone()
        .oneshot(callback_req("fail", &state, None))
        .await
        .expect("callback");
    assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
    assert!(
        content_type(&r).starts_with("text/html"),
        "the human's browser gets a page for the exchange failure too"
    );
    let page = body_text(r).await;
    assert!(
        !page.contains("502 from provider"),
        "the RAW upstream string must go to the LOG only — never into the page a human \
         screenshots and pastes"
    );

    let h = app
        .clone()
        .oneshot(handoff_req("n-seq"))
        .await
        .expect("poll");
    assert_eq!(h.status(), StatusCode::OK);
    let v = body_json(h).await;
    assert_eq!(v.get("status").and_then(|x| x.as_str()), Some("failed"));
    assert_eq!(
        v.get("reason_id").and_then(|x| x.as_str()),
        Some("auth.oauth.exchange_failed")
    );

    // Collected once — after that the flow is gone, and is called EXPIRED: it
    // existed (#868 keeps that answer for flows that did).
    let h = app
        .clone()
        .oneshot(handoff_req("n-seq"))
        .await
        .expect("poll");
    assert_eq!(h.status(), StatusCode::GONE);
    let v = body_json(h).await;
    assert_eq!(v.get("status").and_then(|x| x.as_str()), Some("expired"));
    assert_eq!(
        v.get("reason_id").and_then(|x| x.as_str()),
        Some("auth.oauth.flow_expired")
    );
}

/// **#868: the app polls before its browser reaches `/login`, and the sign-in
/// still lands.** The desktop app opens the browser and polls at once; a cold
/// browser reaches `/login` later. Before #868 that first poll could be a 410
/// `flow_expired`, which the client treats as final, for a flow that had not
/// started. Here the poll comes first, the browser arrives after it, and the
/// hand-off is collected.
#[tokio::test]
async fn a_poll_that_beats_the_browser_still_collects_the_sign_in() {
    let app = app_with(None).await;

    let h = app
        .clone()
        .oneshot(handoff_req("n-late"))
        .await
        .expect("poll");
    assert_eq!(
        h.status(),
        StatusCode::NO_CONTENT,
        "a nonce the node has never seen waits for its browser"
    );

    // The browser reaches /login after the first poll.
    let state = start_flow(&app, "?app_nonce=n-late").await;
    let h = app
        .clone()
        .oneshot(handoff_req("n-late"))
        .await
        .expect("poll");
    assert_eq!(
        h.status(),
        StatusCode::NO_CONTENT,
        "now pending at the provider"
    );

    let r = app
        .clone()
        .oneshot(callback_req("ok-owner", &state, None))
        .await
        .expect("callback");
    assert!(r.status().is_success(), "callback: {}", r.status());

    let h = app
        .clone()
        .oneshot(handoff_req("n-late"))
        .await
        .expect("poll");
    assert_eq!(h.status(), StatusCode::OK);
    let v = body_json(h).await;
    assert_eq!(v.get("status").and_then(|x| x.as_str()), Some("complete"));
}

/// **THE RACE, held open** (#425): with the CSRF entry consumed and the
/// provider exchange still in flight, a poll must read PENDING — remove the
/// `begin_flight` insert in `oauth_callback` and this test fails with a 410
/// verdict on a flow that is about to succeed.
#[tokio::test]
async fn a_poll_during_the_provider_exchange_reads_pending_not_expired() {
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let app = app_with(Some((entered.clone(), release.clone()))).await;

    let state = start_flow(&app, "?app_nonce=n-race").await;
    let racing = tokio::spawn({
        let app = app.clone();
        let state = state.clone();
        async move {
            app.oneshot(callback_req("ok-owner", &state, None))
                .await
                .expect("callback")
        }
    });
    // The callback has consumed the state and is INSIDE the exchange.
    entered.notified().await;

    let h = app
        .clone()
        .oneshot(handoff_req("n-race"))
        .await
        .expect("poll");
    assert_eq!(
        h.status(),
        StatusCode::NO_CONTENT,
        "poll inside the consume→park window verdicted the flow expired — the in-flight \
         marker is missing, and a succeeding sign-in is being reported dead (the #425 race)"
    );

    release.notify_one();
    let r = racing.await.expect("callback task");
    assert_eq!(r.status(), StatusCode::OK);

    let h = app
        .clone()
        .oneshot(handoff_req("n-race"))
        .await
        .expect("poll");
    assert_eq!(h.status(), StatusCode::OK);
    let v = body_json(h).await;
    assert_eq!(v.get("status").and_then(|x| x.as_str()), Some("complete"));
}

/// #424, the XSS pin at the HTTP surface: a hostile provider segment is
/// refused at the door and NEVER reflected — neither leg, neither format.
#[tokio::test]
async fn a_hostile_provider_segment_is_refused_and_never_reflected() {
    let app = app_with(None).await;
    for uri in [
        "/v1/auth/oauth/%3Cscript%3Ealert(1)%3C%2Fscript%3E/login",
        "/v1/auth/oauth/%3Cscript%3Ealert(1)%3C%2Fscript%3E/callback?code=x&state=y",
    ] {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(uri)
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("call");
        assert_eq!(
            r.status(),
            StatusCode::NOT_FOUND,
            "a non-provider-shaped segment is refused at the door ({uri})"
        );
        let page = body_text(r).await;
        assert!(
            !page.contains("<script>alert"),
            "the hostile segment was REFLECTED unescaped ({uri}) — that is exactly the \
             reflected XSS the provider-name gate exists to prevent"
        );
    }
}

/// **A browser signing in at a plain `/login` must receive a code**
/// (CIRISServer#445).
///
/// The field report: three attempts, three successful authentications, ZERO
/// redemption codes minted in six hours on a managed node advertising
/// `web_signin: true`. The identity resolved every time and the session was
/// parked somewhere the browser that started the flow could not reach.
///
/// The cause was a `.filter(|r| r != "/")` on the post-login destination, which
/// collapsed "no destination given" and "the destination is the site root" onto
/// the same `None` — and the callback read `None` as "serve the desktop
/// hand-off page", a loopback-only route. A plain `/login` is the front door of
/// every managed deployment, so that arm was the normal case, not the stray one.
///
/// This drives the flow with NO `redirect_uri` at all, which is exactly what a
/// GUI front door does.
#[tokio::test]
async fn a_plain_browser_login_still_gets_a_redemption_code() {
    let app = app_with(None).await;
    // NO app_nonce and NO redirect_uri — a browser at the front door.
    let state = start_flow(&app, "").await;
    let r = app
        .clone()
        .oneshot(callback_req("ok-owner", &state, None))
        .await
        .expect("callback");
    assert_eq!(
        r.status(),
        StatusCode::SEE_OTHER,
        "a browser sign-in must be redirected with a code, not handed the \
         loopback-only hand-off page it cannot use (status was {})",
        r.status()
    );
    let dest = r
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .expect("location")
        .to_owned();

    assert!(
        dest.contains("ciris_code="),
        "a browser sign-in with no redirect_uri got no redemption code — it \
         cannot reach the loopback hand-off, so the session is unreachable: {dest}"
    );
    // And still never the old contract.
    for leak in ["access_token=", "token_type=", "sess:"] {
        assert!(
            !dest.contains(leak),
            "a live bearer leaked into the redirect URL: {dest}"
        );
    }
}

/// A DESKTOP flow (one carrying `app_nonce`) must still land on the hand-off
/// page, not be redirected to `/` — the app polls the loopback route and a
/// redirect would be noise. This is the half the #445 fix must not break.
#[tokio::test]
async fn a_desktop_flow_still_lands_on_the_handoff_page() {
    let app = app_with(None).await;
    let state = start_flow(&app, "?app_nonce=n-445").await;
    let r = app
        .clone()
        .oneshot(callback_req("ok-owner", &state, None))
        .await
        .expect("callback");
    assert_eq!(
        r.status(),
        StatusCode::OK,
        "a desktop flow carrying app_nonce still gets the hand-off page (200), \
         not a redirect — the app polls the loopback route"
    );
    assert!(
        r.headers().get("location").is_none(),
        "a desktop flow must not be redirected"
    );
}

// ─── A held sign-in (CIRISServer#980) ───────────────────────────────────────

fn loopback() -> ConnectInfo<SocketAddr> {
    ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 51423)))
}

/// `GET /login` as the app on this machine asks for a held sign-in. `None`
/// for `from` is a caller with no socket address: not loopback.
fn login_req(query: &str, from: Option<ConnectInfo<SocketAddr>>) -> Request<Body> {
    let mut b = Request::builder()
        .method("GET")
        .uri(format!("/v1/auth/oauth/google/login{query}"))
        .header("accept", "application/json");
    if let Some(ci) = from {
        b = b.extension(ci);
    }
    b.body(Body::empty()).expect("request")
}

/// Start a held flow; return the one-use `state`.
async fn start_hold_flow(app: &axum::Router, nonce: &str) -> String {
    let r = app
        .clone()
        .oneshot(login_req(
            &format!("?app_nonce={nonce}&intent=hold"),
            Some(loopback()),
        ))
        .await
        .expect("login call");
    assert_eq!(
        r.status(),
        StatusCode::TEMPORARY_REDIRECT,
        "a held sign-in starts like any other: a redirect to the provider"
    );
    let loc = r
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .expect("authorize redirect");
    loc.split("state=")
        .nth(1)
        .expect("state")
        .split('&')
        .next()
        .expect("state value")
        .to_string()
}

fn native_hold_req(
    provider: &str,
    hold: &str,
    from: Option<ConnectInfo<SocketAddr>>,
) -> Request<Body> {
    let mut b = Request::builder()
        .method("POST")
        .uri(format!("/v1/auth/native/{provider}"))
        .header("content-type", "application/json");
    if let Some(ci) = from {
        b = b.extension(ci);
    }
    b.body(Body::from(serde_json::json!({ "hold": hold }).to_string()))
        .expect("request")
}

/// Run a held flow to its parked outcome and return the hand-off body.
async fn held(app: &axum::Router, nonce: &str, code: &str) -> serde_json::Value {
    let state = start_hold_flow(app, nonce).await;
    let r = app
        .clone()
        .oneshot(callback_req(code, &state, None))
        .await
        .expect("callback");
    assert_eq!(r.status(), StatusCode::OK, "the held callback is a page");
    assert!(body_text(r).await.contains("You're signed in"));
    let h = app
        .clone()
        .oneshot(handoff_req(nonce))
        .await
        .expect("handoff poll");
    assert_eq!(h.status(), StatusCode::OK);
    body_json(h).await
}

/// **The whole held flow**: the callback verifies and stops, the hand-off
/// answers `held` with the identity, the ID token and a one-use value and NO
/// session, and Apply turns the value into the ordinary native answer, once.
#[tokio::test]
async fn a_held_sign_in_stops_after_verification_and_apply_redeems_it_once() {
    let app = app_with(None).await;
    let v = held(&app, "n-hold", "ok-owner").await;
    assert_eq!(v.get("status").and_then(|x| x.as_str()), Some("held"));
    assert_eq!(v.get("held").and_then(serde_json::Value::as_bool), Some(true));
    assert_eq!(v.get("provider").and_then(|x| x.as_str()), Some("google"));
    assert_eq!(v.get("external_id").and_then(|x| x.as_str()), Some(OWNER_SUB));
    assert_eq!(
        v.get("id_token").and_then(|x| x.as_str()),
        Some(format!("stub-id-token-for-{OWNER_SUB}").as_str()),
        "the wizard needs the provider's ID token before Apply"
    );
    assert_eq!(v.get("expires_in").and_then(serde_json::Value::as_u64), Some(1800));
    assert!(
        v.get("access_token").is_none(),
        "a held sign-in has no session to hand over: {v:?}"
    );
    let hold = v
        .get("hold")
        .and_then(|x| x.as_str())
        .expect("the one-use value")
        .to_string();

    // The parked outcome is collected once, like any hand-off.
    let again = app
        .clone()
        .oneshot(handoff_req("n-hold"))
        .await
        .expect("second poll");
    assert_eq!(again.status(), StatusCode::GONE);

    let r = app
        .clone()
        .oneshot(native_hold_req("google", &hold, Some(loopback())))
        .await
        .expect("apply");
    assert_eq!(r.status(), StatusCode::OK);
    let s = body_json(r).await;
    for field in ["access_token", "expires_in", "user_id", "role", "token_type"] {
        assert!(s.get(field).is_some(), "Apply answers the native body; missing {field}: {s:?}");
    }

    let r2 = app
        .clone()
        .oneshot(native_hold_req("google", &hold, Some(loopback())))
        .await
        .expect("second apply");
    assert_eq!(r2.status(), StatusCode::GONE, "one use");
    assert_eq!(
        body_json(r2).await.get("reason_id").and_then(|x| x.as_str()),
        Some("auth.oauth.hold_unknown")
    );
}

/// **Nothing is resolved until Apply.** A stranger on a claimed node is refused
/// by the ordinary flow AT THE CALLBACK. Held, the callback only verifies: the
/// refusal arrives when the value is redeemed, which is where the local
/// identity is first looked for.
#[tokio::test]
async fn a_held_sign_in_resolves_no_local_identity_before_apply() {
    let app = app_with(None).await;

    let state = start_flow(&app, "?app_nonce=n-plain").await;
    let plain = app
        .clone()
        .oneshot(callback_req("ok-unknown", &state, None))
        .await
        .expect("callback");
    assert_ne!(
        plain.status(),
        StatusCode::OK,
        "the ordinary flow resolves at the callback and refuses a stranger there"
    );

    let v = held(&app, "n-stranger", "ok-unknown").await;
    assert_eq!(v.get("status").and_then(|x| x.as_str()), Some("held"));
    let hold = v.get("hold").and_then(|x| x.as_str()).expect("value").to_string();
    let r = app
        .clone()
        .oneshot(native_hold_req("google", &hold, Some(loopback())))
        .await
        .expect("apply");
    assert_ne!(r.status(), StatusCode::OK);
    assert_eq!(
        body_json(r).await.get("reason_id").and_then(|x| x.as_str()),
        Some("auth.oauth.no_local_identity")
    );
}

/// A hold value is redeemed only on this machine and only on its own
/// provider's route. Neither refusal uses it up.
#[tokio::test]
async fn a_hold_value_is_refused_off_loopback_and_on_another_provider() {
    let app = app_with(None).await;
    let v = held(&app, "n-guard", "ok-owner").await;
    let hold = v.get("hold").and_then(|x| x.as_str()).expect("value").to_string();

    let remote = app
        .clone()
        .oneshot(native_hold_req("google", &hold, None))
        .await
        .expect("remote apply");
    assert_eq!(remote.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(remote).await.get("reason_id").and_then(|x| x.as_str()),
        Some("auth.loopback_only")
    );

    let wrong = app
        .clone()
        .oneshot(native_hold_req("apple", &hold, Some(loopback())))
        .await
        .expect("wrong provider");
    assert_eq!(wrong.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(wrong).await.get("reason_id").and_then(|x| x.as_str()),
        Some("auth.oauth.hold_wrong_provider")
    );

    let unknown = app
        .clone()
        .oneshot(native_hold_req("google", "not-a-value", Some(loopback())))
        .await
        .expect("unknown value");
    assert_eq!(unknown.status(), StatusCode::GONE);

    let ok = app
        .clone()
        .oneshot(native_hold_req("google", &hold, Some(loopback())))
        .await
        .expect("apply");
    assert_eq!(ok.status(), StatusCode::OK, "neither refusal consumed the value");
}

/// A held sign-in can be asked for only by an app on this machine, with its
/// nonce; an `intent` this node does not know is refused, never treated as an
/// ordinary sign-in (which would claim an unclaimed node).
#[tokio::test]
async fn a_held_sign_in_is_started_only_on_loopback_with_a_nonce() {
    let app = app_with(None).await;
    for (query, from, want, id) in [
        ("?app_nonce=n1&intent=hold", None, StatusCode::FORBIDDEN, "auth.loopback_only"),
        ("?intent=hold", Some(loopback()), StatusCode::BAD_REQUEST, "auth.oauth.intent_invalid"),
        ("?app_nonce=n1&intent=keep", Some(loopback()), StatusCode::BAD_REQUEST, "auth.oauth.intent_invalid"),
    ] {
        let r = app.clone().oneshot(login_req(query, from)).await.expect("login");
        assert_eq!(r.status(), want, "{query}");
        assert_eq!(
            body_json(r).await.get("reason_id").and_then(|x| x.as_str()),
            Some(id),
            "{query}"
        );
    }
}

/// `signin-state` names where a held sign-in is offered, for THIS caller.
#[tokio::test]
async fn signin_state_lists_web_hold_for_a_loopback_caller_only() {
    let app = app_with(None).await;
    for (from, want) in [(Some(loopback()), vec!["google"]), (None, vec![])] {
        let mut b = Request::builder().method("GET").uri("/v1/auth/signin-state");
        if let Some(ci) = from {
            b = b.extension(ci);
        }
        let r = app
            .clone()
            .oneshot(b.body(Body::empty()).expect("request"))
            .await
            .expect("signin-state");
        assert_eq!(r.status(), StatusCode::OK);
        let v = body_json(r).await;
        let got: Vec<&str> = v
            .get("web_hold")
            .and_then(|x| x.as_array())
            .expect("web_hold is a list")
            .iter()
            .filter_map(|x| x.as_str())
            .collect();
        assert_eq!(got, want);
        assert!(
            v.get("providers").and_then(|x| x.as_array()).is_some_and(|a| a.iter().all(serde_json::Value::is_string)),
            "providers stays a list of strings"
        );
    }
}

// ─── CIRISServer#992: a sign-in before the node has an owner is the owner's ──

fn account(wa_id: &str, role: WaRole, sub: Option<&str>, created: chrono::DateTime<chrono::Utc>) -> WaCert {
    WaCert {
        wa_id: wa_id.to_string(),
        name: format!("name:{wa_id}"),
        role,
        pubkey: format!("system-of:{wa_id}"),
        jwt_kid: format!("kid-{wa_id}"),
        password_hash: None,
        api_key_hash: None,
        oauth_provider: sub.map(|_| "google".to_string()),
        oauth_external_id: sub.map(str::to_owned),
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
        created,
        last_login: None,
        active: true,
    }
}

/// An app over `e` with the google provider configured; the node is in
/// whatever state `e` is in.
async fn app_over(e: Arc<Engine>) -> axum::Router {
    let app = oauth::router_with_client(e, "http://127.0.0.1:4243".to_string(), Arc::new(StubProvider { gate: None }));
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/auth/oauth/providers")
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 51423))))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "provider": "google", "client_id": "cid", "client_secret": "sec" }).to_string(),
                ))
                .expect("request"),
        )
        .await
        .expect("configure provider");
    assert_eq!(r.status(), StatusCode::OK);
    app
}

fn native_req(id_token: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/v1/auth/native/google")
        .header("content-type", "application/json")
        .extension(loopback())
        .body(Body::from(serde_json::json!({ "id_token": id_token }).to_string()))
        .expect("request")
}

/// The whole first-run story, the way Eric's desktop went: sign in with Google
/// on a node that has no owner yet, then the node gets its owner (here the
/// add-device join's step, `pending_owner::apply`), then sign in again. The
/// first sign-in makes NO account; the second reaches the OWNER as
/// SYSTEM_ADMIN.
#[tokio::test]
async fn a_sign_in_before_the_node_has_an_owner_makes_no_account_and_becomes_the_owners() {
    let e = engine().await;
    let dir = std::env::temp_dir().join(format!("oauth992-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    ciris_server::auth::session::load_persistent_sessions(&e, &dir).await;
    let app = app_over(Arc::clone(&e)).await;

    let r = app.clone().oneshot(native_req("good-owner")).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let v = body_json(r).await;
    assert_eq!(v["held"], serde_json::json!(true), "a sign-in before the owner is held: {v}");
    assert!(v.get("access_token").is_none(), "no session exists before the owner: {v}");
    for role in [WaRole::Observer, WaRole::Root, WaRole::Authority] {
        assert!(store::list_by_role(&e, role, 8).await.unwrap().is_empty(), "no account of role {role:?} was made");
    }

    // The node gets its owner (the join writes wa-root-<person>, no provider).
    let owner = "wa-root-person-992";
    store::upsert(&e, account(owner, WaRole::Root, None, chrono::Utc::now())).await.unwrap();
    ciris_server::auth::pending_owner::apply(&e, owner).await;
    let c = store::get(&e, owner).await.unwrap().unwrap();
    assert_eq!(c.oauth_external_id.as_deref(), Some(OWNER_SUB), "the first-run sign-in is the owner's");

    let r = app.clone().oneshot(native_req("good-owner")).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let v = body_json(r).await;
    assert_eq!(v["user_id"], serde_json::json!(owner), "{v}");
    assert_eq!(v["role"], serde_json::json!("SYSTEM_ADMIN"), "the owner's sign-in is the owner's role: {v}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A node the old first-run sign-in left broken: an Observer made BEFORE the
/// owner holds the owner's Google account. The boot repair moves it to the
/// owner and turns the Observer off. With two such accounts it moves none.
#[tokio::test]
async fn the_boot_repair_gives_a_preclaim_accounts_sign_in_to_the_owner() {
    let e = engine().await;
    let t0 = chrono::Utc::now() - chrono::Duration::days(2);
    store::upsert(&e, account("oauth-google-sub-owner", WaRole::Observer, Some(OWNER_SUB), t0)).await.unwrap();
    store::upsert(&e, account("wa-root-person-992", WaRole::Root, None, chrono::Utc::now())).await.unwrap();
    ciris_server::auth::pending_owner::repair_preclaim_account(&e).await;
    let owner = store::get(&e, "wa-root-person-992").await.unwrap().unwrap();
    assert_eq!(owner.oauth_external_id.as_deref(), Some(OWNER_SUB));
    let old = store::get(&e, "oauth-google-sub-owner").await.unwrap().unwrap();
    assert!(!old.active && old.oauth_external_id.is_none(), "the pre-claim account gave the sign-in up and is off");
    assert_eq!(store::get_by_oauth(&e, "google", OWNER_SUB).await.unwrap().map(|c| c.wa_id).as_deref(), Some("wa-root-person-992"));

    let e = engine().await;
    store::upsert(&e, account("oauth-google-a", WaRole::Observer, Some("a"), t0)).await.unwrap();
    store::upsert(&e, account("oauth-google-b", WaRole::Observer, Some("b"), t0)).await.unwrap();
    store::upsert(&e, account("wa-root-person-992", WaRole::Root, None, chrono::Utc::now())).await.unwrap();
    ciris_server::auth::pending_owner::repair_preclaim_account(&e).await;
    assert!(store::get(&e, "wa-root-person-992").await.unwrap().unwrap().oauth_external_id.is_none(), "ambiguous: nothing moves");
}

/// The owner links a provider account later (`POST /v1/auth/oauth/link`, a
/// native ID token): an Observer that held it gives it up, and signing in
/// with it reaches the owner. A non-owner session is refused.
#[tokio::test]
async fn the_owner_links_a_sign_in_and_an_observer_gives_it_up() {
    let e = engine().await;
    let t0 = chrono::Utc::now() - chrono::Duration::days(2);
    store::upsert(&e, account("wa-root-person-992", WaRole::Root, None, chrono::Utc::now())).await.unwrap();
    store::upsert(&e, account("oauth-google-sub-owner", WaRole::Observer, Some(OWNER_SUB), t0)).await.unwrap();
    let app = app_over(Arc::clone(&e)).await;
    let link = |bearer: String| {
        Request::builder()
            .method("POST")
            .uri("/v1/auth/oauth/link")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {bearer}"))
            .extension(loopback())
            .body(Body::from(serde_json::json!({ "provider": "google", "id_token": "good-owner" }).to_string()))
            .expect("request")
    };
    let observer = ciris_server::auth::session::test_support_issue_session_token("oauth-google-sub-owner");
    let r = app.clone().oneshot(link(observer)).await.unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN, "only the owner links");
    let owner = ciris_server::auth::session::test_support_issue_session_token("wa-root-person-992");
    let r = app.clone().oneshot(link(owner)).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", body_text(r).await);
    let r = app.clone().oneshot(native_req("good-owner")).await.unwrap();
    let v = body_json(r).await;
    assert_eq!(v["user_id"], serde_json::json!("wa-root-person-992"), "{v}");
    assert_eq!(v["role"], serde_json::json!("SYSTEM_ADMIN"), "{v}");
}

/// Linking the sign-in the owner's account ALREADY carries is a success, not
/// a conflict (agent 3.0.10, 2026-12-14: the first-run claim wrote the held
/// sign-in onto the owner, then the app linked it and got 409 "a different
/// sign-in"). A different sign-in on top of it is still refused.
#[tokio::test]
async fn linking_the_owners_own_sign_in_again_is_already_linked() {
    let e = engine().await;
    store::upsert(&e, account("wa-root-person-dup", WaRole::Root, Some(OWNER_SUB), chrono::Utc::now())).await.unwrap();
    let app = app_over(Arc::clone(&e)).await;
    let owner = ciris_server::auth::session::test_support_issue_session_token("wa-root-person-dup");
    let link = |token: &str| {
        Request::builder()
            .method("POST")
            .uri("/v1/auth/oauth/link")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {owner}"))
            .extension(loopback())
            .body(Body::from(serde_json::json!({ "provider": "google", "id_token": token }).to_string()))
            .expect("request")
    };
    let r = app.clone().oneshot(link("good-owner")).await.unwrap();
    let st = r.status();
    let v = body_json(r).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["already"], serde_json::json!(true), "{v}");
}

/// GET `uri` as a browser would (no `Accept: application/json`).
fn browser_get(uri: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(uri)
        .body(Body::empty())
        .expect("request")
}

/// **A refusal at `/login`'s door reaches the app that polls its nonce**
/// (CIRISServer#1062). The browser reached `/login` and was refused, but
/// nothing was parked for its `app_nonce`, so the app's poll waited out the
/// unseen grace and ended as `flow_unknown` ("your browser never reached the
/// sign-in page"). Now the poll answers the door's own reason at once.
#[tokio::test]
async fn a_refusal_at_the_login_door_is_parked_for_its_nonce() {
    let app = app_with(None).await;

    // A well-formed provider this node has no client id for.
    let r = app
        .clone()
        .oneshot(browser_get("/v1/auth/oauth/github/login?app_nonce=n-door"))
        .await
        .expect("login call");
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let h = app.clone().oneshot(handoff_req("n-door")).await.expect("poll");
    assert_eq!(
        h.status(),
        StatusCode::OK,
        "the door's refusal must end the wait now, not as 204 then 410 flow_unknown"
    );
    let v = body_json(h).await;
    assert_eq!(v.get("status").and_then(|x| x.as_str()), Some("failed"));
    assert_eq!(
        v.get("reason_id").and_then(|x| x.as_str()),
        Some("auth.oauth.provider_unavailable")
    );
    assert_eq!(v.get("provider").and_then(|x| x.as_str()), Some("github"));

    // An unknown intent and an unsafe redirect, the same way.
    for (uri, nonce, reason) in [
        (
            "/v1/auth/oauth/google/login?app_nonce=n-intent&intent=bogus",
            "n-intent",
            "auth.oauth.intent_invalid",
        ),
        (
            "/v1/auth/oauth/google/login?app_nonce=n-redir-bad&redirect_uri=https%3A%2F%2Fevil.example%2F",
            "n-redir-bad",
            "auth.oauth.unsafe_redirect",
        ),
    ] {
        let r = app.clone().oneshot(browser_get(uri)).await.expect("login call");
        assert_eq!(r.status(), StatusCode::BAD_REQUEST, "{uri}");
        let h = app.clone().oneshot(handoff_req(nonce)).await.expect("poll");
        assert_eq!(h.status(), StatusCode::OK, "{uri}");
        let v = body_json(h).await;
        assert_eq!(v.get("status").and_then(|x| x.as_str()), Some("failed"), "{uri}");
        assert_eq!(v.get("reason_id").and_then(|x| x.as_str()), Some(reason), "{uri}");
    }

    // A path segment that is not a provider name is not echoed into the
    // parked outcome (#424): the provider is left empty.
    let r = app
        .clone()
        .oneshot(browser_get(
            "/v1/auth/oauth/%3Cscript%3Ealert(1)%3C%2Fscript%3E/login?app_nonce=n-hostile",
        ))
        .await
        .expect("login call");
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let h = app.clone().oneshot(handoff_req("n-hostile")).await.expect("poll");
    assert_eq!(h.status(), StatusCode::OK);
    let v = body_json(h).await;
    assert_eq!(
        v.get("reason_id").and_then(|x| x.as_str()),
        Some("auth.oauth.provider_unavailable")
    );
    assert_eq!(v.get("provider").and_then(|x| x.as_str()), Some(""));
    assert!(!v.to_string().contains("script"), "the hostile segment was echoed: {v}");
}

/// A door refusal is bound to its nonce and displaces nothing
/// (CIRISServer#1062): a second tab refused with the nonce of a flow already
/// under way does not end that flow, and a refusal is never handed to an app
/// polling another nonce with `allow_unbound`.
#[tokio::test]
async fn a_door_refusal_never_ends_a_live_flow_or_reaches_another_app() {
    let app = app_with(None).await;

    let _state = start_flow(&app, "?app_nonce=n-live").await;
    let r = app
        .clone()
        .oneshot(browser_get("/v1/auth/oauth/google/login?app_nonce=n-live&intent=bogus"))
        .await
        .expect("login call");
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let h = app.clone().oneshot(handoff_req("n-live")).await.expect("poll");
    assert_eq!(
        h.status(),
        StatusCode::NO_CONTENT,
        "the live flow is still pending: a stale tab's refusal must not end it"
    );

    let r = app
        .clone()
        .oneshot(browser_get("/v1/auth/oauth/github/login?app_nonce=n-stray"))
        .await
        .expect("login call");
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let h = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/auth/oauth/handoff?app_nonce=n-other&allow_unbound=true")
                .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 51423))))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("poll");
    assert_eq!(
        h.status(),
        StatusCode::NO_CONTENT,
        "a door refusal is never parked in the recent slot"
    );
}

/// **Only this device or its owner says where people are sent to sign in.**
/// Until 0.7.9 the POST asked for nothing. Whoever configures a provider also
/// decides whose tokens the node takes, so this is the owner's.
#[tokio::test]
async fn only_this_device_or_its_owner_configures_a_provider() {
    let e = engine().await;
    let app = app_over(Arc::clone(&e)).await;
    let ask = |from: [u8; 4], headers: Vec<(&'static str, String)>| {
        let mut r = Request::builder()
            .method("POST")
            .uri("/v1/auth/oauth/providers")
            .extension(ConnectInfo(SocketAddr::from((from, 51423))));
        for (k, v) in headers {
            r = r.header(k, v);
        }
        let body = serde_json::json!({ "provider": "google", "client_id": "another", "client_secret": "s" }).to_string();
        app.clone().oneshot(r.body(Body::from(body)).expect("request"))
    };
    let json = || ("content-type", "application/json".to_owned());
    let client_id = || async {
        let r = app
            .clone()
            .oneshot(Request::builder().uri("/v1/auth/oauth/providers").body(Body::empty()).expect("request"))
            .await
            .expect("list");
        body_json(r).await["providers"][0]["client_id"].as_str().map(str::to_owned)
    };
    assert_eq!(client_id().await.as_deref(), Some("cid"), "premise: the configured one");

    for (who, from, headers) in [
        ("another machine", [192, 0, 2, 7], vec![json()]),
        ("a caller a proxy passed on", [127, 0, 0, 1], vec![json(), ("x-forwarded-for", "192.0.2.7".to_owned())]),
        ("a page elsewhere", [127, 0, 0, 1], vec![("content-type", "text/plain".to_owned()), ("origin", "https://page.example".to_owned())]),
        ("a name that was pointed here", [127, 0, 0, 1], vec![json(), ("host", "page.example:4243".to_owned())]),
        ("a made-up session", [192, 0, 2, 7], vec![json(), ("authorization", "Bearer sess:wa-root-x:made.up".to_owned())]),
    ] {
        let r = ask(from, headers).await.expect("answer");
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{who}");
        assert_eq!(client_id().await.as_deref(), Some("cid"), "{who} changed nothing");
    }

    // The agent on this device, at every start.
    let r = ask([127, 0, 0, 1], vec![json(), ("host", "127.0.0.1:4243".to_owned())]).await.expect("answer");
    assert_eq!(r.status(), StatusCode::OK, "this device itself");
    assert_eq!(client_id().await.as_deref(), Some("another"));

    // From elsewhere it takes the owner's session, and another account's is not enough.
    let now = chrono::Utc::now();
    store::upsert(&e, account("wa-root-configures", WaRole::Root, None, now)).await.expect("owner");
    store::upsert(&e, account("wa-observer-configures", WaRole::Observer, None, now)).await.expect("observer");
    for (wa, want) in [("wa-observer-configures", StatusCode::FORBIDDEN), ("wa-root-configures", StatusCode::OK)] {
        let token = ciris_server::auth::session::test_support_issue_session_token(wa);
        let r = ask([192, 0, 2, 7], vec![json(), ("authorization", format!("Bearer {token}"))]).await.expect("answer");
        assert_eq!(r.status(), want, "{wa}");
    }
}
