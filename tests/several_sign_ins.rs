//! Several ways to sign in to one account, and signing out for good
//! (CIRISServer#1064), through the real routes with played providers.
//!
//! The sealed store of the sessions is process-wide, so the restart is a real
//! one: two processes of this test, one after the other, on one home.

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
use ciris_server::auth::{remember, session, store};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt as _;
use serde_json::{json, Value};
use tower::ServiceExt as _;

/// A native token here is `<provider>|<account>`.
struct Played;

#[async_trait::async_trait]
impl ProviderClient for Played {
    fn authorize_url(&self, _: &str, _: &str, _: &str, _: &str, _: &str) -> String {
        String::new()
    }
    async fn exchange_code(&self, _: &str, _: &str, _: &str, _: &str, _: &str, _: &str) -> Result<OAuthIdentity, String> {
        Err("not asked here".into())
    }
    async fn verify_native(&self, provider: &str, id_token: &str, _: &[String]) -> Result<OAuthIdentity, String> {
        let (p, who) = id_token.split_once('|').ok_or("no token")?;
        if p != provider {
            return Err("another provider's".into());
        }
        Ok(OAuthIdentity { provider: p.into(), external_id: who.into(), email: Some(format!("{who}@example.com")), name: None, id_token: None })
    }
}

fn cert(wa_id: &str, role: WaRole, google: Option<&str>) -> WaCert {
    WaCert {
        wa_id: wa_id.into(),
        name: wa_id.into(),
        role,
        pubkey: format!("system-of:{wa_id}"),
        jwt_kid: format!("kid-{wa_id}"),
        password_hash: None,
        api_key_hash: None,
        oauth_provider: google.map(|_| "google".into()),
        oauth_external_id: google.map(Into::into),
        oauth_links: None,
        veilid_id: None,
        auto_minted: false,
        adapter_id: None,
        adapter_name: None,
        adapter_metadata: None,
        scopes: json!([]),
        custom_permissions: None,
        token_type: TokenType::Standard,
        parent_wa_id: None,
        parent_signature: None,
        created: chrono::Utc::now(),
        last_login: None,
        active: true,
    }
}

async fn engine(url: &str) -> Arc<Engine> {
    let pqc = Arc::new(MlDsa65SoftwareSigner::from_seed_bytes(&[0xC1; 32], "ciris-server-pqc".to_string()).expect("seed"));
    let signer = Arc::new(LocalSigner::from_parts(SigningKey::from_bytes(&[0xC2; 32]), "ciris-server".to_string(), Some(pqc), Some("ciris-server-pqc".to_string())));
    Arc::new(Engine::with_signer(signer, url).await.expect("engine"))
}

const HERE: [u8; 4] = [127, 0, 0, 1];

async fn ask(app: &Router, method: &str, uri: &str, token: Option<&str>, body: Option<Value>, from: [u8; 4]) -> (StatusCode, Value) {
    let mut r = Request::builder().method(method).uri(uri).header("content-type", "application/json").extension(ConnectInfo(SocketAddr::from((from, 51423))));
    if let Some(t) = token {
        r = r.header("authorization", format!("Bearer {t}"));
    }
    let r = r.body(body.map_or_else(Body::empty, |b| Body::from(b.to_string()))).unwrap();
    let r = app.clone().oneshot(r).await.unwrap();
    let st = r.status();
    let b = r.into_body().collect().await.unwrap().to_bytes();
    (st, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_owner_has_several_ways_in_and_can_shut_them() {
    let e = engine("sqlite::memory:").await;
    let home = std::env::temp_dir().join(format!("ciris-several-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    session::load_persistent_sessions(&e, &home).await;
    store::upsert(&e, cert("wa-root-owner", WaRole::Root, Some("ada"))).await.unwrap();
    store::upsert(&e, cert("wa-guest", WaRole::Observer, Some("guest"))).await.unwrap();
    store::upsert(&e, cert("wa-helper", WaRole::Authority, Some("helper"))).await.unwrap();
    let app = oauth::router_with_client(Arc::clone(&e), "http://127.0.0.1:4243".into(), Arc::new(Played))
        .merge(remember::router(Arc::clone(&e)))
        .merge(session::router(Arc::clone(&e)));
    let native = |p: &str, who: &str| (format!("/v1/auth/native/{p}"), json!({ "id_token": format!("{p}|{who}") }));
    let sign_in = async |p: &str, who: &str| {
        let (uri, body) = native(p, who);
        ask(&app, "POST", &uri, None, Some(body), HERE).await
    };
    let token = |v: &Value| v["access_token"].as_str().unwrap_or_else(|| panic!("no session: {v}")).to_owned();
    let alive = async |t: &str| ask(&app, "GET", "/v1/auth/me", Some(t), None, HERE).await.0 == StatusCode::OK;

    // The owner of before: one way in. Their Apple account is a stranger's.
    let mine = token(&sign_in("google", "ada").await.1);
    assert_eq!(sign_in("apple", "ada-a").await.0, StatusCode::FORBIDDEN);
    let (st, l) = ask(&app, "GET", "/v1/auth/oauth/links", Some(&mine), None, HERE).await;
    assert_eq!((st, l["links"].as_array().map(Vec::len), &l["password"]), (StatusCode::OK, Some(1), &json!(false)), "{l}");
    let only = l["links"][0]["id"].as_str().unwrap().to_owned();
    let unlink = async |t: &str, id: &str| ask(&app, "POST", "/v1/auth/oauth/unlink", Some(t), Some(json!({ "id": id })), HERE).await;
    let (st, why) = unlink(&mine, &only).await;
    assert_eq!((st, &why["reason_id"]), (StatusCode::CONFLICT, &json!("auth.oauth.link_last_way_in")));

    // Who may not: over the network, somebody else here, nobody.
    let link = |who: &str| json!({ "provider": "apple", "id_token": format!("apple|{who}") });
    let guest = token(&sign_in("google", "guest").await.1);
    for (t, from, want) in [(Some(&mine), [203, 0, 113, 7], StatusCode::FORBIDDEN), (Some(&guest), HERE, StatusCode::FORBIDDEN), (None, HERE, StatusCode::UNAUTHORIZED)] {
        let t = t.map(String::as_str);
        assert_eq!(ask(&app, "GET", "/v1/auth/oauth/links", t, None, from).await.0, want);
        assert_eq!(ask(&app, "POST", "/v1/auth/oauth/link", t, Some(link("evil")), from).await.0, want);
        assert_eq!(ask(&app, "POST", "/v1/auth/oauth/unlink", t, Some(json!({ "id": only })), from).await.0, want);
    }
    // Somebody else's account here isn't taken along.
    let (st, why) = ask(&app, "POST", "/v1/auth/oauth/link", Some(&mine), Some(json!({ "provider": "google", "id_token": "google|helper" })), HERE).await;
    assert_eq!((st, &why["reason_id"]), (StatusCode::CONFLICT, &json!("auth.oauth.link_taken")));

    // A second one, and a third: each opens the owner's account.
    for who in ["ada-a", "ada-b"] {
        let (st, v) = ask(&app, "POST", "/v1/auth/oauth/link", Some(&mine), Some(link(who)), HERE).await;
        assert_eq!((st, &v["linked"]), (StatusCode::OK, &json!(true)), "{v}");
        let (st, s) = sign_in("apple", who).await;
        assert_eq!((st, &s["user_id"], &s["role"]), (StatusCode::OK, &json!("wa-root-owner"), &json!("SYSTEM_ADMIN")), "{s}");
    }
    let (_, l) = ask(&app, "GET", "/v1/auth/oauth/links", Some(&mine), None, HERE).await;
    let links = l["links"].as_array().unwrap();
    assert_eq!(links.len(), 3, "{l}");
    assert_eq!((&links[1]["account"], &links[2]["account"]), (&json!("a…a@example.com"), &json!("a…b@example.com")), "told apart, not spelled out");
    assert!(links[1]["linked_at"].is_string(), "{l}");

    // Somebody has a copy of the session and renews it; a kept sign-in, too.
    let copy = token(&sign_in("apple", "ada-a").await.1);
    let stolen = token(&ask(&app, "POST", "/v1/auth/refresh", Some(&copy), None, HERE).await.1);
    let kept = ask(&app, "POST", "/v1/auth/remember", Some(&stolen), None, HERE).await.1["remember_token"].as_str().unwrap().to_owned();
    let again = async |t: &str| ask(&app, "POST", "/v1/auth/remember/session", None, Some(json!({ "remember_token": t })), HERE).await.0;
    assert!(alive(&stolen).await && again(&kept).await == StatusCode::OK);

    // The owner takes that way in away: with it everybody but the owner goes.
    let a = links[1]["id"].as_str().unwrap().to_owned();
    let kept = ask(&app, "POST", "/v1/auth/remember", Some(&stolen), None, HERE).await.1["remember_token"].as_str().unwrap().to_owned();
    let (st, v) = unlink(&mine, &a).await;
    assert_eq!((st, &v), (StatusCode::OK, &json!({ "unlinked": true, "others_ended": true })));
    assert!(alive(&mine).await && !alive(&stolen).await && alive(&guest).await);
    assert_ne!(again(&kept).await, StatusCode::OK, "nor does a kept one open a new session");
    assert_eq!(sign_in("apple", "ada-a").await.0, StatusCode::FORBIDDEN);
    assert_eq!(sign_in("google", "ada").await.0, StatusCode::OK);
    assert_eq!(unlink(&mine, &a).await.0, StatusCode::NOT_FOUND);

    // A new password ends the others by itself; then the last provider may go.
    let other = token(&sign_in("google", "ada").await.1);
    let (st, v) = ask(&app, "POST", "/v1/auth/owner/password", Some(&mine), Some(json!({ "password": "long enough" })), HERE).await;
    assert_eq!((st, &v["others_ended"]), (StatusCode::OK, &json!(true)), "{v}");
    assert!(alive(&mine).await && !alive(&other).await);
    let (_, l) = ask(&app, "GET", "/v1/auth/oauth/links", Some(&mine), None, HERE).await;
    for id in l["links"].as_array().unwrap().iter().map(|l| l["id"].as_str().unwrap().to_owned()).collect::<Vec<_>>() {
        assert_eq!(unlink(&mine, &id).await.0, StatusCode::OK);
    }
    assert_eq!(sign_in("google", "ada").await.0, StatusCode::FORBIDDEN);

    // One account at a time: a guest their own, the owner anybody's, a guest nobody else's.
    let end = async |t: &str, b: Value| ask(&app, "POST", "/v1/auth/sessions/end", Some(t), Some(b), HERE).await.0;
    let guest2 = token(&sign_in("google", "guest").await.1);
    assert_eq!(end(&guest, json!({ "wa_id": "wa-root-owner" })).await, StatusCode::FORBIDDEN);
    assert_eq!(end(&guest, json!({ "keep_this": true })).await, StatusCode::OK);
    assert!(alive(&guest).await && !alive(&guest2).await && alive(&mine).await);
    assert_eq!(end(&mine, json!({ "wa_id": "wa-guest" })).await, StatusCode::OK);
    assert!(!alive(&guest).await && alive(&mine).await);
    assert_eq!(end(&mine, json!({ "wa_id": "wa-nobody" })).await, StatusCode::NOT_FOUND);
    assert_eq!(end(&mine, json!({})).await, StatusCode::OK);
    assert!(!alive(&mine).await, "one's own, this one included");
    let _ = std::fs::remove_dir_all(&home);
}

/// What was ended stays ended when the node starts again, and what went on goes on.
#[test]
fn an_ended_session_does_not_come_back_with_a_restart() {
    let home = std::env::temp_dir().join(format!("ciris-ended-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    for start in ["first", "second", "third"] {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "one_start_of_the_node", "--ignored", "--nocapture"])
            .env("CIRIS_TEST_START", start)
            .env("CIRIS_TEST_START_HOME", &home)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success() && said.contains("1 passed"), "the {start} start: {said}");
    }
    let _ = std::fs::remove_dir_all(&home);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a process of an_ended_session_does_not_come_back_with_a_restart"]
async fn one_start_of_the_node() {
    let (Ok(start), Ok(home)) = (std::env::var("CIRIS_TEST_START"), std::env::var("CIRIS_TEST_START_HOME")) else { return };
    let home = std::path::PathBuf::from(home);
    let e = engine(&format!("sqlite:///{}", home.join("node.db").display())).await;
    session::load_persistent_sessions(&e, &home).await;
    let app = remember::router(Arc::clone(&e)).merge(session::router(Arc::clone(&e)));
    let alive = async |t: &Value| ask(&app, "GET", "/v1/auth/me", t.as_str(), None, HERE).await.0 == StatusCode::OK;
    let kept = home.join("tokens.json");
    if start == "first" {
        store::upsert(&e, cert("wa-root-owner", WaRole::Root, None)).await.unwrap();
        store::upsert(&e, cert("wa-guest", WaRole::Observer, None)).await.unwrap();
        let new = |who: &str| json!(session::test_support_issue_session_token(who));
        let (mine, copy, guest) = (new("wa-root-owner"), new("wa-root-owner"), new("wa-guest"));
        let stolen = ask(&app, "POST", "/v1/auth/refresh", copy.as_str(), None, HERE).await.1["access_token"].clone();
        assert!(alive(&mine).await && alive(&stolen).await && alive(&guest).await);
        let r = ask(&app, "POST", "/v1/auth/owner/password", mine.as_str(), Some(json!({ "password": "long enough" })), HERE).await;
        assert_eq!((r.0, &r.1["others_ended"]), (StatusCode::OK, &json!(true)), "{}", r.1);
        std::fs::write(&kept, json!({ "mine": mine, "stolen": stolen, "guest": guest }).to_string()).unwrap();
    }
    let t: Value = serde_json::from_slice(&std::fs::read(&kept).unwrap()).unwrap();
    assert!(!alive(&t["stolen"]).await, "{start}: the copy is back");
    assert!(alive(&t["mine"]).await && alive(&t["guest"]).await, "{start}: who went on is signed out");
}
