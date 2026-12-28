//! 0.6 rev 16 — **the owner logs in with their key; sessions expire.**
//!
//! On a claimed node (in process, `rooms_support`), through the routes:
//! 1. a session issued with a one-second lifetime answers `GET /v1/auth/me`
//!    200, then 401 once it has expired;
//! 2. the owner's key signs `POST /v1/auth/owner/challenge`'s challenge and
//!    `POST /v1/auth/owner/login` answers a session that `GET /v1/auth/me`
//!    accepts as `SYSTEM_ADMIN`;
//! 3. refusals by token: a used challenge (`auth.owner_login.challenge_unknown`),
//!    a key that is not the node's owner (`auth.owner_login.not_the_owner`), the
//!    owner's key id with another key's signature (`auth.owner_login.bad_signature`).
//!
//! The restart half (the session and its logout survive a restart; the CLI
//! `login`) is `tests/claimed_node_restarts.rs`.
//!
//! `cargo test --test owner_login_v62 -- --nocapture`

mod rooms_support;

use std::sync::Arc;

use base64::Engine as _;
use ciris_persist::prelude::LocalSigner;
use serde_json::json;

fn other_signer() -> LocalSigner {
    use ciris_keyring::MlDsa65SoftwareSigner;
    use ed25519_dalek::SigningKey;
    let ed = SigningKey::from_bytes(&[0x5e; 32]);
    let pqc = Arc::new(MlDsa65SoftwareSigner::from_seed_bytes(&[0x5f; 32], "stranger-pqc".to_string()).unwrap());
    LocalSigner::from_parts(ed, "stranger".into(), Some(pqc), Some("stranger-pqc".into()))
}

async fn sign_login(router: &axum::Router, signer: &LocalSigner) -> (String, String) {
    let (st, ch) = rooms_support::call(router, "POST", "/v1/auth/owner/challenge", None, None).await;
    assert_eq!(st.as_u16(), 200, "{ch}");
    let challenge = ch["challenge"].as_str().unwrap().to_owned();
    let node = ch["node_key_id"].as_str().unwrap().to_owned();
    let sig = signer
        .sign_composite(&ciris_server::auth::owner_login::login_message(&node, &challenge))
        .await
        .unwrap();
    (challenge, base64::engine::general_purpose::STANDARD.encode(sig))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_owner_logs_in_with_their_key_and_a_session_expires() {
    let a = rooms_support::node("ol", 0x4c, None).await;
    a.claimed.as_ref().expect("the node is claimed");
    let router = ciris_server::auth::session::router(Arc::clone(&a.engine))
        .merge(ciris_server::auth::owner_login::router(Arc::clone(&a.engine)));
    let wa = format!("wa-root-{}", a.person);

    // 1. Expiry.
    let short = ciris_server::auth::session::test_support_issue_session_token_ttl(&wa, 1);
    let (st, me) = rooms_support::call(&router, "GET", "/v1/auth/me", Some(&short), None).await;
    assert_eq!(st.as_u16(), 200, "a live session: {me}");
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    let (st, me) = rooms_support::call(&router, "GET", "/v1/auth/me", Some(&short), None).await;
    assert_eq!(st.as_u16(), 401, "an expired session: {me}");
    println!("a 1 s session: 200, then 401 after it expired");

    // 2. The owner's key logs in.
    let owner = ciris_server::identity::hardware_user_local_signer(
        ciris_server::identity::UserIdentityBackend::Software,
        "qa-ol-owner",
        a.home.join("user_seeds"),
    )
    .await
    .expect("the owner's key");
    let (challenge, sig) = sign_login(&router, &owner).await;
    let body = json!({"key_id": a.person, "challenge": challenge, "signature_base64": sig});
    let (st, grant) = rooms_support::call(&router, "POST", "/v1/auth/owner/login", None, Some(body.clone())).await;
    assert_eq!(st.as_u16(), 200, "owner login: {grant}");
    let token = grant["access_token"].as_str().unwrap().to_owned();
    assert_eq!(grant["role"], json!("SYSTEM_ADMIN"), "{grant}");
    let (st, me) = rooms_support::call(&router, "GET", "/v1/auth/me", Some(&token), None).await;
    assert_eq!(st.as_u16(), 200, "the fresh session: {me}");
    println!("owner login -> 200, /v1/auth/me -> 200");

    // 3. Refusals.
    let (st, r) = rooms_support::call(&router, "POST", "/v1/auth/owner/login", None, Some(body)).await;
    assert_eq!((st.as_u16(), r["reason_id"].as_str()), (401, Some("auth.owner_login.challenge_unknown")), "{r}");
    let stranger = other_signer();
    let (_, stranger_id) = ciris_persist::federation::edition2::produce::signer_identity(&stranger).await.unwrap();
    let (c, s) = sign_login(&router, &stranger).await;
    let (st, r) = rooms_support::call(
        &router,
        "POST",
        "/v1/auth/owner/login",
        None,
        Some(json!({"key_id": stranger_id, "challenge": c, "signature_base64": s})),
    )
    .await;
    assert_eq!((st.as_u16(), r["reason_id"].as_str()), (403, Some("auth.owner_login.not_the_owner")), "{r}");
    let (c, s) = sign_login(&router, &stranger).await;
    let (st, r) = rooms_support::call(
        &router,
        "POST",
        "/v1/auth/owner/login",
        None,
        Some(json!({"key_id": a.person, "challenge": c, "signature_base64": s})),
    )
    .await;
    assert_eq!((st.as_u16(), r["reason_id"].as_str()), (401, Some("auth.owner_login.bad_signature")), "{r}");
    println!("refused: a used challenge, a non-owner key, the owner's id with another key's signature");
    let _ = std::fs::remove_dir_all(&a.home);
}
