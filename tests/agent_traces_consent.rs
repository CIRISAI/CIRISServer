//! **The owner of an agent says whether its traces are analysed, from a device the
//! agent does not run on** (CIRISServer#1174).
//!
//! A program of its own: a process is one node, and its identity is set once
//! (`node_key::set_wire_identity`). `agent_owner_requests` sets another.
//!
//! `cargo test --features test-anchor --test agent_traces_consent`

mod managed_home;
mod rooms_support;

use std::sync::Arc;

use axum::http::StatusCode;
use ciris_persist::prelude::Engine;
use ciris_server::owner_requests::{self as requests, OwnerRequest, KIND_CAPACITY_ANALYSIS};
use serde_json::json;

use managed_home::{applied, managed, settled, signed};
use rooms_support::{call, carry, node, temp_home, Node};

/// What the home asks of its owner for the analysis of its agent's traces.
async fn asked_for_analysis(home: &Node, brain: &Engine) -> Vec<OwnerRequest> {
    let all = requests::pending_on(brain, &home.node_key).await.expect("what the home needs");
    all.into_iter().filter(|r| r.kind == KIND_CAPACITY_ANALYSIS).collect()
}

/// CIRISServer#1174: the owner lets the traces of an agent be analysed that runs where
/// their key is not, takes it back, and says it from their own device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_owner_of_a_managed_agent_says_whether_its_traces_are_analysed() {
    let phone = node("phone5", 0xC1, None).await;
    let ada = phone.pen.signer();
    let (one, brain, agent) = managed("home5", 0xD1, 0xD2, &phone, ada).await;
    ciris_server::node_key::set_wire_identity(&one.node_key);
    let routes = ciris_server::contacts_chat::router(
        Arc::clone(&brain),
        Arc::new(ciris_server::gone::edge::identity::LocalSigner),
        temp_home("no-keys-5"),
        one.rooms.clone(),
    );
    let path = "/v1/self/consent/capacity-analysis";
    let stance = |st: StatusCode, v: &serde_json::Value| (st, v["stance"].as_str().unwrap_or_default().to_owned());

    assert!(asked_for_analysis(&one, &brain).await.is_empty(), "nobody is asked what they never spoke of");
    // Said before the agent has its owner: that is signed first, then this.
    let (st, said) = call(&routes, "POST", path, Some(&one.token), None).await;
    assert_eq!((st, said["reason_id"].as_str(), &said["requests"]), (StatusCode::CONFLICT, Some("consent.sign_elsewhere"), &json!([])), "{said}");
    settled(&phone, ada, &one, &brain).await;

    let to_sign = asked_for_analysis(&one, &brain).await;
    assert_eq!(to_sign.len(), 1, "{to_sign:?}");
    assert_eq!((to_sign[0].agent_key_id.as_deref(), to_sign[0].consent.as_deref()), (Some(agent.as_str()), Some("granted")));
    let (st, said) = call(&routes, "GET", path, Some(&one.token), None).await;
    assert_eq!(stance(st, &said), (StatusCode::OK, "unspecified".into()), "saying it is not signing it: {said}");

    // Another word than the one that was shown is not signed.
    let mut other = to_sign.clone();
    other[0].scope = Some("analyze:everything".into());
    assert!(signed(&phone, ada, &one, &other).await.statements.is_empty());

    let bundle = signed(&phone, ada, &one, &to_sign).await;
    assert!(bundle.refused.is_empty(), "{:?}", bundle.refused);
    assert_eq!(applied(&one, &brain, &bundle).await, ["applied"]);
    let (st, said) = call(&routes, "GET", path, Some(&one.token), None).await;
    assert_eq!(stance(st, &said), (StatusCode::OK, "granted".into()), "{said}");
    assert!(asked_for_analysis(&one, &brain).await.is_empty());

    // Taken back the same way.
    let (st, said) = call(&routes, "DELETE", path, Some(&one.token), None).await;
    assert_eq!(st, StatusCode::CONFLICT, "{said}");
    let to_sign: Vec<OwnerRequest> = serde_json::from_value(said["requests"].clone()).expect("the request");
    assert_eq!(to_sign[0].consent.as_deref(), Some("revoked"));
    let bundle = signed(&phone, ada, &one, &to_sign).await;
    assert!(bundle.refused.is_empty(), "{:?}", bundle.refused);
    assert_eq!(applied(&one, &brain, &bundle).await, ["applied"]);
    let (st, said) = call(&routes, "GET", path, Some(&one.token), None).await;
    assert_eq!(stance(st, &said), (StatusCode::OK, "revoked".into()), "{said}");

    // From the phone, for that agent, and for none that isn't hers.
    carry(&brain, &phone.engine).await;
    let of = format!("{path}?agent={agent}");
    let (st, said) = call(&phone.chat, "POST", &of, Some(&phone.token), None).await;
    assert_eq!(stance(st, &said), (StatusCode::OK, "granted".into()), "{said}");
    carry(&phone.engine, &brain).await;
    let (st, said) = call(&routes, "GET", path, Some(&one.token), None).await;
    assert_eq!(stance(st, &said), (StatusCode::OK, "granted".into()), "it reached the agent's node: {said}");
}
