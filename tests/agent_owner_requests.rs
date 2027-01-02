//! **An agent on a home its owner's key never comes to** (CIRISAgent#840): a
//! managed agent, claimed from the owner's own device. What the owner has to
//! state for it is asked of them (`GET /v1/self/owner-requests`), signed on
//! their phone, and taken by the home. Then the agent has its owner, its memory
//! is sealed to the home, and the home can be made a place of another agent of
//! theirs.
//!
//! Three stores and no mesh: what a request does not carry, the phone does not
//! know.
//!
//! `cargo test --features test-anchor --test agent_owner_requests -- --test-threads=1`

mod rooms_support;

use std::sync::Arc;

use axum::http::StatusCode;
use ciris_persist::ask::agent_keys;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::graph::types::{GraphNode, GraphScope};
use ciris_persist::prelude::{Engine, LocalSigner};
use ciris_server::agent_deferral as deferral;
use ciris_server::agent_places as places;
use ciris_server::auth::ownership;
use ciris_server::owner_requests::{
    self as requests, OwnerRequest, SignedOwnerRequests, SignedRequestStatement, KIND_AGENT_BINDING, KIND_AGENT_KEY,
    KIND_CAPACITY_ANALYSIS,
};
use serde_json::json;

use rooms_support::{call, node, node_with_agent, temp_home, Node};

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0)
}

/// A home that runs an agent, claimed by `who` from their own device: their key
/// is not on it.
async fn managed(name: &'static str, seed: u8, agent: u8, phone: &Node, who: &LocalSigner) -> (Node, Arc<Engine>, String) {
    let home = node_with_agent(name, seed, agent, None, false).await;
    let scopes: Vec<String> = ownership::OWNER_BINDING_INFRA_SCOPES.iter().map(|s| (*s).to_owned()).collect();
    let claim = ownership::build_signed_owner_binding(&phone.engine, who, &home.node_key, &scopes, "self")
        .await
        .expect("the owner signs the claim on their phone");
    ownership::apply_signed_owner_binding(&home.engine, &home.node_key, "self", Default::default(), &claim)
        .await
        .expect("the home takes the claim");
    let brain = home.agent.clone().expect("an agent runs here");
    let key = brain.local_derived_key_id().await.expect("the agent's key");
    (home, brain, key)
}

/// What the home asks its owner for its agent.
async fn asked(home: &Node, brain: &Engine) -> Vec<OwnerRequest> {
    let all = requests::pending_on(brain, &home.node_key).await.expect("what the home needs");
    all.into_iter().filter(|r| [KIND_AGENT_BINDING, KIND_AGENT_KEY].contains(&r.kind.as_str())).collect()
}

fn kinds(asked: &[OwnerRequest]) -> Vec<&str> {
    asked.iter().map(|r| r.kind.as_str()).collect()
}

/// The owner's tool carries `asked` to the phone, where they are signed.
async fn signed(phone: &Node, who: &LocalSigner, home: &Node, asked: &[OwnerRequest]) -> SignedOwnerRequests {
    let carried: Vec<OwnerRequest> = serde_json::from_str(&serde_json::to_string(asked).unwrap()).unwrap();
    let out = requests::sign(&phone.engine, who, &home.node_key, &carried).await.expect("the phone answers");
    serde_json::from_str(&serde_json::to_string(&out).unwrap()).unwrap()
}

/// The home takes them; what became of each.
async fn applied(home: &Node, brain: &Arc<Engine>, bundle: &SignedOwnerRequests) -> Vec<String> {
    let out = requests::apply_on(brain, &home.node_key, Default::default(), bundle).await.expect("the home answers");
    out.outcomes.into_iter().map(|o| if o.outcome == "applied" { o.outcome } else { format!("{}: {}", o.outcome, o.detail) }).collect()
}

/// Both rounds a new home needs.
async fn settled(phone: &Node, who: &LocalSigner, home: &Node, brain: &Arc<Engine>) {
    for _ in 0..2 {
        let bundle = signed(phone, who, home, &asked(home, brain).await).await;
        assert!(bundle.refused.is_empty(), "{:?}", bundle.refused);
        assert_eq!(applied(home, brain, &bundle).await, ["applied"]);
    }
    assert!(asked(home, brain).await.is_empty(), "nothing more is asked of the owner");
}

/// Every statement `from` holds, put into `to`, as replication carries them.
async fn carry(from: &Engine, to: &Engine) {
    let dir = from.federation_directory();
    let ids = dir.edition2_statement_ids_since(None, 100_000).await.expect("statement index");
    for _ in 0..2 {
        for id in &ids {
            let raw: [u8; 32] = hex::decode(id).expect("hex").try_into().expect("32 bytes");
            let Some(s) = dir.edition2_statement(&raw).await.expect("read") else { continue };
            if to.put_edition2_statement(&s, None).await.is_err() {
                let _ = to.submit_voice(&s).await;
            }
        }
    }
}

/// Whether what the brain keeps under `id` is a record of the agent's.
async fn keeps(brain: &Engine, id: &str) -> bool {
    let now = chrono::Utc::now();
    let node = GraphNode {
        node_id: id.to_owned(),
        scope: GraphScope::Local,
        node_type: "concept".into(),
        attributes: json!({ "said": "something" }),
        version: 1,
        updated_by: "brain".into(),
        updated_at: now,
        created_at: now,
        signature: None,
        signing_key_id: None,
        signature_verified: false,
    };
    brain.agent_graph_put_node(node, 0).await.expect("the node is put").recorded
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_managed_agent_gets_its_owner_by_what_they_sign_on_their_own_device() {
    let phone = node("phone", 0x21, None).await;
    let ada = phone.pen.signer();
    let (one, brain, agent) = managed("one", 0x31, 0x32, &phone, ada).await;
    assert!(!keeps(&brain, "notes/before").await, "an agent nobody owns keeps its notes on this node alone");

    // First: whose it is.
    let first = asked(&one, &brain).await;
    assert_eq!(kinds(&first), [KIND_AGENT_BINDING], "{first:?}");
    assert_eq!((first[0].agent_key_id.as_deref(), first[0].owner_key_id.as_str()), (Some(agent.as_str()), phone.person.as_str()));
    let bundle = signed(&phone, ada, &one, &first).await;
    assert!(bundle.refused.is_empty(), "{:?}", bundle.refused);
    assert_eq!(applied(&one, &brain, &bundle).await, ["applied"]);
    assert_eq!(ownership::node_owner(&brain, &agent).await.expect("read").as_deref(), Some(phone.person.as_str()));

    // Then: what its memory is sealed to. The phone has heard of the agent from
    // the request alone.
    let second = asked(&one, &brain).await;
    assert_eq!(kinds(&second), [KIND_AGENT_KEY], "{second:?}");
    let stated = second[0].agent_key.as_ref().expect("what it states");
    assert_eq!((stated.cohort_scope.as_str(), stated.content_keys.is_some()), ("self", true));
    let bundle = signed(&phone, ada, &one, &second).await;
    assert!(bundle.refused.is_empty(), "{:?}", bundle.refused);
    assert_eq!(applied(&one, &brain, &bundle).await, ["applied"]);
    let keys = agent_keys::content_keys_of_agent(brain.federation_directory().as_ref(), &agent, now_ms()).await.expect("read");
    assert_eq!((keys.keys.len(), keys.keyless.len()), (1, 0));
    assert!(asked(&one, &brain).await.is_empty(), "nothing more is asked of the owner");
    assert!(keeps(&brain, "notes/after").await, "what the agent keeps is a record of its own");

    // The same signatures again change nothing.
    assert_eq!(applied(&one, &brain, &bundle).await, ["applied"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_home_without_the_owners_key_names_what_to_sign_to_make_it_a_place() {
    let phone = node("phone2", 0x51, None).await;
    let ada = phone.pen.signer();
    let (one, brain_one, agent) = managed("home1", 0x61, 0x62, &phone, ada).await;
    let (two, brain_two, key) = managed("home2", 0x71, 0x72, &phone, ada).await;
    settled(&phone, ada, &one, &brain_one).await;
    settled(&phone, ada, &two, &brain_two).await;
    carry(&brain_one, &brain_two).await;

    // The routes of the second home, whose folder of keys holds none of Ada's.
    ciris_server::node_key::set_wire_identity(&two.node_key);
    let no_keys = temp_home("no-keys");
    let routes = ciris_server::contacts_chat::router(
        Arc::clone(&brain_two),
        Arc::new(ciris_server::gone::edge::identity::LocalSigner),
        no_keys,
        two.rooms.clone(),
    );
    let path = format!("/v1/self/agents/{agent}/places");
    let (st, answer) = call(&routes, "POST", &path, Some(&two.token), None).await;
    assert_eq!((st, answer["reason_id"].as_str()), (StatusCode::CONFLICT, Some("agent_places.sign_elsewhere")), "{answer}");
    let to_sign: Vec<OwnerRequest> = serde_json::from_value(answer["requests"].clone()).expect("the requests");
    assert_eq!(kinds(&to_sign), [KIND_AGENT_KEY]);
    assert_eq!((to_sign[0].agent_key_id.as_deref(), to_sign[0].subject_key_id.as_deref()), (Some(agent.as_str()), Some(key.as_str())));
    let here = places::here(&brain_two).await.expect("read").expect("an agent runs here");
    assert_eq!(here.agent, key, "asking makes it no place of the other agent");

    let bundle = signed(&phone, ada, &two, &to_sign).await;
    assert!(bundle.refused.is_empty(), "{:?}", bundle.refused);
    assert_eq!(applied(&two, &brain_two, &bundle).await, ["applied"]);
    let here = places::here(&brain_two).await.expect("read").expect("an agent runs here");
    assert_eq!((here.agent.as_str(), here.key.as_str()), (agent.as_str(), key.as_str()));
    let (st, answer) = call(&routes, "POST", &path, Some(&two.token), None).await;
    assert_eq!((st, &answer["rows"]), (StatusCode::OK, &json!([])), "it is one already: {answer}");
    assert!(asked(&two, &brain_two).await.is_empty());

    // On the first home, once it has heard: one agent in two places.
    carry(&brain_two, &brain_one).await;
    let agents = places::agents_of(&brain_one, &phone.person).await.expect("read");
    assert_eq!(agents.len(), 1, "{agents:?}");
    assert_eq!(agents[0].places.iter().map(|p| (p.key.as_str(), p.live)).collect::<Vec<_>>(), [(agent.as_str(), true), (key.as_str(), true)]);
}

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
    let bob = node("bob5", 0xE1, None).await;
    carry(&brain, &bob.engine).await;
    let (st, said) = call(&bob.chat, "POST", &of, Some(&bob.token), None).await;
    assert_eq!((st, said["reason_id"].as_str()), (StatusCode::FORBIDDEN, Some("consent.consent_signer_not_owner")), "{said}");
}

/// A home that somebody else got into asks for something else in the name of its
/// agent; somebody else signs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_else_is_signed_or_taken() {
    let phone = node("phone3", 0x81, None).await;
    let bob = node("bob", 0x91, None).await;
    let ada = phone.pen.signer();
    let (one, brain, agent) = managed("home3", 0xA1, 0xA2, &phone, ada).await;
    let (two, brain_two, key_two) = managed("home4", 0xB1, 0xB2, &phone, ada).await;
    let honest = asked(&one, &brain).await;
    let refused = |bundle: &SignedOwnerRequests| {
        assert!(bundle.statements.is_empty(), "nothing is signed");
        bundle.refused.iter().map(|o| format!("{}: {}", o.outcome, o.detail)).collect::<Vec<_>>().join("; ")
    };

    // A NODE's key in place of the agent's: it would be one of Ada's nodes, and
    // get all that she keeps for herself.
    let mut forged = honest.clone();
    forged[0].agent_key_id = Some(bob.node_key.clone());
    forged[0].rows = bob
        .engine
        .federation_directory()
        .edition2_statements_about(&ciris_verify_core::namespace_match::family_id("key:record"), &bob.node_key)
        .await
        .expect("read")
        .iter()
        .map(hex::encode)
        .collect();
    let said = refused(&signed(&phone, ada, &one, &forged).await);
    assert!(said.contains("is an agent's"), "{said}");
    // A key whose record it does not carry.
    forged[0].agent_key_id = Some(key_two.clone());
    forged[0].rows.clear();
    let said = refused(&signed(&phone, ada, &one, &forged).await);
    assert!(said.contains("is an agent's"), "{said}");
    // A row that does not say whose a key is, and half of one.
    let row = deferral::emit_deferral_request(&brain, "deferral-1", &"11".repeat(32)).await.expect("the agent asks");
    let row = RowId(hex::decode(&row).unwrap().try_into().unwrap());
    let row = brain.federation_directory().edition2_voices(&row).await.expect("read").remove(0);
    for (bytes, why) in [(&row[..], "carries a row of"), (&row[1..], "a row the request carries")] {
        let mut forged = honest.clone();
        forged[0].rows.push(hex::encode(bytes));
        let said = refused(&signed(&phone, ada, &one, &forged).await);
        assert!(said.contains(why), "{said}");
    }

    // Bob signs, as if he were the owner.
    let mut his = honest.clone();
    his[0].owner_key_id = bob.person.clone();
    let bundle = signed(&bob, bob.pen.signer(), &one, &his).await;
    assert_eq!(bundle.statements.len(), 1, "his own device signs for him");
    let out = applied(&one, &brain, &bundle).await;
    assert!(out[0].starts_with("refused: agent_places.not_yours"), "{out:?}");
    // Ada's signature for the other home's agent.
    let theirs = signed(&phone, ada, &one, &honest).await;
    let moved = SignedOwnerRequests { node_key_id: two.node_key.clone(), ..theirs.clone() };
    let out = applied(&two, &brain_two, &moved).await;
    assert!(out[0].starts_with("refused: agent_places.not_yours"), "{out:?}");
    // And under the name of the other request.
    let st = &theirs.statements[0];
    let renamed = SignedOwnerRequests {
        statements: vec![SignedRequestStatement { kind: KIND_AGENT_KEY.into(), ..st.clone() }],
        ..theirs.clone()
    };
    let out = applied(&one, &brain, &renamed).await;
    assert!(out[0].starts_with("refused: agent_places.not_yours"), "{out:?}");
    assert_eq!(ownership::node_owner(&brain, &agent).await.expect("read"), None, "nobody owns it yet");
}
