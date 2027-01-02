//! A home that runs an agent and was claimed from its owner's own device: their key is
//! not on it, and what they state for the agent goes back and forth as requests.
#![allow(dead_code)]

use std::sync::Arc;

use ciris_persist::prelude::{Engine, LocalSigner};
use ciris_server::auth::ownership;
use ciris_server::owner_requests::{self as requests, OwnerRequest, SignedOwnerRequests, KIND_AGENT_BINDING, KIND_AGENT_KEY};

use crate::rooms_support::{node_with_agent, Node};

/// A home that runs an agent, claimed by `who` from their own device: their key
/// is not on it.
pub async fn managed(name: &'static str, seed: u8, agent: u8, phone: &Node, who: &LocalSigner) -> (Node, Arc<Engine>, String) {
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
pub async fn asked(home: &Node, brain: &Engine) -> Vec<OwnerRequest> {
    let all = requests::pending_on(brain, &home.node_key).await.expect("what the home needs");
    all.into_iter().filter(|r| [KIND_AGENT_BINDING, KIND_AGENT_KEY].contains(&r.kind.as_str())).collect()
}

pub fn kinds(asked: &[OwnerRequest]) -> Vec<&str> {
    asked.iter().map(|r| r.kind.as_str()).collect()
}

/// The owner's tool carries `asked` to the phone, where they are signed.
pub async fn signed(phone: &Node, who: &LocalSigner, home: &Node, asked: &[OwnerRequest]) -> SignedOwnerRequests {
    let carried: Vec<OwnerRequest> = serde_json::from_str(&serde_json::to_string(asked).unwrap()).unwrap();
    let out = requests::sign(&phone.engine, who, &home.node_key, &carried).await.expect("the phone answers");
    serde_json::from_str(&serde_json::to_string(&out).unwrap()).unwrap()
}

/// The home takes them; what became of each.
pub async fn applied(home: &Node, brain: &Arc<Engine>, bundle: &SignedOwnerRequests) -> Vec<String> {
    let out = requests::apply_on(brain, &home.node_key, Default::default(), bundle).await.expect("the home answers");
    out.outcomes.into_iter().map(|o| if o.outcome == "applied" { o.outcome } else { format!("{}: {}", o.outcome, o.detail) }).collect()
}

/// Both rounds a new home needs.
pub async fn settled(phone: &Node, who: &LocalSigner, home: &Node, brain: &Arc<Engine>) {
    for _ in 0..2 {
        let bundle = signed(phone, who, home, &asked(home, brain).await).await;
        assert!(bundle.refused.is_empty(), "{:?}", bundle.refused);
        assert_eq!(applied(home, brain, &bundle).await, ["applied"]);
    }
    assert!(asked(home, brain).await.is_empty(), "nothing more is asked of the owner");
}
