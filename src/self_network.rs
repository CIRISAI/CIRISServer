//! `/v1/self/network/port-mapping` — **the owner's answer to "open a port on
//! my router"**, and what the router did with it.
//!
//! No port is opened on a person's router unless they said yes. Eric,
//! 2026-12-23: "It IS a setup question on desktop installs, and on by default
//! on server installs" (it replaces the ruling of 2026-12-14, a setting and
//! no question), a server being one "installed via ciris-server without a
//! wizard"; "we can not go popping holes in routers without consent".
//! [`mapping_on`] is that rule.
//!
//! - `GET`: `{setting, asked, enabled, ask, offered, applies, running}`.
//!   `setting` is the stored answer (`transport.port_mapping`), `asked`
//!   whether there is one at all, `enabled` what holds with or without one.
//!   `ask`: the app puts the question to the person, at setup or, on a
//!   desktop set up before there was one, once later. `offered`: false where
//!   it can do nothing (an iPhone). `running` is edge's report for the mesh
//!   running now: states and counts, never the router's external address or a
//!   port number. `applies` is `"now"` when the running mesh already follows
//!   the setting, else `"next_boot"`.
//! - `PUT {enabled}`: stores the answer and hands it to the running mesh
//!   (0.7.7; until then it waited for the next start). Off closes the ports
//!   at once.
//!
//! What a mapping opens (leviculum `driver/port_mapping.rs`): the Reticulum
//! TCP listener's port and, on a transport node, the direct-link
//! facilitator's UDP port. Never the node's HTTP API: it is not a leviculum
//! interface. Both verbs are owner-only; a delegate may not write config.
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde_json::json;

use crate::contacts_chat::ChatState;
use crate::config_reconcile::KEY_PORT_MAPPING;
use crate::setup_options::NodeClass;

/// Whether this node asks its router for a port: the owner's stored answer
/// where there is one. With none, a server install does
/// ([`crate::host_kind::is_server_install`]: whoever installs one means it to
/// be reached) and everything else waits for a yes. `isolated`: a node told
/// its whole dial set (`--bootstrap`: a test mesh, a closed one) asks nobody
/// by itself.
#[must_use]
pub fn mapping_on(stored: Option<bool>, server_install: bool, isolated: bool) -> bool {
    stored.unwrap_or(server_install && !isolated)
}

/// Whether the app should put the question to the person: nobody answered yet
/// and it is not on already. A phone has the switch and no question.
fn to_ask(stored: Option<bool>, server_install: bool, phone: bool) -> bool {
    stored.is_none() && !server_install && !phone
}

/// The answer both verbs give.
fn view(stored: Option<bool>, running: Option<serde_json::Value>) -> serde_json::Value {
    let server = crate::host_kind::is_server_install();
    let enabled = mapping_on(stored, server, crate::compose::bootstrap_is_overridden());
    json!({
        "setting": stored,
        "asked": stored.is_some(),
        "enabled": enabled,
        "ask": to_ask(stored, server, NodeClass::of_host().is_phone()),
        // The router is found with a command an iPhone app cannot run, and
        // UPnP needs an entitlement of Apple's (leviculum#125).
        "offered": !cfg!(target_os = "ios"),
        "applies": applies(enabled, running.as_ref()),
        "running": running,
    })
}

#[derive(serde::Deserialize)]
struct SetBody {
    enabled: bool,
}

/// One word for the running mapping, most telling first.
fn status_of(g: &ciris_edge::mesh::rns::PortMappingGauges) -> &'static str {
    if !g.enabled {
        if g.remove_failed > 0 {
            return "remove_failed";
        }
        return if g.removed > 0 { "removed" } else { "off" };
    }
    if g.cgnat > 0 || g.cgnat_detected {
        "cgnat"
    } else if g.ports > 0 && g.held == g.ports && g.renewing == 0 {
        "mapped"
    } else if g.renewing > 0 {
        "renewing"
    } else if g.pending > 0 || g.ports == 0 {
        "pending"
    } else if g.no_gateway > 0 && g.held == 0 {
        "no_gateway"
    } else if g.failed > 0 {
        "failed"
    } else {
        "pending"
    }
}

fn running() -> Option<serde_json::Value> {
    let mesh = crate::mesh_runtime::current()?;
    let g = mesh.port_mapping();
    Some(json!({
        "enabled": g.enabled,
        "status": status_of(&g),
        "reachability": g.reachability,
        "cgnat_detected": g.cgnat_detected,
        "ports": g.ports,
        "held": g.held,
        "pending": g.pending,
        "failed": g.failed,
        "no_gateway": g.no_gateway,
        "remove_failed": g.remove_failed,
    }))
}

fn applies(enabled: bool, running: Option<&serde_json::Value>) -> &'static str {
    let on_now = running.and_then(|r| r["enabled"].as_bool()).unwrap_or(false);
    if enabled == on_now {
        "now"
    } else {
        "next_boot"
    }
}

async fn stored(st: &ChatState) -> Option<bool> {
    crate::config_reconcile::resolve(&st.engine).await.port_mapping
}

async fn read(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    if let Err(r) = crate::contacts_chat::require_owner(&st, &headers).await {
        return r;
    }
    (StatusCode::OK, Json(view(stored(&st).await, running()))).into_response()
}

async fn set(State(st): State<ChatState>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    let owner = match crate::contacts_chat::require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    if let Some(r) = crate::auth::gate::require_verb(&owner.caller, crate::auth::gate::CapabilityVerb::ConfigWrite) {
        return r;
    }
    let enabled = match serde_json::from_slice::<SetBody>(&body) {
        Ok(b) => b.enabled,
        Err(e) => {
            return crate::auth::refusal::refuse_detail(
                StatusCode::BAD_REQUEST,
                "config.bad_request",
                "That setting was not understood.",
                format!("expected {{\"enabled\": true|false}}: {e}"),
            )
        }
    };
    if let Err(e) = crate::graph_config::set_config(
        &st.engine,
        KEY_PORT_MAPPING,
        crate::graph_config::ConfigValue::Bool(enabled),
        &owner.key_id,
        crate::graph_config::ConfigScope::Local,
    )
    .await
    {
        return crate::auth::refusal::refuse_detail(
            StatusCode::SERVICE_UNAVAILABLE,
            "config.write_failed",
            "This device couldn't save that setting.",
            crate::error_chain::render(&e),
        );
    }
    tracing::info!(enabled, "self network: the owner set router port mapping");
    // The stored answer holds at the next start whatever comes of this.
    if let Some(mesh) = crate::mesh_runtime::current() {
        if let Err(e) = mesh.set_port_mapping(enabled).await {
            tracing::warn!(enabled, error = %e, "self network: the running mesh did not take the router answer; it holds from the next start");
        }
    }
    (StatusCode::OK, Json(view(Some(enabled), running()))).into_response()
}

pub(crate) fn routes() -> Router<ChatState> {
    Router::new().route("/v1/self/network/port-mapping", axum::routing::get(read).put(set))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciris_edge::mesh::rns::PortMappingGauges;

    #[test]
    fn status_reads_the_gauges() {
        let off = PortMappingGauges::default();
        assert_eq!(status_of(&off), "off");
        let mapped = PortMappingGauges { enabled: true, ports: 2, held: 2, ..Default::default() };
        assert_eq!(status_of(&mapped), "mapped");
        let cg = PortMappingGauges { enabled: true, ports: 2, cgnat: 2, cgnat_detected: true, ..Default::default() };
        assert_eq!(status_of(&cg), "cgnat");
        let nog = PortMappingGauges { enabled: true, ports: 2, no_gateway: 2, ..Default::default() };
        assert_eq!(status_of(&nog), "no_gateway");
        let left = PortMappingGauges { remove_failed: 1, ..Default::default() };
        assert_eq!(status_of(&left), "remove_failed");
    }

    #[test]
    fn applies_now_only_when_the_running_mesh_matches() {
        assert_eq!(applies(false, None), "now");
        assert_eq!(applies(true, None), "next_boot");
        let on = json!({"enabled": true});
        assert_eq!(applies(true, Some(&on)), "now");
        assert_eq!(applies(false, Some(&on)), "next_boot");
    }

    /// Eric, 2026-12-23: a question on a desktop, on by default on a server.
    #[test]
    fn nobodys_router_is_asked_without_a_yes() {
        assert!(mapping_on(None, true, false), "a server install, never asked");
        assert!(!mapping_on(None, true, true), "a closed or test mesh asks nobody");
        assert!(!mapping_on(None, false, false), "anything else waits for a yes");
        for server in [true, false] {
            assert!(!mapping_on(Some(false), server, false), "a no stays a no");
            assert!(mapping_on(Some(true), server, true), "a yes is a yes");
        }
        assert!(to_ask(None, false, false), "a desktop that never answered is asked, set up long ago or not");
        assert!(!to_ask(Some(false), false, false) && !to_ask(Some(true), false, false), "once");
        assert!(!to_ask(None, true, false) && !to_ask(None, false, true), "not a server, not a phone");
    }
}
