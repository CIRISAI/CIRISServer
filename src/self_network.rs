//! `/v1/self/network/port-mapping` — **the owner's answer to "open a port on
//! my router"**, and what the router did with it (Eric 2026-11-15 and
//! 2026-12-14: opt-in, the person's own choice).
//!
//! - `GET`: `{setting, asked, applies, running}`. `setting` is the stored
//!   answer (`transport.port_mapping`), `asked` whether there is one at all.
//!   `running` is edge's report for the mesh running now: states and counts,
//!   never the router's external address or a port number. `applies` is
//!   `"now"` when the running mesh already follows the setting, else
//!   `"next_boot"`.
//! - `PUT {enabled}`: stores the answer. Edge 47.x reads it only when the
//!   mesh starts (no runtime switch until leviculum 0.35), so the answer
//!   says `applies: "next_boot"` unless the running mesh already matches.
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

fn applies(setting: Option<bool>, running: Option<&serde_json::Value>) -> &'static str {
    let on_now = running.and_then(|r| r["enabled"].as_bool()).unwrap_or(false);
    if setting.unwrap_or(false) == on_now {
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
    let setting = stored(&st).await;
    let run = running();
    let applies = applies(setting, run.as_ref());
    (
        StatusCode::OK,
        Json(json!({ "setting": setting, "asked": setting.is_some(), "applies": applies, "running": run })),
    )
        .into_response()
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
                "That request didn't come through whole.",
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
            "The setting couldn't be saved on this node.",
            crate::error_chain::render(&e),
        );
    }
    tracing::info!(enabled, "self network: the owner set router port mapping (applies when the mesh starts)");
    let run = running();
    let applies = applies(Some(enabled), run.as_ref());
    (
        StatusCode::OK,
        Json(json!({ "setting": enabled, "asked": true, "applies": applies, "running": run })),
    )
        .into_response()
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
        assert_eq!(applies(None, None), "now");
        assert_eq!(applies(Some(true), None), "next_boot");
        let on = json!({"enabled": true});
        assert_eq!(applies(Some(true), Some(&on)), "now");
        assert_eq!(applies(Some(false), Some(&on)), "next_boot");
    }
}
