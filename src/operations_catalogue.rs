//! **`GET /v1/operations`: no act of a node-wide ladder is offered** (CIRISServer#1183, #914).
//!
//! 0.5 had a ladder of eleven acts of an operator over the whole node (`/v1/admin/*`). No
//! node serves one since 0.6.0, and none will: who may act is decided in each room, by its
//! members and the moderators they chose ([`crate::room_moderation`]), and what a node takes
//! from a peer by its owner ([`crate::peer_block`]).
//!
//! The route stays, and answers an empty list. An installed app reads it to know that there
//! is no ladder to draw; a 404 it would take for a node of 0.5.

use axum::{response::IntoResponse, routing::get, Json, Router};
use serde_json::json;

pub const ROUTE: &str = "/v1/operations";

async fn none() -> impl IntoResponse {
    Json(json!({ "operations": [] }))
}

pub fn router() -> Router {
    Router::new().route(ROUTE, get(none))
}
