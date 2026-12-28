//! Display names (0.6.7): the node serves a readable name for the owner,
//! for the people they talk to, and for their rooms, so a client keeps none
//! of its own.
//!
//! A name is a LABEL, never an identity. Two people may use the same one;
//! what tells them apart is the key id, which every row still carries.
//!
//! WHO SETS WHAT
//! - A person's own name: `PUT /v1/self/name {display_name}`. It is written
//!   as a `chat:name:v1` row into each room the person is in, signed by
//!   their key in that room and sealed like a message, so the people they
//!   share a room with (a two-person chat is a room) read it and nobody else
//!   does. The label typed when the owner's key was made on this device is
//!   adopted as their name the first time it is read.
//! - An owner's label for another person: `PUT /v1/contacts/{key_id}/name`.
//!   It stays on this node and wins over the person's own name for this
//!   owner.
//! - An owner's label for a room: `PUT /v1/communities/{community_id}/name`.
//!   It stays on this node. A room's shared name is the one its founding
//!   states (`name`); there is no shared rename on this pin.
//!
//! WHAT IS SERVED
//! `display_name` (string or null) on: `GET /v1/self/name`; each contact
//! (`GET /v1/contacts`, with `alias` and `given_name` beside it); each room
//! (`display_name`, and `display_name` on each member whose person this node
//! knows); each message (`author_name`). `GET /v1/auth/owner-hint` answers
//! the owner's name as `first_name`.
//!
//! WHAT IS NOT
//! The kept names are on this node only: a second device of the same person
//! reads the person's own name from the rooms it is in, and the owner's
//! labels for contacts and rooms not at all. The name rows reach only rooms:
//! a contact with no shared room has no `given_name`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{OnceLock, RwLock};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde_json::json;

use crate::contacts_chat::ChatState;

static SEED_DIR: OnceLock<PathBuf> = OnceLock::new();
static OWNER_NAMES: OnceLock<RwLock<BTreeMap<String, String>>> = OnceLock::new();

/// Where the owner's key and its label live (the user seed directory).
pub fn configure(user_seed_dir: PathBuf) {
    let _ = SEED_DIR.set(user_seed_dir);
}

fn label_path(seed_dir: &std::path::Path, alias: &str) -> PathBuf {
    seed_dir.join(format!("{alias}.label"))
}

/// Keep the label typed at mint beside the key it names. Until 0.6.7 the
/// label went only into the alias (a slug) and the contact code's hint, and
/// nothing read it back.
pub fn remember_label(seed_dir: &std::path::Path, alias: &str, label: &str) {
    let label = label.trim();
    if label.is_empty() {
        return;
    }
    if let Err(e) = std::fs::write(label_path(seed_dir, alias), label) {
        tracing::warn!(error = %e, alias, "names: the label typed at setup was not kept; the owner's name stays unset until they state one");
    }
}

/// The label typed when the owner's key was made on this device, if kept.
#[must_use]
pub fn setup_label() -> Option<String> {
    let dir = SEED_DIR.get()?;
    let alias = std::fs::read_to_string(dir.join(crate::ACTIVE_USER_ALIAS_FILE)).ok()?;
    let alias = alias.trim();
    if alias.is_empty() {
        return None;
    }
    let l = std::fs::read_to_string(label_path(dir, alias)).ok()?;
    let l = l.trim();
    (!l.is_empty()).then(|| l.to_owned())
}

/// The owner's stated name, kept where a route with no room host reads it
/// (`GET /v1/auth/owner-hint`).
pub fn remember_owner_name(owner: &str, name: &str) {
    let m = OWNER_NAMES.get_or_init(|| RwLock::new(BTreeMap::new()));
    let mut g = m.write().unwrap_or_else(std::sync::PoisonError::into_inner);
    if name.is_empty() {
        g.remove(owner);
    } else {
        g.insert(owner.to_owned(), name.to_owned());
    }
}

/// The name to show for the owner `key_id` before anyone has signed in:
/// their stated name if this process has read it, else the setup label.
#[must_use]
pub fn owner_hint_name(key_id: &str) -> Option<String> {
    let stated = OWNER_NAMES.get().and_then(|m| {
        m.read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(key_id)
            .cloned()
    });
    stated.or_else(setup_label)
}

fn refuse(code: StatusCode, reason_id: &'static str, text: &'static str, detail: impl std::fmt::Display) -> Response {
    crate::auth::refusal::refuse_detail(code, reason_id, text, detail)
}

#[derive(serde::Deserialize)]
struct NameBody {
    /// The name; `null` or empty clears it.
    #[serde(default)]
    display_name: Option<String>,
}

fn parse(body: &[u8]) -> Result<Option<String>, Response> {
    let b: NameBody = serde_json::from_slice(body).map_err(|e| {
        refuse(
            StatusCode::BAD_REQUEST,
            "names.malformed_body",
            "That request didn't come through whole.",
            format!("expected {{\"display_name\": string or null}}: {e}"),
        )
    })?;
    crate::rooms::clean_name(b.display_name.as_deref().unwrap_or("")).map_err(|why| {
        refuse(
            StatusCode::BAD_REQUEST,
            "names.not_a_name",
            "A name is up to 64 characters of plain text.",
            why,
        )
    })
}

fn unavailable(r: impl std::fmt::Display) -> Response {
    refuse(
        StatusCode::SERVICE_UNAVAILABLE,
        "names.store_unavailable",
        "That name couldn't be saved right now. Try again.",
        r,
    )
}

async fn read_self(State(st): State<ChatState>, headers: HeaderMap) -> Response {
    let owner = match crate::contacts_chat::require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let own = st.rooms.own_name(&owner.key_id).await;
    Json(json!({
        "display_name": own.as_ref().map(|(n, _)| n),
        "source": own.as_ref().map(|(_, s)| *s),
        "of": owner.key_id,
    }))
    .into_response()
}

async fn state_self(State(st): State<ChatState>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    let owner = match crate::contacts_chat::require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let name = match parse(&body) {
        Ok(n) => n,
        Err(r) => return r,
    };
    if let Err(r) = st.rooms.set_own_name(&owner.key_id, name.clone()).await {
        return unavailable(r);
    }
    // Written into the owner's rooms now when their pen can be wielded; a
    // room it could not be written in gets it on a later mail pass.
    let rooms_written = match crate::communities::pen_of(&st, &headers, &owner).await {
        Ok(pen) => Some(st.rooms.publish_name(&pen).await),
        Err(_) => None,
    };
    tracing::info!(owner = %owner.key_id, cleared = name.is_none(), "names: the owner stated their display name");
    Json(json!({
        "display_name": name,
        "source": name.as_ref().map(|_| "set"),
        "of": owner.key_id,
        "rooms_written": rooms_written,
    }))
    .into_response()
}

async fn label_contact(
    State(st): State<ChatState>,
    Path(person): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let owner = match crate::contacts_chat::require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let name = match parse(&body) {
        Ok(n) => n,
        Err(r) => return r,
    };
    if ciris_verify_core::edition2::identity_ref_thumbprint(&person).is_none() {
        return refuse(
            StatusCode::BAD_REQUEST,
            "names.not_a_person",
            "That isn't a person's ID.",
            format!("{person:?} is not an identity reference"),
        );
    }
    if let Err(r) = st.rooms.set_alias(&owner.key_id, &person, name).await {
        return unavailable(r);
    }
    let (alias, given) = st.rooms.names_for(&owner.key_id, &person);
    Json(json!({
        "key_id": person,
        "display_name": alias.clone().or_else(|| given.clone()),
        "alias": alias,
        "given_name": given,
    }))
    .into_response()
}

async fn label_room(
    State(st): State<ChatState>,
    Path(group): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let owner = match crate::contacts_chat::require_owner(&st, &headers).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let name = match parse(&body) {
        Ok(n) => n,
        Err(r) => return r,
    };
    // Only a room this person is in is labelled: the same gate as its reads.
    let room = match crate::communities::room_as_member(&st, &owner, &group).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    if let Err(r) = st.rooms.set_room_label(&owner.key_id, &room.group, name).await {
        return unavailable(r);
    }
    Json(json!({
        "community_id": room.group,
        "display_name": crate::communities::room_display_name(&st, &room, &owner).await,
        "label": st.rooms.room_label(&owner.key_id, &room.group),
        "name": room.name,
    }))
    .into_response()
}

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route("/v1/self/name", axum::routing::get(read_self).put(state_self))
        .route("/v1/contacts/{key_id}/name", axum::routing::put(label_contact))
        .route("/v1/communities/{community_id}/name", axum::routing::put(label_room))
}

#[cfg(test)]
mod tests {
    use crate::rooms::clean_name;

    #[test]
    fn a_name_is_trimmed_bounded_plain_text() {
        assert_eq!(clean_name("  Eric  ").unwrap().as_deref(), Some("Eric"));
        assert_eq!(clean_name("   ").unwrap(), None);
        assert_eq!(clean_name("").unwrap(), None);
        assert_eq!(clean_name(&"é".repeat(64)).unwrap().map(|n| n.chars().count()), Some(64));
        assert_eq!(clean_name(&"x".repeat(65)), Err("too_long"));
        assert_eq!(clean_name("a\nb"), Err("control_character"));
    }
}
