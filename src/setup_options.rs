//! **The first-run choices: announce, shaping, relay, anonymous** (0.6 first
//! run, `FSD/SERVER_0_6_SETUP_API.md` §1–§2).
//!
//! `GET /v1/setup/options` serves what the wizard shows; `POST
//! /v1/setup/options` takes what the person chose. Every shaping number comes
//! from edge (`ShapingPolicy::wizard_class_table`); the server adds only
//! `file_1mb_ms`. Anonymous availability is edge's `onion_tier_status` on the
//! running mesh's own deal, and its text is edge's
//! `ANONYMOUS_UNAVAILABLE_TEXT`.
//!
//! The choices are kept in `<home>/setup_options.json` (written atomically)
//! and read by the mesh at its next start ([`load`]); edge at this pin has no
//! runtime setter for shaping, relay or announce, so a POST answers
//! `"effective": "next_start"`.
//!
//! Auth: before the claim, GET is open and POST is loopback-only; after the
//! claim both need the owner session.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use ciris_edge::mesh::onion_status::{
    onion_tier_status, OnionTierStatus, ANONYMOUS_UNAVAILABLE_TEXT, MIN_RELAYS_PER_LAYER,
    TOKEN_UNAVAILABLE_FLOOR,
};
use ciris_edge::mesh::shape::book::{
    ShapingClassSummary, ShapingPolicy, ShapingPosition, DEFAULT_MAX_LINKS,
};
use ciris_edge::mesh::shape::BudgetClass;
use ciris_persist::prelude::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// The choices file, in the home.
pub const OPTIONS_FILE: &str = "setup_options.json";
/// The link count the wizard's monthly numbers are computed at (edge's
/// default shaped-link bound).
pub const LINK_COUNT: u32 = DEFAULT_MAX_LINKS;

/// `announce` and `anonymous` both true.
pub const REASON_ANON_ANNOUNCED: &str = "setup_anonymous_requires_unannounced";
/// The fallback text for [`REASON_ANON_ANNOUNCED`].
pub const TEXT_ANON_ANNOUNCED: &str = "Anonymous mode needs an unannounced node";
/// `relay` false on a serve seat.
pub const REASON_SEAT_MUST_RELAY: &str = "setup_seat_must_relay";
/// The fallback text for [`REASON_SEAT_MUST_RELAY`].
pub const TEXT_SEAT_MUST_RELAY: &str = "A serve seat always relays";
/// The body is not the contract's shape.
pub const REASON_BAD_REQUEST: &str = "setup_options_bad_request";

/// The device class the wizard is shown for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeClass {
    /// A server.
    Server,
    /// A home node (a desktop or the desktop app's node).
    Home,
    /// A phone on Wi-Fi.
    PhoneWifi,
    /// A phone on a cellular network.
    PhoneCellular,
}

impl NodeClass {
    /// The wire word.
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Home => "home",
            Self::PhoneWifi => "phone_wifi",
            Self::PhoneCellular => "phone_cellular",
        }
    }

    /// Edge's budget class.
    #[must_use]
    pub const fn budget(self) -> BudgetClass {
        match self {
            Self::Server => BudgetClass::Server,
            Self::Home => BudgetClass::Home,
            Self::PhoneWifi => BudgetClass::PhoneWifi,
            Self::PhoneCellular => BudgetClass::PhoneCellular,
        }
    }

    /// A phone class (positions per network).
    #[must_use]
    pub const fn is_phone(self) -> bool {
        matches!(self, Self::PhoneWifi | Self::PhoneCellular)
    }

    /// This host's class: a phone build is a phone (on Wi-Fi), a person's
    /// desktop or the desktop app's node is home, anything else is a server.
    /// `CIRIS_DEVICE_CLASS` (`phone_wifi` / `phone_cellular` / `home` /
    /// `server`, besides the desktop app's `laptop` / `desktop`) overrides.
    ///
    /// TODO(0.6 setup): the server cannot see whether a phone is on Wi-Fi or
    /// cellular; a phone is reported `phone_wifi` (both positions are served
    /// and taken) until the mobile host passes its network.
    #[must_use]
    pub fn of_host() -> Self {
        if let Ok(v) = std::env::var("CIRIS_DEVICE_CLASS") {
            match v.trim() {
                "phone_wifi" | "phone" => return Self::PhoneWifi,
                "phone_cellular" => return Self::PhoneCellular,
                "home" | "laptop" | "desktop" => return Self::Home,
                "server" => return Self::Server,
                _ => {}
            }
        }
        if cfg!(any(target_os = "android", target_os = "ios")) {
            return Self::PhoneWifi;
        }
        if crate::host_kind::is_desktop() {
            return Self::Home;
        }
        Self::Server
    }
}

/// The wire word of a budget class in the wizard table.
#[must_use]
pub const fn class_token(c: BudgetClass) -> &'static str {
    match c {
        BudgetClass::Server => "server",
        BudgetClass::Home => "home",
        BudgetClass::PhoneWifi => "phone_wifi",
        BudgetClass::PhoneCellular => "phone_cellular",
        BudgetClass::Seat => "seat",
        BudgetClass::Off => "off",
    }
}

/// The wire word of a shaping position.
#[must_use]
pub const fn position_token(p: ShapingPosition) -> &'static str {
    match p {
        ShapingPosition::Off => "off",
        ShapingPosition::Offering => "offering",
        ShapingPosition::ShapedOnly => "shaped_only",
    }
}

/// A shaping position from its wire word.
#[must_use]
pub fn parse_position(s: &str) -> Option<ShapingPosition> {
    match s {
        "off" => Some(ShapingPosition::Off),
        "offering" => Some(ShapingPosition::Offering),
        "shaped_only" => Some(ShapingPosition::ShapedOnly),
        _ => None,
    }
}

/// Edge's default position for `class` (shaping offered by default on a
/// server only).
#[must_use]
pub fn default_position(class: BudgetClass) -> ShapingPosition {
    ShapingPolicy::for_node(class, true, false).position()
}

/// The server's one addition: milliseconds to move 1 MiB at the class rate,
/// `ceil(1_048_576 / bytes_per_s * 1000)`. `None` at a zero rate.
#[must_use]
pub const fn file_1mb_ms(bytes_per_s: u32) -> Option<u64> {
    if bytes_per_s == 0 {
        return None;
    }
    Some((1_048_576u64 * 1000).div_ceil(bytes_per_s as u64))
}

fn class_json(s: &ShapingClassSummary) -> Value {
    json!({
        "class": class_token(s.class),
        "on_by_default": s.on_by_default,
        "mean_latency_ms": s.mean_latency_ms,
        "bytes_per_s": s.bytes_per_s,
        "monthly_cell_bytes_each_way": s.monthly_cell_bytes_each_way,
        "monthly_cover_bytes_each_way": s.monthly_cover_bytes_each_way,
        "file_1mb_ms": file_1mb_ms(s.bytes_per_s),
    })
}

/// The anonymous tier as the running mesh reports it: per-layer relay counts
/// and whether liveness holds. `None` when no mesh (or no onion tier) runs.
pub type TierReading = Option<([usize; 3], bool)>;

/// The `anonymous` block, and the refusal edge names when unavailable.
#[must_use]
pub fn anonymous_json(tier: TierReading) -> Value {
    match tier {
        None => json!({
            "available": false,
            "refusal_token": TOKEN_UNAVAILABLE_FLOOR,
            "text": ANONYMOUS_UNAVAILABLE_TEXT,
            "relays_per_layer": [],
            "min_relays_per_layer": MIN_RELAYS_PER_LAYER,
        }),
        Some((counts, live)) => match onion_tier_status(counts, live) {
            OnionTierStatus::Available => json!({
                "available": true,
                "refusal_token": null,
                "text": null,
                "relays_per_layer": counts,
                "min_relays_per_layer": MIN_RELAYS_PER_LAYER,
            }),
            OnionTierStatus::Unavailable { token, counts } => json!({
                "available": false,
                "refusal_token": token,
                "text": ANONYMOUS_UNAVAILABLE_TEXT,
                "relays_per_layer": counts,
                "min_relays_per_layer": MIN_RELAYS_PER_LAYER,
            }),
        },
    }
}

/// The facts `GET /v1/setup/options` is built from.
#[derive(Debug, Clone, Copy)]
pub struct HostFacts {
    /// The device class.
    pub class: NodeClass,
    /// This node holds a serve seat.
    pub seat: bool,
    /// The anonymous tier.
    pub tier: TierReading,
}

/// The `GET /v1/setup/options` body.
/// 0.6 rev 16: the largest file (whole size, bytes) a node at `off` delivers.
/// `None`: no shaped-link bound; the 1 MiB inline cap applies.
pub const FILES_MAX_BYTES_OFF: Option<u64> = None;
/// The same for `offering` (bulk files ride an unshaped link).
pub const FILES_MAX_BYTES_OFFERING: Option<u64> = None;
/// The same for `shaped_only`: 0 in 0.6.0 (the shaped tier carries rows only,
/// and persist has no in-row file member yet). Becomes `Some(16384)` (the
/// shaped tier's bound, `rooms::SHAPED_TIER_FILE_BOUND`) in one line when the
/// in-row member lands; `rooms` enforces whatever this says.
pub const FILES_MAX_BYTES_SHAPED_ONLY: Option<u64> = Some(0);

#[must_use]
pub fn options_json(f: &HostFacts) -> Value {
    let default_position = if f.class.is_phone() {
        json!({
            "wifi": position_token(default_position(BudgetClass::PhoneWifi)),
            "cellular": position_token(default_position(BudgetClass::PhoneCellular)),
        })
    } else {
        json!(position_token(default_position(f.class.budget())))
    };
    let classes: Vec<Value> = ShapingPolicy::wizard_class_table(LINK_COUNT)
        .iter()
        .map(class_json)
        .collect();
    json!({
        "announce": {"default": true},
        "shaping": {
            "node_class": f.class.token(),
            "positions": ["off", "offering", "shaped_only"],
            "default_position": default_position,
            "link_count": LINK_COUNT,
            "classes": classes,
            // 0.6 rev 16: the largest file a node at each position delivers,
            // as data, so the wizard never over-promises. `null`: no
            // shaped-link bound (the 1 MiB inline cap applies); 0: no files.
            "files_max_bytes": {
                "off": FILES_MAX_BYTES_OFF,
                "offering": FILES_MAX_BYTES_OFFERING,
                "shaped_only": FILES_MAX_BYTES_SHAPED_ONLY,
            },
        },
        "relay": {
            "default": {"off": true, "offering": true, "shaped_only": true},
            "carries": {"shaped_only": "rows_and_tier_packets"},
            "reach": {"announced": "all", "unannounced": "contacts_only"},
            "can_opt_out": !f.seat,
            "phone_wifi_charging_only": f.class.is_phone(),
            "is_fact": f.seat,
        },
        "anonymous": anonymous_json(f.tier),
    })
}

/// A shaping choice: one position, or one per network on a phone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ShapingChoice {
    /// One position.
    One(#[serde(with = "pos_serde")] ShapingPosition),
    /// A phone's two positions.
    Phone {
        /// On Wi-Fi.
        #[serde(with = "pos_serde")]
        wifi: ShapingPosition,
        /// On cellular.
        #[serde(with = "pos_serde")]
        cellular: ShapingPosition,
    },
}

mod pos_serde {
    use super::{parse_position, position_token, ShapingPosition};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(p: &ShapingPosition, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(position_token(*p))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<ShapingPosition, D::Error> {
        let s = String::deserialize(d)?;
        parse_position(&s).ok_or_else(|| {
            serde::de::Error::custom(format!("unknown shaping position {s:?}"))
        })
    }
}

impl ShapingChoice {
    /// The position the mesh runs with on `class`. A phone runs its Wi-Fi
    /// position until the host reports cellular (see [`NodeClass::of_host`]).
    #[must_use]
    pub const fn position_for(&self, class: NodeClass) -> ShapingPosition {
        match (self, class) {
            (Self::One(p), _) => *p,
            (Self::Phone { cellular, .. }, NodeClass::PhoneCellular) => *cellular,
            (Self::Phone { wifi, .. }, _) => *wifi,
        }
    }
}

/// The person's choices, as posted and as kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupChoices {
    /// Announce this node.
    pub announce: bool,
    /// The shaping position(s).
    pub shaping: ShapingChoice,
    /// Relay for others.
    pub relay: bool,
    /// Anonymous mode.
    pub anonymous: bool,
}

/// A refusal in the one shape: `409 {reason_id, field, text, ...extra}`.
#[derive(Debug, Clone, PartialEq)]
pub struct Refusal {
    /// HTTP status.
    pub status: StatusCode,
    /// The localization key / stable token.
    pub reason_id: &'static str,
    /// The choice it refuses.
    pub field: &'static str,
    /// The English fallback.
    pub text: String,
    /// Extra members.
    pub extra: Value,
}

impl Refusal {
    /// The body.
    #[must_use]
    pub fn body(&self) -> Value {
        let mut b = json!({ "reason_id": self.reason_id, "field": self.field, "text": self.text });
        if let (Some(dst), Some(src)) = (b.as_object_mut(), self.extra.as_object()) {
            for (k, v) in src {
                dst.entry(k.clone()).or_insert_with(|| v.clone());
            }
        }
        b
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        tracing::info!(
            reason_id = self.reason_id,
            field = self.field,
            status = self.status.as_u16(),
            "setup options refused: {}",
            self.text
        );
        (self.status, Json(self.body())).into_response()
    }
}

/// Check the choices in the contract's order. `Ok` means apply.
///
/// # Errors
/// The first refusal that fires: (a) anonymous on an announced node, (b)
/// anonymous while the tier is unavailable, (c) relay off on a serve seat.
pub fn check(c: &SetupChoices, class: NodeClass, seat: bool, tier: TierReading) -> Result<(), Refusal> {
    if let ShapingChoice::Phone { .. } = c.shaping {
        if !class.is_phone() {
            return Err(Refusal {
                status: StatusCode::BAD_REQUEST,
                reason_id: REASON_BAD_REQUEST,
                field: "shaping",
                text: "Per-network shaping is for a phone; this node takes one position".into(),
                extra: json!({}),
            });
        }
    }
    if c.announce && c.anonymous {
        return Err(Refusal {
            status: StatusCode::CONFLICT,
            reason_id: REASON_ANON_ANNOUNCED,
            field: "anonymous",
            text: TEXT_ANON_ANNOUNCED.into(),
            extra: json!({}),
        });
    }
    if c.anonymous {
        let counts = tier.map(|t| t.0.to_vec()).unwrap_or_default();
        let status = match tier {
            None => Some(TOKEN_UNAVAILABLE_FLOOR),
            Some((counts, live)) => match onion_tier_status(counts, live) {
                OnionTierStatus::Available => None,
                OnionTierStatus::Unavailable { token, .. } => Some(token),
            },
        };
        if let Some(token) = status {
            return Err(Refusal {
                status: StatusCode::CONFLICT,
                reason_id: token,
                field: "anonymous",
                text: ANONYMOUS_UNAVAILABLE_TEXT.into(),
                extra: json!({ "relays_per_layer": counts }),
            });
        }
    }
    if !c.relay && seat {
        return Err(Refusal {
            status: StatusCode::CONFLICT,
            reason_id: REASON_SEAT_MUST_RELAY,
            field: "relay",
            text: TEXT_SEAT_MUST_RELAY.into(),
            extra: json!({}),
        });
    }
    Ok(())
}

/// The choices of a body that may name only some of them: what it leaves out is
/// as kept, or else as preset ([`options_json`]). So a person's "only people I
/// add" reaches the node by `{"announce": false}` alone, also from an app that
/// could not read the presets.
fn with_the_rest(body: &[u8], kept: Option<SetupChoices>, class: NodeClass) -> Result<SetupChoices, serde_json::Error> {
    let shaping = if class.is_phone() {
        ShapingChoice::Phone {
            wifi: default_position(BudgetClass::PhoneWifi),
            cellular: default_position(BudgetClass::PhoneCellular),
        }
    } else {
        ShapingChoice::One(default_position(class.budget()))
    };
    let rest = kept.unwrap_or(SetupChoices { announce: true, shaping, relay: true, anonymous: false });
    let said: serde_json::Map<String, Value> = serde_json::from_slice(body)?;
    let mut all = serde_json::to_value(rest)?;
    for (k, v) in said {
        all[k] = v;
    }
    serde_json::from_value(all)
}

fn options_path(home: &Path) -> PathBuf {
    home.join(OPTIONS_FILE)
}

/// Whether somebody answered the setup wizard on this home, readable or not.
#[must_use]
pub fn were_chosen(home: &Path) -> bool {
    options_path(home).exists()
}

/// The kept choices, or `None` when setup has not set them.
#[must_use]
pub fn load(home: &Path) -> Option<SetupChoices> {
    let b = std::fs::read(options_path(home)).ok()?;
    match serde_json::from_slice::<SetupChoices>(&b) {
        Ok(c) => Some(c),
        Err(e) => {
            tracing::warn!(error = %e, "setup options: the kept choices are unreadable; using defaults");
            None
        }
    }
}

/// Keep the choices (temp file, then rename).
///
/// # Errors
/// The write or the rename failed.
pub fn save(home: &Path, c: &SetupChoices) -> std::io::Result<()> {
    use std::io::Write as _;
    std::fs::create_dir_all(home)?;
    let tmp = home.join(format!("{OPTIONS_FILE}.tmp"));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&serde_json::to_vec_pretty(c).unwrap_or_default())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, options_path(home))
}

/// Edge's shaping policy for the kept choices on `class`.
#[must_use]
pub fn shaping_policy(c: &SetupChoices, class: NodeClass, owned: bool) -> ShapingPolicy {
    ShapingPolicy::for_node(class.budget(), owned, !c.relay).with_position(c.shaping.position_for(class))
}

/// The router's state.
#[derive(Clone)]
pub struct SetupOptionsState {
    /// The node's engine.
    pub engine: Arc<Engine>,
    /// This node's key id.
    pub node_key_id: String,
    /// The home the choices are kept in.
    pub home: PathBuf,
    /// The class override (tests); `None` reads the host.
    pub class: Option<NodeClass>,
    /// The tier override (tests); `None` reads the running mesh.
    pub tier: Option<TierReading>,
}

impl SetupOptionsState {
    async fn facts(&self) -> HostFacts {
        let seat = self.engine.is_canonical(&self.node_key_id).await.unwrap_or(false);
        let tier = match self.tier {
            Some(t) => t,
            None => match crate::mesh_runtime::current() {
                Some(m) => m.onion_tier().await,
                None => None,
            },
        };
        HostFacts {
            class: self.class.unwrap_or_else(NodeClass::of_host),
            seat,
            tier,
        }
    }
}

/// Before the claim: `open` for GET, loopback for POST. After: the owner.
async fn gate(
    st: &SetupOptionsState,
    ext: &axum::http::Extensions,
    headers: &HeaderMap,
    post: bool,
) -> Result<(), Response> {
    if crate::auth::bootstrap::is_first_run(&st.engine).await {
        if !post || crate::auth::loopback::caller_is_loopback(ext, headers) {
            return Ok(());
        }
        return Err(crate::auth::refusal::refuse(
            StatusCode::FORBIDDEN,
            "auth.loopback_only",
            "This can only be done on the device itself, not over the network.",
        ));
    }
    crate::federation_peers::require_owner_session(&st.engine, headers)
        .await
        .map(|_| ())
}

async fn get_options(
    State(st): State<SetupOptionsState>,
    req: axum::extract::Request,
) -> Response {
    if let Err(r) = gate(&st, req.extensions(), req.headers(), false).await {
        return r;
    }
    let mut body = options_json(&st.facts().await);
    // What was chosen, beside the preset, so an app whose POST got no answer can
    // tell. Before the claim anybody may read this, and a "no" is nobody's
    // business: only for who could have posted it.
    if gate(&st, req.extensions(), req.headers(), true).await.is_ok() {
        if let Some(c) = load(&st.home) {
            body["announce"]["kept"] = json!(c.announce);
        }
    }
    (StatusCode::OK, Json(body)).into_response()
}

async fn post_options(
    State(st): State<SetupOptionsState>,
    req: axum::extract::Request,
) -> Response {
    let (parts, body) = req.into_parts();
    if let Err(r) = gate(&st, &parts.extensions, &parts.headers, true).await {
        return r;
    }
    let Ok(bytes) = axum::body::to_bytes(body, 64 * 1024).await else {
        return bad_request("body", "The request body could not be read");
    };
    let facts = st.facts().await;
    let choices = match with_the_rest(&bytes, load(&st.home), facts.class) {
        Ok(c) => c,
        Err(e) => return bad_request("body", &format!("Not the setup options shape: {e}")),
    };
    if let Err(r) = check(&choices, facts.class, facts.seat, facts.tier) {
        return r.into_response();
    }
    if let Err(e) = save(&st.home, &choices) {
        tracing::warn!(error = %e, "setup options: could not keep the choices");
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "reason_id": "setup_options_store_unavailable",
                "field": "body",
                "text": "The choices could not be saved on this node",
            })),
        )
            .into_response();
    }
    tracing::info!(
        announce = choices.announce,
        relay = choices.relay,
        anonymous = choices.anonymous,
        class = facts.class.token(),
        "setup options kept; the mesh takes them at its next start"
    );
    (
        StatusCode::OK,
        Json(json!({
            "applied": choices,
            // Edge at this pin has no runtime setter for shaping, relay or
            // announce: the mesh reads the kept choices when it starts.
            "effective": "next_start",
        })),
    )
        .into_response()
}

fn bad_request(field: &'static str, text: &str) -> Response {
    Refusal {
        status: StatusCode::BAD_REQUEST,
        reason_id: REASON_BAD_REQUEST,
        field,
        text: text.to_owned(),
        extra: json!({}),
    }
    .into_response()
}

/// The home the choices are kept in, for the announce route
/// ([`keep_announce`]); set when the router is built.
static KEPT_HOME: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// What [`keep_announce`] did with the kept first-run choices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnnounceKept {
    /// `announce` was false and is kept true now: the next start is announced.
    Kept,
    /// Already true, or no choice is kept (the default announces).
    Already,
    /// Anonymous mode is kept: nothing changed ([`REASON_ANON_ANNOUNCED`]).
    Anonymous,
    /// Not kept: no home is known here, or the write failed (the detail).
    NotKept(String),
}

/// Whether anonymous mode is the kept choice ([`keep_announce`] refuses then).
#[must_use]
pub fn anonymous_kept() -> bool {
    KEPT_HOME.get().and_then(|h| load(h)).is_some_and(|c| c.anonymous)
}

/// **`POST /v1/federation/announce` keeps `announce: true` in the first-run
/// choices** (CIRISServer#1059). The mesh reads only that choice when it
/// starts (`mesh_runtime` `announced`), and the contact code offers a node
/// only when its mesh started announced, so without this an announce of a
/// node whose first-run choice was not to announce changed neither, at once
/// or after a restart. The other choices are kept as they are.
#[must_use]
pub fn keep_announce() -> AnnounceKept {
    keep_announce_in(KEPT_HOME.get().map(PathBuf::as_path))
}

/// [`keep_announce`] in `home`.
#[must_use]
pub fn keep_announce_in(home: Option<&Path>) -> AnnounceKept {
    let Some(home) = home else {
        return AnnounceKept::NotKept("no home for the first-run choices is known here".to_owned());
    };
    let Some(mut c) = load(home) else { return AnnounceKept::Already };
    if c.announce {
        return AnnounceKept::Already;
    }
    if c.anonymous {
        return AnnounceKept::Anonymous;
    }
    c.announce = true;
    match save(home, &c) {
        Ok(()) => AnnounceKept::Kept,
        Err(e) => AnnounceKept::NotKept(e.to_string()),
    }
}

/// `GET` + `POST /v1/setup/options`.
pub fn router(state: SetupOptionsState) -> Router {
    let _ = KEPT_HOME.set(state.home.clone());
    Router::new()
        .route("/v1/setup/options", get(get_options).post(post_options))
        .with_state(state)
}

#[cfg(test)]
mod part_tests {
    use super::*;

    #[test]
    fn a_no_alone_is_kept_and_the_rest_stays_as_it_is() {
        let only_no = br#"{"announce": false}"#;
        let c = with_the_rest(only_no, None, NodeClass::PhoneWifi).expect("a phone");
        assert!(!c.announce && c.relay && !c.anonymous && matches!(c.shaping, ShapingChoice::Phone { .. }));
        let c = with_the_rest(only_no, None, NodeClass::Home).expect("a desktop");
        assert!(!c.announce && matches!(c.shaping, ShapingChoice::One(_)));
        let kept = SetupChoices { relay: false, ..c };
        let c = with_the_rest(br#"{"announce": true}"#, Some(kept), NodeClass::Home).expect("over the kept ones");
        assert!(c.announce && !c.relay, "what was chosen before stays");
        // As before: all four, and nothing the node has no word for.
        let all = serde_json::to_vec(&kept).expect("json");
        assert_eq!(with_the_rest(&all, None, NodeClass::Home).expect("all four"), kept);
        for bad in [&br#"{"anounce": false}"#[..], br#"{"announce": "no"}"#, br#"[false]"#, b""] {
            assert!(with_the_rest(bad, None, NodeClass::Home).is_err(), "{bad:?}");
        }
    }
}
