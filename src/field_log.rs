//! Field-call telemetry at INFO: what a node logs so a call in the field can be
//! put back together from its log alone (edge's FIELD_TELEMETRY.md §9, asked for
//! after the 2026-12-02 NAT-traversed video call: FSD/FIELD_BASELINE_2026_12_02_NAT_VIDEO_CALL.md).
//!
//! Every line goes to the `ciris_field` target, one event per line, `key=value`,
//! peers by a short identity thumbprint, never an address. Grep
//! `ciris_field` to read a call end to end.
//!
//! What edge 47.0.0 can give the host today, and what this module logs from it:
//! - the build line, at mesh start ([`build_line`]): edge, server and the linked
//!   substrate pins;
//! - the refusal feed (`MeshHandle::events()`), coalesced to one line per
//!   (token, scope) per 5 s with a count ([`spawn_refusals`]);
//! - the call events (`CallWire::next_call_event()`), one line each, with
//!   `TargetBitrate` logged at most every 5 s or on a 20 % move and
//!   `KeyframeWanted` counted per 5 s ([`CallLog`]);
//! - every 5 s while a call runs: the counters that moved (the call's own and
//!   the mesh's) and the link gauges ([`CallLog::sample`]);
//! - at the end: ONE summary line, from the last counters sampled before the
//!   call ended (edge 47 drops a call's counters at `end_call`);
//! - the client's own facts, which edge cannot know (resolution, decoded fps,
//!   encoder bitrate, codec, camera), through `POST /v1/chat/{room}/call/stats`.
//!
//! Edge's roll release adds `build_info`, `path_events` (direct-link and path
//! transitions with times), per-leg and per-stream stats, `egress` and tier
//! changes, and a `CallSummary` on `Ended`. Each has a `TODO(edge roll)` where
//! it plugs in; until then the gauges sampled here stand in.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use ciris_edge::call::core::CallEvent;
use ciris_edge::mesh::gauge::{Scope, TelemetryEvent};
use ciris_edge::mesh::wire::call::WireEvent;

/// The window lines are coalesced and sampled over.
pub const WINDOW: Duration = Duration::from_secs(5);

/// A short, stable thumbprint for a key id (`urn:…:sha-256:<b64>` or
/// `name-<suffix>`): the last 10 characters. Enough to tell peers apart in one
/// log; not an address and not the full id.
#[must_use]
pub fn short(id: &str) -> String {
    let tail = id.rsplit([':', '-']).next().unwrap_or(id);
    let n = tail.chars().count();
    tail.chars().skip(n.saturating_sub(10)).collect()
}

/// `edge build`, once at mesh start.
pub fn build_line() {
    // TODO(edge roll): `build_info()` adds edge's git sha and features.
    tracing::info!(
        target: "ciris_field",
        edge = ciris_edge::version::VERSION,
        server = env!("CARGO_PKG_VERSION"),
        substrate = env!("CIRIS_LINKED_SUBSTRATE"),
        "edge build"
    );
}

fn scope_text(s: &Scope) -> String {
    match s {
        Scope::Node => "node".into(),
        Scope::Peer(p) => format!("peer:{}", short(&p.0.to_string())),
        Scope::Link(h) => format!("link:{h:?}"),
        Scope::UnknownLink => "unknown_link".into(),
        #[allow(unreachable_patterns)]
        _ => "other".into(),
    }
}

/// Coalesces the refusal feed: one INFO line per (token, scope) per window,
/// with how many and the last `at_ms`.
#[derive(Default)]
pub struct Refusals {
    acc: BTreeMap<(&'static str, String), (u64, u64)>,
}

impl Refusals {
    /// Count one refusal.
    pub fn add(&mut self, ev: &TelemetryEvent) {
        let e = self.acc.entry((ev.token, scope_text(&ev.scope))).or_insert((0, 0));
        e.0 += 1;
        e.1 = e.1.max(ev.at_ms);
    }

    /// Log and clear the window. Answers how many lines it wrote.
    pub fn flush(&mut self) -> usize {
        let n = self.acc.len();
        for ((token, scope), (count, at_ms)) in std::mem::take(&mut self.acc) {
            tracing::info!(target: "ciris_field", token, scope = %scope, count, at_ms, "refused");
        }
        n
    }
}

/// **A node linked and was refused** (0.7.7): one line with its short id per
/// (node, reason), said again after [`LINK_SAID_AGAIN`]. A person whose
/// contact cannot connect reads here that the other device came, and why it
/// was turned away; the coalesced refusal line above names a link number only.
#[derive(Default)]
pub struct LinkRefusals {
    said: std::collections::HashMap<(String, &'static str), Instant>,
}

/// See [`LinkRefusals`].
const LINK_SAID_AGAIN: Duration = Duration::from_secs(600);
/// The most (node, reason) pairs remembered: strangers dial a serve node all
/// day, and past this they are counted in the coalesced lines only.
const LINKS_SAID: usize = 512;

impl LinkRefusals {
    /// Whether to say that `who` was refused with `token` at `now`.
    pub fn due(&mut self, who: &str, token: &'static str, now: Instant) -> bool {
        // The tokens of a link's bring-up (edge `mesh_peer_*`), not a row's or
        // a frame's on a link that stands.
        if !token.starts_with("mesh_peer_") || matches!(token, "mesh_peer_apply_refused" | "mesh_peer_no_consumer") {
            return false;
        }
        if self.said.len() >= LINKS_SAID {
            self.said.retain(|_, at| now.duration_since(*at) < LINK_SAID_AGAIN);
        }
        let key = (who.to_owned(), token);
        match self.said.get(&key) {
            Some(at) if now.duration_since(*at) < LINK_SAID_AGAIN => false,
            None if self.said.len() >= LINKS_SAID => false,
            _ => {
                self.said.insert(key, now);
                true
            }
        }
    }
}

/// Who is at the other end of the link a refusal came from, in six characters:
/// the node edge attributed it to, or its address in the mesh while edge has
/// attributed it to nobody (edge does not tell the host whom an unproven
/// hello claims to be). `None`: not a link, or it is gone already.
fn other_end(scope: &Scope) -> Option<String> {
    let Scope::Link(h) = scope else { return None };
    let links = crate::mesh_runtime::current()?.with_handle(|m| m.peers())?;
    let link = links.into_iter().find(|p| p.link == *h)?;
    match (link.peer, link.destination) {
        (Some(p), _) => Some(format!("node {}", crate::connect_requests::short(&p.0))),
        (None, Some(d)) => Some(format!("the node at {}", hex::encode(&d[..3]))),
        (None, None) => None,
    }
}

/// Drain edge's refusal feed for the node's life, coalesced per window. The
/// feed can be taken once; a node without it logs nothing here.
pub fn spawn_refusals(mut rx: tokio::sync::mpsc::Receiver<TelemetryEvent>) {
    tokio::spawn(async move {
        let mut acc = Refusals::default();
        let mut links = LinkRefusals::default();
        let mut tick = crate::loop_cadence::Cadence::new("field_refusals", WINDOW);
        loop {
            tokio::select! {
                ev = rx.recv() => match ev {
                    Some(e) => {
                        acc.add(&e);
                        if let Some(who) = other_end(&e.scope) {
                            if links.due(&who, e.token, Instant::now()) {
                                tracing::info!(
                                    target: crate::connect_requests::LOG_TARGET,
                                    "a node linked and was refused: {who}: {}", e.token
                                );
                            }
                        }
                    }
                    None => break,
                },
                () = tick.tick() => { acc.flush(); }
                () = crate::node_control::stopping() => break,
            }
        }
        acc.flush();
    });
}

/// One joined call's field log.
pub struct CallLog {
    room: String,
    call: String,
    started: Instant,
    bitrate_logged: Option<(u64, Instant)>,
    keyframes_window: u64,
    keyframes_total: u64,
    events: u64,
    call_prev: BTreeMap<String, u64>,
    mesh_prev: BTreeMap<String, u64>,
    gauges_prev: Option<(usize, usize)>,
}

impl CallLog {
    /// A call joined: logs `call joined`.
    #[must_use]
    pub fn joined(room: &str, call_id: &[u8; 32], video: bool, opened: bool) -> Self {
        let call = hex::encode(&call_id[..6]);
        tracing::info!(target: "ciris_field", room = %short(room), call = %call, video, opened, "call joined");
        Self {
            room: short(room),
            call,
            started: Instant::now(),
            bitrate_logged: None,
            keyframes_window: 0,
            keyframes_total: 0,
            events: 0,
            call_prev: BTreeMap::new(),
            mesh_prev: BTreeMap::new(),
            gauges_prev: None,
        }
    }

    fn t_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// A wire event (`Waiting`, `Started`, `Ended`; `Call(e)` goes to
    /// [`Self::event`]).
    pub fn wire(&mut self, ev: &WireEvent) {
        let (room, call, t_ms) = (self.room.clone(), self.call.clone(), self.t_ms());
        match ev {
            WireEvent::Waiting { cause, .. } => {
                tracing::info!(target: "ciris_field", room = %room, call = %call, t_ms, cause, "call waiting");
            }
            WireEvent::Started { .. } => {
                tracing::info!(target: "ciris_field", room = %room, call = %call, t_ms, "call started");
            }
            WireEvent::Ended(summary) => {
                tracing::info!(target: "ciris_field", room = %room, call = %call, t_ms, summary = ?summary, "call ended by the wire");
            }
            WireEvent::FirstSound { steps, .. } => {
                tracing::info!(target: "ciris_field", room = %room, call = %call, t_ms, steps = ?steps, "call first sound");
            }
            WireEvent::GroupWentOn { .. } => {
                tracing::warn!(target: "ciris_field", room = %room, call = %call, t_ms, "call group went on without this device");
            }
            WireEvent::Call { event, .. } => self.event(event),
        }
    }

    /// A call event, per the spec's rates.
    pub fn event(&mut self, e: &CallEvent) {
        self.events += 1;
        let (room, call, t_ms) = (self.room.clone(), self.call.clone(), self.t_ms());
        match e {
            CallEvent::TargetBitrate { bps } => {
                let due = match self.bitrate_logged {
                    None => true,
                    Some((last, at)) => {
                        moved_a_fifth(last, *bps) || at.elapsed() >= WINDOW
                    }
                };
                if due {
                    self.bitrate_logged = Some((*bps, Instant::now()));
                    tracing::info!(target: "ciris_field", room = %room, call = %call, t_ms, bps, "call target bitrate");
                }
            }
            CallEvent::KeyframeWanted { .. } => {
                self.keyframes_window += 1;
                self.keyframes_total += 1;
            }
            CallEvent::TrackPublished { stream } => {
                tracing::info!(target: "ciris_field", room = %room, call = %call, t_ms, stream = %hex::encode(&stream.0[..6]), "call track published");
            }
            CallEvent::TrackBound { stream, .. } => {
                tracing::info!(target: "ciris_field", room = %room, call = %call, t_ms, stream = %hex::encode(&stream.0[..6]), "call track bound");
            }
            CallEvent::TrackEnded { stream, .. } => {
                tracing::info!(target: "ciris_field", room = %room, call = %call, t_ms, stream = %hex::encode(&stream.0[..6]), "call track ended");
            }
            CallEvent::PublishRefused { reason } => {
                tracing::info!(target: "ciris_field", room = %room, call = %call, t_ms, reason = %reason, "call publish refused");
            }
            CallEvent::Reach { linked } => {
                let peers: Vec<String> = linked.iter().map(|p| short(&p.0.to_string())).collect();
                tracing::info!(target: "ciris_field", room = %room, call = %call, t_ms, linked = peers.len(), peers = %peers.join(","), "call reach");
            }
            CallEvent::AttendeeLost { peer } => {
                tracing::info!(target: "ciris_field", room = %room, call = %call, t_ms, peer = %short(&peer.0.to_string()), "call attendee lost");
            }
            CallEvent::KeyRolled { epoch } => {
                tracing::info!(target: "ciris_field", room = %room, call = %call, t_ms, epoch, "call key rolled");
            }
            CallEvent::Stranded => {
                tracing::info!(target: "ciris_field", room = %room, call = %call, t_ms, "call stranded");
            }
            #[allow(unreachable_patterns)]
            _ => {
                tracing::info!(target: "ciris_field", room = %room, call = %call, t_ms, event = ?e, "call event");
            }
        }
    }

    /// The 5 s sample while the call runs: the counters that moved since the
    /// last sample (the call's and the mesh's), and the link gauges when they
    /// change. Keeps the call's counters for the end summary (edge 47 drops
    /// them at `end_call`).
    pub fn sample(
        &mut self,
        call_counters: BTreeMap<String, u64>,
        mesh_totals: BTreeMap<String, u64>,
        direct_links: usize,
        media_links: usize,
    ) {
        let (room, call, t_ms) = (self.room.clone(), self.call.clone(), self.t_ms());
        let moved = |now: &BTreeMap<String, u64>, prev: &BTreeMap<String, u64>| -> String {
            now.iter()
                .filter_map(|(k, v)| {
                    let d = v.saturating_sub(prev.get(k).copied().unwrap_or(0));
                    (d > 0).then(|| format!("{k}+{d}"))
                })
                .collect::<Vec<_>>()
                .join(" ")
        };
        let call_d = moved(&call_counters, &self.call_prev);
        let mesh_d = moved(&mesh_totals, &self.mesh_prev);
        if !call_d.is_empty() || !mesh_d.is_empty() || self.keyframes_window > 0 {
            tracing::info!(
                target: "ciris_field",
                room = %room, call = %call, t_ms,
                keyframes_wanted = self.keyframes_window,
                call = %call_d, mesh = %mesh_d,
                "call counters moved"
            );
        }
        self.keyframes_window = 0;
        // TODO(edge roll): per-leg (`call_leg_stats`), per-stream
        // (`call_stream_stats`) and `egress()` samples, one line each.
        if self.gauges_prev != Some((direct_links, media_links)) {
            tracing::info!(target: "ciris_field", room = %room, call = %call, t_ms, direct_links, media_links, "call links");
            self.gauges_prev = Some((direct_links, media_links));
        }
        if !call_counters.is_empty() {
            self.call_prev = call_counters;
        }
        self.mesh_prev = mesh_totals;
    }

    /// The end: ONE line with the call's whole run.
    pub fn summary(&self, why: &str) {
        let counters = self
            .call_prev
            .iter()
            .filter(|(_, v)| **v > 0)
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(" ");
        tracing::info!(
            target: "ciris_field",
            room = %self.room, call = %self.call,
            why,
            duration_ms = self.t_ms(),
            events = self.events,
            keyframes_wanted = self.keyframes_total,
            last_target_bps = self.bitrate_logged.map(|(b, _)| b),
            counters = %counters,
            "call summary"
        );
    }
}

/// `POST /v1/chat/{room}/call/stats`: the client's own facts (edge cannot see
/// them). Unknown fields are ignored; every field is optional.
#[derive(Debug, Default, serde::Deserialize)]
pub struct ClientFacts {
    /// The last picture this device decoded from someone else.
    pub width: Option<u32>,
    pub height: Option<u32>,
    /// What this device's camera sends.
    pub sent_width: Option<u32>,
    pub sent_height: Option<u32>,
    pub decoded_fps: Option<f32>,
    pub encoder_bps: Option<u64>,
    pub codec: Option<String>,
    pub camera_on: Option<bool>,
    pub mic_on: Option<bool>,
}

/// Log the client's facts for a call.
pub fn client_facts(room: &str, f: &ClientFacts) {
    tracing::info!(
        target: "ciris_field",
        room = %short(room),
        width = f.width, height = f.height,
        sent_width = f.sent_width, sent_height = f.sent_height,
        decoded_fps = f.decoded_fps,
        encoder_bps = f.encoder_bps,
        codec = f.codec.as_deref().unwrap_or("-"),
        camera_on = f.camera_on, mic_on = f.mic_on,
        "call client facts"
    );
}

/// Whether a bitrate moved by a fifth or more, `u64::MAX` (no limit) included.
fn moved_a_fifth(last: u64, now: u64) -> bool {
    last.abs_diff(now) >= last.div_ceil(5).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// "No limit" is `u64::MAX`: the call's reader once died of it here, in a
    /// build that checks for overflow.
    #[test]
    fn no_limit_is_a_number_too() {
        assert!(moved_a_fifth(u64::MAX, 130_000));
        assert!(moved_a_fifth(130_000, u64::MAX));
        assert!(!moved_a_fifth(u64::MAX, u64::MAX));
        assert!(moved_a_fifth(100, 80));
        assert!(!moved_a_fifth(100, 81));
        assert!(moved_a_fifth(0, 1));
    }

    #[test]
    fn a_short_thumbprint_is_the_tail() {
        assert_eq!(short("urn:ietf:params:oauth:ckt:sha-256:jw41tCGZHwI_3TkOpufV"), "I_3TkOpufV");
        assert_eq!(short("ciris-node-bootstrap-mj4qwr2n4m"), "mj4qwr2n4m");
        assert_eq!(short("abc"), "abc");
    }

    /// A refused link is said once per node and reason, again after ten
    /// minutes, never for a row refused on a link that stands, and the memory
    /// of it is bounded.
    #[test]
    fn a_refused_link_is_said_once_per_node_and_reason() {
        let mut l = LinkRefusals::default();
        let t = Instant::now();
        assert!(l.due("node abc123", "mesh_peer_no_route_after_hello", t));
        assert!(!l.due("node abc123", "mesh_peer_no_route_after_hello", t));
        assert!(l.due("node abc123", "mesh_peer_handshake_timeout", t), "another reason is news");
        assert!(l.due("node def456", "mesh_peer_no_route_after_hello", t), "another node is news");
        assert!(!l.due("node abc123", "mesh_row_refused", t));
        assert!(!l.due("node abc123", "mesh_peer_apply_refused", t));
        assert!(l.due("node abc123", "mesh_peer_no_route_after_hello", t + LINK_SAID_AGAIN));
        for i in 0..2_000 {
            l.due(&format!("node {i}"), "mesh_peer_handshake_timeout", t);
        }
        assert!(l.said.len() <= LINKS_SAID);
    }

    #[test]
    fn refusals_coalesce_per_token_and_scope() {
        let mut r = Refusals::default();
        for at in [1, 5, 3] {
            r.add(&TelemetryEvent { token: "mesh_x", scope: Scope::Node, at_ms: at });
        }
        r.add(&TelemetryEvent { token: "mesh_y", scope: Scope::Node, at_ms: 9 });
        assert_eq!(r.acc.get(&("mesh_x", "node".to_owned())), Some(&(3, 5)));
        assert_eq!(r.flush(), 2);
        assert_eq!(r.flush(), 0);
    }
}
