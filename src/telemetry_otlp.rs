//! `GET /v1/node/telemetry/otlp/metrics`: the node's metrics as OTLP JSON
//! (OpenTelemetry protocol 1.x, the JSON encoding). Eric 2026-11-19: a call's
//! connection info comes over the same telemetry as everything else, and the
//! client's call "?" panel reads it here.
//!
//! **0.6 rev 20 (CIRISServer#912)**: restored over edge 47. 0.5 rendered the
//! legacy `Edge`'s `EdgeMetricsBundle` through `TELEMETRY_CATALOGUE`; edge 47's
//! mesh keeps no such bundle (that catalogue's registry is not fed by the
//! mesh). What edge 47 reports, and what this serves under scope `ciris-edge`:
//!
//! - `ciris.edge.mesh.events` — every mesh counter
//!   (`MeshHandle::metrics_snapshot`), by `ciris.edge.token` and the KIND of
//!   its scope (`ciris.edge.scope`: node, link, peer, unknown_link), summed
//!   over links and peers: no peer is named;
//! - `ciris.edge.call.wire` — the call wire's own counters (`CallWire::counts`),
//!   by `ciris.edge.token`;
//! - `ciris.edge.call.live` — the running call's counters
//!   (`CallWire::call_counters`: driver, core, pipelines), by `ciris.edge.token`;
//!   absent when no call runs;
//! - `ciris.edge.layer` — the Reticulum layer's counters, by `ciris.edge.token`.
//!
//! A counter edge does not report is absent, never 0. The server's own
//! `ciris.server.*` series (`crate::workload`) render as in 0.5. Edge 47 has no
//! per-leg call series (`call_legs`: path, RTT, bitrate, loss, jitter) on the
//! mesh; the FSD names it.
//!
//! **Who may read it.** The node's operator (`auth::operator_gate`), like
//! `/v1/node/telemetry/logs`. **Filtering.** `?attr=<key>:<value>`, repeatable, keeps
//! only points carrying every named attribute; a metric left with no point is
//! dropped.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::{RawQuery, State};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde_json::{json, Value};

use crate::mesh_runtime::MeshRuntime;

/// The router: operator-gated, reading the process's running mesh.
pub fn router(engine: Arc<ciris_persist::prelude::Engine>) -> Router {
    Router::new()
        .route("/v1/node/telemetry/otlp/metrics", axum::routing::get(get_metrics))
        .route_layer(axum::middleware::from_fn_with_state(
            Arc::clone(&engine),
            crate::auth::operator_gate::require_operator,
        ))
        .with_state(engine)
}

async fn get_metrics(State(engine): State<Arc<ciris_persist::prelude::Engine>>, RawQuery(q): RawQuery) -> Response {
    let filter = parse_filter(q.as_deref().unwrap_or(""));
    let node = crate::self_identity::resolve(&engine, "telemetry_otlp").await.unwrap_or_default();
    let mesh = crate::mesh_runtime::current();
    Json(export(mesh.as_deref(), &node, &filter)).into_response()
}

/// The whole export for `mesh` (none: the server's series only).
#[must_use]
pub fn export(mesh: Option<&MeshRuntime>, node_key_id: &str, filter: &[(String, String)]) -> Value {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    render(mesh.map(EdgeReadings::of).as_ref(), &crate::workload::snapshot(), node_key_id, now, filter)
}

/// What edge 47 reported, read once.
#[derive(Debug, Clone, Default)]
pub struct EdgeReadings {
    /// `(token, scope kind) -> count`.
    pub mesh: BTreeMap<(String, &'static str), u64>,
    /// The call wire's counters.
    pub call_wire: BTreeMap<String, u64>,
    /// The running call's counters.
    pub call_live: BTreeMap<String, u64>,
    /// The Reticulum layer's counters.
    pub layer: Vec<(&'static str, u64)>,
    /// Edge's persist store-port counters (0.6.5).
    pub store: Vec<(&'static str, u64)>,
}

impl EdgeReadings {
    /// Read `mesh` now.
    #[must_use]
    pub fn of(mesh: &MeshRuntime) -> Self {
        let (call_wire, call_live) = mesh.call_counts();
        Self {
            mesh: mesh.metrics_by_scope_kind(),
            call_wire,
            call_live,
            layer: mesh.layer_counts(),
            store: mesh.store_counts(),
        }
    }
}

/// The export: one resource (this node), two scopes.
#[must_use]
pub fn render(
    edge: Option<&EdgeReadings>,
    server: &crate::workload::Snapshot,
    node_key_id: &str,
    now: u128,
    filter: &[(String, String)],
) -> Value {
    json!({
        "resourceMetrics": [{
            "resource": { "attributes": [
                attr("service.name", "ciris-server"),
                attr("service.version", env!("CARGO_PKG_VERSION")),
                attr("ciris.node.key_id", node_key_id),
            ]},
            "scopeMetrics": [
                { "scope": { "name": "ciris-edge" }, "metrics": edge.map(|e| edge_metrics(e, now, filter)).unwrap_or_default() },
                { "scope": { "name": "ciris-server" }, "metrics": server_metrics(server, now, filter) },
                { "scope": { "name": "ciris-persist" }, "metrics": persist_metrics(now, filter).into_iter().chain(persist_kept_metrics(now, filter)).collect::<Vec<Value>>() },
            ],
        }]
    })
}

fn tokens<'a>(m: impl Iterator<Item = (&'a str, u64)>, now: u128, filter: &[(String, String)]) -> Vec<Value> {
    m.filter_map(|(k, v)| {
        let a = pairs(&[("ciris.edge.token", k)]);
        keeps(&a, filter).then(|| point(&a, V::Int(v), now))
    })
    .collect()
}

fn edge_metrics(e: &EdgeReadings, now: u128, filter: &[(String, String)]) -> Vec<Value> {
    let mesh: Vec<Value> = e
        .mesh
        .iter()
        .filter_map(|((k, s), v)| {
            let a = pairs(&[("ciris.edge.token", k), ("ciris.edge.scope", s)]);
            keeps(&a, filter).then(|| point(&a, V::Int(*v), now))
        })
        .collect();
    [
        sum_of("ciris.edge.mesh.events", "1", "Mesh counters (edge 47 MeshHandle::metrics_snapshot) by token and scope kind", mesh),
        sum_of(
            "ciris.edge.call.wire",
            "1",
            "The call wire's own counters (edge 47 CallWire::counts)",
            tokens(e.call_wire.iter().map(|(k, v)| (k.as_str(), *v)), now, filter),
        ),
        sum_of(
            "ciris.edge.call.live",
            "1",
            "The running call's counters (edge 47 CallWire::call_counters: driver, core, pipelines)",
            tokens(e.call_live.iter().map(|(k, v)| (k.as_str(), *v)), now, filter),
        ),
        sum_of(
            "ciris.edge.layer",
            "1",
            "The Reticulum layer's counters (edge 47 RnsLink::counters)",
            tokens(e.layer.iter().map(|(k, v)| (*k, *v)), now, filter),
        ),
        sum_of(
            "ciris.edge.store_port",
            "1",
            "Edge's persist store-port counters (PersistStore::counters): audience waits and lacks, refused routes, feed skips",
            tokens(e.store.iter().map(|(k, v)| (*k, *v)), now, filter),
        ),
    ]
    .into_iter()
    .flatten()
    .collect()
}


/// Persist's read-side work counters (62.5.0 `ask::counters()`), cumulative
/// per process, by name. The seat's cost is read here: `scans_built` is one
/// whole-store scan, and it should rise at most once per stored statement;
/// `scans_shared`, `lineage_shared` and `contexts_shared` are the reads a kept
/// result answered.
#[must_use]
pub fn persist_ask_counters() -> [(&'static str, u64); 19] {
    let c = ciris_persist::ask::counters();
    [
        // The store generations the scan memo met: the denominator for
        // "scans built per store change" (scans_built <= generations_seen).
        ("generations_seen", c.generations_seen),
        ("scans_built", c.scans_built),
        ("scans_shared", c.scans_shared),
        ("lineage_reads", c.lineage_reads),
        ("lineage_shared", c.lineage_shared),
        ("contexts_built", c.contexts_built),
        ("contexts_shared", c.contexts_shared),
        ("standings_read", c.standings_read),
        ("seat_gathers", c.seat_gathers),
        // persist 63.9.0: a set of a room's rows asked for and answered by a kept
        // one. A message changes nobody's seat, so with every arriving message
        // these rise and the gathers do not.
        ("seat_sets_shared", c.seat_sets_shared),
        // persist 62.5.1: a kept scan ADVANCED over the change log instead of
        // rebuilt (and the rows re-folded doing it), a scan built outside the
        // shared one, and rows loaded against rows served from the row cache.
        ("scans_advanced", c.scans_advanced),
        ("scan_rows_refolded", c.scan_rows_refolded),
        ("scans_unshared", c.scans_unshared),
        ("rows_read", c.rows_read),
        ("rows_shared", c.rows_shared),
        // Why a whole scan was read although one was kept: the change log
        // could not vouch for it, or too many rows had changed.
        ("scans_reread_unvouched", c.scans_reread_unvouched),
        ("scans_reread_many", c.scans_reread_many),
        // persist 63.6.0: a set of a room's rows concluded in full, and how
        // often a kept conclusion answered instead (CIRISServer#1121).
        ("sets_concluded", c.sets_concluded),
        ("sets_concluded_shared", c.sets_concluded_shared),
    ]
}

/// Persist 62.6.1's kept-state gauges (CIRISPersist#1330): what the store's
/// kept index and row cache hold NOW. Levels, not counts: `scan_rows` is the
/// rows in the present index, `scan_generations_kept` how many generations of
/// it are alive, `row_cache_bytes` an estimate against a 64 MiB budget.
/// `row_cache_evicted` is a count and rides here so the cache reads in one
/// place.
#[must_use]
pub fn persist_kept_state() -> [(&'static str, u64); 9] {
    let c = ciris_persist::ask::counters();
    [
        ("scan_rows", c.scan_rows),
        ("scan_generations_kept", c.scan_generations_kept),
        ("row_cache_bytes", c.row_cache_bytes),
        ("row_cache_rows", c.row_cache_rows),
        ("row_cache_evicted", c.row_cache_evicted),
        ("head_cache_bytes", c.head_cache_bytes),
        ("head_cache_rows", c.head_cache_rows),
        ("head_cache_evicted", c.head_cache_evicted),
        ("key_lane_unsettled", c.key_lane_unsettled),
    ]
}

fn persist_kept_metrics(now: u128, filter: &[(String, String)]) -> Vec<Value> {
    gauge_of(
        "ciris.persist.kept",
        "1",
        "What persist's kept index and row cache hold now (ask::counters gauges): rows in the scan, generations alive, row-cache bytes and rows",
        persist_kept_state()
            .iter()
            .filter_map(|(k, v)| {
                let a = pairs(&[("ciris.persist.gauge", k)]);
                keeps(&a, filter).then(|| point(&a, V::Int(*v), now))
            })
            .collect(),
    )
    .into_iter()
    .collect()
}

fn persist_metrics(now: u128, filter: &[(String, String)]) -> Vec<Value> {
    sum_of(
        "ciris.persist.ask",
        "1",
        "Persist's read-side work (ask::counters): whole-store scans built and shared, lineage reads, audience contexts, standings, seat gathers",
        persist_ask_counters()
            .iter()
            .filter_map(|(k, v)| {
                let a = pairs(&[("ciris.persist.counter", k)]);
                keeps(&a, filter).then(|| point(&a, V::Int(*v), now))
            })
            .collect(),
    )
    .into_iter()
    .collect()
}

/// `attr=k:v` pairs, percent-decoded. A pair without `:` is ignored.
fn parse_filter(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .filter(|(k, _)| *k == "attr")
        .filter_map(|(_, v)| {
            let v = percent_decode(v);
            v.split_once(':').map(|(a, b)| (a.to_owned(), b.to_owned()))
        })
        .collect()
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => match u8::from_str_radix(&s[i + 1..i + 3], 16) {
                Ok(v) => {
                    out.push(v);
                    i += 3;
                    continue;
                }
                Err(_) => out.push(b'%'),
            },
            b'+' => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}


fn attr(key: &str, value: &str) -> Value {
    json!({ "key": key, "value": { "stringValue": value } })
}

/// One flat value: an integer counter, or a real-valued gauge.
#[derive(Clone, Copy)]
enum V {
    Int(u64),
    Real(f64),
}

fn keeps(points_attrs: &[(String, String)], filter: &[(String, String)]) -> bool {
    filter
        .iter()
        .all(|(k, v)| points_attrs.iter().any(|(a, b)| a == k && b == v))
}

fn point(attrs: &[(String, String)], v: V, now: u128) -> Value {
    let mut p = json!({
        "attributes": attrs.iter().map(|(k, v)| attr(k, v)).collect::<Vec<_>>(),
        "timeUnixNano": now.to_string(),
    });
    match v {
        V::Int(n) => p["asInt"] = json!(n.to_string()),
        V::Real(x) => p["asDouble"] = json!(x),
    }
    p
}

fn pairs(a: &[(&str, &str)]) -> Vec<(String, String)> {
    a.iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

/// A histogram data point from a workload histogram.
fn hist_point(attrs: &[(String, String)], h: &crate::workload::Hist, now: u128) -> Value {
    json!({
        "attributes": attrs.iter().map(|(k, v)| attr(k, v)).collect::<Vec<_>>(),
        "timeUnixNano": now.to_string(),
        "count": h.count.to_string(),
        "sum": h.sum_secs,
        "explicitBounds": crate::workload::DURATION_BOUNDS_SECS,
        "bucketCounts": h.counts.iter().map(u64::to_string).collect::<Vec<_>>(),
    })
}

fn sum_of(name: &str, unit: &str, description: &str, points: Vec<Value>) -> Option<Value> {
    (!points.is_empty()).then(|| {
        json!({ "name": name, "unit": unit, "description": description,
            "sum": { "aggregationTemporality": 2, "isMonotonic": true, "dataPoints": points } })
    })
}

fn gauge_of(name: &str, unit: &str, description: &str, points: Vec<Value>) -> Option<Value> {
    (!points.is_empty()).then(|| {
        json!({ "name": name, "unit": unit, "description": description,
            "gauge": { "dataPoints": points } })
    })
}

fn hist_of(name: &str, unit: &str, description: &str, points: Vec<Value>) -> Option<Value> {
    (!points.is_empty()).then(|| {
        json!({ "name": name, "unit": unit, "description": description,
            "histogram": { "aggregationTemporality": 2, "dataPoints": points } })
    })
}

/// The server's `ciris.server.*` series. Labels are route templates, methods, status
/// classes, loop names and log sites only (A8). The `?attr=` filter applies as to edge's.
fn server_metrics(
    s: &crate::workload::Snapshot,
    now: u128,
    filter: &[(String, String)],
) -> Vec<Value> {
    const CLASSES: [&str; 5] = ["1xx", "2xx", "3xx", "4xx", "5xx"];
    let mut requests = Vec::new();
    let mut durations = Vec::new();
    for (route, method, st) in &s.routes {
        for (i, n) in st.by_class.iter().enumerate() {
            if *n == 0 {
                continue;
            }
            let a = pairs(&[
                ("http.route", route),
                ("http.request.method", method),
                ("http.response.status_class", CLASSES[i]),
            ]);
            if keeps(&a, filter) {
                requests.push(point(&a, V::Int(*n), now));
            }
        }
        let a = pairs(&[("http.route", route), ("http.request.method", method)]);
        if st.duration.count > 0 && keeps(&a, filter) {
            durations.push(hist_point(&a, &st.duration, now));
        }
    }
    let mut ticks = Vec::new();
    let mut loop_durations = Vec::new();
    let mut intervals = Vec::new();
    for (name, st) in &s.loops {
        for (outcome, n) in [("ok", st.ok), ("error", st.error)] {
            let a = pairs(&[("ciris.loop.name", name), ("ciris.loop.outcome", outcome)]);
            if n > 0 && keeps(&a, filter) {
                ticks.push(point(&a, V::Int(n), now));
            }
        }
        let a = pairs(&[("ciris.loop.name", name)]);
        if !keeps(&a, filter) {
            continue;
        }
        if st.duration.count > 0 {
            loop_durations.push(hist_point(&a, &st.duration, now));
        }
        intervals.push(point(&a, V::Real(st.interval_secs), now));
    }
    let mut suppressed = Vec::new();
    for (site, n) in &s.suppressed {
        let a = pairs(&[("ciris.log.site", site)]);
        if keeps(&a, filter) {
            suppressed.push(point(&a, V::Int(*n), now));
        }
    }
    // Unlabelled facts about this build; a filter on any attribute drops them.
    let unlabelled = |v: V| {
        if filter.is_empty() {
            vec![point(&[], v, now)]
        } else {
            Vec::new()
        }
    };
    [
        sum_of(
            "ciris.server.http.requests",
            "1",
            "Responses per matched route template, method and status class",
            requests,
        ),
        hist_of(
            "ciris.server.http.duration",
            "s",
            "Request duration (to the response head) per route template and method",
            durations,
        ),
        sum_of(
            "ciris.server.loop.ticks",
            "1",
            "Background loop passes, by loop and outcome",
            ticks,
        ),
        hist_of(
            "ciris.server.loop.duration",
            "s",
            "Background loop pass duration",
            loop_durations,
        ),
        gauge_of(
            "ciris.server.loop.interval_secs",
            "s",
            "Each background loop's configured interval",
            intervals,
        ),
        sum_of(
            "ciris.server.log.suppressed_repeats",
            "1",
            "Repeated log lines counted instead of logged, by site",
            suppressed,
        ),
        // 0.6.5: the process itself (`capacity_monitor`, sampled each second).
        gauge_of(
            "ciris.server.process.cpu_share",
            "1",
            "Process CPU as a share of all its cores, over the last second",
            crate::capacity_monitor::last().map(|g| unlabelled(V::Real(g.cpu_share))).unwrap_or_default(),
        ),
        gauge_of(
            "ciris.server.process.hottest_thread",
            "1",
            "The busiest thread's CPU as a share of one core, over the last second",
            crate::capacity_monitor::last().map(|g| unlabelled(V::Real(g.hottest_thread))).unwrap_or_default(),
        ),
        gauge_of(
            "ciris.server.process.cores",
            "1",
            "The cores the process may run on",
            crate::capacity_monitor::last().map(|g| unlabelled(V::Real(g.cores))).unwrap_or_default(),
        ),
        gauge_of(
            "ciris.server.process.threads",
            "1",
            "The process's thread count",
            crate::capacity_monitor::last().map(|g| unlabelled(V::Int(g.threads))).unwrap_or_default(),
        ),
        gauge_of(
            "ciris.server.process.rss",
            "By",
            "Resident memory",
            crate::capacity_monitor::last().map(|g| unlabelled(V::Int(g.rss_bytes))).unwrap_or_default(),
        ),
        gauge_of(
            "ciris.server.process.memory_share",
            "1",
            "Resident memory over the memory limit (cgroup, else the machine)",
            crate::capacity_monitor::last().map(|g| unlabelled(V::Real(g.memory_share))).unwrap_or_default(),
        ),
        gauge_of(
            "ciris.server.attribution.caller_label_cap",
            "1",
            "persist's caller-label cap in this build",
            unlabelled(V::Int(s.caller_label_cap as u64)),
        ),
        gauge_of(
            "ciris.server.attribution.fine_labels",
            "1",
            "1 when the server interns route-group and loop caller labels; 0 when every \
             server read is credited to the one `server` label (persist's cap is too small)",
            unlabelled(V::Int(u64::from(s.fine_labels))),
        ),
    ]
    .into_iter()
    .flatten()
    .collect()
}


#[cfg(test)]
mod tests {
    use super::*;

    fn metric<'a>(v: &'a Value, scope: usize, name: &str) -> Option<&'a Value> {
        v["resourceMetrics"][0]["scopeMetrics"][scope]["metrics"]
            .as_array()?
            .iter()
            .find(|m| m["name"] == name)
    }

    #[test]
    fn a_calls_counters_render_and_the_filter_keeps_only_them() {
        let mut e = EdgeReadings::default();
        e.mesh.insert(("frames_in".into(), "link"), 7);
        e.call_live.insert("media_frames_sent".into(), 12);
        e.call_wire.insert("call_joined".into(), 1);
        let v = render(Some(&e), &crate::workload::Snapshot::default(), "urn:n", 1, &[]);
        let live = metric(&v, 0, "ciris.edge.call.live").expect("the call's counters");
        assert_eq!(live["sum"]["dataPoints"][0]["asInt"], "12");
        assert_eq!(live["sum"]["dataPoints"][0]["attributes"][0]["value"]["stringValue"], "media_frames_sent");
        assert!(metric(&v, 0, "ciris.edge.mesh.events").is_some());
        let f = vec![("ciris.edge.token".to_owned(), "media_frames_sent".to_owned())];
        let v = render(Some(&e), &crate::workload::Snapshot::default(), "urn:n", 1, &f);
        assert!(metric(&v, 0, "ciris.edge.call.live").is_some());
        assert!(metric(&v, 0, "ciris.edge.call.wire").is_none(), "no point left: dropped");
        assert!(metric(&v, 0, "ciris.edge.mesh.events").is_none());
    }

    #[test]
    fn no_mesh_no_edge_series_and_never_a_zero() {
        let v = render(None, &crate::workload::Snapshot::default(), "urn:n", 1, &[]);
        assert_eq!(v["resourceMetrics"][0]["scopeMetrics"][0]["metrics"], json!([]));
    }
}
