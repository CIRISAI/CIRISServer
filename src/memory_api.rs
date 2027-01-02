//! **Memory reads on the node** (0.6 rev 21, CIRISServer#916): the client's
//! Memory and GraphMemory cards, restored from 0.5's `memory_api` over persist
//! 62's graph reads. Memory READS live on the server; WRITES stay with the
//! agent's conscience-gated memory bus. The server writes nothing here.
//!
//! ## Routes (all `GET`, operator-gated: the node's own host or its owner)
//!
//! - `GET /v1/memory/stats` → `{data: {total_nodes, nodes_by_type,
//!   nodes_by_scope, recent_nodes_24h, oldest_node_date, newest_node_date}}`.
//! - `GET /v1/memory/timeline?hours&scope&type&include_edges&include_metrics`
//!   → `{data: {memories, edges, start_time, end_time, total, buckets}}`.
//! - `GET /v1/memory/{node_id}` → `{data: GraphNode}` (first scope that holds it).
//! - `GET /v1/memory/{node_id}/edges` → `{data: [GraphEdge]}` (both directions,
//!   every scope).
//! - `GET /v1/memory/{a}/{*rest}`: a node id with slashes (`agent/identity`);
//!   `…/edges` at the end reads that node's edges; `recall/<id>` is the agent's
//!   recall path and reads `<id>`.
//!
//! ## Writes go to the brain (CIRISServer#917)
//!
//! `POST`/`PUT`/`PATCH`/`DELETE` on these paths (the agent's `POST
//! /v1/memory/store`, `POST /v1/memory/query`, `DELETE /v1/memory/{node_id}`)
//! are reverse-proxied to the folded brain's upstream. With no brain folded, a
//! write is refused `501 memory.write_not_on_node`, except `POST
//! /v1/memory/query`, which is a read and is served natively as 0.5 served it.
//! `GET /v1/memory/visualize/graph` (the agent's rendered SVG) goes to the
//! brain when one is folded; the node has no renderer.
//!
//! ## persist 62
//!
//! The reads are the 0.5 calls, unchanged in v62: `GraphService::{count_nodes,
//! count_nodes_by_type, query_nodes, get_node, get_edges_for_node}` on
//! `ciris_persist::graph::sqlite::SqliteGraphBackend` (over the Engine's SQLite
//! connection) or on the Engine's `PostgresBackend` (which implements
//! `GraphService` itself; 0.5 answered 503 on postgres). Every v62 read takes a
//! scope (AV-47), so an unscoped read fans out over the four scopes.
//!
//! `GraphNode.consent_stream` and `expires_at` are `null` (no per-row consent
//! object or TTL in the graph schema), as in 0.5.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use ciris_persist::graph::types::{
    EdgeDirection, GraphEdge, GraphNode, GraphScope, NodeFilter, NodeListPage,
};
use ciris_persist::graph::GraphService as _;
use ciris_persist::Engine;

/// A named refusal: `{error, reason_id, detail}` (`crate::auth::refusal`).
fn refuse(code: StatusCode, reason_id: &'static str, english: &'static str, detail: &str) -> Response {
    if detail.is_empty() {
        crate::auth::refusal::refuse(code, reason_id, english)
    } else {
        crate::auth::refusal::refuse_detail(code, reason_id, english, detail)
    }
}

/// The memory paths, for the node's `GET`s and the brain's writes.
pub const PATH_STATS: &str = "/v1/memory/stats";
/// See [`PATH_STATS`].
pub const PATH_TIMELINE: &str = "/v1/memory/timeline";
/// See [`PATH_STATS`].
pub const PATH_NODE: &str = "/v1/memory/{node_id}";
/// See [`PATH_STATS`].
pub const PATH_NODE_REST: &str = "/v1/memory/{node_id}/{*rest}";

/// The graph reads of whichever backend this Engine has.
#[derive(Clone)]
enum Graph {
    Sqlite(Arc<ciris_persist::graph::sqlite::SqliteGraphBackend>),
    // persist's `postgres` feature is on only for Linux (Cargo.toml).
    #[cfg(target_os = "linux")]
    Postgres(Arc<ciris_persist::store::PostgresBackend>),
}

type GResult<T> = Result<T, ciris_persist::graph::Error>;

impl Graph {
    fn of(engine: &Engine) -> Option<Self> {
        #[cfg(target_os = "linux")]
        if let Some(pg) = engine.postgres_backend() {
            return Some(Self::Postgres(Arc::clone(pg)));
        }
        engine
            .sqlite_backend()
            .map(|sq| Self::Sqlite(Arc::new(ciris_persist::graph::sqlite::SqliteGraphBackend::new(sq.conn_handle()))))
    }

    async fn count_nodes(&self, f: NodeFilter) -> GResult<u64> {
        match self {
            Self::Sqlite(g) => g.count_nodes(f).await,
            #[cfg(target_os = "linux")]
            Self::Postgres(g) => g.count_nodes(f).await,
        }
    }

    async fn count_nodes_by_type(&self, s: GraphScope) -> GResult<HashMap<String, u64>> {
        match self {
            Self::Sqlite(g) => g.count_nodes_by_type(s).await,
            #[cfg(target_os = "linux")]
            Self::Postgres(g) => g.count_nodes_by_type(s).await,
        }
    }

    async fn query_nodes(&self, f: NodeFilter, limit: i64) -> GResult<NodeListPage> {
        match self {
            Self::Sqlite(g) => g.query_nodes(f, None, limit).await,
            #[cfg(target_os = "linux")]
            Self::Postgres(g) => g.query_nodes(f, None, limit).await,
        }
    }

    /// [`Self::query_nodes`] from a cursor: the next page of a read.
    async fn query_nodes_from(
        &self,
        f: NodeFilter,
        cursor: Option<ciris_persist::graph::types::ListCursor>,
        limit: i64,
    ) -> GResult<NodeListPage> {
        match self {
            Self::Sqlite(g) => g.query_nodes(f, cursor, limit).await,
            #[cfg(target_os = "linux")]
            Self::Postgres(g) => g.query_nodes(f, cursor, limit).await,
        }
    }

    async fn get_node(&self, id: &str, s: GraphScope) -> GResult<Option<GraphNode>> {
        match self {
            Self::Sqlite(g) => g.get_node(id, s).await,
            #[cfg(target_os = "linux")]
            Self::Postgres(g) => g.get_node(id, s).await,
        }
    }

    async fn edges(&self, id: &str, s: GraphScope) -> GResult<Vec<GraphEdge>> {
        match self {
            Self::Sqlite(g) => g.get_edges_for_node(id, s, EdgeDirection::Both, None).await,
            #[cfg(target_os = "linux")]
            Self::Postgres(g) => g.get_edges_for_node(id, s, EdgeDirection::Both, None).await,
        }
    }
}

#[derive(Clone)]
struct MemState {
    graph: Option<Graph>,
    /// The folded brain (writes, the agent's renderer), if any.
    brain: Option<BrainAt>,
}

/// Where this serve's brain is: at an address, or in this process
/// ([`crate::adapter::LocalBrain`]).
#[derive(Clone)]
enum BrainAt {
    Upstream(String),
    Here(crate::proxy::BrainDoor),
}


// ── Wire types (the agent's OpenAPI shapes, as 0.5) ──────────────────────────

#[derive(Debug, Serialize)]
struct WireNode {
    id: String,
    #[serde(rename = "type")]
    node_type: String,
    scope: String,
    attributes: serde_json::Value,
    version: Option<i32>,
    updated_by: Option<String>,
    updated_at: Option<String>,
    consent_stream: Option<serde_json::Value>,
    expires_at: Option<serde_json::Value>,
}

#[derive(Debug, Serialize)]
struct WireEdge {
    source: String,
    target: String,
    relationship: String,
    scope: String,
    weight: Option<f64>,
    attributes: WireEdgeAttributes,
}

#[derive(Debug, Serialize)]
struct WireEdgeAttributes {
    created_at: Option<String>,
    context: Option<String>,
}

#[derive(Debug, Serialize)]
struct WireStats {
    total_nodes: u64,
    nodes_by_type: HashMap<String, u64>,
    nodes_by_scope: HashMap<String, u64>,
    recent_nodes_24h: u64,
    oldest_node_date: Option<String>,
    newest_node_date: Option<String>,
}

#[derive(Debug, Serialize)]
struct WireTimeline {
    memories: Vec<WireNode>,
    edges: Vec<WireEdge>,
    start_time: Option<String>,
    end_time: Option<String>,
    total: usize,
    buckets: Option<serde_json::Value>,
    /// `true` when rows inside the window were left out, by
    /// [`TIMELINE_ROWS_PER_SCOPE`] in some scope or by the caller's `limit`,
    /// and the newest were kept: the answer says it was cut.
    truncated: bool,
}

/// One page of the timeline's read.
const TIMELINE_PAGE: i64 = 500;
/// The most rows the timeline returns from one scope (newest first). A window
/// that holds more is answered with `truncated: true`.
const TIMELINE_ROWS_PER_SCOPE: usize = 1_000;
/// The node type of a metric sample.
const METRIC_NODE_TYPE: &str = "tsdb_data";

fn scope_str(s: GraphScope) -> &'static str {
    match s {
        GraphScope::Local => "local",
        GraphScope::Identity => "identity",
        GraphScope::Environment => "environment",
        GraphScope::Community => "community",
    }
}

fn parse_scope(s: &str) -> Option<GraphScope> {
    match s.to_ascii_uppercase().as_str() {
        "LOCAL" => Some(GraphScope::Local),
        "IDENTITY" => Some(GraphScope::Identity),
        "ENVIRONMENT" => Some(GraphScope::Environment),
        "COMMUNITY" => Some(GraphScope::Community),
        _ => None,
    }
}

fn wire_node(n: GraphNode) -> WireNode {
    WireNode {
        id: n.node_id,
        node_type: n.node_type,
        scope: scope_str(n.scope).to_owned(),
        attributes: n.attributes,
        version: Some(n.version),
        updated_by: Some(n.updated_by),
        updated_at: Some(n.updated_at.to_rfc3339()),
        consent_stream: None,
        expires_at: None,
    }
}

fn wire_edge(e: GraphEdge) -> WireEdge {
    WireEdge {
        source: e.source_node_id,
        target: e.target_node_id,
        relationship: e.relationship,
        scope: scope_str(e.scope).to_owned(),
        weight: e.weight,
        attributes: WireEdgeAttributes {
            created_at: Some(e.created_at.to_rfc3339()),
            context: None,
        },
    }
}

const ALL_SCOPES: [GraphScope; 4] = [
    GraphScope::Local,
    GraphScope::Identity,
    GraphScope::Environment,
    GraphScope::Community,
];

fn ok(v: impl Serialize) -> Response {
    (StatusCode::OK, Json(serde_json::json!({ "data": v }))).into_response()
}

fn graph(st: &MemState) -> Result<&Graph, Response> {
    st.graph
        .as_ref()
        .ok_or_else(|| refuse(StatusCode::NOT_IMPLEMENTED, "memory.no_graph_backend", "This device's store has no memory graph to read.", ""))
}

fn unreadable(e: impl std::fmt::Display) -> Response {
    refuse(StatusCode::SERVICE_UNAVAILABLE, "memory.graph_unreadable", "The memory graph could not be read.", &e.to_string())
}

// ── Query shapes ─────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, Default)]
struct TimelineParams {
    hours: Option<i64>,
    scope: Option<String>,
    #[serde(rename = "type")]
    node_type: Option<String>,
    include_edges: Option<bool>,
    include_metrics: Option<bool>,
    /// The most rows to return, newest first across the scopes read
    /// (CIRISServer#1083). Never more than [`TIMELINE_ROWS_PER_SCOPE`] from one
    /// scope; absent, the scope cap is the only bound.
    limit: Option<i64>,
}

/// `POST /v1/memory/query` body (served natively only with no brain folded).
#[derive(Debug, Deserialize, Default)]
struct QueryBody {
    node_id: Option<String>,
    #[serde(rename = "type")]
    node_type: Option<String>,
    query: Option<String>,
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
    scope: Option<String>,
    limit: Option<i64>,
}

// ── Handlers ─────────────────────────────────────────────────────────────────

async fn get_stats(State(st): State<MemState>) -> Response {
    let g = match graph(&st) {
        Ok(g) => g,
        Err(r) => return r,
    };
    let cutoff = Utc::now() - chrono::Duration::hours(24);
    let mut total = 0u64;
    let mut by_type: HashMap<String, u64> = HashMap::new();
    let mut by_scope: HashMap<String, u64> = HashMap::new();
    let mut recent = 0u64;
    let (mut oldest, mut newest): (Option<DateTime<Utc>>, Option<DateTime<Utc>>) = (None, None);
    for scope in ALL_SCOPES {
        let count = match g.count_nodes(NodeFilter { scope: Some(scope), ..Default::default() }).await {
            Ok(c) => c,
            Err(e) => return unreadable(e),
        };
        if count == 0 {
            continue;
        }
        *by_scope.entry(scope_str(scope).to_owned()).or_insert(0) += count;
        total += count;
        if let Ok(t) = g.count_nodes_by_type(scope).await {
            for (k, c) in t {
                *by_type.entry(k).or_insert(0) += c;
            }
        }
        if let Ok(c) = g
            .count_nodes(NodeFilter { scope: Some(scope), updated_after: Some(cutoff), ..Default::default() })
            .await
        {
            recent += c;
        }
        // Dates from the newest page (up to 1000), as 0.5: informational.
        if let Ok(page) = g.query_nodes(NodeFilter { scope: Some(scope), ..Default::default() }, 1000).await {
            for n in &page.items {
                let t = n.updated_at;
                newest = Some(newest.map_or(t, |x| x.max(t)));
                oldest = Some(oldest.map_or(t, |x| x.min(t)));
            }
        }
    }
    ok(WireStats {
        total_nodes: total,
        nodes_by_type: by_type,
        nodes_by_scope: by_scope,
        recent_nodes_24h: recent,
        oldest_node_date: oldest.map(|t| t.to_rfc3339()),
        newest_node_date: newest.map(|t| t.to_rfc3339()),
    })
}

async fn get_timeline(State(st): State<MemState>, Query(p): Query<TimelineParams>) -> Response {
    let g = match graph(&st) {
        Ok(g) => g,
        Err(r) => return r,
    };
    let hours = p.hours.unwrap_or(24).max(1);
    let include_edges = p.include_edges.unwrap_or(false);
    // Left out unless asked for, as in the assistant's own route: the app's
    // memory list names neither, and metrics are most of a store's rows.
    let include_metrics = p.include_metrics.unwrap_or(false);
    let now = Utc::now();
    let start = now - chrono::Duration::hours(hours);
    let scopes: Vec<GraphScope> = match p.scope.as_deref() {
        Some(s) => match parse_scope(s) {
            Some(sc) => vec![sc],
            None => return refuse(StatusCode::BAD_REQUEST, "memory.unknown_scope", "Unknown memory scope (use local, identity, environment or community).", ""),
        },
        None => ALL_SCOPES.to_vec(),
    };
    // The caller's `limit` (CIRISServer#1083): the node serves this route in
    // the assistant's place and the assistant's route takes one, so a caller
    // that asked for 100 rows got the whole window. Each scope is read newest
    // first, so the newest `limit` rows of all scopes are among the newest
    // `limit` of each: no scope is read past that, nor past its own cap.
    let limit = p.limit.map(|l| usize::try_from(l.max(1)).unwrap_or(usize::MAX));
    let per_scope = limit.map_or(TIMELINE_ROWS_PER_SCOPE, |l| l.min(TIMELINE_ROWS_PER_SCOPE));
    let page_rows = TIMELINE_PAGE.min(i64::try_from(per_scope).unwrap_or(TIMELINE_PAGE));
    let mut nodes: Vec<WireNode> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut truncated = false;
    for scope in scopes {
        // Metric samples are left out IN the query, not after it: read first
        // and dropped afterwards, they used up the page, and on a small home
        // the timeline lost 204 of 434 rows without saying so (the agent's
        // comparison of the two ports, 2026-12-22). The read then pages on
        // until the window is exhausted or the bound is reached.
        let f = NodeFilter {
            scope: Some(scope),
            node_type: p.node_type.clone(),
            updated_after: Some(start),
            exclude: (!include_metrics).then(|| ciris_persist::graph::types::NodeExcludeRule {
                node_type: METRIC_NODE_TYPE.to_owned(),
                node_id_pattern: "%".to_owned(),
            }),
            ..Default::default()
        };
        let mut cursor = None;
        let mut taken = 0usize;
        loop {
            let page = match g.query_nodes_from(f.clone(), cursor.take(), page_rows).await {
                Ok(p) => p,
                Err(e) => return unreadable(e),
            };
            for n in page.items {
                // Belt beside the query's rule (a backend that ignores it).
                if !include_metrics && n.node_type == METRIC_NODE_TYPE {
                    continue;
                }
                if seen.insert(n.node_id.clone()) {
                    nodes.push(wire_node(n));
                    taken += 1;
                }
            }
            match page.next_cursor {
                Some(next) if taken < per_scope => cursor = Some(next),
                Some(_) => {
                    truncated = true;
                    break;
                }
                None => break,
            }
        }
    }
    nodes.sort_by(|a, b| b.updated_at.as_deref().unwrap_or("").cmp(a.updated_at.as_deref().unwrap_or("")));
    if let Some(l) = limit {
        if nodes.len() > l {
            nodes.truncate(l);
            truncated = true;
            // Edges are kept only between rows that are returned.
            seen = nodes.iter().map(|n| n.id.clone()).collect();
        }
    }
    let mut edges = Vec::new();
    if include_edges {
        let mut seen_edges = HashSet::new();
        for n in &nodes {
            let sc = parse_scope(&n.scope).unwrap_or(GraphScope::Local);
            if let Ok(raw) = g.edges(&n.id, sc).await {
                for e in raw {
                    if seen.contains(&e.source_node_id)
                        && seen.contains(&e.target_node_id)
                        && seen_edges.insert(e.edge_id.clone())
                    {
                        edges.push(wire_edge(e));
                    }
                }
            }
        }
    }
    let total = nodes.len();
    ok(WireTimeline {
        memories: nodes,
        edges,
        start_time: Some(start.to_rfc3339()),
        end_time: Some(now.to_rfc3339()),
        total,
        buckets: None,
        truncated,
    })
}

/// The node `id` in the first scope that holds it.
async fn node_by_id(st: &MemState, id: &str) -> Response {
    let g = match graph(st) {
        Ok(g) => g,
        Err(r) => return r,
    };
    for scope in ALL_SCOPES {
        match g.get_node(id, scope).await {
            Ok(Some(n)) => return ok(wire_node(n)),
            Ok(None) => {}
            Err(e) => return unreadable(e),
        }
    }
    refuse(StatusCode::NOT_FOUND, "memory.node_not_found", "No memory with this id is on this device.", "")
}

/// Every edge of `id`, both directions, every scope.
async fn edges_of(st: &MemState, id: &str) -> Response {
    let g = match graph(st) {
        Ok(g) => g,
        Err(r) => return r,
    };
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for scope in ALL_SCOPES {
        match g.edges(id, scope).await {
            Ok(raw) => {
                for e in raw {
                    if seen.insert(e.edge_id.clone()) {
                        out.push(wire_edge(e));
                    }
                }
            }
            Err(e) => return unreadable(e),
        }
    }
    ok(out)
}

async fn get_node(State(st): State<MemState>, Path(node_id): Path<String>) -> Response {
    node_by_id(&st, &node_id).await
}

/// `GET /v1/memory/{a}/{*rest}`: `…/edges`, `recall/<id>`, or a slashed id.
async fn get_node_rest(
    State(st): State<MemState>,
    Path((a, rest)): Path<(String, String)>,
    req: axum::extract::Request,
) -> Response {
    if a == "visualize" && rest == "graph" {
        return match st.brain.clone() {
            Some(BrainAt::Upstream(up)) => {
                use tower::ServiceExt as _;
                match crate::proxy::reverse_proxy_router("/v1/memory/visualize/graph", &up).oneshot(req).await {
                    Ok(r) => r,
                    Err(e) => match e {},
                }
            }
            Some(BrainAt::Here(door)) => door.forward(req).await,
            None => refuse(StatusCode::NOT_IMPLEMENTED, "memory.visualize_not_on_node", "The memory graph picture is drawn by the AI assistant, and no AI assistant is running on this device.", ""),
        };
    }
    if a == "recall" {
        return node_by_id(&st, &rest).await;
    }
    if rest == "edges" {
        return edges_of(&st, &a).await;
    }
    if let Some(head) = rest.strip_suffix("/edges") {
        return edges_of(&st, &format!("{a}/{head}")).await;
    }
    node_by_id(&st, &format!("{a}/{rest}")).await
}

/// `POST /v1/memory/query` on a node with no brain: the 0.5 read, natively.
async fn query_memory(st: &MemState, body: QueryBody) -> Response {
    let g = match graph(st) {
        Ok(g) => g,
        Err(r) => return r,
    };
    if let Some(id) = body.node_id.as_deref() {
        for scope in ALL_SCOPES {
            match g.get_node(id, scope).await {
                Ok(Some(n)) => return ok(vec![wire_node(n)]),
                Ok(None) => {}
                Err(e) => return unreadable(e),
            }
        }
        return ok(Vec::<WireNode>::new());
    }
    let limit = body.limit.unwrap_or(20).clamp(1, 500);
    let scopes: Vec<GraphScope> = match body.scope.as_deref() {
        Some(s) => match parse_scope(s) {
            Some(sc) => vec![sc],
            None => return refuse(StatusCode::BAD_REQUEST, "memory.unknown_scope", "Unknown memory scope (use local, identity, environment or community).", ""),
        },
        None => ALL_SCOPES.to_vec(),
    };
    let mut out: Vec<WireNode> = Vec::new();
    let mut seen = HashSet::new();
    'scopes: for scope in scopes {
        let f = NodeFilter {
            scope: Some(scope),
            node_type: body.node_type.clone(),
            updated_after: body.since,
            updated_before: body.until,
            ..Default::default()
        };
        // The text match is done here, not by persist's `attributes_contains`:
        // on SQLite that compiles to `json_extract(attributes, '$.content') =
        // json(?)`, which never equals a JSON string (persist 62.0.2; FSD rev 21
        // §2). A case-insensitive substring of `attributes.content`, over the
        // newest 500 per scope.
        let needle = body.query.as_deref().map(str::to_lowercase);
        let fetch = if needle.is_some() { 500 } else { limit };
        let page = match g.query_nodes(f, fetch).await {
            Ok(p) => p,
            Err(e) => return unreadable(e),
        };
        for n in page.items {
            if let Some(q) = needle.as_deref() {
                let hit = n
                    .attributes
                    .get("content")
                    .and_then(|c| c.as_str())
                    .is_some_and(|c| c.to_lowercase().contains(q));
                if !hit {
                    continue;
                }
            }
            if seen.insert(n.node_id.clone()) {
                out.push(wire_node(n));
                if out.len() >= limit as usize {
                    break 'scopes;
                }
            }
        }
    }
    ok(out)
}

/// A write on a node with no brain folded. `POST /v1/memory/query` is a read
/// and answers natively.
async fn write_without_brain(
    State(st): State<MemState>,
    method: axum::http::Method,
    uri: axum::http::Uri,
    body: axum::body::Bytes,
) -> Response {
    if method == axum::http::Method::POST && uri.path().trim_end_matches('/') == "/v1/memory/query" {
        let parsed: QueryBody = if body.is_empty() {
            QueryBody::default()
        } else {
            match serde_json::from_slice(&body) {
                Ok(b) => b,
                Err(e) => {
                    return refuse(
                        StatusCode::BAD_REQUEST,
                        "memory.query_malformed",
                        "The memory query could not be read.",
                        &e.to_string(),
                    )
                }
            }
        };
        return query_memory(&st, parsed).await;
    }
    refuse(StatusCode::NOT_IMPLEMENTED, "memory.write_not_on_node", "Memories are written by the AI assistant, and no AI assistant is running on this device.", "")
}

// ── Router ───────────────────────────────────────────────────────────────────

/// The memory router. `GET`s are the node's reads, operator-gated (the node's
/// own host or its owner). Writes go to `brain` when a brain is folded (the
/// brain does its own auth), and are refused otherwise; `POST
/// /v1/memory/query` is then served natively (operator-gated).
pub fn router(engine: Arc<Engine>, brain: Option<String>) -> Router {
    build(engine, brain.map(BrainAt::Upstream))
}

/// [`router`] for a brain in this process ([`crate::adapter::LocalBrain`]):
/// the writes and the drawn graph go to `brain`, as they go to an upstream.
pub fn router_with_brain_here(engine: Arc<Engine>, brain: crate::proxy::BrainDoor) -> Router {
    build(engine, Some(BrainAt::Here(brain)))
}

fn build(engine: Arc<Engine>, brain: Option<BrainAt>) -> Router {
    let graph = Graph::of(&engine);
    if graph.is_none() {
        tracing::warn!("memory reads: this Engine has neither a SQLite nor a PostgreSQL backend");
    }
    let st = MemState { graph, brain: brain.clone() };
    let gate = axum::middleware::from_fn_with_state(Arc::clone(&engine), crate::auth::operator_gate::require_operator);
    let reads = Router::new()
        .route(PATH_STATS, axum::routing::get(get_stats))
        .route(PATH_TIMELINE, axum::routing::get(get_timeline))
        .route(PATH_NODE, axum::routing::get(get_node))
        .route(PATH_NODE_REST, axum::routing::get(get_node_rest))
        .route_layer(gate.clone())
        .with_state(st.clone());
    let paths = [PATH_STATS, PATH_TIMELINE, PATH_NODE, PATH_NODE_REST];
    let writes = match brain {
        Some(BrainAt::Upstream(up)) => crate::proxy::reverse_proxy_writes(&paths, &up),
        Some(BrainAt::Here(door)) => {
            let h = move |req: axum::extract::Request| {
                let door = door.clone();
                async move { door.forward(req).await }
            };
            let h = axum::routing::post(h.clone()).put(h.clone()).patch(h.clone()).delete(h);
            let mut r = Router::new();
            for p in paths {
                r = r.route(p, h.clone());
            }
            r
        }
        None => {
            let h = axum::routing::post(write_without_brain)
                .put(write_without_brain)
                .patch(write_without_brain)
                .delete(write_without_brain);
            let mut r = Router::new();
            for p in paths {
                r = r.route(p, h.clone());
            }
            r.route_layer(gate).with_state(st)
        }
    };
    reads.merge(writes)
}
