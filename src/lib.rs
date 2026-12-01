//! CIRISServer — the fabric node composition library.
//!
//! The federation's headless cohabitation runtime: `ciris-lens-core`
//! (observation) — and, as their co-bumps land, `ciris-registry-core`
//! (authority, Server 0.5) and `ciris-node-core` (consensus, Server 1.0) —
//! composed over **one shared persist `Engine`**. `agent = fabric node + brain`;
//! this is that composition with the brain removed.
//!
//! ONE composition, TWO shapes (MISSION.md §1.2/§6):
//!   - this crate as a **PyO3 abi3 wheel** (`crate-type = cdylib`, `python`
//!     feature) that CIRISAgent — pure Python — pip-installs and links instead
//!     of composing the cores itself (`pip install ciris-server` → the
//!     `ciris-server` command);
//!   - this crate as an **rlib** linked by the `ciris-server` binary
//!     (src/main.rs) for the headless deployment.
//!
//! It authors no primitives and holds no ethical agency (MISSION.md §1.3): it
//! attests, stores, observes, reaches consensus, and transports — it does not
//! reason, decide, or act. The separation-of-powers invariant is held
//! cryptographically per **CEG §7.0.1** (MISSION.md §1.5).
//!
//! STATUS: **0.1 — lens-only, implemented.** `run()` boots a working lens fabric
//! node (relay ingest + the 7 frozen `GET /lens/api/v1/*` read endpoints) over a
//! shared SQLite persist Engine, zero-setup. The registry (0.5) and node (1.0)
//! slices are scaffolded in `compose.rs` and fold in as their co-bumps land.

pub mod accord;
/// HUMANITY_ACCORD holder-device **portable high-secure** provisioning
/// (CIRISServer#41) — the caller-run library tool that mints a holder's
/// self-signed `accord_holder` record + its `portable_2fa` custody attestation
/// (FIPS YubiKey Ed25519 + USB-wrapped ML-DSA-65; both-keys + PIN + touch).
pub mod accord_custody;
/// `POST /v1/accord/provision-holder` — the loopback-only server endpoint behind
/// the guided desktop "Provision Accord Holder" flow. Drives
/// [`accord_custody::provision_portable_holder`] from the holder's already-FIPS-
/// approved YubiKey + the chosen ML-DSA USB path. `pkcs11`-feature-gated for the
/// real-token path (returns NotSupported without it).
pub mod accord_duty;
/// HUMANITY_ACCORD operational halt (CIRISServer#41) — the disk-latched full halt
/// + the startup gate that makes the 2-of-3 kill-switch enforceable (CC 4.2.3).
pub mod accord_halt;
pub mod accord_provision;
/// HUMANITY_ACCORD reactivation (CIRISServer#41, CC 4.2.1 §69) — the offline
/// `accord reactivate` op: a verified 2/3 `accord:lifecycle:active` clears the halt
/// latch (the quorum brings the node back, never an operator restart).
pub mod accord_reactivate;
/// **Offline-verifiable halt release** (CIRISServer#347) — an accord-cosigned
/// token, bound to one node and one latch instance, that a dark node verifies at
/// boot against the BAKED accord genesis: no network, no peer, no live quorum, no
/// database. Removes the O(nodes) physical recovery from a mistaken tier-5 halt
/// without softening the halt (the same accord quorum authorizes both).
pub mod accord_release;
pub mod accord_sign_bytes;
/// The public **adapter seam** — a Rust mirror of CIRISAgent's
/// `BaseAdapterProtocol`. A downstream crate (e.g. CIRISStatus) implements
/// [`adapter::Adapter`] and boots via [`serve_with_adapter`] to become
/// "ciris-server + an adapter": it contributes HTTP routes + a background
/// lifecycle to the SAME shared core, instead of re-composing the substrate.
pub mod adapter;
pub mod add_device;
/// The **graded admin-op ladder, tiers 0–4** (CIRISServer#346) — owner-gated
/// `POST /v1/admin/{preview,annotate,throttle,quarantine,descend,deadmit,refuse-writes}`
/// (+ the four reversals) over persist's removal primitives, every mutating call
/// committing the hash its preview returned. `refuse-writes` is tier 4's write
/// door (CIRISServer#375): it emits persist's AV-77 row, which is the one
/// primitive that stops a hostile admitted peer's NEXT write — `deadmit`'s
/// revocation is evidence a reader folds. Public so the integration test
/// (`tests/admin_ops.rs`) can drive the router directly.
/// **One author per row** — the single door every attestation this server
/// produces goes through (CIRISServer#402). Stamp → sign → assemble, with every
/// column that must agree with the signed envelope derived FROM it by persist's
/// own producer chokepoint. Hand-rolling an `Attestation` literal elsewhere is
/// the defect class this module retires; `tests/one_author_per_row.rs` enforces
/// it.
pub mod attest;
pub mod attestation_reads;
/// HUMANITY_ACCORD server surface (CIRISServer#41, CC 4.2 / §9.2) — the
/// accord-holder registry + the 2-of-3 invocation kill-switch (the safe-mesh
/// floor that gates cutting 0.6 / bootstrapping the canonical mesh).

/// CC 5.4.6 (CIRISServer#655) — a node that serves infrastructure relays the
/// Key and IdentityOccurrence rows of every announced device and its owner,
/// through edge's per-kind `SelfOwn` publish selector (CIRISEdge#678).

/// **An agent's deferral and the identity amendment it authorises, as signed
/// rows** (CIRISAgent#1316): `deferral:request:v1` and `identity_amendment:v1`
/// with CC 3.1.5's admission rule at the authoring door. Public so the
/// integration test (`tests/agent_deferral.rs`) drives it directly.
/// The v39 tier crossing (`enter_mesh` + `widen_audience`) composed in one
/// place, replacing `attestation_promote`.
/// The fabric auth subsystem — CIRISServer as the single auth authority
/// (CIRISServer#9): one hybrid request contract, the CEG role-set, self-at-login
/// (so consent/erasure are user-signed in 3.x, not agent-signed in 2.x), the
/// owner-binding gate, and the absorbed agent auth surface (sessions, OAuth,
/// api-keys/service-tokens, attestation/consent/erasure) over the shared
/// `wa_cert` substrate. Public so the wheel exposes the auth API the agent
/// consumes as a delegate (the single-authority contract).
pub mod auth;
pub mod backend;
/// Retry backoff — decay a failing operation instead of running it flat out.
pub mod backoff;
/// Operator-facing holonomic federation scoreboard (CIRISServer#12/#13).
/// Claim remote ownership — the SUBSTRATE-NATIVE, node-to-node claiming side of
/// the 1-phase owner-binding (`POST /v1/setup/claim-remote`). The local node
/// decodes the target NodeCode, builds + hybrid-signs the `delegates_to(user →
/// target, infra:*)` owner-binding with the responsible USER's key, and POSTs it
/// to the target's `POST /v1/setup/root`. The app does NO crypto. Public so the
/// integration test (`tests/claim_remote.rs`) can drive build + apply directly.
pub mod claim_remote;
/// The command line the binary and the wheel's `main` share.
pub mod cli_entry;
/// The read API's backstop: a panicking route answers a flat refusal.
pub mod panic_refusal;
/// **The commons surface** (CIRISServer#367) — the owner-gated read and the
/// three write doors onto persist's
/// [`reverse_quorum`](ciris_persist::federation::reverse_quorum) plane:
/// `GET /v1/commons/standing` plus `POST /v1/commons/{objections,ballots,dismissals}`.
/// One member raises the brake, the cohort's m-of-n lifts it, and silence
/// escalates to a quorum of respondents rather than of the roster. Every
/// threshold is persist's, folded at read time; this module encodes none.
/// Public so the integration test (`tests/commons_surface.rs`) can drive the
/// router directly.
/// **Communities and affiliations** — N-member rooms (CIRISServer#594): found,
/// list, read, widen, remove, leave, re-role, dissolve, and the two-phase
/// quorum flow, all owner-signed and all read through persist v48's roster
/// fold. Routes merge into [`contacts_chat::router`].
pub mod communities;
/// **CC 4.5.2.2 `compliance-vertical`** — the machine-readable vertical/statutory
/// compliance map (CIRISServer#159). Bakes `evidence/cc_compliance_map.tsv` (a faithful
/// transcription of CC 4.5.2.2 + CC 8.8.5 Annex C) into the binary and parses it into
/// typed rows. Mappings the Constitution does not state are `unmapped`, never invented.
/// Gated by `tests/compliance_map.rs`.
mod compose;
/// **Contacts + user chat** — the owner-facing surface over CEG objects that
/// already existed: a contact is a `consent:replication:v1` grant, a chat is a
/// two-member `Community` under a DERIVED id both ends compute, and a message is
/// a `chat:message:v1` `scores` attestation placed at `cohort_scope: community`.
/// The read gate is persist's own §4.3 predicate (`CallerScope::admits`), so a
/// non-member is refused even when they own the node.
/// One line per contact transition, owner-binding resolution and chat readiness.
pub mod contacts_chat;
pub mod mls_state;
pub mod owner_requests;
pub mod owner_signer_capsule;
mod roster_rows;

/// **The self-occurrence envelope builder, exposed for tests** (CIRISServer#454).
///
/// `compose` is private, and this is the one thing inside it a test genuinely
/// must call rather than re-implement: the producer and
/// `tests/occurrence_kex_e2e.rs` each had their own envelope, they disagreed on
/// `attesting_key_id`, and the test's copy was the correct one. It passed for
/// months beside a producer refused on every boot.
///
/// Re-exported rather than made `pub` wholesale so the seam is exactly one
/// function wide, and named so nobody mistakes it for a runtime API.
#[doc(hidden)]
pub fn test_support_self_occurrence_envelope(
    key_id: &str,
    transport_destination: &serde_json::Value,
    enc_x25519_base64: &str,
    enc_ml_kem_768_base64: &str,
    asserted_at: chrono::DateTime<chrono::Utc>,
) -> serde_json::Value {
    compose::self_occurrence_envelope(
        key_id,
        transport_destination,
        enc_x25519_base64,
        enc_ml_kem_768_base64,
        asserted_at,
    )
}
/// **The CEG consumer-composition tier** (CC 4.4 / CC 4.4.1 / CC 4.4.2 /
/// CC 4.4.3.8 / CC 4.4.3.9 / CC 3.4.9) — the MUST behind this node's `CCC`
/// (CEG-Conforming Consumer) wire declaration: *"A CEG-Conforming Consumer MUST
/// implement at least Policy A"* (CC 4.4). Turns attestations read from persist
/// into typed, fail-closed verdicts. Public so `tests/compose_policy.rs` can
/// drive the composition adversarially.
pub mod compose_policy;
/// Compose-phase boot progress + record-and-continue watchdog (CIRISServer#279)
/// — the in-process channel that localizes an embedded-fold compose hang to a
/// named phase. Read via the `ciris_server.compose_status()` PyO3 accessor.
pub mod compose_status;
/// Zero-setup node configuration (Server 0.5 — conventions + CLI, NO env). Public
/// so the binary's flag parser can read the baked-default constants
/// ([`config::DEFAULT_CIRIS_HOME`] / [`config::DEFAULT_KEY_ID`]).
pub mod config;
/// **Config-as-CEG HTTP** (Server 0.5 Phase 1) — the owner-gated `/v1/config`
/// surface over [`graph_config`]. A config WRITE is gated the SAME way federation
/// peering is (serve-only floor + SYSTEM_ADMIN owner session). Public so the
/// integration test (`tests/graph_config.rs`) can drive the router directly.
pub mod config_api;
/// **CEG-driven config reconciler** (Server 0.5 Phase 2) — resolves the migrated
/// runtime-tunable knobs (transport/scorer/replication-cadence/mode) from the
/// corpus's signed `config:*` objects into a live [`config_reconcile::ResolvedConfig`]
/// snapshot consumers read (the scorer reads it HOT each cycle). The API never
/// touches the runtime — it writes CEG and nudges this loop. Public so the
/// integration test (`tests/config_reconcile.rs`) can drive `resolve` directly.
pub mod config_reconcile;
/// **CC 2.2 conformance levels + CC 2.6.4 versioning policy** (CIRISServer#159) —
/// the node's DECLARED conformance level (CCP / CCC / CCS) and the enforcement that
/// HONORS it (a federation-wire op whose profiles the declaration does not claim is
/// REFUSED), plus the CC 2.6.4 SemVer wire-version + wire-vocabulary-hash
/// negotiation that REFUSES an incompatible peer rather than silently proceeding.
/// Both fail closed. Public so the integration test (`tests/conformance_gate.rs`)
/// can drive the gate + the negotiation directly.
pub mod conformance;
/// Server health — the fabric node's own liveness endpoint (`/health`,
/// `/v1/health`, `/v1/system/health`). Mandatory base health; the agent enriches
/// `/v1/system/health` with optional cognitive health.
pub mod degradation;
/// Delegation-transparency middleware — stamps a `dgrant:` caller's full grant
/// characteristics onto every response (the "no silent authority" layer).
pub mod deployment;
pub mod device_release;
/// Operator diagnostics — runtime-gated (`--diagnostics` / `CIRIS_DIAGNOSTICS`),
/// loopback-only: the mallinfo2 memory report and the CPU clocks behind
/// `compose_status::mark` (CIRISServer#549 / #550). Since 0.5.224 the memory
/// read is always mounted (direct loopback only); the switch gates the trim
/// door and the boot marks.
pub mod diag;
pub mod drive;
pub mod drive_auth;
/// **Same-key equivocation detection** (CIRISServer#350, CC 6.1.1 N4) — the
/// periodic pass that compares the rows this node holds and emits a
/// `hard_case:attestation_equivocation` when ONE key has signed two different
/// claims about one subject at one signed instant. Local detection only: no
/// consensus, and no automatic penalty on a signal that can be manufactured.
/// Generic CEWP **family operations** over persist's family CEG DX
/// (`federation_families` + membership revocations) — create / add / live-roster /
/// swap, NOT accord-aware. The HUMANITY_ACCORD kill-switch is one specialization.
pub mod family;
/// The HOUSEHOLD routes (CIRISServer#627, `FSD/ROSTER_AND_DRIVE_CRUD.md` §3):
/// create / list / read / add / remove / leave / role / dissolve, and the
/// envelope → cosign → assemble flow for a `quorum:M/N` family. Every row is
/// signed with the caller's fed-ID and admitted through persist's REPLICATED
/// `put_family` door; membership is read through the revocation fold.
pub mod family_api;
/// Owner-directed federation operations (the keystone for on-demand
/// `consent:replication` peering): `GET /v1/federation/self-key-record` +
/// `POST /v1/federation/peering`. Each node authors its OWN consent grant
/// (owner-authority model). Public so the integration test
/// (`tests/federation_admin.rs`) can drive the router directly.
pub mod federation_admin;
/// Agent-embedded federation-delivery controller (CIRISServer#205, subsuming
/// #204): the ONE entry a bare AGENT calls after its embedded edge is up so it
/// drives the compose delivery machinery (ReplicationRuntime + consent:replication
/// reconcile + announce logger) against the baked canonical peer — in-process, via
/// `current_rust_engine()` + `current_edge()`.
pub mod federation_delivery;
/// THIS node's own NodeCode (the QR-able federation-key bootstrap handle, CEG
/// §0.10): `GET /v1/federation/node-code` — the PUBLIC bootstrap code an operator
/// reads off the node and hands to a founder's app. Public so the integration
/// test (`tests/nodecode.rs`) can drive the router directly.
pub mod federation_nodecode;
/// **Federation peers READ surface** (agent-compat Network card): `GET
/// /v1/federation/peers` + `GET /v1/federation/peers/{key_id}`. Projects the
/// `federation_directory` `federation_keys` rows onto the client's
/// `LocalPeerState` wire contract so the desktop/mobile Network card works in
/// server mode.
pub mod federation_peers;
/// **The agent-compat federation edge surface** (CIRISServer#261): `GET
/// /v1/federation/identity` + `GET /v1/federation/metrics` + `POST
/// /v1/federation/content/{content_id}` + the `GET
/// /v1/federation/events/{channel}` SSE bridge over the edge event bus — the
/// four routes the CIRISAgent wave-2 DRY purge deletes from Python that need
/// the live `Arc<Edge>`. The deleted agent route files are the wire spec.
pub mod federation_surface;
/// **Config-as-CEG** (Server 0.5 Phase 1) — a signed, owner-gated GraphConfig
/// service over the CEG, mirroring CIRISAgent's `GraphConfigService` but
/// hybrid-signed + owner-gated. Config entries are self-attested `config:{key}:v1`
/// `scores` rows (latest-wins by version). Public so the integration test
/// (`tests/graph_config.rs`) can drive the store directly.
pub mod graph_config;
/// HTTP trace-ingest endpoint (the `listen+1` relay runbook §3.4 promised) — the
/// legacy lens-python path `POST /lens-api/api/v1/accord/events` (+ a canonical
/// alias) re-opened on the read-API listener. Deserializes the agent emitter's
/// signed `AccordEventsBatch` JSON and feeds it to the SAME verify-before-persist
/// path the Reticulum relay uses (`Engine::receive_and_persist`); the CEG
/// signature is the auth, so it is unauthenticated like the relay. Public so the
/// integration test (`tests/ingest_http.rs`) can drive the router directly.
pub mod halt_gate;
/// **CC 4.2.2.1** (CIRISServer#159, closes CC 8.3.1 R5) — the hardware-class
/// admission gate. `federation_keys.hardware_class` (which rides inside
/// `attestation_evidence`) was an UNCHECKED SELF-REPORT on every admission path
/// but the accord one: persist enforces its `HardwareAttestationPolicy` only for
/// `identity_type = 'accord_holder'`. This module applies that same substrate
/// policy to EVERY key the server admits, and adds the cryptographic chain +
/// key-binding check persist explicitly defers to the consumer. An unverifiable
/// hardware claim is REFUSED (fail-closed); a key that claims nothing is admitted
/// as software-class. `register_attested_federation_key` is the chokepoint every
/// `register_federation_key` call site in this crate goes through.
pub mod hardware_attestation;
pub mod health;
pub mod host_kind;
/// HTTP error-response logging middleware (the "never guess" layer).
pub mod http_log;
/// Mint a hardware-rooted (YubiKey / TPM-SE / software) **USER** federation
/// identity via ciris-server (the founder's goal, CIRISServer#21 /
/// CIRISVerify#80). `mint_user_identity` opens the user's Ed25519 signing half
/// for the chosen backend, calls verify v6.0.0 `create_federation_identity`
/// (which attaches the sealed ML-DSA-65 half + emits the genesis CEG object),
/// and returns the user `key_id` + the `CIRIS-V3-` usercode (it carries the ML-DSA-65 commitment, CIRISVerify#272). The minted identity
/// also composes into the `POST /v1/setup/claim-remote` signer. Public so the
/// CLI subcommand, the `POST /v1/self/identity` endpoint, and the integration
/// test can drive it.
pub mod identity;
/// One federation identity per node, hybrid on both halves — the boot gate
/// that refuses a forked identity instead of stalling silently (CIRISServer#380).
mod identity_gate;
pub mod identity_ttl;
/// A single cosmetic-id helper (`new_id`) shared by the attestation builders —
/// replaces the per-module hand-rolled `new_uuid_v4` copies.
pub mod ids;
/// **`revoked_after` enforcement** (CIRISServer#355) — the consumer-side read of
/// persist's time-bounded de-admission. One place decides whether a key's claim
/// still stands, dated by the SIGNED envelope instant rather than the unsigned
/// row column, so the five read paths that ask the question cannot answer it
/// differently. Public so the gate tests can drive the fold directly.
pub mod key_standing;
pub mod key_tier;
pub mod local_shutdown;
/// Directed-consent federation peering (CIRISServer federation Round 2): mutual
/// key registration + the `consent:replication:v1` grant that authorizes
/// bidirectional replication with an out-of-group peer (Node B / `ciris-status`).
/// Public so the integration test (`tests/peer_replication.rs`) can drive the
/// admission + consent-emit logic directly.
pub mod membership_invites;

/// **The capacity READ surface** — `GET /v1/my-data/capacity`. The scorer
/// emitted `capacity:*` attestations that nothing served back (CIRISServer#580);
/// this serves them by SUBJECT, for every key this operator is responsible for,
/// with the attester of each row visible (CC 3.4.5 no-self-emit).
/// Rendering an error with its whole cause chain, for the one line an operator
/// reads (CIRISServer#586).
pub mod error_chain;
pub mod file_custody;
/// Where each file is — the custody view (`FSD/FILE_CUSTODY.md`): the person's
/// devices against persist's custody and edge's delivery receipts.
/// The final genesis ceremony routes (`FSD/FINAL_GENESIS.md`).
pub mod final_genesis;
pub mod media_gate;
/// Image canonicalize / render (0.5.255, restored at 0.6 rev 7; not wired to a route yet).
pub mod media_render;
/// The call frames socket's binary layout, v1 (0.5.246, restored at 0.6 rev 7).
pub mod call_frames;
/// The server's side of edge 47's call wire (0.6 rev 7).
pub mod call_wire;
/// Ringing (0.5.255, restored at 0.6 rev 7): sealed RoomBody envelopes.
pub mod call_ring;
/// The member call routes (0.5.246-0.5.255, restored at 0.6 rev 7).
pub mod call_routes;
#[forbid(unsafe_code)]
pub mod mls_guard;
/// The owner's own devices (`FSD/ROSTER_AND_DRIVE_CRUD.md` §2): release a node
/// from its owner (a signed `withdraws` of the owner-binding) and relabel a
/// device key.
pub mod self_devices;
/// Old self files open on a device claimed later: the re-wrap trigger
/// (CIRISServer#678).
pub mod self_rewrap;
pub mod self_room_drive;
/// **One device handles each exchange** (CC 3.1.3.1, CIRISPersist#782): the
/// session-claim gate every autonomous act for the person passes, the
/// attendance that decides where a claim is taken, the renewal loop, and
/// `GET /v1/self/sessions` (`FSD/SESSION_CLAIMS.md`).
pub mod session_claims;

/// Periodic-loop cadence — a fixed average period with a per-loop phase and
/// bounded jitter, so the node's long-lived loops do not all tick on the same
/// instant. The two 30 s reconcilers colliding is what stalled this node's own
/// read API on 6.9% of wall time (CIRISServer#575).
pub mod loop_cadence;

/// Repetition-collapsing log layer — "event X occurred Y times in past Z".
pub mod log_dedup;
/// **Memory READ surface** — agent-compat Memory + GraphMemory card endpoints
/// (`GET /v1/memory/stats`, `GET /v1/memory/timeline`, `POST /v1/memory/query`,
/// `GET /v1/memory/{node_id}`, `GET /v1/memory/{node_id}/edges`). Projects the
/// `cirisgraph_nodes` / `cirisgraph_edges` SQLite tables onto the client's
/// wire contract so both cards work in server mode.
/// CIRISServer#365 — **the mesh-config CONSUMERS**: the loops in this build
/// that read persist's `mesh_config` plane and change what they do, plus the
/// registry the read surface's `consumed` flag is DERIVED from. A plane with no
/// consumer confirms; this is the module that stops it lying and the module
/// that stops it being empty.
/// CIRISServer#346 — **the Mesh Configuration surface** (the fourth tab): the
/// owner-gated read of persist's `mesh_config:{key}` plane (effective values,
/// provenance, counting-down TTLs, full signed history) plus the two write
/// paths, durable and emergency relief. The key registry, the emergency TTL
/// bound and the durability ruling are all READ from the substrate — none is
/// restated here.
pub mod mesh_genesis;

/// **The two-or-three keys a node holds** — the single source of truth for the
/// node / fed / agent split, the aliases they live under, and the invariants
/// that keep them from fusing or being re-derived (CIRISServer#511).
/// **The background-work bound** — `load.ceiling`'s consumer, the graded
/// "do less work" tier a trust root drives under CC 4.2.1.
pub mod key_convention;
/// **Mesh control-plane relay** (CIRISServer#128 Phase D): `POST /v1/mesh/relay`
/// (the local RNS-gateway endpoint) + the remote `MeshControlResponder` riding
/// edge v8.0.0's generic opaque RPC on CIRISServer's CC 0.7 Tier-2 kind
/// `0x0000_0001` (`WIRE_VOCABULARY_KINDS.md`). An owner administers an IP-less
/// owned node by federation `key_id`, authorized by the owner fed-ID signature
/// (`FSD/RNS_CONTROL_RELAY.md` + `FSD/EDGE_8_0_OPAQUE_MIGRATION.md` §6). Public
/// so the mesh-seed TDD gate (`tests/mesh_seed_e2e.rs`) can drive both halves.
/// Public mesh status — counts, cached, with an `as_of`.
pub mod held_key;
pub mod mesh_runtime;
pub mod mesh_status;
/// In-process node lifecycle control — the `shutdown_node()` stop handle that
/// frees `:4243` deterministically on an embedded-fold restart (CIRISServer#276).
pub mod node_control;
/// **The node's self-name** (CIRISServer#410): a per-process `instance_id`
/// (minted lazily, so it exists for the health poll that races a failing
/// compose) + the stamped key/home identity, served as the `node` block on
/// every health route so a held port can be ASKED who holds it — plus the pure
/// four-way port-holder verdict a launcher mirrors. The full home path never
/// rides the wire; the in-process accessor (`ciris_server.node_identity()`)
/// carries the superset.
pub mod node_identity;
pub mod node_key;
pub mod serve_marker;
pub mod prior_mesh;
pub mod setup_options;

/// Host pressure, sampled agent-style, for edge's load shedding (steward 2026-11-01).
/// Foreground / background: the node sleeps with its phone (steward 2026-11-01).
pub mod node_lifecycle;
/// The node's tokio runtime, with a worker floor (CIRISServer#446 / #501).
pub mod node_runtime;
/// The NodeCode codec — a faithful Rust port of the agent's authoritative
/// `node_code_codec.py` (CEG §0.10). `encode`/`encode_qr`/`decode` round-trip
/// byte-identically with the agent so a code shared from one app decodes on the
/// other. Public so the node-code endpoint + the founder's client can use it.
pub mod nodecode;
// 0.6 rev 4a — the THIN `ciris_server` Python module (persist's Engine +
// the server's few functions). Feature-gated: the binary never links libpython.
#[cfg(feature = "python")]
mod python;
/// The graded-act ladder, enumerated — so adding an operation is adding a row,
/// not a development cycle across four places.
pub mod operations_catalogue;
/// CIRISServer#356 — **the operator surface**: one owner-gated read composing
/// persist's node-state signals with edge's carriage counters, where every zero
/// names its own cause. `GET /v1/node/state` + `ciris_server.node_state()`.
pub mod peer;
/// Mount-by-proxy router (CIRISServer#80) — reverse-proxy a path prefix to a
/// sibling service's upstream base URL, so an out-of-process brain folds onto the
/// node's one read-API. Used by the Python adapter bridge ([`py_adapter`]).
pub mod proxy;
/// Serial-attached RNode LoRa radio driver for the edge packet-radio transport
/// (CIRISServer LoRa medium). Desktop-only (the `serialport` crate is not
/// available on the android/ios wheels), so the whole module is gated off the
/// mobile targets.
// Serial-capable targets only (matches the `serialport` dep gate in Cargo.toml):
// macOS, Windows, linux-gnu x86_64/aarch64. Excludes armv7/musl (no cross libudev)
// + android/ios (sandboxed).
#[cfg(any(
    target_os = "macos",
    target_os = "windows",
    all(
        target_os = "linux",
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
/// The **CEG-driven replication reconciler** (the controller loop): the corpus's
/// `consent:replication` objects ARE the desired replication topology, and this
/// loop converges the live `ReplicationRuntime` to them. The API never touches
/// the runtime — it writes CEG and nudges this loop. Public so the integration
/// test (`tests/replication_reconcile.rs`) can drive `reconcile_once` directly.
/// The **retention / eviction control loop** (CIRISServer#348) — the periodic
/// pass that enforces the node's `RetentionPolicy` against the local store.
/// lens-core has shipped the eviction stack (`plan_eviction` / `execute_plan` /
/// `evict_per_retention_policy`) since v0.4 with nothing calling it, so the store's
/// only bound was the disk. Bounds + cadence are HOT from `config:* retention.*`.
/// Public so the integration test (`tests/retention_loop.rs`) can drive a single
/// deterministic pass.
/// 0.6 rev 10: the agent's deferral rows on persist 62's drafts.
pub mod agent_deferral;
/// 0.6 rev 15: an agent's amendment profile (kernel 0.6.2 `amendment::profile`).
pub mod amendment_profile;
/// Rooms and chat on persist v62 producers and edge 47 room keys (0.6 rev 6).
pub mod rooms;
/// 0.6 rev 8: a room key reaches a node only by a binding this node opened (CC 2.6.1.11).
pub mod room_binding;
/// 0.6 rev 11: the room mail loop (binding flows and answers with no route read).
pub mod room_mail;
pub mod scrub;
/// **This node's own signing identity, resolved from the engine rather than
/// accepted as a parameter** (CIRISServer#372 Level 2). The `--key-id` CLI flag
/// is an operator LABEL; `Engine::local_derived_key_id()` is what the engine
/// actually signs with, and in the embedded fold they differ. A surface that
/// acts or signs as this node asks [`self_identity::resolve`] instead of taking
/// a `node_key_id` argument a caller could disagree with.
pub mod self_identity;
/// The substrate **safety foundation** (CIRISServer#20) — moderation +
/// child-safety as first-class fabric primitives, built AHEAD of content
/// features: age-assurance + the protective age-gate, moderation as a delegable
/// DUTY (composing persist v9.0.0's §11.10 admit-iff gate), the CC 4.5.4
/// named-moderator existence invariant (fail-secure + merit auto-promotion), and
/// the opt-in per-group watchlist config + duty/authority gate + publish-seam
/// hook (the matcher defers to the NodeCore content seam). Public so the
/// integration test (`tests/safety.rs`) can drive the modules + routers directly.
/// The capacity score→emit pipeline — a periodic task that derives per-agent
/// N_eff from ingested traces and emits federation-tier `capacity:*` attestations
/// (CIRISServer federation Round 1, deliverable 2). Public so the integration
/// test (`tests/capacity_scorer.rs`) can drive a single deterministic pass.
pub mod sign_object;
pub mod system_data;
pub mod telemetry_logs;
#[cfg(feature = "test-anchor")]
mod test_bless;
/// 0.6 rev 12: the TEST-ONLY in-process claim for an agent probe home
/// (`ciris_server._test_claim`). Never in a release build.
#[cfg(feature = "test-anchor")]
pub mod test_claim;
/// CIRISServer#369 follow-on — **the periodic reader for the trace-plane band.**
/// #369 built the signal and `GET /v1/node/state` renders it, but that surface is
/// PULL: this process runs seven periodic loops and not one of them asks whether
/// the plane this node exists to receive on is alive. This is the eighth, and it
/// writes the verdict to the node log — edge-triggered, so it cannot become the
/// log volume nobody read.
pub mod trust_root_api;
/// 0.6: the agent's reasoning traces on the node's own store (FSD/SERVER_0_6_TRACES_LOCAL.md).
pub mod traces;
pub mod canonical_reads;
/// The wire vocabularies, served to the operator UI so no picker ever
/// hardcodes a member (CIRISPersist#625).
pub mod vocabulary_surface;
// TEST-ANCHOR-ONLY QA — mint a portable trust root (accord + canonical) in
// substrate test mode and USE it: the acceptance gate for the next persist
// repin (CIRISPersist#486/#488). It lives in `tests/trust_root_qa.rs`, NOT here,
// and that is load-bearing: the fixture arms the process-global
// `CIRIS_TEST_TRUST_ROOT*` vars that persist re-reads on EVERY
// `Engine::with_signer`, so as a `#[cfg(test)]` module of this crate it raced
// every other test in the `--lib` binary that builds an engine — silently
// booting them against the QA roster instead of the baked genesis
// (CIRISServer#362). An integration test is its own process, which is the only
// scope in which those vars stop being shared. Do not move it back.

/// **CIRISServer#362 tripwire.** Assert the test anchor is NOT armed in this
/// process, so a test whose premise is "a fresh node ships the baked genesis"
/// says *that* when the premise is violated.
///
/// Under `--features test-anchor`, an armed `CIRIS_TESTING_MODE` +
/// `CIRIS_TEST_TRUST_ROOT` makes persist swap the whole accord roster and skip
/// the baked 2-of-3 canonical seed. A test that then reads the genesis surface
/// gets `{"servers":[]}`, or a `GenesisSeed("accord quorum unreachable: floor 1
/// exceeds the 0 qualifying roster member(s)")` — verdicts that point at
/// `canonical_seed.json` when the defect is in the harness. #362 cost exactly
/// that misdirection once; this turns the next occurrence into its own name.
///
/// Inert without the feature (verify's `test_anchor_active` is a `false`
/// constant there), so it costs nothing on the default surface.
/// Is a TEST trust anchor live in this process — the `test-anchor` feature
/// compiled in AND `CIRIS_TEST_TRUST_ROOT` set? Under exactly that condition
/// persist admits the honest software-custody marker
/// `{"tier":"SoftwareOnly_TEST","test_anchor":true}` (CIRISPersist#545) and
/// refuses it, typed and loud, anywhere else. persist v47.3.0 (CIRISPersist#901)
/// made a root only as valid as its holders' attested custody, so a harness
/// node that is a root's charter holder must carry the marker or every peer
/// reads its root INVALID and nobody Roots. A production build has no feature
/// and never attaches it; never a fabricated hardware claim (the AV-77 class).
pub(crate) fn test_anchor_marker_active() -> bool {
    cfg!(feature = "test-anchor")
        && std::env::var("CIRIS_TEST_TRUST_ROOT").is_ok_and(|v| !v.trim().is_empty())
}

/// The marker itself — exactly persist's shape (`SoftwareOnlyTestMarker`,
/// `deny_unknown_fields`).
pub(crate) fn software_only_test_marker() -> serde_json::Value {
    serde_json::json!({ "tier": "SoftwareOnly_TEST", "test_anchor": true })
}

#[cfg(test)]
pub(crate) fn assert_test_anchor_disarmed(context: &str) {
    assert!(
        !crate::gone::verify::test_anchor::test_anchor_active(),
        "{context}: the test-anchor override is ARMED in this process, so persist \
         will boot this engine against the synthesized QA roster and SKIP the baked \
         canonical genesis seed. This is a test-harness env race, NOT a genesis \
         defect — do not go looking in canonical_seed.json. Some test in this binary \
         is setting CIRIS_TESTING_MODE / CIRIS_TEST_TRUST_ROOT*; those vars are \
         process-global and persist re-reads them on every Engine::with_signer, so \
         they belong in a dedicated integration-test binary (see \
         tests/trust_root_qa.rs). CIRISServer#362."
    );
}
/// **CC 4.1.4** — the `withdraws`:`recants` arbitrage countermeasure
/// (CIRISServer#159). Consumer-policy behavioral analysis: per-attester
/// precedence-collapsed `withdraws:recants` ratio over a rolling window, with a
/// fail-closed refusal to consume from an over-threshold (default 5:1) attester.
/// Gates federation peering + the replication reconciler; it does NOT touch
/// substrate admission (CC 2.4.1.1 MUST-admit stays intact).
/// Workload attribution (`FSD/WORKLOAD_ATTRIBUTION.md`): the persist caller scope for every
/// request and loop, the route and loop series, and quiet repeats.
pub mod workload;

pub use config::{Mode, PeerB, ServerConfig, Slices};

/// The **`derive_key_id` namespace, made a type** (CIRISServer#371).
///
/// `signing_key_id` was one `String` carrying identities minted by two different
/// derivations — verify's `fedcode::derive_key_id` (what `federation_keys`
/// registers) and CIRISAgent's agent-credits `agent-{hash[:12]}`. Every layer
/// accepted the wrong one because at every layer it is a string that looks like
/// a key id; it failed at a directory lookup, 8,631 times a day for 71 hours,
/// and the trace plane was dead for two days
/// (`FSD/RCA_INGEST_REJECTION_2026-08-05.md`).
///
/// Defined in the in-tree `ciris-lens-core` — the lowest crate in this workspace
/// that stamps the value — and re-exported here so the server's own boundaries
/// name one type.
///
/// The incident is now a compile error:
///
/// ```compile_fail
/// use ciris_server::FederationKeyId;
///
/// let id: FederationKeyId = "agent-55fe8d181727".to_string().into();
/// ```
///
/// …and the value that *was* posted is refused by name rather than by shrug:
///
/// ```
/// use ciris_server::{FederationKeyId, KeyIdNamespaceError};
///
/// assert_eq!(
///     FederationKeyId::parse("agent-55fe8d181727"),
///     Err(KeyIdNamespaceError::AgentCredits),
/// );
/// assert!(FederationKeyId::parse("ciris-agent-bootstrap-25uzoxtlro").is_ok());
/// ```
pub use crate::gone::lens::key_id;
pub use crate::gone::lens::key_id::{
    classify as classify_key_id, FederationKeyId, KeyIdNamespace, KeyIdNamespaceError, NotEd25519,
};

/// The config-as-CEG schema types (Server 0.5 Phase 1) — re-exported at the crate
/// root for downstream/test use.
pub use graph_config::{ConfigEntry, ConfigScope, ConfigValue};

/// The resolved runtime-tunable config snapshot (Server 0.5 Phase 2) — re-exported
/// at the crate root for downstream/test use.
pub use config_reconcile::ResolvedConfig;

// The adapter seam's public surface — what a downstream crate (CIRISStatus)
// imports to be "ciris-server + an adapter".
pub use adapter::{Adapter, AdapterConfig, AdapterContext, AdapterStatus, NoopAdapter};
pub use compose::{register_self_key, serve, serve_with_adapter};

/// The console-trusted `config set`/`config get` CLI ops (Server 0.5.73) — open the
/// node's Engine offline + read/write a signed `config:{key}:v1` CEG object, so a HEADLESS
/// node can set `config:*` knobs (e.g. `net.bootstrap_peers`) with no app/session.
pub use compose::{run_config_get, run_config_set};

/// The `GET /v1/identity` payload assembly.
///
/// Re-exported so the contract can be asserted against what production ACTUALLY
/// produces. The first version of that test built the expected JSON by hand and
/// asserted the literal contained what it had just inserted — it would have passed
/// if this function omitted, renamed or mispopulated every field, and it did pass
/// while 0.5.195 shipped a real defect on this exact surface (Codex, PR #508).
pub use compose::local_identity_json;

/// The shared persist `Engine` (re-exported so a downstream adapter crate gets
/// the EXACT type [`AdapterContext::engine`] carries, without depending on
/// `ciris-persist` directly or guessing its path).
pub use crate::gone::persist::prelude::Engine;

/// **The whole persist crate, at the version THIS server was built against.**
///
/// The `Engine` re-export above had the right idea and stopped one type short.
/// An adapter needs far more than `Engine` — the federation types it emits, the
/// envelope paths, `CallerScope`, the canonicalizer — and for every one of those
/// it had to declare its own `ciris-persist` git pin. That is a SECOND source of
/// truth for one substrate, and the failure mode is not a compile error: cargo
/// happily resolves two `ciris-persist` instances, and then `Engine` from one is
/// a different TYPE from `Engine` in the other. Same name, same fields, same
/// version even — different crate instance, so it does not unify. That is the
/// cross-wheel type-identity bug (CIRISPersist#109) the one-wheel re-export was
/// built to make impossible, arriving by the source-tree door instead.
///
/// Keeping the pins equal by hand is not a fix, it is a chore that is correct
/// until someone bumps one of them. With this, a consumer declares
/// `ciris-server` ALONE and reaches persist as `ciris_server::ciris_persist::…`
/// — it cannot get a different persist than the server has, because there is
/// only the one.
///
/// Feature note: features are additive and unified across the graph, so a
/// consumer inherits this crate's persist features (`sqlite` among them) rather
/// than requesting its own. A consumer that needs a feature the server does not
/// enable should add it HERE, so every consumer agrees.
pub use ciris_persist;
/// 0.6 rev1: placeholders for substrate names that are gone (FSD/SERVER_0_6_REV1_PARKED.md).
pub mod gone;

use anyhow::Result;

/// Run the fabric node from the **conventions + CLI** (Server 0.5 zero-env):
/// `home` is the data root (`--home` or [`config::DEFAULT_CIRIS_HOME`]); `key_id`
/// is the federation key label (`--key-id` or [`config::DEFAULT_KEY_ID`]). All
/// other config is baked constants or `config:*` CEG resolved at boot.
pub async fn run(home: std::path::PathBuf, key_id: String, diagnostics: bool) -> Result<()> {
    let mut cfg = ServerConfig::from_home(home, key_id)?;
    // `--diagnostics` or `CIRIS_DIAGNOSTICS=1` (CIRISServer#549/#550): the one
    // runtime switch, read once here, recorded on the config compose reads.
    cfg.diagnostics = crate::diag::arm(diagnostics);
    tracing::info!(
        home = %cfg.home.display(),
        data_dir = %cfg.data_dir.display(),
        listen = %cfg.listen_addr,
        key_id = %cfg.key_id,
        "CIRISServer (the fabric node) starting — lens-only (0.1); ZERO env vars: home is the one \
         input (--home), all other config is baked constants or config:* CEG resolved at boot \
         (Server 0.5)"
    );
    compose::serve(cfg).await
}

/// Run with the baked defaults (home = [`config::DEFAULT_CIRIS_HOME`], key_id =
/// [`config::DEFAULT_KEY_ID`]) — the entry point for hosts that take no flags
/// (the PyO3 wheel `main`).
pub async fn run_default() -> Result<()> {
    let home = std::path::PathBuf::from(config::DEFAULT_CIRIS_HOME);
    let key_id = home_key_id(&home);
    run(
        home, key_id,
        // No flags on this path; `CIRIS_DIAGNOSTICS` is still honoured inside `run`.
        false,
    )
    .await
}

/// The key a home boots as when no `--key-id` is given — the ONE rule every
/// entry point uses (serve, `config get/set`, `identity create`, `claim`,
/// `identity-paths`, `accord reactivate`), so a home is one node whoever launches
/// it. See [`node_key::home_key_alias`].
#[must_use]
pub fn home_key_id(home: &std::path::Path) -> String {
    node_key::home_key_alias(&home.join("identity"))
}

/// Parse the default-serve flags `--home <path>` and `--key-id <name>` (both
/// optional; `--flag=value` also accepted). `leading` is the first token already
/// pulled off the iterator by the caller's subcommand match (itself a flag on the
/// serve path; `None` for a bare invocation). Unknown args are an error — fail
/// loud, NEVER silently ignore a misspelled flag on the security-relevant serve
/// path. Shared by BOTH entry points (the `ciris-server` binary AND the PyO3 wheel
/// `main`) so the wheel honors `--home`/`--key-id` identically — without this the
/// wheel fell through to `run_default()` and ignored the flags (CIRISServer#27).
pub fn parse_serve_flags(
    leading: Option<String>,
    rest: impl Iterator<Item = String>,
) -> Result<(std::path::PathBuf, String, bool)> {
    let mut home: Option<String> = None;
    let mut key_id: Option<String> = None;
    // `--diagnostics` (CIRISServer#549/#550): a bare flag, no value. The third
    // member of the result so the two serve entry points (binary + wheel
    // `py_main`) cannot drift on how it is spelled or where it is read.
    let mut diagnostics = false;

    let take_value = |arg: &str,
                      eq_value: Option<String>,
                      it: &mut dyn Iterator<Item = String>|
     -> Result<String> {
        match eq_value {
            Some(v) => Ok(v),
            None => it
                .next()
                .ok_or_else(|| anyhow::anyhow!("{arg} needs a value")),
        }
    };

    let mut it = leading.into_iter().chain(rest);
    while let Some(arg) = it.next() {
        let (name, eq_value) = match arg.split_once('=') {
            Some((n, v)) => (n.to_string(), Some(v.to_string())),
            None => (arg.clone(), None),
        };
        match name.as_str() {
            "--home" => home = Some(take_value("--home", eq_value, &mut it)?),
            "--key-id" => key_id = Some(take_value("--key-id", eq_value, &mut it)?),
            "--diagnostics" if eq_value.is_none() => diagnostics = true,
            // 0.6: `config set` (the config:* writer) is not ported, so a
            // harness cannot move `net.listen_addr` off the baked default.
            // `--listen <host:port>` overrides it for this process; the read
            // API binds the next port, as always.
            "--listen" => {
                let v = take_value("--listen", eq_value, &mut it)?;
                let addr: std::net::SocketAddr = v
                    .parse()
                    .map_err(|e| anyhow::anyhow!("--listen {v}: not a host:port ({e})"))?;
                crate::compose::set_listen_override(addr);
            }
            // 0.6 rev 5: `--bootstrap <host:port>[,<host:port>...]|none` IS the
            // mesh dial set for this process (no baked canonical hints).
            "--bootstrap" => {
                let v = take_value("--bootstrap", eq_value, &mut it)?;
                let mut peers = Vec::new();
                if v != "none" {
                    for p in v.split(',').map(str::trim).filter(|p| !p.is_empty()) {
                        peers.push(p.parse::<std::net::SocketAddr>().map_err(|e| {
                            anyhow::anyhow!("--bootstrap {p}: not a host:port ({e})")
                        })?);
                    }
                }
                crate::compose::set_bootstrap_override(peers);
            }
            other => {
                return Err(anyhow::anyhow!(
                    "unknown serve arg: {other} (usage: ciris-server [--home <path>] [--key-id <name>] [--diagnostics] [--listen <host:port>] [--bootstrap <host:port,...|none>])"
                ))
            }
        }
    }

    let home =
        std::path::PathBuf::from(home.unwrap_or_else(|| config::DEFAULT_CIRIS_HOME.to_string()));
    // No `--key-id`: the home's own keystore names the key, so a home is one node
    // whoever launches it (`node_key::home_key_alias`). An explicit `--key-id`
    // (the canonical, the agent, every headless deployment) is used as given.
    let key_id = match key_id {
        Some(k) => k,
        None => home_key_id(&home),
    };
    Ok((home, key_id, diagnostics))
}


/// The user-identity seed directory — DISTINCT from the node steward's
/// `identity_dir` (the human's signing key must NOT be co-resident with the node
/// key). The **conventional** path `<identity_dir>/user` (Server 0.5: no env). The
/// `ciris-server identity create` CLI mints into here.
pub fn user_seed_dir(cfg: &ServerConfig) -> std::path::PathBuf {
    cfg.identity_dir.join("user")
}

/// The filename, inside [`user_seed_dir`], that records the **active owner user
/// identity's keystore alias** — the slug the user chose at mint (e.g.
/// `eric-moore-v1`), so the user's chosen name DRIVES their fed-ID `key_id`
/// (`<alias>-<fp>`) instead of the node-derived `<keystore_alias>-user` fallback.
pub const ACTIVE_USER_ALIAS_FILE: &str = "active_user_alias";

/// Resolve the active owner user-signer alias, READ AT REQUEST TIME (not boot):
/// the mint writes [`ACTIVE_USER_ALIAS_FILE`] into `user_seed_dir`, and every
/// owner-signer resolution (claim-remote, portable-occurrence, post-claim owner
/// ops) reads it here so it finds the signer the user actually minted under their
/// chosen name. Falls back to `default_alias` (the conventional
/// `<keystore_alias>-user`) when the pointer is absent — back-compat for an
/// identity minted before this pointer existed.
pub fn active_user_alias(user_seed_dir: &std::path::Path, default_alias: &str) -> String {
    let p = user_seed_dir.join(ACTIVE_USER_ALIAS_FILE);
    match std::fs::read_to_string(&p) {
        Ok(s) if !s.trim().is_empty() => s.trim().to_string(),
        _ => legacy_user_alias(user_seed_dir, default_alias),
    }
}

/// The owner key of a home with no [`ACTIVE_USER_ALIAS_FILE`], found READ-ONLY.
///
/// The pointer is written by every owner mint since 0.5.59, so a home lacks it
/// only if its owner was minted earlier, or the file was lost. Its key then sits
/// under `<host alias>-user`, and the host alias depended on who launched the
/// home: the agent (`ciris-agent-bootstrap`), the desktop app (`ciris-client`) or
/// a bare server (`ciris-server`). Since 0.5.246 a bare boot runs as the home's
/// node key (`node_key::home_key_alias`), so `default_alias` may no longer be the
/// name the key was minted under. Try it first, then the names the home could
/// have used, and take the first that exists. Nothing is written: the pointer is
/// left to the owner's next mint or import (Eric, 2026-11-10).
fn legacy_user_alias(user_seed_dir: &std::path::Path, default_alias: &str) -> String {
    let held = |alias: &str| {
        user_seed_dir.join(format!("{alias}.backend")).exists()
            || user_seed_dir.join(format!("{alias}.ed25519.seed")).exists()
            || !matches!(
                key_tier::on_disk_tier(alias, user_seed_dir),
                key_tier::OnDiskTier::Absent
            )
    };
    if held(default_alias) {
        return default_alias.to_string();
    }
    for host in [
        "ciris-agent-bootstrap",
        "ciris-client",
        config::DEFAULT_KEY_ID,
    ] {
        let alias = format!("{host}-user");
        if alias != default_alias && held(&alias) {
            tracing::info!(
                default_alias,
                found = %alias,
                "no active_user_alias pointer: using the owner key this home holds under its earlier name"
            );
            return alias;
        }
    }
    default_alias.to_string()
}

/// Record the active owner user alias (the slug the user chose at mint) into
/// `user_seed_dir/active_user_alias`, so subsequent owner-signer resolutions
/// ([`active_user_alias`]) find it. Best-effort: a write failure is logged by the
/// caller, never fatal to the mint.
pub fn write_active_user_alias(
    user_seed_dir: &std::path::Path,
    alias: &str,
) -> std::io::Result<()> {
    std::fs::create_dir_all(user_seed_dir)?;
    std::fs::write(user_seed_dir.join(ACTIVE_USER_ALIAS_FILE), alias)
}

/// Drive `ciris-server identity create` — the founder's "mint my YubiKey-backed
/// federation ID via ciris-server" command. Mints the USER identity for `backend`
/// (defaulting the alias/seed-dir from config), persists the genesis CEG object,
/// and returns the minted identity (the caller prints it). Public so both the
/// binary and the wheel CLI can call it.
pub async fn provision_user_identity(
    cfg: &ServerConfig,
    backend: identity::UserIdentityBackend,
    label: Option<String>,
    seed_dir_override: Option<std::path::PathBuf>,
) -> Result<identity::MintedUserIdentity> {
    cfg.ensure_dirs()?;
    // `--seed-dir` overrides the conventional per-user seed location (Server 0.5:
    // a CLI flag, not the old CIRIS_USER_SEED_DIR env).
    let seed_dir = seed_dir_override.unwrap_or_else(|| user_seed_dir(cfg));
    std::fs::create_dir_all(&seed_dir)?;
    // The user-identity alias: a stable default distinct from the node identity
    // (Server 0.5: convention, not env). This names the on-disk user KEYSTORE
    // blob, so it derives from the RAW keystore_alias (NOT the derived key_id).
    let alias = format!("{}-user", cfg.keystore_alias);
    // The node's OWNER identity, provisioned by the CLI — this is exactly the
    // path a mesh node takes, and the one that used to leave no pointer at all.
    identity::mint_user_identity(
        backend,
        &alias,
        label.as_deref(),
        seed_dir,
        identity::ActiveAlias::Adopt,
    )
    .await
}




/// Arm the RNG SP 800-90B startup health-check latch ONCE per process
/// (CIRISServer#283 finding 2). Until this runs, `ciris_crypto::random::fill`'s
/// fail-secure gate is inert (it only READS the latch). Idempotent across calls;
/// the check itself draws entropy once. Called from `serve_with_adapter` (node
/// boot) and the CLI entry so every secret-drawing path is gated.
pub fn init_rng_health() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let verdict = ciris_crypto::rng_health::run_startup_health_check();
        tracing::info!(?verdict, "RNG SP 800-90B startup health-check armed (#283)");
    });
}

/// Initialize tracing — stdout ONLY. Kept for short-lived CLI subcommands that
/// have no data root. Node serve paths use [`init_tracing_with`] so the node logs
/// reliably to a file.
pub fn init_tracing() {
    init_tracing_with(None);
}

/// Initialize tracing with an optional file sink under `log_dir`.
///
/// A headless node is launched as a subprocess by the desktop app, so its stdout
/// is whatever the launcher captures (often nothing durable). That left the
/// node's logs unrecoverable for debugging. When `log_dir` is `Some`, we ALSO
/// install a non-blocking daily-rolling file appender (`<log_dir>/ciris-server.log`)
/// — the node logs RELIABLY to disk, mirroring how the agent logs to files.
/// stdout stays on too (the console still works when present).
/// Build the `<dir>/ciris-server.log` file layer with a SYNCHRONOUS rolling
/// appender — no `tracing_appender::non_blocking` worker thread. CIRISServer#264
/// must-have 4: under Chaquopy/JNI the non_blocking worker never flushed and
/// mobile shipped a 0-byte log file on every boot, so every Android substrate
/// issue started blind. Synchronous writes cost microseconds per line and ALWAYS
/// land. Probes writability up front and says so loudly either way, so "where
/// are the rust logs" is answerable from stderr alone.
pub(crate) fn sync_file_layer<S>(
    dir: &std::path::Path,
) -> Option<
    tracing_subscriber::fmt::Layer<
        S,
        tracing_subscriber::fmt::format::DefaultFields,
        tracing_subscriber::fmt::format::Format,
        SyncDailyMakeWriter,
    >,
>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    use std::io::Write as _;
    if let Err(e) = std::fs::create_dir_all(dir) {
        eprintln!(
            "ciris-server: WARN could not create log dir {} ({e}) — file logging disabled",
            dir.display()
        );
        return None;
    }
    // Probe: prove the dir is actually writable HERE (Chaquopy sandboxes can
    // create-but-not-append) and stamp a boot marker so even a crash-before-
    // first-tracing-line leaves evidence in the file.
    let probe = dir.join("ciris-server.log.boot");
    match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&probe)
        .and_then(|mut f| {
            writeln!(f, "boot marker {}", chrono::Utc::now().to_rfc3339())?;
            f.flush()
        }) {
        Ok(()) => {}
        Err(e) => {
            eprintln!(
                "ciris-server: WARN log dir {} is not writable ({e}) — file logging disabled",
                dir.display()
            );
            return None;
        }
    }
    eprintln!(
        "ciris-server: logging to {}/ciris-server.log (per-event append writer)",
        dir.display()
    );
    Some(
        tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(SyncDailyMakeWriter {
                dir: dir.to_path_buf(),
            }),
    )
}

/// Per-event append writer for the `<dir>/ciris-server.log.<utc-date>` sink
/// (CIRISServer#279 ask 1, part 2). The field showed the install-race fix alone
/// wasn't enough: with the layer LIVE (`file_layer_attached=true`) the write
/// itself still failed on Android (`first_write_ok=false`) — while the `.boot`
/// probe, a plain `OpenOptions::append` + `writeln`, always lands. So the sink
/// now uses EXACTLY that proven primitive: every event opens the dated file
/// append-mode, writes, and closes. No held FD across the Chaquopy lifecycle,
/// no roll state, no worker thread — daily rolling falls out of the filename.
/// Open cost is microseconds and the node's log volume is modest; correctness
/// on the fold beats throughput here. Filename matches the first-write probe
/// (both derive the date via chrono UTC).
struct SyncDailyMakeWriter {
    dir: std::path::PathBuf,
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SyncDailyMakeWriter {
    type Writer = Box<dyn std::io::Write>;
    fn make_writer(&'a self) -> Self::Writer {
        let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
        log_retention::prune_once_per_day(&self.dir, &today);
        let dated = self.dir.join(format!("ciris-server.log.{today}"));
        match log_retention::open_within_day_cap(&dated) {
            Some(f) => Box::new(f),
            // Never panic the fmt layer: an unwritable event (or one past the
            // day's cap) degrades to /dev/null (the init-time probe +
            // first_write_ok already report an unwritable sink).
            None => Box::new(std::io::sink()),
        }
    }
}

/// **The node's own log files are bounded** (the production canonical,
/// 2026-10-02). The daily writer never pruned: 94 dated files back to
/// 2026-07-02, and when edge's span leak made every line ~700 KB, one day's
/// file reached 10.1 GB and the host's disk went from 67 % to 81 % in a day.
/// Three bounds, each enough on its own to stop a repeat:
///
/// - a **per-day cap** ([`DAY_CAP_BYTES`]): once today's file reaches it, the
///   rest of the day's lines are dropped, after ONE marker line saying so (the
///   console sink still carries them);
/// - **age** ([`KEEP_DAYS`] dated files);
/// - **total** ([`TOTAL_CAP_BYTES`] across the dated files, oldest first).
///
/// Pruning runs at most once per UTC day, on the first line of the day, and
/// only ever touches `ciris-server.log.YYYY-MM-DD` files (never `.boot`, never
/// today's file). Each bound can be overridden by environment
/// (`CIRIS_LOG_KEEP_DAYS`, `CIRIS_LOG_TOTAL_CAP_MB`, `CIRIS_LOG_DAY_CAP_MB`).
pub(crate) mod log_retention {
    use std::path::Path;
    use std::sync::Mutex;

    /// Dated files kept.
    pub const KEEP_DAYS: usize = 14;
    /// Total bytes across dated files.
    pub const TOTAL_CAP_BYTES: u64 = 2 * 1024 * 1024 * 1024;
    /// Bytes one day's file may reach before its lines are dropped.
    pub const DAY_CAP_BYTES: u64 = 512 * 1024 * 1024;

    const PREFIX: &str = "ciris-server.log.";
    /// A dated file written more recently than this may still take an append.
    const RECENT_WINDOW: std::time::Duration = std::time::Duration::from_secs(15 * 60);
    const RECENT: &str = "written in the last 15 minutes; archived on a later pass";
    /// The suffix a dated file carries while a pass owns it.
    const ARCHIVING: &str = ".archiving";
    /// One retention pass at a time: a pass still compressing at the UTC
    /// rollover must not overlap the next day's (Codex on #729).
    static PASS_LOCK: Mutex<()> = Mutex::new(());
    const CAP_MARKER: &str = "ciris-server: today's log file reached its size cap; further \
                              lines today are DROPPED from this file (stdout still carries them). \
                              Raise CIRIS_LOG_DAY_CAP_MB to keep more.\n";

    fn env_or(name: &str, default: u64) -> u64 {
        std::env::var(name)
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(default)
    }

    fn day_cap() -> u64 {
        env_or("CIRIS_LOG_DAY_CAP_MB", DAY_CAP_BYTES / (1024 * 1024)) * 1024 * 1024
    }

    /// Open today's file for append, or `None` once it is past the day's cap.
    /// The line that first crosses the cap is replaced by [`CAP_MARKER`].
    pub(crate) fn open_within_day_cap(path: &Path) -> Option<std::fs::File> {
        use std::io::Write as _;
        let cap = day_cap();
        let len = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .ok()?;
        if len < cap {
            return Some(f);
        }
        if len < cap + CAP_MARKER.len() as u64 {
            // Exactly once per day: the marker pushes the file past this band.
            let _ = f.write_all(CAP_MARKER.as_bytes());
        }
        None
    }

    static LAST_PRUNED: Mutex<Option<String>> = Mutex::new(None);

    /// Prune `dir` at most once per UTC `today`.
    pub(crate) fn prune_once_per_day(dir: &Path, today: &str) {
        {
            let Ok(mut last) = LAST_PRUNED.lock() else {
                return;
            };
            if last.as_deref() == Some(today) {
                return;
            }
            *last = Some(today.to_owned());
        }
        let keep = env_or("CIRIS_LOG_KEEP_DAYS", KEEP_DAYS as u64) as usize;
        let total = env_or("CIRIS_LOG_TOTAL_CAP_MB", TOTAL_CAP_BYTES / (1024 * 1024)) * 1024 * 1024;
        // OFF the write path: this is called from inside an event's write, and
        // archiving can mean compressing months of files (the canonical's
        // first 0.5.221 boot: July onward). Done inline, every log line on
        // the node would wait for it.
        let (dir_owned, today_owned) = (dir.to_owned(), today.to_owned());
        let spawned = std::thread::Builder::new()
            .name("log-retention".into())
            .spawn(move || {
                // The date when the worker RUNS, not when it was spawned: a
                // worker delayed past UTC midnight (a suspended laptop, host
                // pressure) must not treat the new day's live file as old.
                let today_owned = {
                    let now = chrono::Utc::now().format("%Y-%m-%d").to_string();
                    if now > today_owned {
                        now
                    } else {
                        today_owned
                    }
                };
                // A file left because it was written in the last 15 minutes
                // (yesterday's, just after the UTC rollover) gets ONE retry
                // once that window has passed, rather than waiting a day
                // (Codex on #729).
                if prune_pass(&dir_owned, &today_owned, keep, total).deferred {
                    std::thread::sleep(RECENT_WINDOW + std::time::Duration::from_secs(60));
                    // The date NOW: a retry that crosses UTC midnight must not
                    // treat the new day's live file as an old one (Codex on #729).
                    let today_now = chrono::Utc::now().format("%Y-%m-%d").to_string();
                    prune(&dir_owned, &today_now, keep, total);
                }
            });
        if spawned.is_err() {
            // No worker (thread/resource limit): forget today's mark so a
            // later event retries, rather than skipping retention all day
            // exactly when the host is under pressure.
            if let Ok(mut last) = LAST_PRUNED.lock() {
                *last = None;
            }
        }
    }

    /// The dated files in `dir` other than `today`'s, oldest first, with sizes.
    fn dated_files(dir: &Path, today: &str) -> Vec<(String, std::path::PathBuf, u64)> {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut v: Vec<_> = rd
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                let rest = name.strip_prefix(PREFIX)?;
                // A file a pass took ownership of but could not finish
                // (`<date>.archiving`) is picked up again.
                let date = rest.strip_suffix(ARCHIVING).unwrap_or(rest).to_owned();
                let is_date = date.len() == 10
                    && chrono::NaiveDate::parse_from_str(&date, "%Y-%m-%d").is_ok();
                if !is_date || date.as_str() == today {
                    return None;
                }
                let len = e.metadata().ok()?.len();
                Some((date, e.path(), len))
            })
            .collect();
        // Oldest date first; within a date, an interrupted `.archiving` file
        // BEFORE a raw file of the same date — the raw one can only be taken
        // once the `.archiving` name is free (Codex on #729).
        v.sort_by(|a, b| {
            let resumed = |p: &std::path::PathBuf| {
                !p.to_string_lossy().ends_with(ARCHIVING) // false sorts first
            };
            a.0.cmp(&b.0).then(resumed(&a.1).cmp(&resumed(&b.1)))
        });
        v
    }

    /// Move dated files out of the live window: beyond `keep` (oldest first),
    /// then oldest until the remaining live files fit `total`. A file leaving
    /// the window is ARCHIVED — gzip-compressed to `<name>.gz` beside it — and
    /// never deleted: 0.5.220 (#721) deleted them, so a node's first boot on it
    /// erased every log older than 14 days (the canonical: July to mid-
    /// September) with nothing kept. The raw file is removed only once its
    /// archive is written, synced and read back to the same length; if that
    /// fails (a full disk), the raw file stays. Archives are never pruned here:
    /// dropping history is the operator's act. Today's file is never touched.
    /// Returns the dates archived.
    pub(crate) fn prune(dir: &Path, today: &str, keep: usize, total: u64) -> Vec<String> {
        prune_pass(dir, today, keep, total).archived
    }

    /// What one retention pass did.
    pub(crate) struct PassReport {
        /// Dates archived.
        pub(crate) archived: Vec<String>,
        /// Some file was left only because it was written too recently.
        pub(crate) deferred: bool,
    }

    /// [`prune`], reporting whether a file was deferred for recency.
    pub(crate) fn prune_pass(dir: &Path, today: &str, keep: usize, total: u64) -> PassReport {
        let _one_pass = PASS_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let files = dated_files(dir, today);
        let mut archived = Vec::new();
        let mut kept: Vec<String> = Vec::new();
        // Live accounting: a file leaves it only when its archive LANDED. A
        // file that could not be archived is still on disk, so it still counts
        // and the pass moves on to the next oldest (Codex on #729).
        let mut retired = vec![false; files.len()];
        // `keep` counts today's file too.
        let keep_past = keep.saturating_sub(1);
        let mut live = files.len();
        let mut sum: u64 = files.iter().map(|f| f.2).sum();
        for (i, (date, path, len)) in files.iter().enumerate() {
            if live <= keep_past {
                break;
            }
            match archive(path) {
                Ok(()) => {
                    archived.push(date.clone());
                    retired[i] = true;
                    live -= 1;
                    sum = sum.saturating_sub(*len);
                }
                Err(e) => kept.push(format!("{date} ({e})")),
            }
        }
        for (i, (date, path, len)) in files.iter().enumerate() {
            if sum <= total {
                break;
            }
            if retired[i] {
                continue;
            }
            match archive(path) {
                Ok(()) => {
                    archived.push(date.clone());
                    retired[i] = true;
                    sum = sum.saturating_sub(*len);
                }
                Err(e) => kept.push(format!("{date} ({e})")),
            }
        }
        if !archived.is_empty() {
            eprintln!(
                "ciris-server: log retention archived {} file(s) to .gz (nothing deleted): {}",
                archived.len(),
                archived.join(", ")
            );
        }
        if !kept.is_empty() {
            eprintln!(
                "ciris-server: log retention could NOT archive {} file(s); they are kept as they \
                 are: {}",
                kept.len(),
                kept.join(", ")
            );
        }
        let deferred = kept.iter().any(|k| k.contains(RECENT));
        PassReport { archived, deferred }
    }

    /// The marker beside an archive while the no-hard-link landing copies
    /// into it.
    fn landing_marker(dest: &Path) -> std::path::PathBuf {
        let mut n = dest.as_os_str().to_owned();
        n.push(".landing");
        std::path::PathBuf::from(n)
    }

    /// sha256 of everything `r` yields, hex.
    fn sha256_of(r: &mut impl std::io::Read) -> Result<String, String> {
        use sha2::Digest as _;
        let mut h = sha2::Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = r.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
        }
        Ok(hex::encode(h.finalize()))
    }

    /// sha256 of the bytes the gzip file at `p` decodes to, if it decodes whole.
    fn decoded_digest(p: &Path) -> Option<String> {
        let f = std::fs::File::open(p).ok()?;
        sha256_of(&mut flate2::read::GzDecoder::new(f)).ok()
    }

    /// Does the gzip file at `p` decode to its end without error?
    #[cfg(test)]
    fn decodes_whole(p: &Path) -> bool {
        use std::io::Read as _;
        let Ok(f) = std::fs::File::open(p) else {
            return false;
        };
        let mut dec = flate2::read::GzDecoder::new(f);
        let mut sink = [0u8; 64 * 1024];
        loop {
            match dec.read(&mut sink) {
                Ok(0) => return true,
                Ok(_) => {}
                Err(_) => return false,
            }
        }
    }

    /// Archive one dated file, never losing a byte of it:
    ///
    /// 1. take ownership: rename it to `<name>.archiving` (atomic). A writer
    ///    that opens the dated path afterwards creates a NEW file there,
    ///    archived on a later pass — so no append can land in the bytes being
    ///    compressed (Codex on #729). Files written in the last 15 minutes are
    ///    not taken at all (a per-event writer holds its handle for one line);
    /// 2. compress to a temporary `.gz.tmp`, sync it, read it back to the
    ///    owned file's length;
    /// 3. land it under the first FREE name (`<name>.gz`, `<name>.1.gz`, …) —
    ///    never replacing an archive — by hard link, or, where the filesystem
    ///    has none (FAT/exFAT, some network mounts), a copy into a destination
    ///    opened `create_new` (fails rather than replaces);
    /// 4. sync the directory (Unix) — a failure here is an archive failure;
    /// 5. only then remove the owned file.
    ///
    /// Any failure removes what this attempt wrote and gives the file back
    /// under its dated name (or, if a new dated file appeared meanwhile, leaves
    /// it as `<name>.archiving` for the next pass).
    pub(crate) fn archive(path: &Path) -> Result<(), String> {
        use std::io::{Read as _, Write as _};
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or("no file name")?;
        // The dated name the archive is named after (an interrupted
        // `.archiving` file keeps its date's name).
        let base = name.strip_suffix(ARCHIVING).unwrap_or(&name).to_owned();
        let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
        if meta
            .modified()
            .ok()
            .and_then(|m| m.elapsed().ok())
            .is_some_and(|age| age < RECENT_WINDOW)
        {
            return Err(RECENT.into());
        }
        // (1) ownership.
        let owned = path.with_file_name(format!("{base}{ARCHIVING}"));
        if path != owned {
            if owned.exists() {
                return Err(format!("{} is already being archived", owned.display()));
            }
            std::fs::rename(path, &owned).map_err(|e| format!("take ownership: {e}"))?;
        }
        let dated = path.with_file_name(&base);
        let give_back = || {
            if !dated.exists() {
                let _ = std::fs::rename(&owned, &dated);
            }
        };
        let tmp = path.with_file_name(format!("{base}.gz.tmp"));
        let mut landed: Option<std::path::PathBuf> = None;
        let result = (|| -> Result<(), String> {
            // (2) compress + verify.
            let original_len = std::fs::metadata(&owned).map_err(|e| e.to_string())?.len();
            let mut src = std::fs::File::open(&owned).map_err(|e| e.to_string())?;
            // A `.gz.tmp` already here is a crashed pass's (passes are
            // serialized and a node owns its home): clear it, or this file
            // could not be archived until tomorrow (Codex on #729). A
            // non-file there (a directory) still fails the create below.
            if std::fs::symlink_metadata(&tmp).is_ok_and(|m| m.is_file()) {
                let _ = std::fs::remove_file(&tmp);
            }
            let out = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .map_err(|e| format!("create {}: {e}", tmp.display()))?;
            let mut enc = flate2::write::GzEncoder::new(out, flate2::Compression::default());
            std::io::copy(&mut src, &mut enc).map_err(|e| e.to_string())?;
            let mut out = enc.finish().map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())?;
            out.sync_all().map_err(|e| e.to_string())?;
            drop(out);
            let mut dec =
                flate2::read::GzDecoder::new(std::fs::File::open(&tmp).map_err(|e| e.to_string())?);
            let mut sink = [0u8; 64 * 1024];
            let mut decoded: u64 = 0;
            loop {
                let n = dec.read(&mut sink).map_err(|e| format!("verify: {e}"))?;
                if n == 0 {
                    break;
                }
                decoded += n as u64;
            }
            let now_len = std::fs::metadata(&owned).map_err(|e| e.to_string())?.len();
            if decoded != original_len || now_len != original_len {
                return Err(format!(
                    "verify: archive decodes to {decoded} bytes, the file had {original_len} \
                     and now has {now_len}"
                ));
            }
            // A RESUMED attempt (the source was already `.archiving`):
            //  - an archive whose `.landing` marker survives is THIS module's
            //    half-copied output from a crash mid-landing (the marker is
            //    written before such a copy starts and removed after it is
            //    synced) — removed with its marker. Any other archive, however
            //    broken, predates us or is the operator's: untouched;
            //  - an archive whose decoded bytes are exactly the source's means
            //    the crash came after landing, before the source went: reuse
            //    it — remove the source — rather than land a duplicate (Codex
            //    on #729).
            if name.ends_with(ARCHIVING) {
                let source_digest =
                    sha256_of(&mut std::fs::File::open(&owned).map_err(|e| e.to_string())?)?;
                for n in 0..100u32 {
                    let dest = if n == 0 {
                        path.with_file_name(format!("{base}.gz"))
                    } else {
                        path.with_file_name(format!("{base}.{n}.gz"))
                    };
                    let marker = landing_marker(&dest);
                    if marker.exists() {
                        let _ = std::fs::remove_file(&dest);
                        let _ = std::fs::remove_file(&marker);
                        continue;
                    }
                    if std::fs::symlink_metadata(&dest).is_ok_and(|m| m.is_file())
                        && decoded_digest(&dest).as_deref() == Some(source_digest.as_str())
                    {
                        let _ = std::fs::remove_file(&tmp);
                        std::fs::remove_file(&owned)
                            .map_err(|e| format!("could not remove the raw file ({e})"))?;
                        #[cfg(unix)]
                        if let Some(parent) = path.parent() {
                            let _ = std::fs::File::open(parent).and_then(|d| d.sync_all());
                        }
                        return Ok(());
                    }
                }
            }
            // (3) land under a free name, never replacing an archive.
            for n in 0..100u32 {
                let dest = if n == 0 {
                    path.with_file_name(format!("{base}.gz"))
                } else {
                    path.with_file_name(format!("{base}.{n}.gz"))
                };
                match std::fs::hard_link(&tmp, &dest) {
                    Ok(()) => {
                        landed = Some(dest);
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    // No hard links on this filesystem: COPY into a
                    // destination opened `create_new`, which fails rather
                    // than replace anything another process put there
                    // (a check-then-rename would race; Codex on #729).
                    Err(_) => {
                        if dest.exists() {
                            continue;
                        }
                        // The marker FIRST (synced), then the archive: a crash
                        // at any point after the archive name exists leaves it
                        // recognisably ours on resume (Codex on #729).
                        let marker = landing_marker(&dest);
                        std::fs::File::create(&marker)
                            .and_then(|m| m.sync_all())
                            .map_err(|e| e.to_string())?;
                        let mut d = match std::fs::OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .open(&dest)
                        {
                            Ok(d) => d,
                            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                                let _ = std::fs::remove_file(&marker);
                                continue;
                            }
                            Err(e) => {
                                let _ = std::fs::remove_file(&marker);
                                return Err(format!("create {}: {e}", dest.display()));
                            }
                        };
                        landed = Some(dest.clone());
                        let mut t = std::fs::File::open(&tmp).map_err(|e| e.to_string())?;
                        std::io::copy(&mut t, &mut d).map_err(|e| e.to_string())?;
                        d.sync_all().map_err(|e| e.to_string())?;
                        let _ = std::fs::remove_file(&marker);
                        break;
                    }
                }
            }
            if landed.is_none() {
                return Err("no free archive name".into());
            }
            let _ = std::fs::remove_file(&tmp);
            // (4) the new entry is durable before the source's removal can be.
            #[cfg(unix)]
            if let Some(parent) = path.parent() {
                std::fs::File::open(parent)
                    .and_then(|d| d.sync_all())
                    .map_err(|e| format!("sync the log directory: {e}"))?;
            }
            // (5) the owned source goes — and that removal is made durable
            // too, or a power loss could bring the source back beside its
            // archive and the next pass would archive it again (Codex on #729).
            std::fs::remove_file(&owned)
                .map_err(|e| format!("could not remove the raw file ({e})"))?;
            #[cfg(unix)]
            if let Some(parent) = path.parent() {
                let _ = std::fs::File::open(parent).and_then(|d| d.sync_all());
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
            if let Some(dest) = &landed {
                // The source stays live, so the archive must not: a kept
                // archive beside a still-counted source is how duplicates
                // pile up (Codex on #729).
                let _ = std::fs::remove_file(dest);
            }
            give_back();
        }
        result
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn scratch(tag: &str) -> std::path::PathBuf {
            static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let d = std::env::temp_dir().join(format!(
                "ciris-logret-{tag}-{}-{}",
                std::process::id(),
                N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&d).unwrap();
            d
        }

        /// A file last written a day ago (retention leaves a file written in
        /// the last 15 minutes alone).
        fn touch(dir: &Path, name: &str, len: usize) {
            std::fs::write(dir.join(name), vec![b'x'; len]).unwrap();
            age(dir, name);
        }

        fn age(dir: &Path, name: &str) {
            let f = std::fs::File::options()
                .write(true)
                .open(dir.join(name))
                .unwrap();
            f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(86_400))
                .unwrap();
        }

        fn names(dir: &Path) -> Vec<String> {
            let mut v: Vec<String> = std::fs::read_dir(dir)
                .unwrap()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            v.sort();
            v
        }

        #[test]
        fn age_keeps_the_newest_days_and_never_touches_today_or_others() {
            let d = scratch("age");
            for day in 1..=5 {
                touch(&d, &format!("ciris-server.log.2026-10-0{day}"), 10);
            }
            touch(&d, "ciris-server.log.boot", 10);
            touch(&d, "ciris-server.log.not-a-date", 10);
            let archived = prune(&d, "2026-10-05", 3, u64::MAX);
            assert_eq!(archived, vec!["2026-10-01", "2026-10-02"]);
            assert_eq!(
                names(&d),
                vec![
                    "ciris-server.log.2026-10-01.gz",
                    "ciris-server.log.2026-10-02.gz",
                    "ciris-server.log.2026-10-03",
                    "ciris-server.log.2026-10-04",
                    "ciris-server.log.2026-10-05",
                    "ciris-server.log.boot",
                    "ciris-server.log.not-a-date",
                ]
            );
        }

        #[test]
        fn total_drops_oldest_first_but_never_today() {
            let d = scratch("total");
            touch(&d, "ciris-server.log.2026-10-01", 600);
            touch(&d, "ciris-server.log.2026-10-02", 300);
            touch(&d, "ciris-server.log.2026-10-03", 300);
            touch(&d, "ciris-server.log.2026-10-04", 5000);
            let archived = prune(&d, "2026-10-04", 100, 700);
            assert_eq!(archived, vec!["2026-10-01"]);
            assert!(
                d.join("ciris-server.log.2026-10-04").exists(),
                "today is never touched"
            );
            assert!(d.join("ciris-server.log.2026-10-01.gz").exists());
        }

        /// The 0.5.220 bug: a first boot on retention erased months of logs.
        /// Every byte of an aged-out file survives, in its archive.
        #[test]
        fn an_aged_out_file_is_archived_byte_for_byte_never_deleted() {
            use std::io::Read as _;
            let d = scratch("archive");
            let body: Vec<u8> = (0..200_000u32).flat_map(|i| i.to_le_bytes()).collect();
            std::fs::write(d.join("ciris-server.log.2026-07-15"), &body).unwrap();
            age(&d, "ciris-server.log.2026-07-15");
            touch(&d, "ciris-server.log.2026-10-04", 10);
            assert_eq!(prune(&d, "2026-10-04", 1, u64::MAX), vec!["2026-07-15"]);
            assert!(!d.join("ciris-server.log.2026-07-15").exists());
            let mut back = Vec::new();
            flate2::read::GzDecoder::new(
                std::fs::File::open(d.join("ciris-server.log.2026-07-15.gz")).unwrap(),
            )
            .read_to_end(&mut back)
            .unwrap();
            assert_eq!(back, body, "the archive holds every byte");
            // A second pass leaves the archive alone: archives are never pruned.
            assert!(prune(&d, "2026-10-04", 1, 0).is_empty());
            assert!(d.join("ciris-server.log.2026-07-15.gz").exists());
        }

        /// An archive that cannot be written leaves the original in place, and
        /// the failed file still counts, so the next oldest is tried.
        #[test]
        fn a_failed_archive_keeps_the_original_and_still_counts() {
            let d = scratch("archive-fail");
            touch(&d, "ciris-server.log.2026-07-15", 100);
            touch(&d, "ciris-server.log.2026-07-16", 100);
            // A DIRECTORY where the temporary archive must be created.
            std::fs::create_dir(d.join("ciris-server.log.2026-07-15.gz.tmp")).unwrap();
            touch(&d, "ciris-server.log.2026-10-04", 10);
            assert_eq!(prune(&d, "2026-10-04", 1, u64::MAX), vec!["2026-07-16"]);
            assert!(
                d.join("ciris-server.log.2026-07-15").exists(),
                "kept as it was"
            );
            assert!(d.join("ciris-server.log.2026-07-16.gz").exists());
        }

        /// An existing archive is never replaced: the new one takes the next
        /// free name.
        #[test]
        fn an_existing_archive_is_never_overwritten() {
            let d = scratch("archive-exists");
            touch(&d, "ciris-server.log.2026-07-15", 100);
            std::fs::write(d.join("ciris-server.log.2026-07-15.gz"), b"operator's").unwrap();
            touch(&d, "ciris-server.log.2026-10-04", 10);
            assert_eq!(prune(&d, "2026-10-04", 1, u64::MAX), vec!["2026-07-15"]);
            assert_eq!(
                std::fs::read(d.join("ciris-server.log.2026-07-15.gz")).unwrap(),
                b"operator's"
            );
            assert!(d.join("ciris-server.log.2026-07-15.1.gz").exists());
            assert!(!d.join("ciris-server.log.2026-07-15").exists());
        }

        /// A pass interrupted after taking ownership (`<date>.archiving`, and a
        /// half-written `.gz.tmp`) is finished by the next one.
        #[test]
        fn an_interrupted_archive_is_picked_up() {
            let d = scratch("interrupted");
            touch(&d, "ciris-server.log.2026-07-15.archiving", 100);
            std::fs::write(d.join("ciris-server.log.2026-07-15.gz.tmp"), b"half").unwrap();
            // ...and a half-copied archive under the final name, still marked
            // `.landing` (the no-hard-link landing crashed mid-copy): ours.
            std::fs::write(d.join("ciris-server.log.2026-07-15.gz"), b"\x1f\x8b trunc").unwrap();
            std::fs::write(d.join("ciris-server.log.2026-07-15.gz.landing"), b"").unwrap();
            touch(&d, "ciris-server.log.2026-10-04", 10);
            assert_eq!(prune(&d, "2026-10-04", 1, u64::MAX), vec!["2026-07-15"]);
            assert!(
                decodes_whole(&d.join("ciris-server.log.2026-07-15.gz")),
                "the valid archive took the name the crash left corrupt"
            );
            assert!(!d.join("ciris-server.log.2026-07-15.1.gz").exists());
            assert!(!d.join("ciris-server.log.2026-07-15.archiving").exists());
            assert!(!d.join("ciris-server.log.2026-07-15.gz.tmp").exists());
            assert!(!d.join("ciris-server.log.2026-07-15.gz.landing").exists());
        }

        /// An interrupted `.archiving` and a fresh raw file of the same date:
        /// both are archived in one pass, whichever `read_dir` lists first.
        #[test]
        fn a_resumed_and_a_fresh_file_of_one_date_both_archive() {
            let d = scratch("both");
            touch(&d, "ciris-server.log.2026-07-15", 50);
            touch(&d, "ciris-server.log.2026-07-15.archiving", 100);
            touch(&d, "ciris-server.log.2026-10-04", 10);
            assert_eq!(
                prune(&d, "2026-10-04", 1, u64::MAX),
                vec!["2026-07-15", "2026-07-15"]
            );
            assert!(!d.join("ciris-server.log.2026-07-15").exists());
            assert!(!d.join("ciris-server.log.2026-07-15.archiving").exists());
            assert!(d.join("ciris-server.log.2026-07-15.gz").exists());
            assert!(d.join("ciris-server.log.2026-07-15.1.gz").exists());
        }

        /// A broken archive with no landing marker is not ours (an operator's,
        /// or older): a resumed attempt leaves it alone.
        #[test]
        fn a_resumed_attempt_never_touches_an_unmarked_archive() {
            let d = scratch("unmarked");
            touch(&d, "ciris-server.log.2026-07-15.archiving", 100);
            std::fs::write(
                d.join("ciris-server.log.2026-07-15.gz"),
                b"operator's partial",
            )
            .unwrap();
            touch(&d, "ciris-server.log.2026-10-04", 10);
            assert_eq!(prune(&d, "2026-10-04", 1, u64::MAX), vec!["2026-07-15"]);
            assert_eq!(
                std::fs::read(d.join("ciris-server.log.2026-07-15.gz")).unwrap(),
                b"operator's partial"
            );
            assert!(d.join("ciris-server.log.2026-07-15.1.gz").exists());
        }

        /// A crash after the archive landed but before the source went: the
        /// resumed attempt reuses the archive, no duplicate.
        #[test]
        fn a_resumed_attempt_reuses_a_complete_archive() {
            use std::io::Write as _;
            let d = scratch("reuse");
            touch(&d, "ciris-server.log.2026-07-15.archiving", 100);
            let mut enc = flate2::write::GzEncoder::new(
                std::fs::File::create(d.join("ciris-server.log.2026-07-15.gz")).unwrap(),
                flate2::Compression::default(),
            );
            enc.write_all(&[b'x'; 100]).unwrap();
            enc.finish().unwrap();
            touch(&d, "ciris-server.log.2026-10-04", 10);
            assert_eq!(prune(&d, "2026-10-04", 1, u64::MAX), vec!["2026-07-15"]);
            assert!(!d.join("ciris-server.log.2026-07-15.archiving").exists());
            assert!(
                !d.join("ciris-server.log.2026-07-15.1.gz").exists(),
                "no duplicate"
            );
        }

        /// A file written in the last few minutes may have an append in flight
        /// (the UTC rollover); it is left for a later pass.
        #[test]
        fn a_recently_written_file_waits() {
            let d = scratch("recent");
            std::fs::write(d.join("ciris-server.log.2026-10-03"), b"late append").unwrap();
            touch(&d, "ciris-server.log.2026-10-04", 10);
            let pass = prune_pass(&d, "2026-10-04", 1, u64::MAX);
            assert!(pass.archived.is_empty());
            assert!(
                pass.deferred,
                "reported, so the worker retries after the window"
            );
            assert!(d.join("ciris-server.log.2026-10-03").exists());
        }

        #[test]
        fn a_day_past_its_cap_writes_one_marker_then_nothing() {
            let d = scratch("cap");
            let f = d.join("ciris-server.log.2026-10-02");
            std::env::set_var("CIRIS_LOG_DAY_CAP_MB", "1");
            touch(&d, "ciris-server.log.2026-10-02", 1024 * 1024);
            assert!(open_within_day_cap(&f).is_none(), "at the cap: no writer");
            let after_marker = std::fs::metadata(&f).unwrap().len();
            assert_eq!(after_marker, 1024 * 1024 + CAP_MARKER.len() as u64);
            assert!(open_within_day_cap(&f).is_none());
            assert_eq!(
                std::fs::metadata(&f).unwrap().len(),
                after_marker,
                "the marker is written once"
            );
            std::env::remove_var("CIRIS_LOG_DAY_CAP_MB");
            let g = d.join("ciris-server.log.2026-10-03");
            assert!(open_within_day_cap(&g).is_some(), "a fresh day writes");
        }
    }
}

/// Result of a tracing init/reattach attempt — the host-visible verdict on
/// whether rust diagnostics will actually become bytes (CIRISServer#279 ask 1).
/// Surfaced to Python by `init_tracing` so the embedding agent can detect a
/// dark file sink at t=0 instead of discovering it via a t+60s sentinel.
#[derive(Debug, Clone)]
pub struct TracingInitStatus {
    /// This call installed the process's global subscriber (first-in wins).
    pub fresh_subscriber: bool,
    /// The `<log_dir>/ciris-server.log.<date>` file layer is LIVE — either
    /// installed fresh or retrofitted onto our existing subscriber.
    pub file_layer_attached: bool,
    /// Verdict of the first-write probe THROUGH the tracing pipeline: a marker
    /// event was emitted and the dated file verified non-empty. `None` when no
    /// `log_dir` was requested.
    pub first_write_ok: Option<bool>,
    /// The dated log file the probe checked, when a `log_dir` was requested.
    pub log_path: Option<String>,
}

/// The Python-logging sink's constructor, registered by the Python module at
/// import (`py_log_sink`). Empty in the standalone binary.
static PYTHON_SINK: std::sync::OnceLock<fn() -> ErasedFileLayer> = std::sync::OnceLock::new();

/// The file sink slot, kept hot-swappable behind a `reload` handle so LATER
/// init calls can retrofit/replace the file layer on the live subscriber.
type ErasedFileLayer =
    Box<dyn tracing_subscriber::Layer<tracing_subscriber::Registry> + Send + Sync>;
static FILE_RELOAD: std::sync::OnceLock<
    tracing_subscriber::reload::Handle<Option<ErasedFileLayer>, tracing_subscriber::Registry>,
> = std::sync::OnceLock::new();

/// Install the tracing subscriber, or RETROFIT the file sink onto the one this
/// process already installed (CIRISServer#279 ask 1 — the dark-sink fix).
///
/// The old path attached the file layer only if its `try_init()` was the FIRST
/// in the process, and `let _ =` swallowed the loss. On Android the agent's
/// early bare `init_tracing()` (no log_dir; CIRISAgent#919) — or a subscriber
/// surviving Chaquopy's process reuse across app relaunches — always won, so
/// the later `init_tracing(log_dir=…)` was a silent no-op: `sync_file_layer`
/// had already eagerly CREATED the dated file (tracing-appender opens at
/// construction), which then stayed 0 bytes forever — the exact field
/// signature. Compose ran with no observable byte channel.
///
/// Now the file sink lives behind a process-global `reload` handle: the first
/// call through here installs `reload(file) → filter → fmt` and stows the
/// handle; every later call `modify()`s the slot in place — bare-then-dir,
/// re-serve, and process-reuse all end with a LIVE file sink. Only a FOREIGN
/// subscriber (installed by something other than this fn) is unfixable, and
/// that is now REPORTED in the returned status instead of swallowed.
pub(crate) fn install_or_reattach_tracing(
    log_dir: Option<&std::path::Path>,
    filter: tracing_subscriber::EnvFilter,
    python_logging: bool,
) -> TracingInitStatus {
    use tracing_subscriber::{fmt, prelude::*};
    // ONE LOG FILE (steward 2026-10-31): an embedded node hands its lines to
    // the host's Python `logging` instead of writing its own dated file, so
    // the host's `latest.log` carries both and one rotation bounds both.
    let build_file_layer = |dir: Option<&std::path::Path>| -> Option<ErasedFileLayer> {
        // Through the factory the Python module registers at import — never a
        // direct reference: the standalone binary is built with the `python`
        // feature too, and a static path from `main` to pyo3's calls leaves it
        // with undefined `Py*` symbols at link (it has no libpython).
        if python_logging {
            if let Some(make) = PYTHON_SINK.get() {
                return Some(make());
            }
        }
        dir.and_then(|d| {
            sync_file_layer::<tracing_subscriber::Registry>(d)
                .map(|l| Box::new(l) as ErasedFileLayer)
        })
    };
    // The python sink has no file of its own to probe.
    let log_dir = if python_logging && PYTHON_SINK.get().is_some() {
        None
    } else {
        log_dir
    };

    // Our subscriber already live → hot-swap the file slot (the reattach path).
    if let Some(handle) = FILE_RELOAD.get() {
        let layer = build_file_layer(log_dir);
        let built = layer.is_some();
        let attached = built && handle.modify(|slot| *slot = layer).is_ok();
        return probe_first_write(false, attached, log_dir);
    }

    let layer = build_file_layer(log_dir);
    let built = layer.is_some();
    let (reload_layer, handle) = tracing_subscriber::reload::Layer::new(layer);
    // Collapse repetition BEFORE the sinks see it. `event_enabled` is consulted
    // for the whole subscriber, so this covers `ciris_edge` / `ciris_persist`
    // output too — which is the point: the storms that drown the log originate in
    // the substrate and reach the operator through this process's subscriber
    // (2,253 identical-after-normalization refusals in one 30-minute window on the
    // canonical). The first `log_dedup::BURST` of anything still prints.
    let (dedup_layer, dedup_state) = crate::log_dedup::DedupLayer::new();
    let fresh = tracing_subscriber::registry()
        // reload(file) sits closest to the Registry so the handle's type is
        // nameable; the EnvFilter above it still gates ALL layers globally.
        .with(reload_layer)
        .with(filter)
        .with(dedup_layer)
        // The open-span table the memory-burst sampler names (diag.rs).
        .with(crate::diag::LiveSpans)
        // The console sink is STDERR, never stdout: an embedding host (the
        // agent) may own stdout for its own output, and `init_tracing()` with
        // no log_dir must not write a byte there (0.6 rev 12).
        .with(fmt::layer().with_writer(std::io::stderr))
        // CIRISServer#264 — MUST NOT panic when a subscriber is already set:
        // `.init()`'s panic crossed pyo3 as PanicException and killed
        // `serve_with_python_adapter` silently. try_init + explicit handling.
        .try_init()
        .is_ok();
    if fresh {
        // Only when this call actually installed the subscriber — a foreign owner
        // means our layer never ran, and a flusher for an empty map would print
        // nothing forever.
        crate::log_dedup::spawn_flusher(dedup_state, crate::log_dedup::DEFAULT_WINDOW);
        let _ = FILE_RELOAD.set(handle);
        return probe_first_write(true, built, log_dir);
    }
    // Lost the install race. If OUR handle appeared meanwhile (two threads of
    // this fn racing), retrofit through it; otherwise a FOREIGN subscriber owns
    // the process and no file sink is attachable — say so, loudly and in the
    // returned status (#279: never swallow this again).
    if let Some(handle) = FILE_RELOAD.get() {
        let layer = build_file_layer(log_dir);
        let built = layer.is_some();
        let attached = built && handle.modify(|slot| *slot = layer).is_ok();
        return probe_first_write(false, attached, log_dir);
    }
    eprintln!(
        "ciris-server: a FOREIGN tracing subscriber is already installed — file sink \
         to <home>/logs NOT attachable (rust diagnostics may be dark) [#279]"
    );
    probe_first_write(false, false, log_dir)
}

/// Emit a marker event through the pipeline and verify the dated file grew —
/// the "one compose line = one-line RCA" guarantee, checked at init time.
fn probe_first_write(
    fresh: bool,
    attached: bool,
    log_dir: Option<&std::path::Path>,
) -> TracingInitStatus {
    let (first_write_ok, log_path) = match log_dir {
        None => (None, None),
        Some(dir) => {
            let dated = dir.join(format!(
                "ciris-server.log.{}",
                chrono::Utc::now().format("%Y-%m-%d")
            ));
            let path = dated.display().to_string();
            let ok = if attached {
                tracing::info!(
                    target: "ciris_server::boot",
                    fresh_subscriber = fresh,
                    "tracing file sink online (first-write probe) [#279]"
                );
                std::fs::metadata(&dated)
                    .map(|m| m.len() > 0)
                    .unwrap_or(false)
            } else {
                false
            };
            (Some(ok), Some(path))
        }
    };
    let status = TracingInitStatus {
        fresh_subscriber: fresh,
        file_layer_attached: attached,
        first_write_ok,
        log_path,
    };
    if log_dir.is_some() && status.first_write_ok != Some(true) {
        eprintln!(
            "ciris-server: WARN file sink verdict: attached={} first_write_ok={:?} — \
             rust file diagnostics are DARK this boot [#279]",
            status.file_layer_attached, status.first_write_ok
        );
    }
    status
}

pub fn init_tracing_with(log_dir: Option<&std::path::Path>) {
    let _ = init_tracing_with_status(log_dir);
}

/// [`init_tracing_with`] returning the [`TracingInitStatus`] verdict — the
/// entry the Python binding and tests use to assert the file sink is LIVE
/// (attached + first-write-verified) rather than trusting a silent init.
pub fn init_tracing_with_status(log_dir: Option<&std::path::Path>) -> TracingInitStatus {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    install_or_reattach_tracing(log_dir, filter, false)
}

/// `ciris-server --version` (or `-V`) as the ONLY argument. Anything else on
/// the line is a serve or a subcommand, never a version probe.
#[must_use]
pub fn is_version_request(args: &[String]) -> bool {
    matches!(args, [one] if one == "--version" || one == "-V")
}

/// What `ciris-server --version` prints: `ciris-server <MAJOR.MINOR.PATCH>`,
/// the crate version (no `v`, no suffix). A build between tags carries the
/// version of the NEXT tag.
#[must_use]
pub fn version_line() -> String {
    format!("ciris-server {}", env!("CARGO_PKG_VERSION"))
}

/// The substrate this build links, read from `Cargo.lock` at build time:
/// `persist X (commit), edge Y (commit), verify Z (commit)` (0.5.247). Printed
/// on the line AFTER [`version_line`], which a launcher's probe reads alone,
/// and logged at boot.
#[must_use]
pub fn substrate_line() -> &'static str {
    env!("CIRIS_LINKED_SUBSTRATE")
}

/// Resolve the node log directory from CLI args: `<home>/logs`, where `home` is
/// the value of `--home <path>` / `--home=<path>` if present, else
/// [`config::DEFAULT_CIRIS_HOME`]. Used by every node serve entry so file logging
/// targets the same data root the node boots against.
pub fn log_dir_from_args(args: &[String]) -> std::path::PathBuf {
    let mut home: Option<String> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--home" {
            home = it.next().cloned();
        } else if let Some(v) = a.strip_prefix("--home=") {
            home = Some(v.to_string());
        }
    }
    std::path::PathBuf::from(home.unwrap_or_else(|| config::DEFAULT_CIRIS_HOME.to_string()))
        .join("logs")
}

// ── `config set/get` console subcommand (shared by the binary AND the wheel) ──
// These live in the LIB (not `src/main.rs`) so the pip console-script — which
// enters through `python::py_main`, NOT the binary's `main()` — has the exact
// same `ciris-server config set/get` surface. Before this, `config` was only in
// the binary, so the published WHEEL/image `ciris-server` had no way to set
// boot-structural knobs (e.g. `net.announce_ownership`) on a headless node
// (CIRISServer mesh-seed blocker: Node A runs the wheel, couldn't self-configure).

/// `ciris-server config set <key> <json-value> [--home <path>] [--key-id <name>]
/// [--reason <text>]` — write a node-signed `config:*` object from the console.
/// JSON-first value parse (`'["a:1"]'`→List, `true`→Bool, `7`→I64), bare-string
/// fallback. Used by the headless/no-session path.
/// `ciris-server identity-paths [--home <dir>] [--key-id <label>]` — print the
/// node's ONE federation identity as JSON and exit.
///
/// This exists so an embedding host (CIRISAgent) can ASK for the seed paths
/// instead of hardcoding a guess. Hardcoding is what produced CIRISAgent#1009
/// (71 hours) and CIRISServer#380: both were a second identity minted locally
/// alongside the one the fabric verifies against, and in both the host had no
/// authoritative way to learn where the real one lived.
///
/// The output is exactly the two values to pass to `Engine(...)`:
///
/// ```json
/// {
///   "key_id_alias": "ciris-agent-bootstrap",
///   "local_key_path": "/var/lib/ciris/identity/ed25519.seed",
///   "local_pqc_key_path": "/var/lib/ciris/identity/ml_dsa_65.seed",
///   "identity_dir": "/var/lib/ciris/identity"
/// }
/// ```
///
/// Both halves are REQUIRED — signing is hybrid end to end or it is not
/// federation signing. Do not mint a second pair under the data dir.
pub fn identity_paths_cli(mut args: impl Iterator<Item = String>) -> anyhow::Result<()> {
    let mut home: Option<String> = None;
    let mut key_id: Option<String> = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--home" => home = args.next(),
            "--key-id" => key_id = args.next(),
            o if o.starts_with("--home=") => home = Some(o["--home=".len()..].to_string()),
            o if o.starts_with("--key-id=") => key_id = Some(o["--key-id=".len()..].to_string()),
            o => anyhow::bail!("unknown identity-paths arg: {o}"),
        }
    }
    let home =
        std::path::PathBuf::from(home.unwrap_or_else(|| config::DEFAULT_CIRIS_HOME.to_string()));
    let key_id = key_id.unwrap_or_else(|| home_key_id(&home));
    let cfg = config::ServerConfig::from_home(home, key_id)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "key_id_alias": cfg.keystore_alias,
            "local_key_path": cfg.seed_path(),
            "local_pqc_key_path": cfg.identity_dir.join("ml_dsa_65.seed"),
            "identity_dir": cfg.identity_dir,
            "note": "ONE federation identity per node. Pass BOTH paths to Engine(...); \
                     signing is hybrid end to end. Do NOT mint a second pair under the \
                     data dir — see CIRISServer#380.",
        }))?
    );
    Ok(())
}

pub async fn run_config_set_cli(mut args: impl Iterator<Item = String>) -> anyhow::Result<()> {
    use anyhow::Context;
    let mut home: Option<String> = None;
    let mut key_id: Option<String> = None;
    let mut reason = "console-cli".to_string();
    let mut key: Option<String> = None;
    let mut value_raw: Option<String> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--home" => home = Some(args.next().context("--home needs a path")?),
            "--key-id" => key_id = Some(args.next().context("--key-id needs a name")?),
            "--reason" => reason = args.next().context("--reason needs a value")?,
            other if other.starts_with("--") => {
                return Err(anyhow::anyhow!("unknown config-set arg: {other}"))
            }
            positional => {
                if key.is_none() {
                    key = Some(positional.to_string());
                } else if value_raw.is_none() {
                    value_raw = Some(positional.to_string());
                } else {
                    return Err(anyhow::anyhow!(
                        "unexpected extra config-set arg: {positional}"
                    ));
                }
            }
        }
    }
    let key = key.context("config set requires <key> (e.g. net.announce_ownership)")?;
    let value_raw = value_raw
        .context("config set requires <json-value> (e.g. true or '[\"108.61.242.236:4242\"]')")?;
    let value = parse_config_value(&value_raw);
    let home =
        std::path::PathBuf::from(home.unwrap_or_else(|| config::DEFAULT_CIRIS_HOME.to_string()));
    let key_id = key_id.unwrap_or_else(|| home_key_id(&home));
    let cfg = config::ServerConfig::from_home(home, key_id)?;
    let entry = run_config_set(cfg, &key, value, &reason).await?;
    println!(
        "✅ config set {} (version {}, authored by {})",
        entry.key, entry.version, entry.updated_by
    );
    println!("{}", serde_json::to_string_pretty(&entry.value)?);
    Ok(())
}

/// `ciris-server config get <key> [--home <path>] [--key-id <name>]` — read the
/// latest-wins `config:*` value from the console.
pub async fn run_config_get_cli(mut args: impl Iterator<Item = String>) -> anyhow::Result<()> {
    use anyhow::Context;
    let mut home: Option<String> = None;
    let mut key_id: Option<String> = None;
    let mut key: Option<String> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--home" => home = Some(args.next().context("--home needs a path")?),
            "--key-id" => key_id = Some(args.next().context("--key-id needs a name")?),
            other if other.starts_with("--") => {
                return Err(anyhow::anyhow!("unknown config-get arg: {other}"))
            }
            positional => {
                if key.is_none() {
                    key = Some(positional.to_string());
                } else {
                    return Err(anyhow::anyhow!(
                        "unexpected extra config-get arg: {positional}"
                    ));
                }
            }
        }
    }
    let key = key.context("config get requires <key> (e.g. net.announce_ownership)")?;
    let home =
        std::path::PathBuf::from(home.unwrap_or_else(|| config::DEFAULT_CIRIS_HOME.to_string()));
    let key_id = key_id.unwrap_or_else(|| home_key_id(&home));
    let cfg = config::ServerConfig::from_home(home, key_id)?;
    match run_config_get(cfg, &key).await? {
        Some(entry) => println!("{}", serde_json::to_string_pretty(&entry.value)?),
        None => eprintln!("(no config for key {key:?})"),
    }
    Ok(())
}

/// Parse a `config set` value: JSON-first (so `'["a:1"]'`→List, `true`→Bool,
/// `7`→I64), with a bare-string fallback.
pub fn parse_config_value(raw: &str) -> ConfigValue {
    match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(v) => serde_json::from_value::<ConfigValue>(v)
            .unwrap_or_else(|_| ConfigValue::Str(raw.to_string())),
        Err(_) => ConfigValue::Str(raw.to_string()),
    }
}


#[cfg(test)]
mod legacy_user_alias_tests {
    /// The client's launch probe (CIRISClient, 0.5.246): `--version` alone is a
    /// version request and prints `ciris-server X.Y.Z`; with any other argument
    /// it is not, so a serve is never mistaken for a probe.
    #[test]
    fn version_is_the_only_argument_and_prints_a_bare_semver() {
        let v = |a: &[&str]| {
            crate::is_version_request(&a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
        };
        assert!(v(&["--version"]));
        assert!(v(&["-V"]));
        assert!(!v(&[]));
        assert!(!v(&["--version", "--home", "/h"]));
        assert!(!v(&["--home", "/h"]));
        let line = crate::version_line();
        let ver = line.strip_prefix("ciris-server ").expect("prefix");
        assert_eq!(ver.split('.').count(), 3, "{line}");
        assert!(
            ver.split('.').all(|p| p.parse::<u64>().is_ok()),
            "no v, no suffix: {line}"
        );
        // The second line names the linked pair, as the lock pins it.
        let sub = crate::substrate_line();
        assert!(
            sub.starts_with("persist ") && sub.contains(", edge ") && sub.contains(", verify "),
            "{sub}"
        );
        assert!(!sub.contains("unknown"), "built from the lock: {sub}");
    }

    use super::legacy_user_alias;

    fn dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "legacy-user-alias-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// A home with no pointer finds its owner key under the name it was minted
    /// with, read-only: the default first, then the agent's, the desktop's and the
    /// server's earlier names. Nothing is written.
    #[test]
    fn a_home_without_a_pointer_finds_its_owner_key_by_its_earlier_name() {
        let d = dir("none");
        assert_eq!(
            legacy_user_alias(&d, "ciris-node-bootstrap-user"),
            "ciris-node-bootstrap-user"
        );

        let d = dir("agent");
        std::fs::write(d.join("ciris-agent-bootstrap-user.backend"), "software").unwrap();
        assert_eq!(
            legacy_user_alias(&d, "ciris-node-bootstrap-user"),
            "ciris-agent-bootstrap-user"
        );

        let d = dir("desktop");
        std::fs::write(d.join("ciris-client-user.ed25519.seed"), [0u8; 32]).unwrap();
        assert_eq!(
            legacy_user_alias(&d, "ciris-node-bootstrap-user"),
            "ciris-client-user"
        );

        let d = dir("default-wins");
        std::fs::write(d.join("ciris-client-user.backend"), "software").unwrap();
        std::fs::write(d.join("ciris-node-bootstrap-user.backend"), "software").unwrap();
        assert_eq!(
            legacy_user_alias(&d, "ciris-node-bootstrap-user"),
            "ciris-node-bootstrap-user"
        );
        assert!(
            !d.join(super::ACTIVE_USER_ALIAS_FILE).exists(),
            "the lookup writes nothing"
        );
    }
}
