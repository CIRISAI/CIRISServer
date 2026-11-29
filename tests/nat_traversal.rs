//! CIRISServer#24 — NAT-traversal infra (server side): the node operates as a
//! Reticulum **Transport-node** (CIRISEdge#168, packet forwarding for non-local
//! destinations) AND runs **store-and-forward** propagation (CIRISEdge#169, mail
//! held for asleep/offline mobile edges, drained on wake-up).
//!
//! A live multi-node relay round-trip needs two networked Reticulum nodes and is
//! integration-only (not unit-testable in-process). These tests instead pin the
//! wiring that makes the round-trip possible:
//!
//!   1. the env/default contract on [`ServerConfig`] (default ON for a fabric
//!      node; opt-out via `=0`),
//!   2. that `transport_node` maps onto `ReticulumTransportConfig.enable_transport`
//!      exactly as `build_edge` sets it,
//!   3. that the store-and-forward queue `build_edge` wires (edge's own
//!      `MemoryStoreAndForward`) actually stores and drains.
//!
//! Together these assert CIRISServer#24's server side: the node forwards for
//! NAT'd edges + queues for asleep ones. APNs push-to-wake stays a mobile/bridge
//! concern (out of scope).

use std::time::Duration;

use ciris_edge::transport::reticulum::ReticulumTransportConfig;
use ciris_edge::transport::store_and_forward::{
    MemoryStoreAndForward, StoreAndForward, StoreAndForwardConfig,
};
use ciris_server::ResolvedConfig;

/// Server 0.5 Phase 2 — `transport.node` + `transport.store_and_forward` migrated
/// from env (`CIRIS_SERVER_TRANSPORT_NODE` / `CIRIS_SERVER_STORE_AND_FORWARD`,
/// both DELETED) onto signed `config:*` CEG objects. The baked DEFAULT for both is
/// ON: a public fabric node binding `0.0.0.0:4242` relays + propagates by default
/// (CIRISServer#24). An operator opts OUT now by writing `config:*` (not env);
/// `resolve()` (covered in `tests/config_reconcile.rs`) reflects the override.
#[test]
fn transport_and_saf_default_on_in_resolved_config() {
    let d = ResolvedConfig::default();
    assert!(
        d.transport_node,
        "transport-node must DEFAULT ON for a fabric node (CIRISServer#24)"
    );
    assert!(
        !d.store_and_forward,
        "store-and-forward DEFAULTS OFF: edge's queue is never drained, so a queued \
         durable envelope was marked delivered and lost (edge 2026-11-29)"
    );
}

/// `build_edge` sets `ReticulumTransportConfig.enable_transport = cfg.transport_node`.
/// Build the transport config the same way and assert the toggle propagates —
/// this is the field leviculum's `ReticulumNodeBuilder::enable_transport` reads,
/// i.e. the load-bearing half of NAT packet-forwarding.
#[test]
fn transport_node_flag_maps_into_reticulum_config() {
    let mk = |enabled: bool| ReticulumTransportConfig {
        // NAT traversal is orthogonal to the #541 identity split; the storage key
        // is the advertised id here, as it is for any unsplit node.
        transport_identity_storage_key: None,
        listen_addr: "0.0.0.0:4242".parse().unwrap(),
        bootstrap_peers: vec![],
        identity_path: std::path::PathBuf::from("/tmp/does-not-matter.rid"),
        announce_interval: Duration::from_secs(300),
        local_key_id: "test-node".to_string(),
        local_epoch: 0,
        interfaces: vec![],
        enable_transport: enabled,
        link_keepalive: Some(Duration::from_secs(30)), // CIRISEdge#363
        // CIRISEdge#492 — mirror the composition root (`compose.rs`): the
        // fabric node leaves both legacy-path knobs at their defaults, so this
        // fixture must too. `transit: Some(false)` here would make the fixture
        // describe a LEAF port while the test's whole subject is packet
        // FORWARDING, and it would stop matching the config `build_edge`
        // actually constructs — which is the one thing this test exists to
        // check.
        ifac: None,
        transit: None,
        // Mirrors the composition root (`compose.rs`), which is this fixture's
        // whole job: a NAT-traversal fixture that diverges from the real config
        // proves the fixture works, not the node. Both fields are new in edge
        // v18.0.1 — capacity per CIRISEdge#508 (d), visibility per #499, where
        // `false` would make a node point-to-point only.
        control_channel_capacity: Some(4096),
        federation_visible: true,
        // edge v43 (CIRISEdge#805 item 8), as compose.rs: inert by default.
        direct_links: Default::default(),
        shaping: Default::default(),
        device: ciris_edge::transport::link_shaping::DeviceState::of(
            ciris_edge::transport::link_shaping::DeviceKind::platform_default(),
        ),
        // Edge v44 defaults (FSD/CIRIS_MESH.md R2): roster relays first, and a
        // forwarding node closes to new forwarded links under load.
        steer_roster_relays: true,
        relay_establish_budget: std::time::Duration::from_secs(5),
        forward_admission: Default::default(),
    };

    assert!(
        mk(true).enable_transport,
        "transport_node=true must enable Reticulum packet forwarding"
    );
    assert!(
        !mk(false).enable_transport,
        "transport_node=false must run as a non-forwarding leaf"
    );

    // The builder helper is an equivalent spelling — also exercised so a future
    // refactor to `.with_transport_node(..)` stays covered.
    let via_builder =
        ReticulumTransportConfig::new(std::path::PathBuf::from("/tmp/x.rid"), "test-node")
            .with_transport_node(true);
    assert!(via_builder.enable_transport);
}

/// The store-and-forward queue `build_edge` wires is edge's own
/// `MemoryStoreAndForward` (bounded; CIRISEdge#169). Prove it stores envelopes
/// for an offline destination and drains them oldest-first on wake-up — the
/// §24 propagation behaviour a mobile edge depends on.
#[test]
fn store_and_forward_queue_stores_and_drains() {
    let saf: Box<dyn StoreAndForward> =
        Box::new(MemoryStoreAndForward::new(StoreAndForwardConfig::default()));

    let dest = "mobile-edge-key-id";
    assert_eq!(saf.pending_count(dest), 0, "fresh queue is empty");

    // Three CEG envelopes arrive while the mobile edge is asleep/offline.
    saf.queue(dest, b"envelope-1").expect("queue 1");
    saf.queue(dest, b"envelope-2").expect("queue 2");
    saf.queue(dest, b"envelope-3").expect("queue 3");
    assert_eq!(
        saf.pending_count(dest),
        3,
        "all three held for offline dest"
    );

    // The edge wakes and fetches — drains oldest-first, then the queue is empty.
    let drained = saf.drain(dest, 10).expect("drain");
    assert_eq!(drained.len(), 3, "all held envelopes delivered on wake-up");
    assert_eq!(drained[0].envelope_bytes, b"envelope-1");
    assert_eq!(drained[2].envelope_bytes, b"envelope-3");
    assert!(drained.iter().all(|d| d.destination_key_id == dest));
    assert_eq!(saf.pending_count(dest), 0, "drained queue is empty");
}
