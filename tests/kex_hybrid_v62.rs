//! 0.6 rev 16 — the release gate `kex`, rebuilt on edge 47 / persist 62.
//!
//! The node's key exchange is HYBRID (X-Wing: ML-KEM-768 + X25519) and fails
//! closed, and the person's device occurrence carries its
//! `room_binding_xwing_pubkey`:
//!
//! 1. A node started by the server (`MeshRuntime::start`) publishes a route row
//!    whose `transit_xwing_pubkey` is 1216 bytes (ML-KEM-768 1184 + X25519 32)
//!    and is the public half of the transit key the server keeps in edge custody
//!    (`<identity>/transit.xwing.seed`, `StaticKeySource::EdgeCustody`).
//! 2. An encapsulation to the PUBLISHED key decapsulates with the node's static
//!    key to the same 32-byte secret.
//! 3. Fails closed: a ciphertext with its ML-KEM part changed, or its X25519 part
//!    changed, decapsulates to a DIFFERENT secret (X-Wing's implicit rejection:
//!    no shared key, so no session); an encapsulation to the published key with
//!    either half replaced does not reach the node's secret. Both halves bind.
//! 4. The person's device occurrence (`RoomsHost::ensure_device_occurrence`),
//!    read back with persist's `ask::seats::devices_of`, carries
//!    `room_binding_xwing_pubkey`, 1216 bytes, a valid X-Wing key.
//!
//! What this does not run: edge's full `CTKX` v2 link handshake
//! (`mesh::handshake`), which needs a `rand` 0.8 RNG this crate does not depend
//! on. The handshake's KEM is the X-Wing key proved here.
//!
//! `cargo test --test kex_hybrid_v62 -- --nocapture --test-threads=1`

mod rooms_support;

use ciris_crypto::xwing::{
    XWingPublicKey, XWING_CIPHERTEXT_LEN, XWING_ML_KEM_768_PUBLIC_KEY_LEN, XWING_PUBLIC_KEY_LEN,
    XWING_X25519_PUBLIC_KEY_LEN,
};
use ciris_edge::mesh::keys::StaticKeySource;
use ciris_edge::store_port::RouteAnswer;
use std::net::{SocketAddr, TcpListener};

fn free_port() -> u16 {
    for _ in 0..200 {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let p = l.local_addr().unwrap().port();
        if (20000..60000).contains(&p) {
            return p;
        }
    }
    panic!("no free port");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_nodes_kex_is_hybrid_and_fails_closed_and_the_device_carries_its_binding_key() {
    let listen: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let a = rooms_support::node("kex", 0x6b, Some((listen, Vec::new()))).await;
    a.claimed.as_ref().expect("the node is claimed");
    let mesh = a.mesh.clone().expect("the mesh started");

    // 1. The published route's transit key, and the key the server holds.
    let route = match mesh.route_of(&a.node_key).await.expect("route_of") {
        RouteAnswer::Usable { route, .. } => route,
        other => panic!("the node's own route is not usable: {other:?}"),
    };
    let published: [u8; XWING_PUBLIC_KEY_LEN] = *route.transit_xwing_pubkey;
    assert_eq!(published.len(), 1216);
    assert_eq!(XWING_ML_KEM_768_PUBLIC_KEY_LEN + XWING_X25519_PUBLIC_KEY_LEN, 1216);
    let pk = XWingPublicKey::from_bytes(&published).expect("the published key is an X-Wing key");
    assert_eq!(pk.ml_kem_768().len(), 1184, "the ML-KEM-768 half");
    assert_eq!(pk.x25519().len(), 32, "the X25519 half");
    let seed = a.home.join("identity").join("transit.xwing.seed");
    assert!(seed.exists(), "the transit seed is in edge custody at {}", seed.display());
    let node_static = StaticKeySource::EdgeCustody { path: seed }.resolve().expect("resolve the transit key");
    assert_eq!(node_static.public(), published, "the route publishes the key the node holds");

    // 2. Encapsulate to the published key; the node decapsulates the same secret.
    let (ct, ss) = pk.encapsulate().expect("encapsulate");
    assert_eq!(ct.len(), XWING_CIPHERTEXT_LEN);
    let got = node_static.decap(&ct).expect("decap");
    assert_eq!(*got, *ss, "the node derives the initiator's secret");

    // 3. Fails closed. The ciphertext is ML-KEM-768 (1088) || X25519 (32).
    for (half, at) in [("ML-KEM", 10usize), ("X25519", XWING_CIPHERTEXT_LEN - 5)] {
        let mut bad = ct;
        bad[at] ^= 0x40;
        let other = node_static.decap(&bad).expect("a well-formed ciphertext decapsulates");
        assert_ne!(*other, *ss, "a ciphertext with its {half} part changed yields no shared key");
    }
    // A key with either half replaced: the initiator's secret is not the node's.
    let other_key = ciris_crypto::xwing::XWingSecretKey::from_seed([0x99; 32]).public_key();
    for (half, swapped) in [
        ("ML-KEM", XWingPublicKey::from_halves(other_key.ml_kem_768(), pk.x25519()).unwrap()),
        ("X25519", XWingPublicKey::from_halves(pk.ml_kem_768(), other_key.x25519()).unwrap()),
    ] {
        let (ct2, ss2) = swapped.encapsulate().expect("encapsulate");
        let got2 = node_static.decap(&ct2).expect("decap");
        assert_ne!(*got2, *ss2, "a published key with its {half} half replaced reaches no shared key");
    }
    println!("transit key {} bytes; secret agrees; each half binds", published.len());

    // 4. The device occurrence carries room_binding_xwing_pubkey.
    let device = a.rooms.ensure_device_occurrence(&a.pen).await.expect("device occurrence");
    let dir = a.engine.federation_directory();
    let devices = ciris_persist::ask::seats::devices_of(dir.as_ref(), &a.person, false)
        .await
        .expect("devices_of");
    let d = devices
        .iter()
        .find(|d| d.key == device)
        .unwrap_or_else(|| panic!("the device {device} is not among {devices:?}"));
    let bind = d.room_binding_xwing_pubkey.as_ref().expect("the occurrence carries room_binding_xwing_pubkey");
    assert_eq!(bind.len(), 1216, "room_binding_xwing_pubkey is 1216 bytes");
    let bk = XWingPublicKey::from_bytes(bind).expect("an X-Wing key");
    assert_eq!(bk.ml_kem_768().len() + bk.x25519().len(), 1216);
    assert_ne!(bind.as_slice(), &published[..], "the room binding key is not the transit key");
    println!("device {device}: room_binding_xwing_pubkey {} bytes", bind.len());

    mesh.shutdown(std::time::Duration::from_secs(5)).await;
    let _ = std::fs::remove_dir_all(&a.home);
}
