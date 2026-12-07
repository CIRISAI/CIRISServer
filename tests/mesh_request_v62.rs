//! 0.6 rev 18: a signed edge request round-trips between two nodes on edge
//! v47.0.0, through the server's own `MeshConfig.signer` / `.verifier`.
//!
//! The members are the ones edge's request door (and so its device-join door,
//! and the bulk sender edge 47.0.1 adds) checks every request with:
//! `mesh_runtime::EngineSigner` (the node's engine composite signer) and
//! `mesh_runtime::RecordVerifier` (Verify's `check_key_record` +
//! `verify_row_statement` on the sender's self-signed `key:record`, then the
//! record key's composite verify over the preimage). Neither goes through
//! persist's `verify_composite_via_directory`.
//!
//! Edge answers a request whose proof fails with nothing (`mesh_request_bad_proof`,
//! silent), so a request that comes back answered by B's handler, naming A's
//! key as the verified sender, is the proof both members are real.
//!
//! `timeout 600 cargo test --test mesh_request_v62 -- --nocapture --test-threads=1`

mod rooms_support;

use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use ciris_edge::mesh::frame::Status;
use ciris_edge::mesh::node::{IncomingRequest, RequestHandler};

/// A kind no edge core or server code registers.
const ECHO_KIND: u32 = 0x7e57;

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

/// Answers with the sender key id the door's verifier returned, then the payload.
struct Echo;

#[async_trait]
impl RequestHandler for Echo {
    async fn handle(&self, req: IncomingRequest) -> (Status, Vec<u8>) {
        let mut out = req.sender_key_id.into_bytes();
        out.push(b'\n');
        out.extend_from_slice(&req.payload);
        (Status::Ok, out)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_signed_request_round_trips_between_two_nodes() {
    let al: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let mut pb = free_port();
    while pb == al.port() {
        pb = free_port();
    }
    let bl: SocketAddr = format!("127.0.0.1:{pb}").parse().unwrap();
    let a = rooms_support::node("ra", 0x81, Some((al, Vec::new()))).await;
    let b = rooms_support::node("rb", 0x82, Some((bl, vec![al]))).await;
    let (ma, mb) = (a.mesh.clone().expect("A's mesh"), b.mesh.clone().expect("B's mesh"));

    // B serves the echo kind.
    {
        let g = mb.handle().await;
        g.as_ref().expect("B's handle").on_request(ECHO_KIND, Arc::new(Echo));
    }

    let b_kid = ciris_verify_core::edition2::identity_ref_thumbprint(&b.node_key)
        .expect("B's node key is an identity-ref");
    let target = mb.destination();
    let payload = b"rev 18 signed request".to_vec();

    // A's route row reaches B through replication; retry until B's door can
    // read A's key (it reads it from the request itself) and a link is keyed.
    let mut last = String::new();
    let mut answered = None;
    for _ in 0..40 {
        let got = {
            let g = ma.handle().await;
            let h = g.as_ref().expect("A's handle");
            h.request(target, &b_kid, ECHO_KIND, payload.clone(), Duration::from_secs(10))
                .await
        };
        match got {
            Ok(ans) => {
                answered = Some(ans);
                break;
            }
            Err(e) => {
                last = format!("{e:?}");
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        }
    }
    let (status, body) = answered.unwrap_or_else(|| {
        panic!(
            "A's signed request was never answered (last: {last}); B's counters {:?}",
            mb.metrics_totals()
        )
    });
    assert_eq!(status, Status::Ok, "B's handler served it");
    let text = String::from_utf8(body).expect("utf8");
    let (sender, echoed) = text.split_once('\n').expect("sender line");
    assert_eq!(
        sender, a.node_key,
        "B's door verified the proof as A's node key (RecordVerifier over A's key:record)"
    );
    assert_eq!(echoed.as_bytes(), &payload[..]);
    let bad = mb
        .metrics_totals()
        .get(ciris_edge::mesh::request::TOKEN_BAD_PROOF)
        .copied()
        .unwrap_or(0);
    assert_eq!(bad, 0, "no proof was refused on B");
    println!("signed request answered; sender {sender}");

    ma.shutdown(Duration::from_secs(5)).await;
    mb.shutdown(Duration::from_secs(5)).await;
}
