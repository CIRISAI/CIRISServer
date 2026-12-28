//! 0.6 rev 15: an agent's amendment profile, the kernel's answer
//! (`ciris_kernel::amendment::profile`, kernel 0.6.2 through persist's
//! `present::k5`), and the profile digest
//! SHA-256(CDE(["CEG-profile/2", [-16, d0], .., [-16, dn]])).
//!
//! The kernel cases run over rows mapped to the kernel's accessors with a
//! fixed seat table (the conferrer `wa` at head `H`): persist 62.0.2's
//! `deferral_response` producer names no `refs.head`, and its seat reading
//! (`deferral_seat_at`) is not public, so an anchored chain cannot be built
//! from rows on a node yet (the last test shows what real rows give).
//!
//! `cargo test --test amendment_profile -- --test-threads=1`

mod rooms_support;

use ciris_persist::present::k5::amendment::Kind;
use ciris_persist::present::k5::seat::DeferralSeat;
use ciris_server::amendment_profile::{profile_json, profile_sha256, ARow, HeldSeats, Id};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};

const AGENT: &str = "agent-key";
const WA: &str = "wa-key";
const HEAD: Id = [0xee; 32];

fn id(n: u8) -> Id {
    [n; 32]
}

fn h(i: Id) -> String {
    hex::encode(i)
}

fn seats() -> HeldSeats {
    let mut s = HeldSeats::default();
    s.0.insert((HEAD, WA.to_owned()), Ok(DeferralSeat::Conferrer));
    s
}

fn response(n: u8, approved: bool, digest: Option<Id>) -> ARow {
    ARow {
        id: id(n),
        kind: Kind::Response,
        signer: WA.to_owned(),
        subject: Some(AGENT.to_owned()),
        digest,
        authorized_by: None,
        prev: None,
        approved,
        head: Some(HEAD),
    }
}

fn amendment(n: u8, digest: Id, by: u8, prev: Option<u8>) -> ARow {
    ARow {
        id: id(n),
        kind: Kind::Amendment,
        signer: AGENT.to_owned(),
        subject: Some(AGENT.to_owned()),
        digest: Some(digest),
        authorized_by: Some(id(by)),
        prev: prev.map(id),
        approved: false,
        head: None,
    }
}

fn row<'a>(p: &'a Value, n: u8) -> &'a Value {
    &p["rows"][h(id(n))]
}

/// The profile digest against the Constitution's known answers
/// (CIRISConstitution 233d1981 `formal/admission/digest_vectors.json`,
/// "profile": links SHA-256("base template manifest"), ("amendment one"),
/// ("amendment two")).
#[test]
fn the_profile_digest_matches_the_constitutions_known_answers() {
    let d = |s: &str| -> Id { Sha256::digest(s.as_bytes()).into() };
    let (base, one, two) = (d("base template manifest"), d("amendment one"), d("amendment two"));
    assert_eq!(
        profile_sha256(&[base]).as_deref(),
        Some("4b54dc7f68686f6f65f3e8765e5ad938fd2b8f5159c907b9c793a7b0f2af2463")
    );
    assert_eq!(
        profile_sha256(&[base, one, two]).as_deref(),
        Some("cca8198ffad53830787479f97578b1282713fca942a0f1c342950665cb52d309")
    );
    assert_eq!(
        profile_sha256(&[base, two, one]).as_deref(),
        Some("27ab8190b4c6e6d6568f86ac87e44c7055a3cd8f23f08769cc82caadae49c69c"),
        "another order, another digest"
    );
    assert_eq!(profile_sha256(&[]), None, "an empty chain has no digest");
}

/// One anchored chain of two: base A1 (approved by R1 with d1), A2 naming A1
/// (approved by R2 with d2).
#[test]
fn an_anchored_chain_of_two() {
    let (d1, d2) = (id(0xd1), id(0xd2));
    let rows = vec![
        response(0x11, true, Some(d1)),
        response(0x12, true, Some(d2)),
        amendment(0xa1, d1, 0x11, None),
        amendment(0xa2, d2, 0x12, Some(0xa1)),
    ];
    let p = profile_json(&rows, AGENT, &seats());
    println!("{}", serde_json::to_string_pretty(&p).unwrap());
    assert_eq!(p["state"], "anchored");
    assert_eq!(p["undecided_on"], Value::Null);
    assert_eq!(p["chain"], json!([h(id(0xa1)), h(id(0xa2))]), "base first");
    assert_eq!(p["digests"], json!([h(d1), h(d2)]));
    assert_eq!(p["profile_sha256"], json!(profile_sha256(&[d1, d2]).unwrap()));
    for n in [0xa1, 0xa2] {
        assert_eq!(row(&p, n), &json!({"answer": "counted", "reason": null, "waits_on": null}));
    }
    assert_eq!(p["rows"].as_object().unwrap().len(), 2, "rows lists the agent's amendments only");
}

/// Two amendments on one response, both bases: contested, both
/// `profile_contested`, an empty chain (the shipped template alone).
#[test]
fn two_amendments_on_one_response_are_contested() {
    let d1 = id(0xd1);
    let rows = vec![
        response(0x11, true, Some(d1)),
        amendment(0xa1, d1, 0x11, None),
        amendment(0xa2, d1, 0x11, None),
    ];
    let p = profile_json(&rows, AGENT, &seats());
    println!("{}", serde_json::to_string_pretty(&p).unwrap());
    assert_eq!(p["state"], "contested");
    assert_eq!(p["chain"], json!([]));
    assert_eq!(p["profile_sha256"], Value::Null);
    for n in [0xa1, 0xa2] {
        assert_eq!(row(&p, n), &json!({"answer": "refused", "reason": "profile_contested", "waits_on": null}));
    }
}

/// An amendment citing a rejection: `identity_amendment_unauthorized`.
#[test]
fn an_amendment_citing_a_rejection_is_unauthorized() {
    let d1 = id(0xd1);
    let rows = vec![response(0x11, false, None), amendment(0xa1, d1, 0x11, None)];
    let p = profile_json(&rows, AGENT, &seats());
    println!("{p}");
    assert_eq!(row(&p, 0xa1)["reason"], "identity_amendment_unauthorized");
    assert_eq!(row(&p, 0xa1)["answer"], "refused");
    assert_eq!(p["state"], "unanchored");
}

/// An amendment whose digest is not the one the response approves:
/// `amendment_digest_mismatch`.
#[test]
fn a_digest_mismatch_is_refused() {
    let rows = vec![response(0x11, true, Some(id(0xd1))), amendment(0xa1, id(0xd9), 0x11, None)];
    let p = profile_json(&rows, AGENT, &seats());
    println!("{p}");
    assert_eq!(row(&p, 0xa1)["reason"], "amendment_digest_mismatch");
    assert_eq!(p["state"], "unanchored");
}

/// A link whose `prev` is not held waits on it (and the held base still
/// anchors the profile).
#[test]
fn an_unheld_prev_waits() {
    let (d1, d2) = (id(0xd1), id(0xd2));
    let rows = vec![
        response(0x11, true, Some(d1)),
        response(0x12, true, Some(d2)),
        amendment(0xa1, d1, 0x11, None),
        amendment(0xa3, d2, 0x12, Some(0x77)),
    ];
    let p = profile_json(&rows, AGENT, &seats());
    println!("{}", serde_json::to_string_pretty(&p).unwrap());
    assert_eq!(row(&p, 0xa3), &json!({"answer": "waits", "reason": null, "waits_on": h(id(0x77))}));
    assert_eq!(p["chain"], json!([h(id(0xa1))]));
    assert_eq!(p["state"], "anchored");
}

/// A response whose head the seat reading has not got: the amendment waits
/// on the head, and the profile is undecided on it.
#[test]
fn a_head_not_read_leaves_the_profile_undecided() {
    let d1 = id(0xd1);
    let rows = vec![response(0x11, true, Some(d1)), amendment(0xa1, d1, 0x11, None)];
    let p = profile_json(&rows, AGENT, &HeldSeats::default());
    println!("{p}");
    assert_eq!(p["state"], "undecided");
    assert_eq!(p["undecided_on"], h(HEAD));
    assert_eq!(row(&p, 0xa1)["waits_on"], h(HEAD));
}

/// Real rows on a node (persist 62.0.2's producers, through the server's
/// deferral door): the request, the owner's approval and the agent's base
/// amendment are read back, mapped, and handed to the kernel. Persist
/// 62.0.3's `deferral_response` names the request as its `refs.head`, so the
/// approval is seated and the amendment counts (the gap 62.0.2 left is closed).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_rows_on_a_node() {
    use ciris_server::agent_deferral as d;
    let a = rooms_support::node("profile", 0x5e, None).await;
    a.claimed.as_ref().expect("the node is claimed");
    let amendment_digest = "cd".repeat(32);
    let req = d::emit_deferral_request(&a.engine, "deferral-p", &"22".repeat(32)).await.expect("request");
    let resp = d::sign_deferral_response(&a.engine, &a.pen, &req, true, Some(&amendment_digest))
        .await
        .expect("approval");
    let am1 = d::emit_identity_amendment(&a.engine, &amendment_digest, &resp, None).await.expect("amendment");
    let agent = d::own_identity(&a.engine).await.expect("identity");
    let p = ciris_server::amendment_profile::amendment_profile(&a.engine, &agent).await.expect("profile");
    println!("{}", serde_json::to_string_pretty(&p).unwrap());
    assert_eq!(p["rows"].as_object().unwrap().len(), 1, "{p}");
    assert_eq!(p["rows"][&am1]["answer"], "counted", "{p}");
    assert!(p["rows"][&am1]["reason"].is_null(), "{p}");
    assert_eq!(p["state"], "anchored", "{p}");
    let got = d::deferral_rows(&a.engine, &[resp.clone()]).await.unwrap();
    println!("the approval as held: {}", got[0]);

    // An amendment IN THE AGENT'S NAME by a key that is not the agent's (here
    // its owner's) is not the agent's word, whatever the door does with it.
    let raw = |hex: &str| <[u8; 32]>::try_from(hex::decode(hex).unwrap()).unwrap();
    let forged = ciris_persist::ask::produce::Pen { kid: a.pen.pen.kid, iss: agent.clone() };
    let draft = ciris_persist::ask::produce::identity_amendment(
        &forged,
        &raw(&amendment_digest),
        &raw(&resp),
        Some(&raw(&am1)),
        ciris_persist::ask::produce::DeferralCell::Steward,
        u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap(),
    )
    .expect("draft");
    let signed = a.pen.sign(&draft).await.expect("signed");
    let put = a.engine.put_edition2_statement(&signed, None).await;
    println!("an amendment by a key that is not the agent's: {put:?}");
    let after = ciris_server::amendment_profile::amendment_profile(&a.engine, &agent).await.expect("profile");
    assert_eq!(after, p, "nothing it says changes the agent's profile");
    let _ = std::fs::remove_dir_all(&a.home);
}
