//! **First run: a claimed node can verify its owner** (Eric, 2026-12-04: the
//! agent leaves setup only once a binding is in place, and from that moment
//! the owner's emergency command must verify).
//!
//! A claim admits the owner's key record BEFORE the owner binding
//! (`apply_signed_owner_binding`), so there is no instant at which the node
//! names an owner and holds no record to verify that owner's signature with.
//! `signer_refusal` is the read `ciris_server.owner_standing()` answers from.

mod rooms_support;

use ciris_server::auth::ownership::{node_owner, signer_refusal};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_claimed_node_verifies_its_owner_and_an_unclaimed_one_names_none() {
    let a = rooms_support::node("ownerok", 0x73, None).await;
    let owner = node_owner(&a.engine, &a.node_key).await.expect("the owner reading");
    assert_eq!(owner.as_deref(), Some(a.person.as_str()), "the claim's person is the owner");
    assert_eq!(
        signer_refusal(&a.engine, &a.person).await.expect("judged"),
        None,
        "the owner's key record is held, live and covers now"
    );
    // A key this node holds no record of is refused by name, not by error.
    let stranger = ciris_verify_core::edition2::identity_ref(&[0x5a; 32]);
    assert_eq!(
        signer_refusal(&a.engine, &stranger).await.expect("judged"),
        Some("verify_unknown_key")
    );
    let _ = std::fs::remove_dir_all(&a.home);

    let b = rooms_support::node_unclaimed("ownernone", 0x74, None).await;
    assert_eq!(node_owner(&b.engine, &b.node_key).await.expect("the owner reading"), None);
    let _ = std::fs::remove_dir_all(&b.home);
}
