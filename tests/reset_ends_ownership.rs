//! **After a Reset the device stays unclaimed until somebody claims it**
//! (CIRISServer#1092; the owner's ruling of 2026-12-22: "one resets so you can
//! re-run first run").
//!
//! The reset signs the end of every owner binding of the node with the
//! owner's key (`owner_binding_ends::sign_ends`, persist's
//! `revoke_owner_binding`), keeps the ends in the home, and the next start
//! puts them in the cleared store (`owner_binding_ends::settle_once`). These
//! tests drive that with two stores: the reset node, and the owner's other
//! node, which still holds the old binding and hands it back.
//!
//! The persons and nodes are invented; every key is drawn fresh.

use std::sync::Arc;

use ciris_persist::prelude::{Engine, LocalSigner};
use ciris_server::agent_places as places;
use ciris_server::auth::ownership::{
    agents_owned_by, apply_signed_owner_binding, build_signed_owner_binding, node_owner, owner_reading_of, person_iref,
    person_key_record, OWNER_BINDING_INFRA_SCOPES,
};
use ciris_server::identity::{
    hardware_user_local_signer, mint_user_identity, read_carried_key_record, ActiveAlias, UserIdentityBackend,
};
use ciris_server::owner_binding_ends::{self as ends, AgentEnds, Settle};

const ALIAS: &str = "reset-person";

fn scopes() -> Vec<String> {
    OWNER_BINDING_INFRA_SCOPES.iter().map(|s| (*s).to_owned()).collect()
}

fn rand_bytes() -> [u8; 32] {
    let mut b = [0u8; 32];
    ciris_crypto::random::fill(&mut b).expect("rng");
    b
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0)
}

/// A folder of its own under the system temp dir, removed on drop.
struct TempDir(std::path::PathBuf);
impl TempDir {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!("reset-ends-{}", hex::encode(&rand_bytes()[..8])));
        std::fs::create_dir_all(&p).expect("temp dir");
        Self(p)
    }
    fn path(&self) -> std::path::PathBuf {
        let p = self.0.join("user");
        std::fs::create_dir_all(&p).expect("seed dir");
        p
    }
    fn home(&self) -> std::path::PathBuf {
        let p = self.0.join("home");
        std::fs::create_dir_all(&p).expect("home");
        p
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A person (alice, bob) minted the one way a first record is made.
async fn person() -> (TempDir, LocalSigner, Vec<u8>, String) {
    let dir = TempDir::new();
    mint_user_identity(UserIdentityBackend::Software, ALIAS, None, dir.path(), ActiveAlias::Adopt)
        .await
        .expect("mint the person");
    let record = read_carried_key_record(&dir.path(), ALIAS).expect("read").expect("the first record");
    let signer = hardware_user_local_signer(UserIdentityBackend::Software, ALIAS, dir.path())
        .await
        .expect("re-open the person");
    let iref = person_iref(&signer).await.expect("iref");
    (dir, signer, record, iref)
}

/// A node key, kept so the "reset" node can be opened again on the same key.
fn node_signer() -> Arc<LocalSigner> {
    let key = ed25519_dalek::SigningKey::from_bytes(&rand_bytes());
    let key_id = ciris_persist::federation::key_id::derive_key_id("node", key.verifying_key().as_bytes());
    let pqc = Arc::new(
        ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&rand_bytes(), format!("{key_id}-pqc")).expect("ML-DSA seed"),
    );
    Arc::new(LocalSigner::from_parts(key, key_id.clone(), Some(pqc), Some(format!("{key_id}-pqc"))))
}

/// A fresh store for `signer`'s node holding its own key record, as a node
/// holds after its start (a reset node's store is this again).
async fn store_for(signer: &Arc<LocalSigner>) -> (Arc<Engine>, String) {
    let engine = Arc::new(Engine::with_signer(Arc::clone(signer), "sqlite::memory:").await.expect("engine"));
    let node = node_record(&engine, signer).await;
    (engine, node)
}

/// The node's own key record, put into the store `engine` is on.
async fn node_record(engine: &Engine, signer: &Arc<LocalSigner>) -> String {
    let key = ciris_persist::federation::edition2::produce::composite_public_key(signer).await.expect("node key");
    let draft = ciris_persist::ceremony::key_record_draft(&key, &["node"], now_ms(), None, None).expect("draft");
    let sig = signer.sign_composite(&draft.sig_structure).await.expect("sign");
    engine.put_edition2_statement(&draft.assemble(sig), None).await.expect("the node's key record");
    ciris_verify_core::edition2::identity_ref(&ciris_verify_core::edition2::thumbprint(&key))
}

/// A home where an agent runs too: the agent's engine opened the store, the
/// node's was split off it, and `who` claimed the node. The agent's engine and
/// the two keys, the node's and the agent's.
async fn home_with_agent(agent: &Arc<LocalSigner>, dir: &TempDir, who: &LocalSigner, record: &[u8]) -> (Arc<Engine>, String, String) {
    let engine = Arc::new(Engine::with_signer(Arc::clone(agent), "sqlite::memory:").await.expect("engine"));
    engine.register_self_federation_key("agent", None, None).await.expect("the agent's key record");
    let signer = node_signer();
    let node_engine = engine.try_split_node_engine(Arc::clone(&signer)).expect("the node's engine on the store");
    let node = node_record(&node_engine, &signer).await;
    claim(&node_engine, &node, dir, who, record).await;
    let key = engine.local_derived_key_id().await.expect("the agent's key");
    (engine, node, key)
}

/// The claim, as the command line makes it: drafted in an empty store with
/// the record carried beside the key, applied on the node.
async fn claim(t: &Engine, node: &str, dir: &TempDir, who: &LocalSigner, record: &[u8]) {
    claim_at(t, node, dir, who, record, "federation").await;
}

/// [`claim`] at a placement: `self` as a first claim makes it, `federation`
/// as announcing adds (an announced node has both).
async fn claim_at(t: &Engine, node: &str, dir: &TempDir, who: &LocalSigner, record: &[u8], scope: &str) {
    let drafting = Engine::with_signer_pre_genesis(
        Arc::new(hardware_user_local_signer(UserIdentityBackend::Software, ALIAS, dir.path()).await.expect("pen")),
        "sqlite::memory:",
    )
    .await
    .expect("scratch");
    person_key_record(&drafting, who, Some(record)).await.expect("carried record");
    let binding = build_signed_owner_binding(&drafting, who, node, &scopes(), scope).await.expect("binding");
    apply_signed_owner_binding(t, node, scope, Default::default(), &binding).await.expect("the claim");
}

/// Every statement `from` holds, put into `to` (twice, so one that waits on
/// another finds it the second time), as replication carries them.
async fn carry(from: &Engine, to: &Engine) {
    let dir = from.federation_directory();
    let ids = dir.edition2_statement_ids_since(None, 100_000).await.expect("statement index");
    for _ in 0..2 {
        for id in &ids {
            let raw: [u8; 32] = hex::decode(id).expect("hex").try_into().expect("32 bytes");
            let Some(s) = dir.edition2_statement(&raw).await.expect("read") else { continue };
            if to.put_edition2_statement(&s, None).await.is_err() {
                let _ = to.submit_voice(&s).await;
            }
        }
    }
}

fn binding_ids(e: &ends::Ends) -> Vec<ciris_persist::federation::edition2::names::RowId> {
    e.bindings
        .iter()
        .map(|h| ciris_persist::federation::edition2::names::RowId(hex::decode(h).unwrap().try_into().unwrap()))
        .collect()
}

/// The world before the reset: alice owns node N; her other node U holds
/// every row of N's (the old binding among them).
struct World {
    alice_dir: TempDir,
    alice: LocalSigner,
    alice_record: Vec<u8>,
    a: String,
    n_signer: Arc<LocalSigner>,
    node: String,
    other: Arc<Engine>,
    ends: ends::Ends,
    home: TempDir,
}

/// Claim, then the reset: the ends are signed with alice's key, kept in the
/// home, and the store is cleared (a new store on the same node key).
async fn reset_world() -> (World, Arc<Engine>) {
    let (alice_dir, alice, alice_record, a) = person().await;
    let n_signer = node_signer();
    let (t, node) = store_for(&n_signer).await;
    claim(&t, &node, &alice_dir, &alice, &alice_record).await;
    assert_eq!(node_owner(&t, &node).await.expect("reading"), Some(a.clone()), "premise: alice owns N");
    let (other, _u) = store_for(&node_signer()).await;
    carry(&t, &other).await;

    let signed = ends::sign_ends(&t, &alice, &node).await.expect("sign").expect("N had an owner");
    assert_eq!(signed.owner, a);
    assert_eq!(signed.bindings.len(), 1, "one binding of N by alice");
    assert_eq!(signed.statements.len(), 1);
    let home = TempDir::new();
    ends::save(&home.home(), &signed).expect("kept in the home");
    // The reset clears the store: N starts on an empty one.
    let (t2, node2) = store_for(&n_signer).await;
    assert_eq!(node2, node);
    (
        World { alice_dir, alice, alice_record, a, n_signer, node, other, ends: signed, home },
        t2,
    )
}

/// A reset, then a start with the old binding arriving from alice's other
/// node: N stays unclaimed, and once the end has concluded the file goes.
/// The other node, given the end, no longer counts N as alice's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_a_reset_the_old_binding_coming_back_leaves_the_node_unclaimed() {
    let (w, t2) = reset_world().await;
    let home = w.home.home();
    // The start, before the mesh: the binding and its end are put together,
    // so the end concludes at once and the node is unowned (round 5).
    assert_eq!(ends::settle_once(&t2, &home).await, Settle::Done, "the end concludes at the first start");
    assert_eq!(node_owner(&t2, &w.node).await.expect("reading"), None);

    // The old binding comes back over the mesh.
    carry(&w.other, &t2).await;
    assert_eq!(node_owner(&t2, &w.node).await.expect("reading"), None, "no flash: still unclaimed");
    assert!(ciris_server::auth::bootstrap::is_first_run(&t2).await, "no ROOT: first-time setup");
    // Persist's own reading over the old binding names no owner: the end stands.
    assert_eq!(owner_reading_of(t2.federation_directory().as_ref(), &w.node, &binding_ids(&w.ends)).await, Ok(None));
    assert!(!home.join(ends::FILE).exists(), "the file is dropped once they have");
    assert_eq!(node_owner(&t2, &w.node).await.expect("reading"), None);

    // The end reaches alice's other node: it no longer counts N as hers.
    carry(&t2, &w.other).await;
    assert_eq!(
        owner_reading_of(w.other.federation_directory().as_ref(), &w.node, &binding_ids(&w.ends)).await,
        Ok(None),
        "the other node reads the old binding as ended"
    );
    let owned = format!(
        "{:?}",
        ciris_persist::ask::audience::owned_nodes(w.other.federation_directory().as_ref(), &w.a.clone()).await
    );
    assert!(!owned.contains(&w.node), "alice's other node no longer lists N: {owned}");
}

/// The same person claims again after the reset and owns the node.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_person_claims_again_and_owns_it() {
    let (w, t2) = reset_world().await;
    let home = w.home.home();
    ends::settle_once(&t2, &home).await;
    carry(&w.other, &t2).await;
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    claim(&t2, &w.node, &w.alice_dir, &w.alice, &w.alice_record).await;
    assert_eq!(node_owner(&t2, &w.node).await.expect("reading"), Some(w.a.clone()), "alice owns N again");
    let _ = &w.n_signer;
}

/// Another person claims it instead and owns it; alice's other node, given the
/// end, no longer lists N as hers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_person_claims_it_and_the_first_ones_other_node_lets_it_go() {
    let (w, t2) = reset_world().await;
    let home = w.home.home();
    assert_eq!(ends::settle_once(&t2, &home).await, Settle::Done, "the end concludes at the first start");
    carry(&w.other, &t2).await;
    let (bob_dir, bob, bob_record, b) = person().await;
    claim(&t2, &w.node, &bob_dir, &bob, &bob_record).await;
    assert_eq!(node_owner(&t2, &w.node).await.expect("reading"), Some(b.clone()), "bob owns N");
    assert_eq!(ends::settle_once(&t2, &home).await, Settle::Nothing, "nothing is left to settle");
    assert!(!home.join(ends::FILE).exists(), "the file went when the ends concluded");
    carry(&t2, &w.other).await;
    let owned = format!(
        "{:?}",
        ciris_persist::ask::audience::owned_nodes(w.other.federation_directory().as_ref(), &w.a.clone()).await
    );
    assert!(!owned.contains(&w.node), "alice's other node no longer lists N: {owned}");
}

/// Offline (no other node): the start puts the ends, nothing comes back, and
/// the claim after the reset works.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offline_the_claim_after_a_reset_works() {
    let (w, t2) = reset_world().await;
    let home = w.home.home();
    assert_eq!(ends::settle_once(&t2, &home).await, Settle::Done, "alone, the end concludes at the first start");
    assert_eq!(node_owner(&t2, &w.node).await.expect("reading"), None);
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    claim(&t2, &w.node, &w.alice_dir, &w.alice, &w.alice_record).await;
    assert_eq!(node_owner(&t2, &w.node).await.expect("reading"), Some(w.a.clone()));
}

/// A key that is not the owner's cannot sign the ends: the reset says the
/// ownership was not ended (`system_data.reset.ownership_not_ended`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_that_is_not_the_owners_signs_no_end() {
    let (alice_dir, alice, alice_record, _a) = person().await;
    let n_signer = node_signer();
    let (t, node) = store_for(&n_signer).await;
    claim(&t, &node, &alice_dir, &alice, &alice_record).await;
    let (_bob_dir, bob, _bob_record, _b) = person().await;
    assert!(ends::sign_ends(&t, &bob, &node).await.is_err(), "bob's key ends nothing of alice's");
    // A node with no owner has nothing to end.
    let (u, unowned) = store_for(&node_signer()).await;
    assert_eq!(ends::sign_ends(&u, &alice, &unowned).await.expect("read"), None);
}

/// Erase everything: the ends are signed with the key about to be destroyed
/// and kept in the home; the next start runs on a NEW node key, puts them in
/// its store with the bindings they end (concluding there at once), and from
/// there they reach alice's other node, which then no longer counts the old
/// device as hers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_erase_everything_the_kept_ends_leave_from_the_new_key() {
    let (w, _t2) = reset_world().await;
    let home = w.home.home();
    // The erased device starts on a new key and an empty store.
    let (t3, new_node) = store_for(&node_signer()).await;
    assert_ne!(new_node, w.node);
    // Round 5: the bindings are kept with their ends, so the ends conclude in
    // the new store at once; from there the mesh carries them.
    assert_eq!(ends::settle_once(&t3, &home).await, Settle::Done, "the ends conclude in the new store");
    assert_eq!(node_owner(&t3, &new_node).await.expect("reading"), None, "the new key is unclaimed");
    carry(&t3, &w.other).await;
    assert_eq!(
        owner_reading_of(w.other.federation_directory().as_ref(), &w.node, &binding_ids(&w.ends)).await,
        Ok(None),
        "the other node reads the erased device's binding as ended"
    );
}

/// The end arrives BEFORE the binding it names (a cleared store, the end put
/// at the start, the binding back over the mesh later): once both are held,
/// persist's own reading (no filter of this server's) names no owner.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_end_put_before_its_binding_ends_it_when_the_binding_arrives() {
    let (w, t2) = reset_world().await;
    // A file written before round 5: no binding kept with the end.
    let mut bare = w.ends.clone();
    bare.past.clear();
    assert!(!w.ends.past.is_empty(), "premise: round 5 keeps the binding with its end");
    ends::put_all(&t2, &bare).await;
    carry(&w.other, &t2).await;
    let dir = t2.federation_directory();
    for id in binding_ids(&w.ends) {
        assert!(!dir.edition2_voices(&id).await.unwrap_or_default().is_empty(), "premise: the binding is held");
    }
    // Put again, as the start's settling does, in case the door kept nothing
    // while the binding was missing.
    ends::put_all(&t2, &bare).await;
    assert_eq!(owner_reading_of(dir.as_ref(), &w.node, &binding_ids(&w.ends)).await, Ok(None));
}

/// The binding is held first and the end comes after: the reading moves from
/// the owner to none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_end_put_after_its_binding_ends_it() {
    let (w, t2) = reset_world().await;
    carry(&w.other, &t2).await;
    let dir = t2.federation_directory();
    assert_eq!(
        owner_reading_of(dir.as_ref(), &w.node, &binding_ids(&w.ends)).await,
        Ok(Some(w.a.clone())),
        "premise: the binding alone names alice"
    );
    assert!(ends::put_all(&t2, &w.ends).await >= 1, "the door takes the end");
    assert_eq!(owner_reading_of(dir.as_ref(), &w.node, &binding_ids(&w.ends)).await, Ok(None));
}

fn ms_now() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// THE MISSING TEST (round 5): after Start over the node, alone on its
/// cleared store, reads its own key `Live`. On round 4 the end named a
/// binding the store did not hold and persist's key lane answered Waiting:
/// the node could not read its own route and its mesh never started.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_a_reset_the_node_alone_reads_its_own_key_live() {
    let (w, t2) = reset_world().await;
    let home = w.home.home();
    assert_eq!(ends::settle_once(&t2, &home).await, Settle::Done);
    let state = ciris_persist::ask::route_read::key_state_of(t2.federation_directory().as_ref(), &w.node, ms_now()).await;
    assert!(
        matches!(&state, Ok(s) if format!("{s:?}").starts_with("Live")),
        "the node's own key must read Live, never Waiting: {state:?}"
    );
}

/// The rows a stranger (a canonical, a node of nobody's) may receive: key
/// records, and rows placed at `federation` that address no one.
async fn carry_public(from: &Engine, to: &Engine) {
    let dir = from.federation_directory();
    let ids = dir.edition2_statement_ids_since(None, 100_000).await.expect("statement index");
    for _ in 0..2 {
        for id in &ids {
            let raw: [u8; 32] = hex::decode(id).expect("hex").try_into().expect("32 bytes");
            let Some(s) = dir.edition2_statement(&raw).await.expect("read") else { continue };
            let Ok(r) = ciris_persist::ask::rows::decode_statement(&s) else { continue };
            let text = |k: &str| r.payload.get_text(k).and_then(ciris_verify_core::cde::Value::as_text).map(str::to_owned);
            let public = r.family == "key:record"
                || (text("cohort_scope").as_deref() == Some("federation") && text("for_key_id").is_none());
            if !public {
                continue;
            }
            if to.put_edition2_statement(&s, None).await.is_err() {
                let _ = to.submit_voice(&s).await;
            }
        }
    }
}

/// A third node holding N's key record and only what a stranger receives
/// reads N's key `Live` after the reset, for a node never announced (its
/// binding and its end both at `self`, so neither reaches the stranger) and
/// for an announced one (the `federation` binding and its `federation` end
/// both reach it). Each end has its binding's audience (round 5).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stranger_reads_a_reset_nodes_key_live_announced_or_not() {
    for announced in [false, true] {
        let (alice_dir, alice, alice_record, _a) = person().await;
        let n_signer = node_signer();
        let (t, node) = store_for(&n_signer).await;
        claim_at(&t, &node, &alice_dir, &alice, &alice_record, "self").await;
        if announced {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            claim_at(&t, &node, &alice_dir, &alice, &alice_record, "federation").await;
        }
        let signed = ends::sign_ends(&t, &alice, &node).await.expect("sign").expect("owned");
        assert_eq!(signed.bindings.len(), if announced { 2 } else { 1 }, "announced={announced}");
        ends::put_all(&t, &signed).await;
        let (stranger, _s) = store_for(&node_signer()).await;
        carry_public(&t, &stranger).await;
        let state = ciris_persist::ask::route_read::key_state_of(stranger.federation_directory().as_ref(), &node, ms_now()).await;
        assert!(
            matches!(&state, Ok(s) if format!("{s:?}").starts_with("Live")),
            "announced={announced}: a stranger must read the reset node's key Live: {state:?}"
        );
    }
}

/// A binding of N addressed to bob (a contact) is withdrawn by the reset, not
/// revoked, and bob's node, given that withdrawal, no longer counts the
/// binding as alice's contact (round 5).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_contacts_node_given_the_withdrawal_lets_the_binding_go() {
    use ciris_persist::ask::produce::{further_voice, owner_binding_for, Addressed, BindingScope, Pen};
    let (alice_dir, alice, alice_record, a) = person().await;
    let (bob_dir, bob, bob_record, b) = person().await;
    let n_signer = node_signer();
    let (t, node) = store_for(&n_signer).await;
    claim_at(&t, &node, &alice_dir, &alice, &alice_record, "self").await;
    t.put_edition2_statement(&bob_record, None).await.expect("bob's key record");
    // alice's binding of N addressed to bob: her statement and N's voice.
    let (akid, aiss) = ciris_persist::federation::edition2::produce::signer_identity(&alice).await.expect("pen");
    let (nkid, niss) = ciris_persist::federation::edition2::produce::signer_identity(&n_signer).await.expect("pen");
    let d = owner_binding_for(
        &Pen { kid: akid, iss: aiss },
        &node,
        &scopes(),
        &BindingScope::SelfScope,
        Some(&Addressed { contact: &b, contact_code: None }),
        u64::try_from(ms_now()).unwrap_or(0),
    )
    .expect("addressed binding");
    let own = d.assemble(alice.sign_composite(&d.sig_structure).await.expect("sign"));
    let v = further_voice(&own, &Pen { kid: nkid, iss: niss }).expect("voice");
    let voice = v.assemble(n_signer.sign_composite(&v.sig_structure).await.expect("sign"));
    t.put_edition2_statement(&own, None).await.expect("alice's statement");
    if t.put_edition2_statement(&voice, None).await.is_err() {
        t.submit_voice(&voice).await.expect("N's voice");
    }
    let addressed = ciris_persist::federation::edition2::names::RowId::of_statement(&own).expect("row id");

    // Bob's node holds what it was sent before the reset.
    // It is bob's: the door takes a row addressed to a person only on a node
    // of that person.
    let (bob_node, bn) = store_for(&node_signer()).await;
    claim_at(&bob_node, &bn, &bob_dir, &bob, &bob_record, "self").await;
    carry(&t, &bob_node).await;
    assert_eq!(contacts_count(&bob_node, &a).await, 1, "premise: bob's node counts the binding as alice's contact");

    let signed = ends::sign_ends(&t, &alice, &node).await.expect("sign").expect("owned");
    assert!(signed.bindings.contains(&addressed.hex()), "the addressed binding is ended too");
    // Bob's node receives the withdrawal addressed to him, and not the one of
    // her binding at `self`, which goes to her own nodes alone (0.7.11).
    let withdrawal = signed
        .statements
        .iter()
        .filter_map(|h| hex::decode(h).ok())
        .find(|st| ciris_persist::ask::rows::decode_statement(st).is_ok_and(|r| r.row_type == "withdraws" && r.payload.get_text("for_key_id").is_some()))
        .expect("the addressed binding is withdrawn, not revoked");
    bob_node.put_edition2_statement(&withdrawal, None).await.expect("bob's node takes the withdrawal");
    assert_eq!(contacts_count(&bob_node, &a).await, 0, "bob's node no longer counts the binding as alice's");
}

/// How many live contacts `who` has, as `e` reads them.
async fn contacts_count(e: &Engine, who: &str) -> usize {
    ciris_persist::ask::person::contacts_of(e.federation_directory().as_ref(), &who.to_owned())
        .await
        .expect("contacts")
        .len()
}

/// The device from which a server was claimed holds a second binding of it that
/// the server never voiced. Released, the server is nobody's, and the person's
/// other devices are still theirs: that one row waited for ever, and with it the
/// whole list of devices could not be read any more (2026-12-28).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_released_server_takes_no_other_device_off_the_list() {
    use ciris_server::auth::ownership::nodes_owned_by;
    let (alice_dir, alice, alice_record, a) = person().await;
    let (mine, my_node) = store_for(&node_signer()).await;
    claim_at(&mine, &my_node, &alice_dir, &alice, &alice_record, "self").await;
    let (server, server_node) = store_for(&node_signer()).await;
    claim(&server, &server_node, &alice_dir, &alice, &alice_record).await;
    carry(&server, &mine).await;
    // What the claiming device writes for itself: a binding of its own, which
    // waits for the server's voice.
    let drafting = Engine::with_signer_pre_genesis(
        Arc::new(hardware_user_local_signer(UserIdentityBackend::Software, ALIAS, alice_dir.path()).await.expect("pen")),
        "sqlite::memory:",
    )
    .await
    .expect("scratch");
    person_key_record(&drafting, &alice, Some(&alice_record)).await.expect("carried record");
    let again = build_signed_owner_binding(&drafting, &alice, &server_node, &scopes(), "federation").await.expect("binding");
    let second = apply_signed_owner_binding(&mine, &server_node, "federation", Default::default(), &again).await;
    assert!(second.is_err(), "premise: it waits for the server's voice");
    let list = |e: Arc<Engine>, who: String| async move {
        let mut l = nodes_owned_by(e.federation_directory().as_ref(), &who).await.map_err(|e| e.to_string());
        if let Ok(l) = &mut l {
            l.sort();
        }
        l
    };
    let mut both = vec![my_node.clone(), server_node.clone()];
    both.sort();
    assert_eq!(list(Arc::clone(&mine), a.clone()).await, Ok(both), "premise: both are hers");

    let signed = ends::sign_ends(&mine, &alice, &server_node).await.expect("sign").expect("owned");
    assert_eq!(ends::put_all(&mine, &signed).await, signed.statements.len(), "every end is taken");
    assert_eq!(node_owner(&mine, &server_node).await, Ok(None), "the server is nobody's");
    assert_eq!(list(Arc::clone(&mine), a).await, Ok(vec![my_node]), "and her own device is still hers");
}

/// **The agent that runs on the home alone is ended with it** (CIRISAgent#840).
/// Its key stays in the home through a Start over, so the end is what makes it
/// nobody's agent: on the owner's other node, and here when the old binding
/// comes back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_agent_that_runs_on_the_home_alone_is_ended_with_it() {
    let (dir, alice, record, a) = person().await;
    let signer = node_signer();
    let (t, node, agent) = home_with_agent(&signer, &dir, &alice, &record).await;
    assert!(
        matches!(ends::sign_agent_ends(&t, &alice, &node).await, AgentEnds::Nobody),
        "an agent nobody owns yet has nothing to end"
    );
    assert_eq!(places::settle(&t, &node, &alice).await.expect("alice owns the agent of her node").len(), 2);
    let (other, u) = store_for(&node_signer()).await;
    claim(&other, &u, &dir, &alice, &record).await;
    carry(&t, &other).await;
    let theirs = |e: Arc<Engine>, who: String| async move { agents_owned_by(e.federation_directory().as_ref(), &who).await.expect("read") };
    assert_eq!(theirs(Arc::clone(&other), a.clone()).await, [agent.clone()], "premise: her other node counts it as hers");

    let AgentEnds::Ended(signed) = ends::sign_agent_ends(&t, &alice, &node).await else { panic!("the agent is alice's") };
    assert_eq!((signed.node.as_str(), signed.owner.as_str()), (agent.as_str(), a.as_str()));
    assert_eq!((signed.bindings.len(), signed.statements.len()), (1, 1), "its owner binding, ended");
    assert_eq!(node_owner(&t, &agent).await.expect("reading"), Some(a.clone()), "signing stores nothing");
    let home = TempDir::new();
    ends::save(&home.home(), &signed).expect("kept in the home");
    ends::put_all(&other, &signed).await;
    assert_eq!(theirs(Arc::clone(&other), a.clone()).await, Vec::<String>::new(), "her other node lets it go");

    // The next start: the agent's key again, on an empty store.
    let fresh = Arc::new(Engine::with_signer(signer, "sqlite::memory:").await.expect("engine"));
    fresh.register_self_federation_key("agent", None, None).await.expect("the agent's key record");
    assert_eq!(ends::settle_once(&fresh, &home.home()).await, Settle::Done, "the end concludes at the first start");
    carry(&other, &fresh).await;
    assert_eq!(node_owner(&fresh, &agent).await.expect("reading"), None, "the old binding came back and counts for nothing");
}

/// **A reset of the home that holds the agent's first key ends nothing of an
/// agent that runs elsewhere too**: the agent on the other devices would go
/// with it. A reset of one of those takes that one away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reset_ends_a_place_of_the_agent_and_never_the_agent_that_runs_elsewhere() {
    let (dir, alice, record, a) = person().await;
    let (one, node_one, agent) = home_with_agent(&node_signer(), &dir, &alice, &record).await;
    let (two, node_two, key) = home_with_agent(&node_signer(), &dir, &alice, &record).await;
    for (home, node) in [(&one, &node_one), (&two, &node_two)] {
        places::settle(home, node, &alice).await.expect("alice owns the agent of her node");
    }
    carry(&one, &two).await;
    places::join(&two, &alice, &agent).await.expect("the second home is a place of the first's agent");
    carry(&two, &one).await;
    assert_eq!(places::agents_of(&one, &a).await.expect("read").len(), 1, "premise: one agent, two places");

    assert!(matches!(ends::sign_agent_ends(&one, &alice, &node_one).await, AgentEnds::RunsElsewhere));
    let AgentEnds::Ended(signed) = ends::sign_agent_ends(&two, &alice, &node_two).await else { panic!("a place of alice's agent") };
    assert_eq!(signed.node, key);
    assert_eq!((signed.bindings.len(), signed.statements.len()), (1, 2), "its owner binding and the place, both ended");
    ends::put_all(&one, &signed).await;
    let left = places::agents_of(&one, &a).await.expect("read");
    assert_eq!(left.len(), 1, "alice has the one agent: {left:?}");
    assert_eq!(left[0].agent, agent);
    assert!(left[0].places.iter().all(|p| p.key == agent || !p.live), "and it runs in the first home alone: {left:?}");
    // Alone again, it is ended with that home.
    assert!(matches!(ends::sign_agent_ends(&one, &alice, &node_one).await, AgentEnds::Ended(_)));
}
