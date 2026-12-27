//! **A claim never makes a second first key:record of the owner's key**
//! (2026-12-18). `ciris-server claim --owner-key-dir` drafted in an empty
//! in-memory store, found no record of the owner, and signed a fresh first
//! record beside the one the owner already had. Every node that then held both
//! read the owner's self roster as undecided (persist `WHAT_TWO_FIRST`) and
//! named no owner: registry-us's claim answered "the owner binding was seated
//! but persist names another owner: Ok(None)", and canonical-1 lost its owner.
//!
//! What 0.7.3 pins:
//! 1. a person's first record is signed only by identity creation
//!    (`identity::mint_user_identity`), which keeps it beside the key as
//!    `<alias>.key_record`;
//! 2. building an owner binding never mints: with no record held or carried it
//!    refuses (`NoKeyRecord`); with the carried record it reuses it;
//! 3. a node that already holds the owner's record keeps it and does not admit
//!    a second first record that a claim brings, and reads its owner.

use std::sync::Arc;

use ciris_persist::prelude::{Engine, LocalSigner};
use ciris_server::auth::ownership::{
    apply_signed_owner_binding, build_signed_owner_binding, held_own_key_record, node_owner, owners_repeat_claim,
    person_key_record, OwnershipError, OWNER_BINDING_INFRA_SCOPES,
};
use ciris_server::identity::{
    hardware_user_local_signer, mint_user_identity, read_carried_key_record, ActiveAlias, UserIdentityBackend,
};

const ALIAS: &str = "owner-fedid";

fn scopes() -> Vec<String> {
    OWNER_BINDING_INFRA_SCOPES.iter().map(|s| (*s).to_owned()).collect()
}

/// A person minted the one way a first record is made, in a temp folder.
async fn minted_person() -> (TempDir, LocalSigner, Vec<u8>) {
    let dir = TempDir::new();
    mint_user_identity(UserIdentityBackend::Software, ALIAS, None, dir.path(), ActiveAlias::Adopt)
        .await
        .expect("mint the person");
    let record = read_carried_key_record(&dir.path(), ALIAS)
        .expect("read the carried record")
        .expect("identity creation keeps the first record beside the key");
    let signer = hardware_user_local_signer(UserIdentityBackend::Software, ALIAS, dir.path())
        .await
        .expect("re-open the person");
    (dir, signer, record)
}

/// A node: its own engine, keyed by a fresh node signer.
async fn node() -> (Arc<Engine>, String) {
    let key = ed25519_dalek::SigningKey::from_bytes(&rand_bytes());
    let pqc_seed = rand_bytes();
    let key_id = ciris_persist::federation::key_id::derive_key_id("node", key.verifying_key().as_bytes());
    let pqc = Arc::new(
        ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&pqc_seed, format!("{key_id}-pqc")).expect("ML-DSA seed"),
    );
    let node_signer = Arc::new(LocalSigner::from_parts(key, key_id.clone(), Some(pqc), Some(format!("{key_id}-pqc"))));
    let engine = Arc::new(Engine::with_signer(Arc::clone(&node_signer), "sqlite::memory:").await.expect("engine"));
    // The node's own key:record (`node`), as a booted node holds it.
    let key = ciris_persist::federation::edition2::produce::composite_public_key(&node_signer).await.expect("node key");
    let draft = ciris_persist::ceremony::key_record_draft(&key, &["node"], now_ms(), None, None).expect("node record draft");
    let sig = node_signer.sign_composite(&draft.sig_structure).await.expect("sign the node record");
    engine.put_edition2_statement(&draft.assemble(sig), None).await.expect("the node's key record");
    let node = ciris_verify_core::edition2::identity_ref(&ciris_verify_core::edition2::thumbprint(&key));
    (engine, node)
}

fn rand_bytes() -> [u8; 32] {
    let mut b = [0u8; 32];
    ciris_crypto::random::fill(&mut b).expect("rng");
    b
}

async fn scratch(dir: &TempDir) -> Engine {
    let signer = hardware_user_local_signer(UserIdentityBackend::Software, ALIAS, dir.path())
        .await
        .expect("re-open the person");
    Engine::with_signer_pre_genesis(Arc::new(signer), "sqlite::memory:").await.expect("scratch engine")
}

/// A folder of its own under the system temp dir, removed on drop.
struct TempDir(std::path::PathBuf);
impl TempDir {
    fn new() -> Self {
        let mut b = [0u8; 8];
        ciris_crypto::random::fill(&mut b).expect("rng");
        let p = std::env::temp_dir().join(format!("claim-one-record-{}", hex::encode(b)));
        std::fs::create_dir_all(&p).expect("temp dir");
        Self(p)
    }
    /// The seed folder: one level down, so the sealed half's `keys` folder
    /// (beside the seed folder) is this test's own too.
    fn path(&self) -> std::path::PathBuf {
        let p = self.0.join("user");
        std::fs::create_dir_all(&p).expect("seed dir");
        p
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn own_records_held(engine: &Engine, iref: &str) -> usize {
    engine
        .federation_directory()
        .edition2_statements_about("key:record", iref)
        .await
        .expect("read key records")
        .len()
}

#[tokio::test]
async fn building_a_binding_with_no_record_held_or_carried_refuses_and_mints_nothing() {
    let (dir, person, _record) = minted_person().await;
    let (_t, node) = node().await;
    let empty = scratch(&dir).await;
    let got = build_signed_owner_binding(&empty, &person, &node, &scopes(), "federation").await;
    assert!(matches!(got, Err(OwnershipError::NoKeyRecord(_))), "no record held or carried: {:?}", got.err());
    let iref = ciris_server::auth::ownership::person_iref(&person).await.expect("iref");
    assert_eq!(own_records_held(&empty, &iref).await, 0, "nothing was minted into the drafting store");
}

#[tokio::test]
async fn a_claim_on_a_node_that_already_holds_the_owners_record_reads_the_owner_with_one_record() {
    let (dir, person, record) = minted_person().await;
    let iref = ciris_server::auth::ownership::person_iref(&person).await.expect("iref");
    let (t, node) = node().await;
    // The node already holds the owner's record (it arrived with an earlier
    // claim elsewhere, as canonical-1's did on registry-us).
    t.put_edition2_statement(&record, None).await.expect("the node holds the owner's record");

    // The claimant drafts in an empty store with the record carried beside
    // the key, as `ciris-server claim --owner-key-dir` now does.
    let drafting = scratch(&dir).await;
    person_key_record(&drafting, &person, Some(&record)).await.expect("the carried record is the key's own");
    let binding = build_signed_owner_binding(&drafting, &person, &node, &scopes(), "federation")
        .await
        .expect("the binding builds on the carried record");
    assert_eq!(hex::decode(&binding.key_record_statement_hex).unwrap(), record, "the claim carries the same record");

    apply_signed_owner_binding(&t, &node, "federation", Default::default(), &binding)
        .await
        .expect("the claim is applied and the owner reads");
    assert_eq!(node_owner(&t, &node).await.expect("owner reading"), Some(iref.clone()));
    assert_eq!(own_records_held(&t, &iref).await, 1, "one record of the owner's key, not two");
}

#[tokio::test]
async fn a_node_holding_the_owners_record_does_not_admit_a_second_first_record_a_claim_brings() {
    let (dir, person, record) = minted_person().await;
    let iref = ciris_server::auth::ownership::person_iref(&person).await.expect("iref");
    let (t, node) = node().await;
    t.put_edition2_statement(&record, None).await.expect("the node holds the owner's record");

    // An older claim tool: a second first record of the same key, signed by
    // the key at a later instant (made here with persist's own drafter).
    let key = ciris_persist::federation::edition2::produce::composite_public_key(&person).await.expect("key");
    let draft = ciris_persist::ceremony::key_record_draft(&key, &["user"], now_ms() + 1_000, None, None).expect("draft");
    let sig = person.sign_composite(&draft.sig_structure).await.expect("sign");
    let second = draft.assemble(sig);
    assert_ne!(second, record);

    let drafting = scratch(&dir).await;
    drafting.put_edition2_statement(&second, None).await.expect("the old tool's store holds the second record");
    let binding = build_signed_owner_binding(&drafting, &person, &node, &scopes(), "federation")
        .await
        .expect("the binding builds");
    assert_eq!(hex::decode(&binding.key_record_statement_hex).unwrap(), second, "the claim carries the second record");

    apply_signed_owner_binding(&t, &node, "federation", Default::default(), &binding)
        .await
        .expect("the claim is applied on the record the node already holds");
    assert_eq!(node_owner(&t, &node).await.expect("owner reading"), Some(iref.clone()));
    assert_eq!(own_records_held(&t, &iref).await, 1, "the second first record was not admitted");
    assert_eq!(held_own_key_record(&t, &iref).await, Some(record), "the record the node held stands");
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0)
}

/// Only identity creation signs a person's first record: `genesis_mint()` is
/// called in exactly one place, `identity::mint_user_identity`, and
/// `sign_genesis_key_record` has exactly one caller, there. A new caller
/// anywhere else fails this test before it can mint a second first record.
#[test]
fn only_identity_creation_signs_a_first_key_record() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut mint_calls = Vec::new();
    let mut sign_calls = Vec::new();
    let mut stack = vec![root];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read src") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("read source");
            for (n, line) in text.lines().enumerate() {
                let code = line.split("//").next().unwrap_or("");
                if code.contains("genesis_mint()") && !code.contains("fn genesis_mint()") {
                    mint_calls.push(format!("{}:{}", path.display(), n + 1));
                }
                if code.contains("sign_genesis_key_record(") && !code.contains("fn sign_genesis_key_record(") {
                    sign_calls.push(format!("{}:{}", path.display(), n + 1));
                }
            }
        }
    }
    // Two creations, both in identity.rs, each of a key that did not exist
    // before the call: a home's identity (`mint_user_identity`) and a
    // portable keyset (`mint_portable_identity`, 0.7.4). A third call site is
    // a new way to make a first record and must be argued for here.
    assert_eq!(mint_calls.len(), 2, "genesis_mint() is called only by the two identity creations: {mint_calls:?}");
    assert_eq!(sign_calls.len(), 2, "sign_genesis_key_record has two callers, the identity creations: {sign_calls:?}");
    assert!(
        mint_calls.iter().chain(&sign_calls).all(|c| c.contains("identity.rs")),
        "a first record is signed only in identity.rs: {mint_calls:?} {sign_calls:?}"
    );
    // And each sits inside one of the two creation functions.
    let src = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/identity.rs")).expect("identity.rs");
    let lines: Vec<&str> = src.lines().collect();
    for call in &mint_calls {
        let n: usize = call.rsplit(':').next().and_then(|n| n.parse().ok()).expect("line number");
        let owner = lines[..n]
            .iter()
            .rev()
            .find_map(|l| l.trim_start().strip_prefix("pub async fn ").map(|r| r.split('(').next().unwrap_or("").to_owned()))
            .unwrap_or_default();
        assert!(
            owner == "mint_user_identity" || owner == "mint_portable_identity",
            "{call} signs a first record inside `{owner}`, which is not an identity creation"
        );
    }
}

/// A store holding two alike first records of the key answers with the
/// earliest, whatever order they arrived in, so every node serves, a claim
/// sends, and `identity key-record` writes the key's original record.
#[tokio::test]
async fn the_held_record_is_the_earliest_whatever_order_it_arrived() {
    let (_dir, person, record) = minted_person().await;
    let iref = ciris_server::auth::ownership::person_iref(&person).await.expect("iref");
    let key = ciris_persist::federation::edition2::produce::composite_public_key(&person).await.expect("key");
    let draft = ciris_persist::ceremony::key_record_draft(&key, &["user"], now_ms() + 5_000, None, None).expect("draft");
    let sig = person.sign_composite(&draft.sig_structure).await.expect("sign");
    let later = draft.assemble(sig);
    let (t, _node) = node().await;
    // The later one first, as a node can receive them.
    t.put_edition2_statement(&later, None).await.expect("the later record");
    t.put_edition2_statement(&record, None).await.expect("the original record");
    assert_eq!(held_own_key_record(&t, &iref).await, Some(record), "the original record, not the later one");
}

/// **A node that reads an owner takes a claim from that owner only, and keeps
/// nothing of another's** (registry-us, 2026-12-19: owner seated, claim route
/// still armed). The other person's claim is refused before a row is written;
/// the owner's own claim, sent again, is admitted and reads the same.
#[tokio::test]
async fn a_claim_by_another_person_on_an_owned_node_is_refused_and_writes_nothing() {
    let (dir_a, owner, record_a) = minted_person().await;
    let (dir_b, other, record_b) = minted_person().await;
    let a = ciris_server::auth::ownership::person_iref(&owner).await.expect("iref a");
    let b = ciris_server::auth::ownership::person_iref(&other).await.expect("iref b");
    assert_ne!(a, b);
    let (t, node) = node().await;

    let drafting_a = scratch(&dir_a).await;
    person_key_record(&drafting_a, &owner, Some(&record_a)).await.expect("the owner's carried record");
    let binding_a = build_signed_owner_binding(&drafting_a, &owner, &node, &scopes(), "federation")
        .await
        .expect("the owner's binding");
    apply_signed_owner_binding(&t, &node, "federation", Default::default(), &binding_a)
        .await
        .expect("the owner's claim");
    assert_eq!(node_owner(&t, &node).await.expect("owner reading"), Some(a.clone()));
    let rows_before = every_statement(&t).await;

    // Another person, holding the PIN, claims the same node.
    let drafting_b = scratch(&dir_b).await;
    person_key_record(&drafting_b, &other, Some(&record_b)).await.expect("the other's carried record");
    let binding_b = build_signed_owner_binding(&drafting_b, &other, &node, &scopes(), "federation")
        .await
        .expect("the other's binding");
    match apply_signed_owner_binding(&t, &node, "federation", Default::default(), &binding_b).await {
        Err(OwnershipError::OwnedByAnother { owner: o, claimant: c }) => assert_eq!((o, c), (a.clone(), b.clone())),
        Err(e) => panic!("expected OwnedByAnother, got {e}"),
        Ok(_) => panic!("another person's claim was applied"),
    }
    assert_eq!(own_records_held(&t, &b).await, 0, "the other person's key record was not written");
    assert_eq!(every_statement(&t).await, rows_before, "no statement was written by the refused claim");
    assert_eq!(node_owner(&t, &node).await.expect("owner reading"), Some(a.clone()), "the owner stands");

    // The owner's own claim again (what finishes registry-us): taken, and
    // it writes nothing (CIRISServer#1043).
    let repeat = owners_repeat_claim(&t, &node, Default::default(), &binding_a)
        .await
        .expect("the same owner's claim is taken again")
        .expect("the node reads the claimant as its owner");
    assert_eq!(repeat.responsible_user_key_id, a);
    assert_eq!(every_statement(&t).await, rows_before, "the owner's repeat claim wrote nothing");
    assert_eq!(node_owner(&t, &node).await.expect("owner reading"), Some(a));
}

/// Every statement the store holds, by walking its statement index (as
/// replication walks it), as a sorted list of bytes, to compare before and
/// after. (It listed three family names by subject, found only key records,
/// and so checked less than "no row was written" says: CIRISServer#1043.)
async fn every_statement(engine: &Engine) -> Vec<Vec<u8>> {
    let dir = engine.federation_directory();
    let ids = dir.edition2_statement_ids_since(None, 100_000).await.expect("the statement index");
    let mut out = Vec::with_capacity(ids.len());
    for id in &ids {
        let raw: [u8; 32] = hex::decode(id).expect("hex id").try_into().expect("32 bytes");
        out.push(dir.edition2_statement(&raw).await.expect("read").expect("held"));
    }
    out.sort();
    out
}

/// **A portable keyset is created with its first record, and claims a node**
/// (CIRISServer#1037). From 0.7.3 a claim never mints a record, so a keyset
/// that was only two seed files could not claim at all. `identity create
/// --portable` draws the seeds and signs the key's first record together;
/// the claim then reads the folder in place and writes nothing to it.
#[tokio::test]
async fn a_portable_keyset_is_created_with_its_first_record_and_claims_a_node() {
    use ciris_server::identity::{mint_portable_identity, portable_owner_local_signer};
    let dir = TempDir::new();
    let keys = dir.path().join("medium");
    let iref = mint_portable_identity(&keys, "k").await.expect("the keyset is created");
    let listing = |d: &std::path::Path| -> Vec<(String, u64)> {
        let mut v: Vec<(String, u64)> = std::fs::read_dir(d)
            .expect("read the folder")
            .flatten()
            .map(|e| (e.file_name().to_string_lossy().into_owned(), e.metadata().map(|m| m.len()).unwrap_or(0)))
            .collect();
        v.sort();
        v
    };
    let made = listing(&keys);
    assert_eq!(
        made.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
        ["k.ed25519.seed", "k.key_record", "k.mldsa65.seed"],
        "two seeds and the record, nothing else"
    );
    assert_eq!((made[0].1, made[2].1), (32, 32), "each seed is 32 raw bytes");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for (name, _) in &made {
            let mode = std::fs::metadata(keys.join(name)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{name} is readable by its owner only");
        }
    }
    // Never overwritten: the same alias in the same folder is refused, and the files stand.
    let again = mint_portable_identity(&keys, "k").await;
    assert!(again.is_err(), "a second creation under the same alias must refuse");
    assert_eq!(listing(&keys), made);
    // A bad alias is refused before anything is written.
    assert!(mint_portable_identity(&keys, "../x").await.is_err());

    // The record is the key's own first record, and names the identity returned.
    let record = read_carried_key_record(&keys, "k").expect("read").expect("the record is beside the seeds");
    let person = portable_owner_local_signer(&keys, "k").await.expect("open the keyset");
    assert_eq!(ciris_server::auth::ownership::person_iref(&person).await.expect("iref"), iref);

    // The claim, as `ciris-server claim --owner-key-dir` does it: an empty
    // drafting store, the record carried beside the key.
    let drafting = Engine::with_signer_pre_genesis(
        Arc::new(portable_owner_local_signer(&keys, "k").await.expect("open the keyset")),
        "sqlite::memory:",
    )
    .await
    .expect("scratch engine");
    person_key_record(&drafting, &person, Some(&record)).await.expect("the carried record is the key's own");
    let (t, node) = node().await;
    let binding = build_signed_owner_binding(&drafting, &person, &node, &scopes(), "federation")
        .await
        .expect("the binding builds on the carried record");
    apply_signed_owner_binding(&t, &node, "federation", Default::default(), &binding)
        .await
        .expect("the claim is applied");
    assert_eq!(node_owner(&t, &node).await.expect("owner reading"), Some(iref.clone()));
    assert_eq!(own_records_held(&t, &iref).await, 1);
    assert_eq!(listing(&keys), made, "the claim wrote nothing to the keyset's folder");
}

/// **Two private nodes of one person learn of each other at a join.** A private
/// binding is given only to a node known to be the person's, so two private nodes
/// that hold only their own would wait for each other: a device added by code got
/// nothing of the person's until one of them was announced. The join hands both
/// over; and it takes nothing about any other node.
#[tokio::test]
async fn two_private_nodes_learn_of_each_other_from_the_rows_a_join_hands_over() {
    let (dir, person, record) = minted_person().await;
    let iref = ciris_server::auth::ownership::person_iref(&person).await.expect("iref");
    let drafting = scratch(&dir).await;
    person_key_record(&drafting, &person, Some(&record)).await.expect("the person's record");
    let ((a, node_a), (b, node_b), (_, node_c)) = (node().await, node().await, node().await);
    for (engine, node) in [(&a, &node_a), (&b, &node_b)] {
        let binding = build_signed_owner_binding(&drafting, &person, node, &scopes(), "self").await.expect("private binding");
        apply_signed_owner_binding(engine, node, "self", Default::default(), &binding).await.expect("bound");
    }
    assert_eq!(node_owner(&a, &node_b).await.expect("reading"), None, "the first node doesn't know the second one is theirs");

    let rows_a = ciris_server::add_device::node_rows(&a, &node_a, &iref).await.expect("rows of the first");
    let rows_b = ciris_server::add_device::node_rows(&b, &node_b, &iref).await.expect("rows of the second");
    for (rows, engine) in [(&rows_a, &b), (&rows_b, &a)] {
        for st in rows {
            engine.put_edition2_statement(st, None).await.expect("the door takes it");
        }
    }
    assert_eq!(node_owner(&a, &node_b).await.expect("reading"), Some(iref.clone()));
    assert_eq!(node_owner(&b, &node_a).await.expect("reading"), Some(iref.clone()));

    for st in &rows_b {
        assert!(!ciris_server::add_device::is_node_row(st, &node_a, &iref), "a row of another node is not taken for this one");
        assert!(!ciris_server::add_device::is_node_row(st, &node_c, &iref));
    }
    assert!(!ciris_server::add_device::is_node_row(&record, &node_b, &iref), "nor is the person's own record");
}

/// Both bindings of a new device's node go in one answer, and one answer over the
/// mesh holds 8 KiB.
#[tokio::test]
async fn both_bindings_of_a_new_node_fit_in_one_answer() {
    let (dir, person, record) = minted_person().await;
    let iref = ciris_server::auth::ownership::person_iref(&person).await.expect("iref");
    let drafting = scratch(&dir).await;
    person_key_record(&drafting, &person, Some(&record)).await.expect("the person's record");
    let (_, node) = node().await;
    let mut made = Vec::new();
    for scope in ["self", "federation"] {
        let binding = build_signed_owner_binding(&drafting, &person, &node, &scopes(), scope).await.expect("binding");
        made.push(hex::decode(&binding.statement_hex).expect("hex"));
    }
    let answer = ciris_server::add_device::owner_binding_answer(&made[0], &made[1], &iref);
    assert!(answer.len() <= ciris_edge::mesh::frame::MAX_OPAQUE_PAYLOAD, "{} bytes", answer.len());
}

/// **The owner's claim DRAFTED again writes no second binding** (CIRISServer#1043;
/// registry-us, 2026-12-20). The command-line claim drafts a new binding each
/// time it runs (`build_signed_owner_binding`: a later `asserted_at`, so
/// another row id); it does not send the first one again. On a node that
/// already reads the claimant as its owner the claim path
/// (`owners_repeat_claim`) checks the new statement against the owner's held
/// key record and writes nothing: one owner binding, one key record, and the
/// answer names the first binding. Until 0.7.7 every repeat left a second,
/// permanent binding.
#[tokio::test]
async fn the_owners_claim_drafted_again_writes_no_second_binding() {
    let (dir_a, owner, record_a) = minted_person().await;
    let a = ciris_server::auth::ownership::person_iref(&owner).await.expect("iref");
    let (t, node) = node().await;
    let drafting = scratch(&dir_a).await;
    person_key_record(&drafting, &owner, Some(&record_a)).await.expect("the owner's carried record");

    // An unowned node: not a repeat; the claim applies.
    let first = build_signed_owner_binding(&drafting, &owner, &node, &scopes(), "federation").await.expect("first binding");
    assert!(
        owners_repeat_claim(&t, &node, Default::default(), &first).await.expect("read").is_none(),
        "a node with no owner takes a first claim"
    );
    let one = apply_signed_owner_binding(&t, &node, "federation", Default::default(), &first).await.expect("the first claim");
    let before = every_statement(&t).await;

    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    let second = build_signed_owner_binding(&drafting, &owner, &node, &scopes(), "federation").await.expect("second binding");
    assert_ne!(first.statement_hex, second.statement_hex, "a new draft states a later asserted_at");
    let repeat = owners_repeat_claim(&t, &node, Default::default(), &second)
        .await
        .expect("the owner's repeat claim verifies")
        .expect("the node reads the owner");
    assert_eq!(repeat.attestation_id, one.attestation_id, "the answer names the first binding");
    assert_eq!(repeat.responsible_user_key_id, a);
    assert_eq!(every_statement(&t).await, before, "nothing was written: no key record, no binding");

    let family = ciris_verify_core::namespace_match::family_id(ciris_server::auth::ownership::OWNERSHIP_FAMILY);
    let rows: std::collections::BTreeSet<_> = t
        .federation_directory()
        .edition2_statements_about(&family, &node)
        .await
        .expect("ownership rows")
        .iter()
        .filter_map(|s| ciris_persist::federation::edition2::names::RowId::of_statement(s))
        .collect();
    assert_eq!(rows.len(), 1, "exactly one owner binding about the node");
    assert_eq!(node_owner(&t, &node).await.expect("owner reading"), Some(a.clone()));
    assert_eq!(own_records_held(&t, &a).await, 1, "one key record of the owner");
}

/// A repeat claim proves the claimant holds the owner's key (CIRISServer#1043):
/// a statement that does not verify under the owner's held key record, or
/// one about another node, is refused and nothing is written.
#[tokio::test]
async fn a_repeat_claim_that_is_not_the_owners_own_signature_is_refused() {
    let (dir_a, owner, record_a) = minted_person().await;
    // Another node, made first (`node` is then the claimed node's name).
    let (_u, other_node) = node().await;
    let (t, node) = node().await;
    let drafting = scratch(&dir_a).await;
    person_key_record(&drafting, &owner, Some(&record_a)).await.expect("the owner's carried record");
    let first = build_signed_owner_binding(&drafting, &owner, &node, &scopes(), "federation").await.expect("binding");
    apply_signed_owner_binding(&t, &node, "federation", Default::default(), &first).await.expect("the first claim");
    let before = every_statement(&t).await;

    // The owner's statement with its signature cut: the shape reads, the
    // signature does not.
    let mut forged = first.clone();
    let mut bytes = hex::decode(&forged.statement_hex).expect("hex");
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    forged.statement_hex = hex::encode(bytes);
    let got = owners_repeat_claim(&t, &node, Default::default(), &forged).await;
    assert!(got.is_err(), "a statement that is not the owner's signature is refused: {:?}", got.map(|o| o.map(|a| a.attestation_id)));

    // A binding about another node is refused by its shape.
    let elsewhere = build_signed_owner_binding(&drafting, &owner, &other_node, &scopes(), "federation").await.expect("binding");
    assert!(owners_repeat_claim(&t, &node, Default::default(), &elsewhere).await.is_err());

    assert_eq!(every_statement(&t).await, before, "nothing was written");
}

/// The owner withdraws their acceptance of `root` the way
/// `DELETE /v1/trust-root/{root}` does it for the owner's pen: persist drafts a
/// `withdraws` of each live edge (`produce::accept_root_withdraw`), the
/// owner's key signs it, the door takes it.
async fn withdraw_as(engine: &Engine, signer: &LocalSigner, root: &str) {
    let key = ciris_persist::federation::edition2::produce::composite_public_key(signer).await.expect("key");
    let kid = ciris_verify_core::edition2::thumbprint(&key);
    let pen = ciris_persist::ask::produce::Pen { kid, iss: ciris_verify_core::edition2::identity_ref(&kid) };
    let dir = engine.federation_directory();
    let live = ciris_persist::ask::accord_root::live_acceptances(dir.as_ref(), &pen.iss).await.expect("live acceptances");
    let mut any = false;
    for a in live.iter().filter(|a| a.root == root) {
        let draft = ciris_persist::ask::produce::accept_root_withdraw(&pen, &a.statement, now_ms()).expect("withdraw draft");
        let sig = signer.sign_composite(&draft.sig_structure).await.expect("sign");
        engine.put_edition2_statement(&draft.assemble(sig), None).await.expect("the withdrawal");
        any = true;
    }
    assert!(any, "premise: a live acceptance of {root} to withdraw");
}

async fn signed_by(engine: &Engine, author: &str) -> Vec<(String, bool)> {
    let dir = engine.federation_directory();
    let mut v: Vec<(String, bool)> = ciris_persist::ask::accord_root::acceptances_signed(dir.as_ref(), author)
        .await
        .expect("acceptances signed")
        .into_iter()
        .map(|a| (a.root, a.withdrawn))
        .collect();
    v.sort();
    v
}

/// **An owner's withdrawal of a trust root stands through a repeat claim and
/// an owner upgrade** (CIRISServer#1079). The start-up pass wrote an
/// acceptance only for a root the owner had never accepted; a claim and
/// `POST /v1/self/upgrade-owner` skipped only a root with a LIVE acceptance,
/// so either wrote a fresh one over the owner's withdrawal. Claim, accept,
/// withdraw; then (a) the claim again and (b) the owner-upgrade path (an
/// owner binding applied at `self`, then the owner's acceptance pass, as
/// `upgrade_owner_handler` runs them), and (c) the pass with a different
/// signing key for the same owner (an upgrade that changes the key): no new
/// acceptance in any, and the root still reads as withdrawn.
#[tokio::test]
async fn an_owners_withdrawal_of_a_root_stands_through_a_repeat_claim_and_an_upgrade() {
    use ciris_server::mesh_genesis::{accept_trust_roots_as_owner, roots_the_owner_withdrew};
    let (dir_a, owner, record_a) = minted_person().await;
    let a = ciris_server::auth::ownership::person_iref(&owner).await.expect("iref");
    let (t, node) = node().await;
    let drafting = scratch(&dir_a).await;
    person_key_record(&drafting, &owner, Some(&record_a)).await.expect("the owner's carried record");

    // Claim, and the owner accepts the roots in force (what a claim runs).
    let first = build_signed_owner_binding(&drafting, &owner, &node, &scopes(), "federation").await.expect("binding");
    apply_signed_owner_binding(&t, &node, "federation", Default::default(), &first).await.expect("the claim");
    let accepted = accept_trust_roots_as_owner(&t, &owner, &a).await.expect("the owner's acceptance");
    assert!(!accepted.is_empty(), "premise: the engine has a trust root in force for the owner to accept");
    let root = accepted[0].clone();

    // The owner withdraws it.
    withdraw_as(&t, &owner, &root).await;
    let after_withdrawal = signed_by(&t, &a).await;
    assert!(after_withdrawal.iter().any(|(r, w)| r == &root && *w), "premise: withdrawn: {after_withdrawal:?}");
    assert_eq!(roots_the_owner_withdrew(&t, &a).await.expect("read"), vec![root.clone()]);
    let before = every_statement(&t).await;

    // (a) The owner's claim again, then the acceptance pass a claim runs.
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    let again = build_signed_owner_binding(&drafting, &owner, &node, &scopes(), "federation").await.expect("binding");
    owners_repeat_claim(&t, &node, Default::default(), &again)
        .await
        .expect("the repeat claim")
        .expect("the node reads the owner");
    let newly = accept_trust_roots_as_owner(&t, &owner, &a).await.expect("the pass after the repeat claim");
    assert!(newly.is_empty(), "a repeat claim wrote an acceptance back: {newly:?}");
    assert_eq!(every_statement(&t).await, before, "the repeat claim wrote nothing at all");
    assert_eq!(signed_by(&t, &a).await, after_withdrawal, "no new acceptance row");

    // (b) The owner-upgrade path: a binding at `self`, then the pass.
    let upgrade = build_signed_owner_binding(&drafting, &owner, &node, &scopes(), "self").await.expect("binding");
    apply_signed_owner_binding(&t, &node, "self", Default::default(), &upgrade).await.expect("the upgrade's binding");
    let newly = accept_trust_roots_as_owner(&t, &owner, &a).await.expect("the pass after the upgrade");
    assert!(newly.is_empty(), "an owner upgrade wrote an acceptance back: {newly:?}");
    assert_eq!(signed_by(&t, &a).await, after_withdrawal, "no new acceptance row");

    // (c) The same owner signing with another key (bob's key stands in for
    // a key the owner moved to): the withdrawal under the earlier key holds.
    let (_dir_b, other_key, _record_b) = minted_person().await;
    let b = ciris_server::auth::ownership::person_iref(&other_key).await.expect("iref");
    let newly = accept_trust_roots_as_owner(&t, &other_key, &a).await.expect("the pass under another key");
    assert!(newly.is_empty(), "a changed key wrote an acceptance back: {newly:?}");
    assert!(signed_by(&t, &b).await.is_empty(), "nothing was signed under the other key");

    assert_eq!(roots_the_owner_withdrew(&t, &a).await.expect("read"), vec![root.clone()], "the root still reads as withdrawn");
    let live = ciris_persist::ask::accord_root::live_acceptances(t.federation_directory().as_ref(), &a)
        .await
        .expect("live");
    assert!(live.iter().all(|x| x.root != root), "the owner holds no live acceptance of the withdrawn root");
}

/// **The owner accepts a withdrawn root again by their own act**
/// (CIRISServer#1079; `POST /v1/trust-root/{root_key_id}/accept`, whose
/// write is `mesh_genesis::accept_trust_root_with_pen` with the owner's pen).
/// Accept, withdraw, repeat claim (nothing written); the owner accepts again
/// and the root reads as accepted (the latest act decides); a later repeat
/// claim and acceptance pass change nothing. A root the node does not hold
/// is refused as `NotHeld` and writes nothing.
#[tokio::test]
async fn an_owner_accepts_a_withdrawn_root_again_by_their_own_act() {
    use ciris_server::mesh_genesis::{
        accept_trust_root_with_pen, accept_trust_roots_as_owner, roots_the_owner_withdrew, AcceptRefusal,
    };
    let (dir_a, owner, record_a) = minted_person().await;
    let a = ciris_server::auth::ownership::person_iref(&owner).await.expect("iref");
    let (t, node) = node().await;
    let drafting = scratch(&dir_a).await;
    person_key_record(&drafting, &owner, Some(&record_a)).await.expect("the owner's carried record");
    let first = build_signed_owner_binding(&drafting, &owner, &node, &scopes(), "federation").await.expect("binding");
    apply_signed_owner_binding(&t, &node, "federation", Default::default(), &first).await.expect("the claim");
    let accepted = accept_trust_roots_as_owner(&t, &owner, &a).await.expect("the owner's acceptance");
    assert!(!accepted.is_empty(), "premise: a trust root in force");
    let root = accepted[0].clone();
    withdraw_as(&t, &owner, &root).await;

    // A repeat claim writes nothing.
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    let again = build_signed_owner_binding(&drafting, &owner, &node, &scopes(), "federation").await.expect("binding");
    owners_repeat_claim(&t, &node, Default::default(), &again).await.expect("repeat").expect("owned");
    assert!(accept_trust_roots_as_owner(&t, &owner, &a).await.expect("pass").is_empty());
    assert_eq!(roots_the_owner_withdrew(&t, &a).await.expect("read"), vec![root.clone()]);

    // A root this node does not hold: refused, nothing written.
    let before = every_statement(&t).await;
    match accept_trust_root_with_pen(&t, &owner, "no-such-root").await {
        Err(AcceptRefusal::NotHeld) => {}
        other => panic!("expected NotHeld, got {other:?}"),
    }
    assert_eq!(every_statement(&t).await, before);

    // The owner's own act: accepted again.
    assert!(accept_trust_root_with_pen(&t, &owner, &root).await.expect("the owner accepts again"));
    assert!(
        live_root(&t, &a, &root).await,
        "the root reads as accepted"
    );
    assert!(roots_the_owner_withdrew(&t, &a).await.expect("read").is_empty(), "the latest act decides");
    assert!(
        !accept_trust_root_with_pen(&t, &owner, &root).await.expect("a second accept"),
        "a second accept writes nothing"
    );

    // A later repeat claim and the pass change nothing.
    let after_accept = every_statement(&t).await;
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    let later = build_signed_owner_binding(&drafting, &owner, &node, &scopes(), "federation").await.expect("binding");
    owners_repeat_claim(&t, &node, Default::default(), &later).await.expect("repeat").expect("owned");
    assert!(accept_trust_roots_as_owner(&t, &owner, &a).await.expect("pass").is_empty());
    assert_eq!(every_statement(&t).await, after_accept, "nothing written after the owner's accept");
    assert!(live_root(&t, &a, &root).await);
}

/// The accept route refuses a root this node does not hold by its own id,
/// before any pen is opened, and sits behind the loopback guard as the
/// withdrawal does (CIRISServer#1079).
#[tokio::test]
async fn the_accept_route_refuses_a_root_not_held_and_is_loopback_only() {
    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;
    let (t, node) = node().await;
    let app = ciris_server::trust_root_api::router(t, node);
    let req = |from: [u8; 4]| {
        Request::builder()
            .method("POST")
            .uri("/v1/trust-root/no-such-root/accept")
            .extension(ConnectInfo(std::net::SocketAddr::from((from, 40000))))
            .body(Body::empty())
            .expect("request")
    };
    let r = app.clone().oneshot(req([127, 0, 0, 1])).await.expect("call");
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let v: serde_json::Value = serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).expect("json");
    assert_eq!(v["reason_id"].as_str(), Some("trust_root.not_held"), "{v}");
    let r = app.clone().oneshot(req([203, 0, 113, 7])).await.expect("call");
    assert_ne!(r.status(), StatusCode::OK, "off the machine is refused by the loopback guard");
    assert_ne!(r.status(), StatusCode::NOT_FOUND, "refused at the guard, not by the handler");
}

/// Does `author` hold a live acceptance of `root` (the read the node's reader counts)?
async fn live_root(engine: &Engine, author: &str, root: &str) -> bool {
    ciris_persist::ask::accord_root::live_acceptances(engine.federation_directory().as_ref(), author)
        .await
        .expect("live acceptances")
        .iter()
        .any(|x| x.root == root)
}
