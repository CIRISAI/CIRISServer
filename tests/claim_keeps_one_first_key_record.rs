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
    apply_signed_owner_binding, build_signed_owner_binding, held_own_key_record, node_owner, person_key_record,
    OwnershipError, OWNER_BINDING_INFRA_SCOPES,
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
    let rows_before = rows_about(&t, &node).await;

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
    assert_eq!(rows_about(&t, &node).await, rows_before, "no row about the node was written by the refused claim");
    assert_eq!(node_owner(&t, &node).await.expect("owner reading"), Some(a.clone()), "the owner stands");

    // The owner's own claim again (what finishes registry-us): admitted.
    apply_signed_owner_binding(&t, &node, "federation", Default::default(), &binding_a)
        .await
        .expect("the same owner's claim is taken again");
    assert_eq!(node_owner(&t, &node).await.expect("owner reading"), Some(a));
}

/// Every statement held about `key`, in any family the directory lists by
/// subject, as a sorted set of bytes (to compare before and after).
async fn rows_about(engine: &Engine, key: &str) -> Vec<Vec<u8>> {
    let dir = engine.federation_directory();
    let mut out = Vec::new();
    for family in ["key:record", "self:delegates_to:owner_binding", "self:delegates_to"] {
        out.extend(dir.edition2_statements_about(family, key).await.unwrap_or_default());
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

/// **The owner's claim DRAFTED again is a second binding, and the node still
/// reads one owner** (registry-us, 2026-12-20). The command-line claim drafts
/// a new binding each time it runs (`build_signed_owner_binding`: a later
/// `asserted_at`, so another row id); it does not send the first one again.
/// So a repeat claim by the owner leaves two owner bindings about the node,
/// both by the same person. The node reads that person as its owner, holds
/// one key record of theirs, and a second store that receives every row
/// reads the same owner.
#[tokio::test]
async fn the_owners_claim_drafted_again_is_a_second_binding_and_one_owner() {
    let (dir_a, owner, record_a) = minted_person().await;
    let a = ciris_server::auth::ownership::person_iref(&owner).await.expect("iref");
    // The second store, made first (`node` is then the claimed node's name).
    let (u, _its_own) = node().await;
    let (t, node) = node().await;
    let drafting = scratch(&dir_a).await;
    person_key_record(&drafting, &owner, Some(&record_a)).await.expect("the owner's carried record");

    let first = build_signed_owner_binding(&drafting, &owner, &node, &scopes(), "federation").await.expect("first binding");
    let one = apply_signed_owner_binding(&t, &node, "federation", Default::default(), &first).await.expect("the first claim");
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    let second = build_signed_owner_binding(&drafting, &owner, &node, &scopes(), "federation").await.expect("second binding");
    assert_ne!(first.statement_hex, second.statement_hex, "a new draft states a later asserted_at");
    let two = apply_signed_owner_binding(&t, &node, "federation", Default::default(), &second)
        .await
        .expect("the owner's new binding is taken");
    assert_ne!(one.attestation_id, two.attestation_id, "a second row");
    eprintln!("first binding row {} second {}", one.attestation_id, two.attestation_id);

    assert_eq!(node_owner(&t, &node).await.expect("owner reading"), Some(a.clone()), "one owner, read with two bindings");
    assert_eq!(own_records_held(&t, &a).await, 1, "one key record of the owner");

    // The second store receives EVERY statement the claimed node holds (the
    // statement index, as replication walks it), twice over so a statement
    // that waits on another finds it on the second pass.
    let dir = t.federation_directory();
    let ids = dir.edition2_statement_ids_since(None, 10_000).await.expect("the statement index");
    let mut taken = std::collections::BTreeMap::new();
    for pass in 0..2 {
        for id in &ids {
            let raw: [u8; 32] = hex::decode(id).expect("hex id").try_into().expect("32 bytes");
            let s = dir.edition2_statement(&raw).await.expect("read").expect("held");
            let out = match u.put_edition2_statement(&s, None).await {
                Ok(o) => format!("put {o:?}"),
                Err(e) => match u.submit_voice(&s).await {
                    Ok(o) => format!("voice {o:?}"),
                    Err(e2) => format!("REFUSED put: {e}; voice: {e2}"),
                },
            };
            if pass == 1 {
                taken.insert(id.clone(), out);
            }
        }
    }
    for (id, out) in &taken {
        eprintln!("carried {}…: {}", &id[..8], &out[..out.len().min(150)]);
    }
    eprintln!("statements carried: {}", taken.len());
    assert_eq!(
        node_owner(&u, &node).await.expect("the second store's owner reading"),
        Some(a),
        "a store holding both bindings reads the same owner"
    );
}
