//! **The substrate rungs** — the pins move together, and the vocabulary they
//! carry has not moved under us.
//!
//! These are direct gates: they read this repo's own `Cargo.toml` and call the
//! pinned crates. Nothing here needs a network, a peer, or an operator.

use ciris_persist::federation::envelope::{paths, ENVELOPE_VOCABULARY_SHA256};

use crate::ladder::{
    assert_proven, cargo_pin, tag_on_line, workspace_manifests, VOCABULARY_SINGLE_SOURCED,
};

/// The substrate floor this cut ships on. Moving a release means moving these
/// three deliberately, in one commit. While a branch adopts an unreleased part its
/// target is a commit; `gate_no_substrate_rev_pin_at_release` keeps that off a tag.
pub const TARGET_VERIFY: &str = "v27.6.0";
pub const TARGET_PERSIST: &str = "v63.11.0";
pub const TARGET_EDGE: &str = "edd2b66b16bd6e37b84f5b3d6c25e07cce68da58"; // `next/48`

/// Every substrate repo we pin by git tag, and the crate names that come out of
/// it. All crates from one repo MUST carry ONE tag.
const REPOS: &[(&str, &[&str])] = &[
    ("CIRISPersist", &["ciris-persist"]),
    ("CIRISEdge", &["ciris-edge"]),
    (
        "CIRISVerify",
        &[
            "ciris-verify-core",
            "ciris-crypto",
            "ciris-keyring",
            "ciris-verify-ffi",
        ],
    ),
];

/// **The pin gate that already earned its place** — it caught the v30 bump.
///
/// Carried across from the previous ladder unchanged in substance: it is the one
/// rung of that suite that always ran, always could fail, and always meant what
/// it said.
#[test]
fn gate_substrate_pins_at_target() {
    let verify = cargo_pin("ciris-verify-core").expect("verify pin present");
    let persist = cargo_pin("ciris-persist").expect("persist pin present");
    let edge = cargo_pin("ciris-edge").expect("edge pin present");
    assert_eq!(
        (verify.as_str(), persist.as_str(), edge.as_str()),
        (TARGET_VERIFY, TARGET_PERSIST, TARGET_EDGE),
        "\n\
         🚫 RELEASE GATE [substrate-pins] — DO NOT TAG.\n\
         \n\
         Unsafe to ship: the tree is not on the substrate floor this release was tested\n\
         against. A cut inherits every property of the substrate it links, so a pin that\n\
         differs from the target is a release nobody verified.\n\
         \n\
         want: verify {TARGET_VERIFY} / persist {TARGET_PERSIST} / edge {TARGET_EDGE}\n\
         got:  verify {verify} / persist {persist} / edge {edge}\n\
         \n\
         If the move is deliberate, update TARGET_* in tests/release_gates/substrate.rs\n\
         in the SAME commit that moves the pins — never after.\n"
    );
}

/// **Every crate from one substrate repo must carry ONE tag.**
///
/// A cargo git `tag` is part of the SOURCE ID, not a semver range: two entries on
/// the same repo with different tags put the crate in the graph TWICE, and the
/// same-named types on either side of the seam are then different types. 0.5.155
/// moved all seven verify-family pins in one commit for exactly this reason. The
/// failure is a wall of "expected `ciris_keyring::X`, found `ciris_keyring::X`",
/// which reads as a compiler bug and is not one.
///
/// This walks every manifest in the WORKSPACE — the root's `[dependencies]`,
/// `[dev-dependencies]` and every `[target.*]` table, plus each `[workspace]
/// members` manifest — because a partial move usually happens in the table
/// nobody re-reads.
///
/// # Why "workspace", and not just "manifest"
///
/// It read the root manifest alone until the edge v17.3.0 adoption, where the
/// root moved to v17.3.0 and `crates/ciris-lens-core` stayed on v17.0.0. The
/// lock then carried TWO `ciris-edge` stanzas — the exact condition the message
/// below describes — and this gate passed, because the second pin was in a file
/// it never opened.
///
/// That is the repo's recurring shape: one name answering two questions. The
/// gate was named for a property of the dependency GRAPH but scoped to a single
/// FILE, and the two agree right up until a workspace member disagrees. Note
/// that lens-core is the member CI compiles in a separate step for exactly this
/// family of reason (CIRISServer#373) — nothing about it is incidental.
///
/// # A `[patch]`, and the lock
///
/// A branch may replace a part by an unreleased one in a `[patch]` table. What is
/// replaced and what replaces it are then two pins and still one crate, so each
/// group is held to one pin of its own. Whether the graph has the crate once is
/// not read from the manifests at all: `Cargo.lock` says it.
#[test]
fn gate_substrate_pins_move_together() {
    let manifests = workspace_manifests();

    // DID IT LOOK? A scanner that silently examined only the root would pass this
    // gate for the same reason the old one did, and read identically from the
    // outside. So name what was examined and refuse a root-only scan while a
    // member is declared — the distinct-zeroes rule: "found no mismatch" and
    // "never opened the file" must not be the same result.
    let examined: Vec<&str> = manifests.iter().map(|(p, _)| p.as_str()).collect();
    let root_text = &manifests[0].1;
    let declared: Vec<String> = root_text
        .split_once("members = [")
        .and_then(|(_, rest)| rest.split_once(']'))
        .map(|(inner, _)| {
            inner
                .split(',')
                .map(|s| s.trim().trim_matches('"').to_string())
                .filter(|s| !s.is_empty() && !s.starts_with('#'))
                .collect()
        })
        .unwrap_or_default();
    for m in &declared {
        let want = format!("{m}/Cargo.toml");
        assert!(
            examined.iter().any(|p| *p == want),
            "workspace member `{m}` was NEVER EXAMINED by this gate — it scanned {examined:?}. \
             An unscanned member is how a second `ciris-edge` tag reached Cargo.lock while this \
             gate stayed green."
        );
    }

    let lock = std::fs::read_to_string(crate::ladder::repo().join("Cargo.lock")).expect("Cargo.lock must be readable");
    let mut split: Vec<String> = Vec::new();
    for (repo, crates) in REPOS {
        // (file, line, crate, tag) across EVERY manifest in the workspace — the
        // dependency graph is a workspace-wide fact, not a per-manifest one.
        // What a `[patch]` table puts in their place is a group of its own.
        let mut asked: Vec<(String, usize, String, String)> = Vec::new();
        let mut patched: Vec<(String, usize, String, String)> = Vec::new();
        for (path, toml) in &manifests {
            let mut in_patch = false;
            for (n, line) in toml.lines().enumerate() {
                if line.starts_with('[') {
                    in_patch = line.starts_with("[patch.");
                }
                for c in *crates {
                    if let Some(tag) = tag_on_line(line, c) {
                        let group = if in_patch { &mut patched } else { &mut asked };
                        group.push((path.clone(), n + 1, (*c).to_string(), tag));
                    }
                }
            }
        }
        if asked.is_empty() {
            split.push(format!("  {repo}: no pinned crate found at all"));
            continue;
        }
        for seen in [&asked, &patched] {
            let Some((_, _, _, first)) = seen.first() else { continue };
            for (path, line_no, krate, tag) in seen {
                if tag != first {
                    split.push(format!(
                        "  {repo}: {krate} at {path}:{line_no} is {tag}, but the first {repo} pin \
                         is {first}"
                    ));
                }
            }
        }
        for c in *crates {
            let times = lock.lines().filter(|l| *l == format!("name = \"{c}\"")).count();
            if times != 1 {
                split.push(format!("  {repo}: {c} is in Cargo.lock {times} times"));
            }
        }
    }
    assert!(
        split.is_empty(),
        "\n\
         🚫 RELEASE GATE [substrate-pins-together] — DO NOT TAG.\n\
         \n\
         Unsafe to ship: a cargo git `tag` is part of the SOURCE ID, so two tags on one\n\
         repo put that crate in the dependency graph TWICE. The same-named types either\n\
         side of the seam are then DIFFERENT TYPES, and a value that crosses is either a\n\
         compile error nobody can read or — where it crosses through a trait object or\n\
         FFI — a runtime mismatch nobody catches.\n\
         \n\
         {}\n\
         \n\
         Move every pin from one repo in ONE commit, those of a [patch] table too.\n",
        split.join("\n"),
    );
}

/// **The envelope vocabulary we adopted, pinned on our side.**
///
/// Persist owns the universal envelope key vocabulary and pins its own hash. That
/// upstream pin proves persist is self-consistent; it says nothing to US. This
/// pin is the consumer half: a substrate bump that changes the key vocabulary
/// fails HERE, at adoption, instead of diverging on the wire against peers still
/// on the old set.
///
/// The re-pin is the point — it must be a deliberate line in a commit, not a
/// silent inheritance.
#[test]
fn gate_envelope_vocabulary_is_the_one_we_adopted() {
    /// The vocabulary hash adopted with persist v30.0.0.
    // Moved at the v36 adopt, in the order this gate demands: persist's
    // CHANGELOG read in full first, every affected site fixed, ADOPTED updated
    // last. v36.0.0 (#642) added `consent_supersedes` to the signed envelope —
    // consent ordering became CAUSAL rather than resting on a producer-chosen
    // wall clock, which `DEFAULT_MAX_TOUCH_SKEW` (300s) could not bound.
    //
    // Moved again at the v40 adopt, same order. v40.0.0 (#801, ours) added
    // `widened_at`: a widening's `asserted_at` is now the CLAIM's instant,
    // carried verbatim from the prior, and the act of placing it gets its own
    // signed member. The diff is exactly one key — typed `Option<String>` and
    // `skip_serializing_if = "Option::is_none"`, so every envelope that is not a
    // widening stays byte-identical.
    //
    // Sites audited before this line moved. The build was CLEAN — a new
    // `Option` member breaks nothing — and one site still needed changing, which
    // is the argument for this gate rather than against it:
    //   - `attest::ROW_BOOKKEEPING` gained `WIDENED_AT`. Two identical claims
    //     republished at different moments are the same claim, and until it was
    //     stripped from `claim_view` the duplicate arm stopped firing on any
    //     widened row — the v31 `original_content_hash` breakage, returning by
    //     another door. Found by `a_duplicated_statement_records_nothing`, not by
    //     the compiler, because the strip list is string-keyed.
    //   - `attest::WIDENING_BOOKKEEPING` is new for the same reason, one level
    //     out: a widening also carries `references_attestation_id` and
    //     `differs_in`, and two duplicates reference DIFFERENT priors. Stripped
    //     only when the envelope is a placement widening, because on a real
    //     `supersedes` the reference IS the claim.
    //   - we never WRITE `widened_at`; `crossing::build_widening` does, inside
    //     `Engine::widen_audience`, which `attestation_crossing` calls.
    //   - `src/equivocation.rs` needed no change to BENEFIT: it reads
    //     `asserted_at` through `key_standing::signed_instant`, and that member
    //     is the claim's instant again, which is the whole point of #801.
    //   - `attestation_crossing::is_placement_widening` keys on `widened_at`
    //     itself. `crossing::check_widening` REQUIRES the member on every
    //     widening — it refuses one without it — so on a v40 mesh it is present
    //     on every widening that got through the put door, and absent
    //     everywhere else. Inferring the shape from `differs_in` instead, which
    //     is what this did through the v39 adoption, is a second spelling of a
    //     definition the substrate now states outright.
    //
    // v45.0.0 (0.5.213, CIRISPersist#871 / CC 3.3.13): `media` joins the
    //   vocabulary — the multimedia Source struct, refused by member name at
    //   every door — and `size` is REQUIRED on every `holds_bytes` claim.
    //   Reviewed against this repo: no `media` emitter yet (CIRISServer#614
    //   will be the first); every key we spell goes through `paths::*` and
    //   none moved; the holder claims we depend on are minted by persist's own
    //   blob doors, which now carry the stored length; the v45 ingest door
    //   refuses a size-less claim, so the fleet pins together (there are no
    //   production blobs older than this). `e7135559…` → `4d7054a6…`.
    // 0.5.218 (persist v49.0.0): one key ADDED, `paths::LISTED` ("listed", the
    //   #912 listing plane); none removed or renamed. `4d7054a6…` → `a6a84cc9…`.
    // 0.5.218 (persist v51.0.0): four keys ADDED, the rc6 trust-root attach
    //   inputs (#937/#938: attach_window_secs, witness_cadence_secs,
    //   witness_quorum, attached_head_digest); none removed or renamed, and the
    //   server writes none of them. `a6a84cc9…` → `c9558c98…`.
    // 0.5.220 (persist v53, CC 4.2.6 rc7): one key ADDED, the accord charter's
    //   `recovery_commitments`; none removed or renamed, and the server writes
    //   it only through persist's ceremony assembler. `c9558c98…` → `8064aafe…`.
    // 0.5.245 (persist v61): `listed` removed, the steward's ruling that there is
    //   no outward member listing; the server never wrote it. `8064aafe…` → `4c5a5e8a…`.
    const ADOPTED: &str = "4c5a5e8a019bc8c9c895a5b91693438aafe9066237305d07e04dd31d36596eff";
    assert_eq!(
        ENVELOPE_VOCABULARY_SHA256, ADOPTED,
        "\n\
         🚫 RELEASE GATE [envelope-vocabulary] — DO NOT TAG.\n\
         \n\
         Unsafe to ship: persist's envelope key vocabulary changed under this pin. Every\n\
         attestation this node writes and reads is keyed by that vocabulary, so a change\n\
         we did not adopt deliberately means we emit one set of keys and our peers read\n\
         another — and BOTH sides compile, both sides pass their own tests, and the skew\n\
         is only visible from a third node.\n\
         \n\
         adopted: {ADOPTED}\n\
         persist: {ENVELOPE_VOCABULARY_SHA256}\n\
         \n\
         Re-read persist's CHANGELOG for what moved, fix every emit/read site, THEN\n\
         update ADOPTED in this gate. Updating ADOPTED first turns the gate into a\n\
         rubber stamp.\n"
    );
}

/// The single-source discipline itself is proven in
/// `tests/envelope_vocabulary_single_source.rs` (the literal ratchet) and
/// `tests/wire_vocabulary_gate.rs` (the ratified edge hash). This rung asserts
/// both are still installed, and — separately — that the constants they route
/// through still EXIST under the names we source them from. A persist rename
/// turns the reference below into a compile error, which is the loudest available
/// failure and the only one that survives a substrate bump.
#[test]
fn gate_vocabulary_stays_single_sourced() {
    let _: &str = paths::DIMENSION;
    let _: &str = paths::REFERENCES_ATTESTATION_ID;
    let _: &str = paths::SCOPE;
    let _: &str = paths::DELIVERY_MODE;
    let _: &str = paths::DELETION_WINDOW;
    assert_proven(&VOCABULARY_SINGLE_SOURCED);
}

/// **A rev pin is an adoption in flight, and it is not taggable.**
///
/// `tag_on_line` accepts `rev` so the pin gates can EVALUATE a tree mid-adopt —
/// otherwise they report "no pinned crate found at all", which diagnoses an
/// absence where there is a pin. But evaluating it is not the same as blessing
/// it: a rev names an unmerged commit, so nothing upstream guarantees it still
/// exists or still means what it meant. Shipping one publishes a wheel whose
/// substrate cannot be resolved from a tag by anybody else.
///
/// So this gate is RED for exactly as long as the tree rides a rev, and it
/// clears itself the moment the pin flips to the tag. It is the difference
/// between "we are adopting" and "we are ready", which is a distinction the
/// ladder exists to make.
#[test]
fn gate_no_substrate_rev_pin_at_release() {
    let mut revs: Vec<String> = Vec::new();
    for (path, toml) in crate::ladder::workspace_manifests() {
        for line in toml.lines() {
            let t = line.trim_start();
            if t.starts_with('#') || !t.contains("rev = \"") {
                continue;
            }
            if let Some(repo) = REPOS.iter().find(|(r, _)| line.contains(r)) {
                revs.push(format!("  {path}: {} on a rev", repo.0));
            }
        }
    }
    assert!(
        revs.is_empty(),
        "\n\
         🚫 RELEASE GATE [substrate-rev-pin] — DO NOT TAG (adoption in flight).\n\
         \n\
         {}\n\
         \n\
         A rev pin names an unmerged commit. It is correct DURING an adopt and is\n\
         never a release state: a consumer cannot resolve it from a tag, and the\n\
         branch it points at can be force-pushed out from under the wheel.\n\
         \n\
         Flip to the tag once upstream cuts it, in the same commit that updates\n\
         TARGET_* — then this gate clears itself.\n",
        revs.join("\n")
    );
}

/// **The client requirement is a RANGE with a floor this repo has verified.**
///
/// Replaces `gate_client_pin_matches_this_release`, which asserted
/// `pin == CARGO_PKG_VERSION`. That equality forced a paired release every time
/// either side moved — a client change CIRISAgent wanted could not reach them
/// without a server cut that had no other reason to exist. 0.5.192 gives that up
/// deliberately (CIRISClient#9).
///
/// What survives is the part that was doing real work: **a floor, and a bound.**
///
/// - a floor, because `>=` with nothing under it is not a claim anyone can check;
/// - a bound, because `<0.6` is where the API may move and an unbounded
///   dependency resolves into a future nobody tested.
///
/// The floor's CONTENT is verified separately by
/// `gate_client_floor_resolves_every_id`, which installs it and runs the
/// localization guard. This gate only asserts the requirement has the shape that
/// makes verification possible.
#[test]
fn gate_client_requirement_is_a_bounded_range() {
    let pyproject = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("pyproject.toml"),
    )
    .expect("pyproject.toml must be readable");
    let req = pyproject
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("\"ciris-client"))
        .map(|l| l.trim_matches(|c| c == '"' || c == ',').to_owned())
        .expect(
            "no `ciris-client` requirement in pyproject.toml — this gate cannot pass by \
             finding nothing",
        );
    assert!(
        req.contains(">="),
        "\n\
         🚫 RELEASE GATE [client-range] — DO NOT TAG.\n\
         \n\
         The ciris-client requirement is {req:?}, which has no lower bound. A floor is\n\
         what makes the range checkable: `gate_client_floor_resolves_every_id` installs\n\
         it and proves the guard passes there. Without one there is nothing to verify\n\
         and the range is a hope with a version number on it.\n"
    );
    assert!(
        req.contains('<'),
        "\n\
         🚫 RELEASE GATE [client-range] — DO NOT TAG.\n\
         \n\
         The ciris-client requirement is {req:?}, which is unbounded above. An\n\
         unbounded dependency resolves into versions nobody tested, and the failure\n\
         lands on a user's fresh install rather than in CI.\n"
    );
}

/// **`pyproject.toml` must be valid TOML.**
///
/// Trivial, and it exists because the tree shipped to CI without it and the
/// wheel build died on `maturin failed / pyproject.toml is invalid / TOML parse
/// error at line 79` — a stray `]` left by an edit to the dependencies block.
///
/// Nothing local caught it, and the reason is worth stating: EVERY consumer of
/// this file in this repo reads it as TEXT. `client_pin.py` matches a regex,
/// `gate_client_requirement_is_a_bounded_range` scans lines, `check_evidence.py`
/// shells out to the former. All of them found the requirement they were looking
/// for and were satisfied, on a file no TOML parser would accept.
///
/// So the parse is the gate. It is cheap, it is total, and it catches a class
/// that line-scanning cannot see by construction — a file can be locally
/// well-formed on every line a grep looks at and still be structurally broken.
#[test]
fn gate_pyproject_is_valid_toml() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("pyproject.toml");
    let text = std::fs::read_to_string(&path).expect("pyproject.toml must be readable");
    let out = std::process::Command::new("python3")
        .args([
            "-c",
            "import sys,tomllib;tomllib.load(open(sys.argv[1],'rb'))",
        ])
        .arg(&path)
        .output()
        .expect("run python3 to parse pyproject.toml");
    assert!(
        out.status.success(),
        "\n\
         🚫 RELEASE GATE [pyproject-toml] — DO NOT TAG.\n\
         \n\
         pyproject.toml is not valid TOML, so `maturin` cannot build a wheel and every\n\
         `pip install` of this project fails. The gates that read this file scan it as\n\
         TEXT and will all still pass — that is why this one parses it.\n\
         \n\
         {}\n\
         \n\
         ({} lines)\n",
        String::from_utf8_lossy(&out.stderr).trim(),
        text.lines().count()
    );
}
