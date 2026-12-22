# accord-ceremony (0.7.7): report

## 1. Per issue

- **#1051: PARTLY.**
  - Done:
    - `grant-draft` drafts only from the agreed plan (`src/ceremony_plan.rs`). It refuses a pipeline, project or scope the plan does not name, any scope outside persist's `PIPELINE_GRANT_SCOPES` (bare `infra:attest` or the sub-scopes persist 63.3 counts), and a plan naming another bundle or keeper node. The draft is read back and answered with the plan's value beside the draft's, member by member, plus the plan's digest.
    - New `grant-status` answers the holders' voices, the count needed, and the state: `short`, `awaiting_acceptance`, `granted` or `refused`.
    - The owner's acceptance flows as an owner request, kind `grant_acceptance`. `owner_requests::pending` lists it for the owner of the node when that person owns the grant's key. `sign` builds and signs it on the owner's device with the owner's pen (persist's `grant_acceptance_draft`). `apply` admits it through persist's voice door and wakes the store, so it is offered to peers (persist 63.3 places it at federation).
    - The ceremony routes no longer depend on `CIRIS_REGISTRY_BUILDS`. In `src/compose.rs` the `if crate::registry_builds::enabled() { ceremony_pipeline::router } else { Router::new() }` block (was lines 1155–1161) is now one `.merge(crate::ceremony_pipeline::router(engine.clone()))` at line 1159. `grant-draft` reads the bundle in force itself instead of calling `registry_builds::bundle_in_force_for_node`.
  - NOT done: the owner binding of a pipeline key, and the key's own voice, raised as owner requests. This needs a decision (question 1). The binding-draft and voice-draft routes are unchanged.
  - Holders voice grants through `voice-draft` + `statements`. accord-reads confirmed its device pair is drill/halt only (see section 8).
- **#1052: DONE (server side).**
  - The five `/v1/accord/canonical/*` routes that answered 501 (propose, cosign, add, withdraw, supersede) now run the later-trust-root flow. `pending` (always empty before) now serves real proposals, and `voice-draft` is new.
  - `seat-drafts` (now also served to the node's owner over a session, not only loopback) → `propose` (seat rows checked as the import reads them, successor built over the head in force with `ceremony_seat::successor_terms`, kept as a proposal file under `<home>/ceremony/proposals/`) → `pending` (public: the unsigned payload, voices held, count, who may voice) → `voice-draft` (the bytes a named holder signs) → `cosign` (voice plus seat rows through `put_genesis_bundle`). One voice is held short. Meeting the count imports it.
  - `withdraw` and `supersede` are proposals that drop a seat, or drop one and add one. `add` imports a whole signed successor.
  - No path sends a successor to a peer: no wake or replication call in this module.
- **#1045: DONE, on the rulings of the second round.**
  - Every item under "What tripped us on 2026-12-20" is fixed:
    - `genesis-ceremony sign-draft` takes either draft form.
    - It stops before the PIN when the slot cannot be read (`--go-on-unread-slot` to go on).
    - The pre-PIN check covers ykcs11: the module loads, the token is found, `CKM_EDDSA` is listed, and the slot's public key is read, all with no login.
    - The tool states and checks its versions: ykman 5.5.1 or later; ykcs11 must list EdDSA, with 2.7.3 known good.
    - Grant scope comes from the plan (#1051).
    - The tool pins the server's Persist v63.3.0 and Verify v25.2.0, and CI checks the pins.
    - The tool is in the release assets (Linux x86_64).
    - CI runs the tool's tests. `ceremony_pipeline` and `ceremony_seat` were already in `ci.yml`'s "named suites" step since 0.7.5.
    - Rehearsals are written as tests with software seeds, to "granted" and to "imported".
  - **Holders sign a later trust root's voice with the tool (ruling 3), added in round 2.**
    - `genesis-ceremony sign-draft` accepts a new form: a holder's voice over a LATER trust root (`typ` `ceg-genesis-bundle/2`, with `refs.prev`), bare or as the node's `POST /v1/accord/canonical/voice-draft` answer.
    - Before anything is asked, it shows the successor's digest and version, the predecessor, the seats ADDED and DROPPED (against the `predecessor` the node answers, which must be the payload's own `refs.prev`, or nothing is signed), and every serve node and holder.
    - The new form takes the same signer selection, so the token path's pre-PIN checks (ykman version, ykcs11 preflight, the slot key compared with the draft's kid, the unread-slot stop) apply unchanged.
    - After signing, the composite signature is verified over the draft's `Sig_structure` under the signer's key before the file is written. A first genesis (no `refs.prev`) is refused on this path.
    - Every existing form takes the code path it took before, untouched; the new form is a separate branch. The test `every_existing_form_signs_the_same_bytes` shows it (section 3).
    - `ciris-server ceremony sign-draft` already signed any draft (`rooms::Writer::sign`) and shares no code with the tool, so it is unchanged.
  - **The guided commands are SUPERSEDED, not built.** The owner ruled on 2026-12-20: "all of the steps need to be in the client and server like it used to be, but now each step should automatically flow to the responsible party(ies)". Which route or owner request now carries each step of a sitting, with the gaps marked, is in section 9.

## 2. Files changed

- `src/ceremony_plan.rs` (new): the plan, its digest, and checking terms and drafts against it; unit tests.
- `src/accord_canonical.rs` (new): `/v1/accord/canonical/{propose,withdraw,supersede,add,pending,voice-draft,cosign}`, the proposal store, `FEATURE`.
- `src/ceremony_pipeline.rs`: plan-bound `grant-draft`, `grant-status`, `owner_or_loopback` gate for `seat-drafts`, its own bundle-in-force read, `FEATURE_PLAN`, module docs.
- `src/ceremony_seat.rs`: `successor_terms` (add and/or withdraw seats); `seat_bundle_terms` now wraps it.
- `src/owner_requests.rs`:
  - `KIND_GRANT_ACCEPTANCE`, `FEATURE_GRANT_ACCEPTANCE`, `grants_awaiting_acceptance`, `AwaitingAcceptance`.
  - Request fields `grant_row`, `subject_key_id`, `scope`, `projects`.
  - The signed bundle gains `statements` (`SignedRequestStatement`). `sign` and `apply` handle the new kind.
  - `sign` also accepts the pen's edition-2 identity ref as the owner.
  - `apply` skips the bundle signer-name check for a statements-only bundle; each statement must have `iss` equal to the owner, and persist's door verifies it.
- `src/accord_provision.rs`: removed the empty `GET /v1/accord/canonical/pending` and the 501s for canonical add/propose/cosign/withdraw/supersede; module doc and tests updated.
- `src/compose.rs`: the ceremony router mounted without the switch; `accord_canonical::router(engine, Some(cfg.home))` mounted after `accord_provision`.
- `src/lib.rs`: `pub mod ceremony_plan;` and `pub mod accord_canonical;`.
- `src/conformance.rs`: three feature words.
- `tests/ceremony_pipeline.rs`: existing grant-draft calls pass a plan (`plan_for`); new helper `ceremony_node`; two new tests.
- `tests/ceremony_seat.rs`: `call` helper; one new test.
- `tools/gen_routes.py`: the ceremony routes leave `NOT_ON_READ_API` (they are now mounted).
- `python/ciris_server/routes.tsv`: 10 lines added by hand (9 ceremony routes, `canonical/voice-draft`).
- `tools/genesis-ceremony/Cargo.toml`: Persist v63.3.0 and Verify v25.2.0 (the server's tags); `cryptoki 0.12` as an optional dependency under `pkcs11`.
- `tools/genesis-ceremony/src/draft.rs`: `draft_of_json` accepts `{"draft":{...},...}`; unit test.
- `tools/genesis-ceremony/src/signer.rs`: `YKMAN_MIN`, `YKCS11_KNOWN_GOOD`, `parse_ykman_version`, `ykman_version`, `TokenPreflight`, `preflight_token`; unit test.
- `tools/genesis-ceremony/src/main.rs`: pre-PIN version and token checks in `token_signer`; stop on an unread slot; `--go-on-unread-slot` in `sign-draft` and `sign-amend`; usage text.
- `tools/genesis-ceremony/README.md`: what changed in 0.7.7; dependency line no longer names stale tags.
- `.github/workflows/ci.yml`: step "genesis-ceremony pins the server's Persist and Verify" and step "test (genesis-ceremony's own tests)", both Linux.
- `.github/workflows/release.yml`: job `build-genesis-ceremony` (artifact `ciris-server-genesis-ceremony-linux-x86_64`, which becomes asset `ciris-server-<tag>-genesis-ceremony-linux-x86_64.tar.gz`), added to `create-release` needs.
- `harness/scenarios_077/accord_ceremony_scenarios.py` (new). Round 2: voices are signed with `genesis-ceremony sign-draft` on the node's voice-draft answer as it came, not with `ciris-server ceremony sign-draft`.
- Round 2:
  - `tools/genesis-ceremony/src/draft.rs`: `Predecessor`, `predecessor_of_json`, `BundleVoice`, `is_bundle_voice_draft`, `check_bundle_voice_draft`, `bundle_voice_summary`, `sign_bundle_voice`.
  - `tools/genesis-ceremony/src/main.rs`: `sign-draft` branches on the new form (summary before the prompt and the PIN; signing through `sign_bundle_voice`); usage text.
  - `tools/genesis-ceremony/tests/sign_draft.rs`: two tests.
  - `src/accord_canonical.rs`: `voice-draft` also answers `predecessor` `{object_id, version, serve_nodes}` (the head in force).
  - `src/conformance.rs`: the two pipeline feature words taken out; a test keeps them out.
  - `tests/ceremony_seat.rs`: asserts `predecessor` in the voice-draft answer.

## 3. Tests written

- `ceremony_plan` unit tests:
  - `a_plan_names_the_terms_of_each_grant`: terms come from the plan; a pipeline's own scope overrides the plan's.
  - `anything_the_plan_does_not_say_is_refused`: an unknown pipeline, another project, another scope, a non-pipeline scope.
  - `a_plan_with_a_scope_outside_the_pipeline_scopes_does_not_read`: also no scope, a pipeline named twice, no pipelines.
  - `the_digest_does_not_depend_on_member_order`.
  - `a_plan_names_this_nodes_bundle_and_keeper_or_is_refused`.
  - `a_grant_draft_is_read_back_and_compared_with_the_plan`: four matching rows; another project or bundle is refused as off-plan.
- `tests/ceremony_pipeline.rs`:
  - `a_grant_is_drafted_from_the_plan_and_nothing_else`: refusals by reason id (no plan, an unnamed pipeline, another project, another scope, a non-pipeline scope, another bundle, another keeper, a non-holder). The good draft has `plan_digest`, four `plan_check` rows all the same, and the sub-scope from the plan; holder 1 can sign it.
  - `the_rehearsal_grants_a_pipeline_and_the_acceptance_arrives_as_an_owner_request`: the node and the pipeline are bound to the owner. `grant-status` goes `short` (1 voice of 2 needed) → `awaiting_acceptance`. `grants_awaiting_acceptance` and `pending` list one `grant_acceptance` naming the grant, the pipeline, the owner and the project; nothing is listed for another person. `sign` then `apply` applies it; `grant-status` reads `granted`; the request is gone; the build registry drafts the build. A forged statement (a holder's voice) is refused.
  - The two existing tests now pass a plan.
- `tests/ceremony_seat.rs`, `a_later_trust_root_is_proposed_voiced_and_imported_through_the_node`:
  - Propose from off the machine with no session → 403 `ceremony.owner_only`.
  - Propose → `proposed` (2 needed, version + 1, the new seat in `serve_nodes`).
  - `pending` lists it once, with its payload and `seats_added`.
  - `voice-draft` for a non-holder → 409.
  - A1's voice → `held_short`; v1 still in force; `pending` shows `held_short` once.
  - A voice over another payload → 409 `accord.canonical_not_this_proposal`.
  - B1's voice → `imported`; the head is the successor and seats the node; `pending` is empty.
  - `withdraw` proposes over the new head without the seat.
- Tool unit tests: `a_draft_reads_bare_or_inside_a_routes_answer`, `ykman_versions_read_as_three_numbers`.
- Tool `every_existing_form_signs_the_same_bytes` (round 2):
  - Composite signing is deterministic (`ciris-crypto` `sign_deterministic`). Before this release the tool's path for a row draft was `Draft::assemble(key.sign(sig_structure))`.
  - For a key record, a pipeline grant and a further voice, the binary's statement equals exactly that, computed independently with the same seeds.
  - The same draft inside a node's answer (`{"draft":…,"bundle":…,"plan_digest":…}`) gives the identical bytes.
- Tool `a_holder_signs_a_later_trust_root_from_the_nodes_voice_draft_and_the_node_imports_it` (round 2):
  - A node on persist's test genesis; a new seat's rows; the successor built as the server's `successor_terms` builds it.
  - Each voice is drafted as `canonical/voice-draft` drafts it and written in that answer's shape.
  - A wrong `predecessor` is refused, and so are another holder's seeds, with nothing written.
  - Holder 1 sees the successor's digest, the predecessor, the new seat, "seats ADDED" and "seats DROPPED", and no seed.
  - One voice is held short (not in force, listed by `held_successors`); holder 2's voice puts it in force with the new seat.
- `conformance::tests::only_whole_flows_are_named_as_features` (round 2): `accord:canonical:later-root` is named; `ceremony:pipeline-plan` and `owner-requests:grant-acceptance` are not.
- The full rehearsal through the real routes (propose → voice-draft → `genesis-ceremony sign-draft` with software seeds → cosign → imported) is the harness scenario `accord_later_root`. In-process, the server test covers the routes and the tool test covers the tool's half on the same answer shape: no server test can run the tool (separate crate) and no tool test can mount the server's routes.
- Harness scenario `accord_later_root` (topology `pair-two-canonicals`): canonical-2's seat rows, then propose on canonical-1, then pending, then A1 held short with v1 in force, then B1 imported with canonical-2 seated, then no other node holds v2 within 30 s.
- Helpers I could not check by reading: `owner_requests::pending` on a bare test engine (its announce, root-acceptance and community-trust reads); harness `Node.binary`, `Node.port`, `ctx.mesh.canonicals` names; the `dry-run --rehearsal-keys` file layout.

## 4. New reason ids, routes, feature words, settings

**Reason ids (new):**
- `ceremony.no_plan`, `ceremony.plan_invalid`, `ceremony.not_in_plan`, `ceremony.scope_not_pipeline`, `ceremony.plan_not_this_node`, `ceremony.draft_off_plan`, `ceremony.not_a_holder`, `ceremony.owner_only`
- `accord.canonical_bad_request`, `accord.canonical_unavailable`, `accord.canonical_no_head`, `accord.canonical_seat_refused`, `accord.canonical_refused`, `accord.canonical_unknown`, `accord.canonical_not_a_holder`, `accord.canonical_not_this_proposal`

**Reason ids (removed):** `accord.canonical_withdraw_awaits_persist`, `accord.canonical_supersede_awaits_persist`. `accord.coscrub_awaits_persist` stays for admit-node and ci-key.

**Routes:**

| route | who may call | what it answers |
|---|---|---|
| `POST /v1/ceremony/pipeline/grant-draft` (changed) | loopback | body `{plan, pipeline, holder, project?, scope?}`; answers `{draft, bundle, plan_digest, plan_check}` |
| `POST /v1/ceremony/pipeline/grant-status` (new) | loopback | `{grant_row}` → `{state, pipeline, scope, projects, voices_held, voices_needed, who_may_voice, detail?}` |
| `POST /v1/ceremony/pipeline/seat-drafts` (changed gate) | loopback, or the node's owner (not a delegate) | unchanged |
| all `/v1/ceremony/pipeline/*` | | now mounted on every node, not only with `CIRIS_REGISTRY_BUILDS=1` |
| `POST /v1/accord/canonical/propose` | owner or loopback | `{seats:[{record,binding}], withdraw?, asserted_at_ms?}` → `{proposal, state:"proposed", head, serve_nodes, holders, voices_held, voices_needed}` |
| `POST /v1/accord/canonical/withdraw` | owner or loopback | `{seat}`; same answer |
| `POST /v1/accord/canonical/supersede` | owner or loopback | `{old, record, binding}`; same answer |
| `POST /v1/accord/canonical/add` | owner or loopback | `{statements}` → `imported` / `unchanged` |
| `GET /v1/accord/canonical/pending` | anyone | `{pending:[{object_id, version, prev, payload, state, voices_held, voices_needed, who_may_voice, serve_nodes, seats_added, seats_withdrawn, rows_held_here}]}`; `state` is `proposed`, `held_short` or `stale` |
| `POST /v1/accord/canonical/voice-draft` (new) | anyone | `{object_id, holder}` → `{draft, object_id, holder}` |
| `POST /v1/accord/canonical/cosign` | anyone (the holder's signature is the authority, as at `/v1/accord/rows`) | `{object_id, statement, rows?}` → `held_short` with counts, or `imported` |
| `GET /v1/self/owner-requests` and `.../sign`, `.../apply` (changed shape) | as before | new kind `grant_acceptance` with fields `grant_row`, `subject_key_id`, `scope`, `projects`; the signed bundle has `statements` |

**Feature words (round 2, the check asked for):**
- NAMED: `accord:canonical:later-root` (`crate::accord_canonical::FEATURE`). It covers `/v1/accord/canonical/{propose, pending, voice-draft, cosign, add, withdraw, supersede}` and `POST /v1/ceremony/pipeline/seat-drafts`. The flow works end to end: seat rows → proposal → holders' voices (tool or software) → import.
- DEFINED BUT NOT NAMED, kept out by `only_whole_flows_are_named_as_features`:
  - `ceremony:pipeline-plan` (`grant-draft` with a plan, `grant-status`).
  - `owner-requests:grant-acceptance` (the `grant_acceptance` owner request).
  - Both belong to approving a CI key, whose owner-binding half (the pipeline key's owner binding and the key's voice as owner requests) has no carrier (question 1).
- accord-reads uses `accord:waiting`, `accord:history`, `accord:drill:device`, `accord:halt:device`; no collision.

**Seeds and wrapped files (round 2, the check asked for): none of my routes takes one.**
- `cosign` and `add` take finished signed statements.
- `seat-drafts` signs with the node's own engine key, which never leaves the host.
- The pipeline routes answer drafts and keep signed rows.
- The owner-request `sign` route opens the owner's pen on the owner's own device through `compose::resolve_user_signer`, as before; it takes no key material in the request.
- The tool reads seed files from local disk only. It is not a route.

**Settings:** tool flag `--go-on-unread-slot`. Proposal files are kept under `<home>/ceremony/proposals/<object_id>.json`.

## 5. Substrate calls added

Persist v63.3.0 (`ec5b228`):
- `ask::produce::PIPELINE_GRANT_SCOPES`: `src/ask/produce.rs:2872`; `pipeline_grant`: `:3159`
- `ask::root::in_force`: `src/ask/root.rs:819`; `grant_in_force`: `:707`; `GrantReading`: `:675`
- `ask::accord_root::grant_confers` / `GrantRefusal::{NotAccepted, NotInForce}`: `src/ask/accord_root.rs:580–720`; `owner_of`: `:280`
- `ask::seats::Reader::Everyone`: `src/ask/seats.rs:2963`
- `ask::rows::rows_by_family`: `src/ask/rows.rs:2331`; `decode_statement`: `:89`
- `present::root::GRANT_FAMILY`: `src/present/root.rs:623`
- `Engine::node_root_reader`: `src/engine.rs:7491`; `held_successors`: `:7331`; `put_genesis_bundle`: `:1022`; `genesis_in_force`: `:1040`; `grant_acceptance_draft`: `:7963`; `submit_voice`: `:3142`
- `federation::edition2::genesis::root_count_needed`: `genesis.rs:3459`; `bundle_voice_draft`: `:2134`; `HeldSuccessor`: `:3471`; `bundle_payload` (via `ceremony`): `:2067`
- `ceremony::check_key_record`: `src/ceremony.rs:311`; `check_seat_binding`: `:491`; `bundle_object_id`: `:838`; `identity_ref_of`: `:145`; `kid_of`: `:151`
- `federation::edition2::names::RowId::of_statement`: `names.rs:55`; `names_of`: `:160`; `single`: `:196`
- `federation::edition2::produce::composite_public_key`: `produce.rs:67`

Verify v25.2.0: `edition2::genesis::{GenesisPlacement, PlacedHolder}` (`genesis.rs:306–363`), `cde::{decode, encode, Value}`.

cryptoki 0.12.1 (tool): `Pkcs11::new`, `initialize`, `get_library_info`, `get_slots_with_token`, `get_token_info`, `get_mechanism_list`, `open_ro_session`, `Session::find_objects`, `get_attributes`, `finalize`.

## 6. Edits outside my area, and why

- `src/lib.rs`: two module lines.
- `src/compose.rs`: the ceremony mount without the switch (#1051), and the `accord_canonical` mount (#1052). These are adjacent to the registry package's edit of the `registry_builds::enabled()` block, so expect a small merge conflict.
- `src/conformance.rs`: three feature words.
- `src/owner_requests.rs`: the issue asks for the acceptance as an owner request.
- `tools/gen_routes.py`, `python/ciris_server/routes.tsv`: edited by hand; regenerate after merging all packages.
- `.github/workflows/ci.yml` and `release.yml`: #1045's CI and release-asset items.
- `tools/genesis-ceremony/Cargo.lock` was NOT edited and is stale (both git tags moved; `cryptoki` became a direct dependency of the package). **What the integrator must run, once, from the repository root:**

      cargo metadata --manifest-path tools/genesis-ceremony/Cargo.toml --format-version 1 > /dev/null

  This re-resolves only what the manifest changed and writes the lock. It moves the CIRISPersist source to v63.3.0 and CIRISVerify to v25.2.0, and adds `cryptoki` to the package's own dependency list (0.12.1 is already in the lock through ciris-keyring). It does not bump unrelated crates, unlike `cargo update` or `cargo generate-lockfile`, which must NOT be used. Then commit `tools/genesis-ceremony/Cargo.lock`. The CI steps added here run without `--locked`, so they pass either way; the release job builds without `--locked` too.

## 7. Not verified, and assumptions

- Nothing was compiled or run.
- The rehearsal test calls `owner_requests::pending`, which also runs the announce, root-acceptance and community-trust reads. If any of those fails on a test engine, the test fails there. `grants_awaiting_acceptance` is also asserted directly.
- I assume the server's owner reading of a node bound through `binding-draft` (scope `infra:attest`, at federation, plus the node's voice) gives the owner's identity ref.
- I assume `put_genesis_bundle` keeps one valid voice of a later bundle as held short (so `held_successors` lists it), and that the second voice plus the re-sent seat rows completes it. Per persist's docs, the named rows of a held bundle are not stored, so `cosign` re-sends them from the proposal file. A node that did not make the proposal needs `rows` in the request.
- `cosign`'s check that the voice is over the proposal's payload decodes the COSE statement with `cde::decode`. If that does not decode, persist's door judges the voice instead, and the test's 409 id would differ.
- How ykcs11 encodes `libraryVersion` is unknown to me, so it is reported, not compared. The gate is `CKM_EDDSA` being listed.
- I assume calling `C_Initialize` → `finalize` in the preflight, then the keyring's own `C_Initialize` of the same module, works in one process.
- `GrantReading.duty` for a sub-scope grant: the test only asserts it starts with `infra:attest`.
- Whether edge carries held successor voices to peers was not checked. The harness `not_sent` stage would show it.
- Tool behaviour changes:
  - It now refuses when ykman is missing or older than 5.5.1, when ykcs11 does not load or lists no EdDSA, and when the slot cannot be read (unless `--go-on-unread-slot`). Before, it went on to the PIN in those cases.
  - Why what is signed is unchanged:
    - The wrapper form reads the same three byte strings (`protected`, `payload`, `sig_structure`).
    - The checks run before signing and can only refuse.
    - The Persist v63.2.0 → v63.3.0 and Verify v25.0.0 → v25.2.0 bump changes the library under `Draft::assemble`, `further_voice` and `verify_row_statement`. The tool's tests in CI and a rehearsal on the test genesis are needed before any sitting.
- The harness's own `ext/two_holder_scenarios.py` (read-only to me) calls `grant-draft` without a plan, so it will now get `ceremony.no_plan`. It is not in `harness/runs/full.yaml`; harness `ext` needs a `plan` added.
- The answers from w077-accord-reads:
  - Their device submit is drill/halt only, so grant and bundle voices cannot use it. The reusable pieces are `accord_device::seed_from_file` and the `SplitCompositeSigner::new(seed, ed_pub).assemble(...)` pattern.
  - Their `GET /v1/accord/waiting` already lists short grants, held successors and a `grant_acceptance` kind. My owner request is a separate surface (CSD-131) and `/v1/accord/canonical/pending` carries the payload, so the two do not double-list within one read. The integrator should still decide whether both surfaces keep a grant-acceptance entry. I recommend keeping both: the owner request is what the owner's device signs; "waiting" is the notification list.

- Round 2:
  - The tool's new form uses `ciris_verify_core::edition2::object_id(GENESIS_BUNDLE_TYP, None, payload)` for the digest shown, which is persist's `bundle_object_id` reading (Verify `genesis.rs:1317`).
  - `ciris_persist::federation::edition2::names::names_of` reads `refs.prev` (the tool depends on persist's core).
  - `CompositePublicKey::verify` (`ciris-crypto` `composite.rs:477`) checks the signature.
  - The tool's rehearsal test builds the successor's terms by hand, mirroring `ceremony_seat::successor_terms`; a later change to one must be made in the other.

## 8. Questions and rulings

1. **Still open (the owner decides; not guessed).** The owner binding of a pipeline key, and the key's own voice, as owner requests. A key with no binding has no owner yet. Options:
   - The plan names the owner, and the plan is kept on the keeper node.
   - The owner of the keeper node is asked.

   The pipeline key's own voice comes from a CI key with no devices: who carries it?
2. Ruled: a proposal with no voices stays on the proposing node only (as built).
3. Ruled and done in round 2: holders sign a later trust root's voice with `genesis-ceremony sign-draft`.
4. Ruled: the guided command-line sittings are superseded by the owner's ruling of 2026-12-20. The carriers are in section 9.

## 9. Each step of a sitting, and what now carries it

| step of a sitting (#1045) | carrier | gap |
|---|---|---|
| Check machine and token before any PIN | `genesis-ceremony sign-draft` pre-PIN checks (any draft form); accord-reads' device pair for drill/halt | No device path for a GRANT or BUNDLE voice from a phone: their submit is drill/halt only |
| Draft from the plan, refuse anything else; show the plan beside the draft | `POST /v1/ceremony/pipeline/grant-draft` (`plan_check`, `plan_digest`) | Loopback only: a holder on another machine cannot call it, and no route serves it to a holder session |
| A holder signs a grant | `genesis-ceremony sign-draft` (token or seeds) on the draft or the route answer | As above: from a phone, no carrier |
| The second holder's voice draft | `POST /v1/ceremony/pipeline/voice-draft` (loopback) | Loopback only |
| Keep the rows on the named node, with the right door | `POST /v1/ceremony/pipeline/statements` `{door}` (loopback); the plan's `keeper` is checked | Loopback only |
| Report what the node says (short, Seated, granted) | `POST /v1/ceremony/pipeline/grant-status`; `statements`' outcome per row | — |
| A waiting row reaches whoever must act | accord-reads' `GET /v1/accord/waiting` (short grants, held successors, owner bindings, `grant_acceptance`) | Notifications are the Client's |
| The owner's own key record; the pipeline key's record | `POST /v1/ceremony/pipeline/key-record-draft` (loopback) | Loopback only; no owner request |
| The owner binding of the pipeline key, and the key's own voice | `binding-draft`, `voice-draft`, `statements` (loopback) | **No owner request: question 1** |
| The owner's acceptance of the grant | Owner request `grant_acceptance`: `GET /v1/self/owner-requests`, `POST …/sign` (owner's device, owner's pen), `POST …/apply`; reaches peers (persist 63.3) | — |
| New serve node's seat rows | `POST /v1/ceremony/pipeline/seat-drafts` (the seat's owner session, or its own machine) | — |
| Build the successor, check it | `POST /v1/accord/canonical/propose` (`withdraw`, `supersede`); rows checked as the import reads them | — |
| Check it against a second machine's build (same bytes) | The `object_id` answered by `propose` and `pending`, which every holder's tool shows before signing | The comparison is by eye; no route compares two nodes' proposals |
| Pending proposal shown to every holder | `GET /v1/accord/canonical/pending` (payload, voices, count) on the proposing node; on other nodes once one voice is held and persist carries it | Other nodes receive held voices only when edge carries them (CIRISEdge#1188) |
| A holder signs the successor | `POST /v1/accord/canonical/voice-draft` → `genesis-ceremony sign-draft` (token, pre-PIN checks) | From a phone: no device submit for bundle voices |
| Collect voices, check the count, import | `POST /v1/accord/canonical/cosign` (held short → imported); `POST /v1/accord/canonical/add` for a whole import file | — |
| Safe resume after a stop | Proposals kept on disk; voices held by persist; `sign-draft` never overwrites a statement; `statements`/`cosign` are idempotent doors | — |

Summary of gaps:
- The pipeline-grant steps are served on the node's own machine only (loopback), not to a holder's or owner's session.
- No phone path exists for grant or bundle voices.
- The pipeline key's owner binding and voice have no owner request (question 1).
- The second-machine comparison is by eye.

## 10. Round 5: the two harness scenarios against the routes as they are (run hv26d)

### What broke, and which side was wrong

1. **`registry_all_serve` / `registry_grant`: the scenario was wrong.**
   - `harness/scenarios_077/registry_scenarios.py` `stage_grant` posted `grant-draft {pipeline, project, holder}` with no plan.
   - Since 0.7.7 the route drafts only from the agreed plan (`src/ceremony_pipeline.rs`, `grant`: no `plan` → 400 `ceremony.no_plan`). The route is right; the scenario was written for 0.7.6.
2. **`accord_later_root` / `accord_ceremony_first_voice`: the tool binary was too old; the route and the tool at this commit agree.**
   - The node's `POST /v1/accord/canonical/voice-draft` answers `{"draft": {protected, payload, sig_structure}, "object_id", "holder", "predecessor"}` (`src/accord_canonical.rs:472`, the same `{"draft": …}` wrapper every ceremony draft route uses, `src/ceremony_pipeline.rs:81-82`).
   - The binary used, `~/.cache/genesis-ceremony-target/release/genesis-ceremony` of 2026-12-18, is the tool of commit 70137587. Its `draft_of_json` (`tools/genesis-ceremony/src/draft.rs:54-57` at that commit) reads `protected` only at the top level, hence "the draft has no protected".
   - The tool at this commit reads either form (`draft.rs:56-63`). It also recognises a later trust root's voice and signs it (`draft.rs` `is_bundle_voice_draft` / `check_bundle_voice_draft` / `sign_bundle_voice`; `main.rs:470-485`). The 12-18 tool could not sign that voice at all, even unwrapped: its `check_draft` requires a row header.
   - **Rebuild the tool from this tree.** Before that, fix its lock: `cargo metadata --manifest-path tools/genesis-ceremony/Cargo.toml --format-version 1 > /dev/null`. The tool must be built on the same Persist and Verify as the node (this run: Verify 26, Persist 7affd16b), with `tools/genesis-ceremony/Cargo.toml` pinned to them exactly as the root `Cargo.toml` is.

### What changed (round 5)

- `harness/scenarios_077/registry_scenarios.py` `stage_grant`:
  - Builds the agreed plan: `{name, scope: "infra:attest", keeper: serve-1's node key, pipelines: [{pipeline, project}]}`.
  - Drafts the grant with it and refuses to go on unless every `plan_check` row is `same`; records `plan_digest` and `bundle`.
  - A1 signs the draft; then `grant-status` must read `short`. B1's voice; then `awaiting_acceptance`. The owner's acceptance; then `granted`.
  - A `grant-status` that cannot be read is recorded as a FAIL, not BROKEN, so the registry stages after it still run and say whether the grant stands.
- `harness/scenarios_077/accord_ceremony_scenarios.py`: `_tool_is_current()` runs first in `accord_ceremony_root`. It asks the tool's `sign-draft` usage for the 0.7.7 form, so a stale binary stops the run at once with "build tools/genesis-ceremony from this tree", not three stages later.
- `tools/check_genesis_ceremony_pins.py`: accepts a `rev` pin as well as a `tag`. A branch on an unreleased Persist or Verify, as this run is, pins by rev; the check found no tag on either side and would have failed.

### Every later stage, read against the routes as they are now

- `accord_later_root`, after `first_voice`:
  - `second_voice`: `voice-draft` then `cosign` answers `state: "imported"` with `serve_nodes`. `GET /v1/trust-root/lineage-head` `head` is the successor's object id. Matches.
  - `not_sent`: reads other nodes' `lineage-head` `heads`. No route of mine sends the successor.
  - Already passed and unchanged: `seat_rows` (owner session on canonical-2), `propose`, `pending`.
- `registry_all_serve`, after `registry_grant`:
  - `registry_on_serve`, `registry_on_ordinary`, `registry_waiting_zero` use the registry package's routes (`/v1/builds/...`, `/v1/federation/metrics`), not mine.
  - What they need from this package: the grant stands for `infra:attest`, which covers the file-tree row's `infra:attest:provenance:file_manifest`.
  - Open, not checked by reading: persist's grant reading under the harness's THROWAWAY trust root. CIRISHarness's own `two_holder_scenarios.py` says it reads grants only under the baked root. If that still holds on 7affd16b, `grant-status` will not read `granted` there. The new steps record it, and `registry_on_serve` shows whether the row stands.

### The real run: approving the CI keys of `ciris-server` and `ciris-client`, in order

The tool is `genesis-ceremony`, built from the 0.7.7 tree at the release commit, on the same Persist and Verify as the node. It is the release asset `ciris-server-<tag>-genesis-ceremony-linux-x86_64.tar.gz` once the release job runs; until then, build it locally after the lock fix above. The 12-18 binary must not be used: it does not take the node's answers, and it has none of the pre-PIN checks.

Holder machine: ykman 5.5.1 or later, and ykcs11 listing `CKM_EDDSA` (2.7.3 known good). The tool checks both before the PIN.

Keeper node K runs 0.7.7. The `/v1/ceremony/pipeline/*` calls are made on K's own machine (loopback).

| # | call on K | who signs | what it needs |
|---|---|---|---|
| 0 | (before the sitting) agree the plan: `{name, scope, keeper: K's node key id, pipelines: [{pipeline: <ciris-server key ref>, project: "ciris-server"}, {pipeline: <ciris-client key ref>, project: "ciris-client"}]}`, scope `infra:attest` (as 12-20) or a pipeline sub-scope | nobody | both pipeline keys' identity refs; K's node key id; the plan's digest (answered by step 6), compared out of band |
| 1 | `GET /v1/ceremony/pipeline/holders` | — | confirms A1 and B1 refs and the bundle in force |
| 2 | `POST key-record-draft {ed25519_pub_hex, mldsa65_pub_hex}` per pipeline key, then `POST statements {door:"put"}` | the pipeline key (`ciris-server ceremony sign-draft --ed25519-seed … --mldsa-secret …`) | skip if the key's record is already held |
| 3 | owner's own record, only if K does not hold it: `key-record-draft {identity_type:"user"}`, then `statements put` | the owner (`ciris-server ceremony sign-draft --owner-key-dir` or `--owner-home`) | the owner's keyset |
| 4 | `POST binding-draft {pipeline, owner}`, then `statements {door:"owner_binding"}` | the owner | — |
| 5 | `POST voice-draft {statement: <binding>, voicer: <pipeline>}`, then `statements {door:"voice"}`; outcome `Seated` | the pipeline key | — |
| 6 | `POST grant-draft {plan, pipeline, project, holder: A1}`; check every `plan_check` row is `same` and `plan_digest` matches the agreed one | A1: `genesis-ceremony sign-draft --draft <the answer as saved> --mldsa-seed <stick> [--key-id A1]` (token, PIN) | the plan file; A1's token and stick |
| 7 | `POST statements {door:"put"}` with A1's statement; `POST grant-status {grant_row}` reads `short` | — | — |
| 8 | `POST voice-draft {statement: <A1's grant>, voicer: B1}`, then `statements put`; `grant-status` reads `awaiting_acceptance` | B1: `genesis-ceremony sign-draft` (token, PIN) | B1's token and stick |
| 9 | the owner's acceptance. Either `GET /v1/self/owner-requests` (owner session on K) lists `grant_acceptance` → `POST /v1/self/owner-requests/sign` on the owner's device → `POST /v1/self/owner-requests/apply` on K. Or `POST acceptance-draft {owner, grant_row}` → `statements {door:"voice"}` | the owner | owner session; for the route path, the owner's keyset |
| 10 | `grant-status` reads `granted`; repeat 2–9 for the second pipeline | — | — |

Seating a serve node (if one is added at the same sitting):
1. `POST /v1/ceremony/pipeline/seat-drafts` on the new node (its owner's session).
2. `POST /v1/accord/canonical/propose {seats:[{record, binding}]}` on K.
3. `GET /v1/accord/canonical/pending`.
4. For A1 then B1: `POST /v1/accord/canonical/voice-draft {object_id, holder}`, then `genesis-ceremony sign-draft` (it shows the successor's digest, the predecessor, and the seats added and dropped before the PIN), then `POST /v1/accord/canonical/cosign {object_id, statement}`. The first voice reads `held_short`, the second `imported`.
5. The successor then reaches other nodes by release only. A node older than 0.7.2 must not be handed it.
