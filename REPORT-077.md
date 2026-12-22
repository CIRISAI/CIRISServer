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
- **#1045: PARTLY.** The items under "What tripped us on 2026-12-20":
  - `genesis-ceremony sign-draft` takes either draft form: done.
  - It stops before the PIN when the slot cannot be read: done (`--go-on-unread-slot` to go on).
  - The pre-PIN check covers ykcs11: done (module loads, token found, `CKM_EDDSA` listed, slot public key read, all with no login).
  - The tool states and checks its versions: done (ykman 5.5.1 or later; ykcs11 must list EdDSA, 2.7.3 named as known good).
  - Grant scope from the plan: done (#1051).
  - The tool pins the server's Persist v63.3.0 and Verify v25.2.0, and CI checks the pins: done.
  - The tool is in the release assets (Linux x86_64): done.
  - CI runs the tool's own tests: done. `ceremony_pipeline` and `ceremony_seat` were already run by `ci.yml` since 0.7.5 (the "named suites" step).
  - Rehearsal: written as route-driven tests with software seeds, to "granted" and to "imported".
  - **NOT DONE: the two guided commands** (holder sitting, owner sitting). I stopped there; every route they would drive now exists.
  - Also not done: `genesis-ceremony sign-draft` signs row drafts only, so a holder's token cannot sign a canonical (bundle) voice draft through the tool yet (question 3).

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
- `harness/scenarios_077/accord_ceremony_scenarios.py` (new).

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

**Feature words:** `ceremony:pipeline-plan`, `owner-requests:grant-acceptance`, `accord:canonical:later-root`. accord-reads uses `accord:waiting`, `accord:history`, `accord:drill:device`, `accord:halt:device`, so none collide.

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
- `tools/genesis-ceremony/Cargo.lock` was NOT edited and is now stale (tag bumps, `cryptoki` now a direct dependency). A plain `cargo build` or `test` refreshes it; `--locked` will fail.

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

## 8. Questions

1. **The owner binding of a pipeline key as an owner request: which person is asked?** A key with no binding has no owner yet. Options:
   - The plan names the owner, and the plan is kept on the keeper node.
   - The owner of the keeper node is asked.

   Separately: the pipeline key's own voice comes from a CI key with no devices, so who carries it? Neither the issue nor the Constitution decides this.
2. **Proposals with no voices.** Should a proposal with zero voices stay on the proposing node only (as built), or be served by others? Persist holds a proposal only once it has one voice.
3. **Holders signing canonical voices with a token.** Should `genesis-ceremony sign-draft` accept a bundle voice draft (an object, not a row), so a holder's token can sign it? It is a new accepted form, but a new signing path. The alternative is a device route for voices built on accord-reads' assemble pattern; that would belong in the next release.
4. **The guided commands (#1045).** The owner's comment of 2026-12-20 replaced "guided command" with "every step in client and server". Are command-line guided sittings still wanted, now that the routes and owner requests carry each step?
