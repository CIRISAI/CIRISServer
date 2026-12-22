# Registry package report (0.7.7): #1074, #1046

This code is written for **Persist 63.3.1** (uncommitted; I read it in `/home/emoore/CIRISPersist-fin`) and **Edge 47.6.4** (I read its candidate source in checkout `dae06a6`). It does not compile against the pinned Persist 63.3.0. Nothing here was built or run.

## 1. Per issue

- **#1074: PARTLY.** The server side is all written: a receipt catch-up for blobs kept before 63.3.1, a pull of every missing build and file-tree blob on serve nodes through edge, an arrival record for each landed build blob (#1077), a waiting answer for an approval whose tree has not arrived, a counter of builds waiting for a blob, and a 413 at the route for a blob over 1 MiB. What remains:
  - the build: Persist 63.3.1 and Edge 47.6.4 pins;
  - the mesh proof: written as a harness scenario and never run. It depends on harness capabilities that may be missing (section 7).
- **#1046: DONE.** `CIRIS_REGISTRY_BUILDS` is removed, together with `registry_builds::enabled` and `ENABLE_ENV`.
  - Mounted on every node: the build registry, the old Verify read routes, and the ceremony routes (still loopback only).
  - Device integrity is mounted only where `PLAY_INTEGRITY_SERVICE_ACCOUNT` or a non-default `IOS_APP_ID` is set; otherwise the node logs that, naming both settings.
  - Who may register is still decided by the row's signature and the pipeline's grant.
  - I mounted the registry everywhere, as the brief asked, not "only where the node holds the duty" as #1046's last comment says. An ordinary node must accept registrations (#1074), and the duty can arrive after boot, so a mount decided at boot could not follow it.
  - Every use of the switch:
    - removed: `src/compose.rs` (2 uses), `src/registry_builds.rs` (2), `src/registry_integrity.rs` (doc);
    - updated: `tools/gen_routes.py`, `tools/check_server_localization.py`, `CLAUDE.md` (2 places);
    - not changed (harness, read-only here): `list_run.py:70` and `ext/two_holder_scenarios.py:51` still set the variable, which is now harmless; `scenarios.py:3758` (`stage_registry_refusals`) still refuses to run without it, and a harness release should drop that check;
    - no uses in the Python package or the workflows.

## 2. Files changed

- `src/registry_blobs.rs` (new, about 620 lines): the loop `registry_blobs`.
  - **Beat:** every 30 s. Every 10th beat is the slow beat (about 5 minutes).
  - **Slow beat, every node:** walks `build_blobs_held()`, calls `sign_manifest_receipt` for each held row (once per row per process), and logs every `ManifestReceipt` answer by name.
  - **Every beat, serve nodes:**
    - walks `build_blobs_missing()` and pulls each listed row through `blobs().pull(row, None)`, at most 32 pulls per pass, waiting at most 20 s for each to end;
    - a pull edge ends as `withdrawn` is final and never asked again; another refusal is asked again after about 10 minutes; a pull still parked stays with edge, which re-asks on its own;
    - on each landing (by this loop's pull, or a row that left the missing list with its blob now held) it records the arrival (build rows only, and only for a pipeline that is not plainly ungranted) and calls `sign_manifest_receipt` once more;
    - counts approvals whose tree has not arrived.
  - **Ordinary nodes:** every slow beat they read the missing list and count; they pull nothing.
  - **Serve or not:** read on slow beats only: the head of the trust root the node holds names this node's key.
- `src/registry_builds.rs`:
  - the switch is removed;
  - `router_in(engine, arrivals)` takes the node's one shared arrivals record, so the routes and the loop stamp the same record;
  - approval PUT: the tree blob is held → 200; Verify refused the approval → 403 `builds.approval_refused`; otherwise → 202 `{waiting, lacks}`;
  - new pure helpers `lacks_from` and `approval_put`;
  - a blob over `DEFAULT_INLINE_BYTES_CAP` (1 MiB) → 413 `builds.blob_too_large`;
  - `held_iss` is now `pub(crate)`;
  - the module doc is updated.
- `src/registry_integrity.rs`: `IntegrityConfig::any_configured`, `router_if_configured`, one test.
- `src/registry_legacy.rs`: comment only; the `TODO(#1074)` is resolved.
- `src/compose.rs`:
  - opens `Arrivals` once, before the router is built;
  - three unconditional mounts replace the two switched ones;
  - spawns `registry_blobs` beside `session_claims` and stops it in the teardown.
- `src/lib.rs`: `pub mod registry_blobs;`
- `src/loop_cadence.rs`: `"registry_blobs"` is added to `LOOPS` (8 → 9).
- `src/federation_surface.rs`: `"builds": registry_blobs::totals()` is added to the `host` block of `GET /v1/federation/metrics`.
- `python/ciris_server/routes.tsv`: the 19 now-mounted routes are added, by hand, in the generator's sort order.
- `tools/gen_routes.py`: `NOT_ON_READ_API` keeps only the six `/v1/integrity/*` routes.
- `tools/check_server_localization.py`: `builds.approval_refused` and `builds.blob_too_large` are added; `builds.tree_blob_not_held` is removed (no longer emitted).
- `CLAUDE.md`: two lines updated.
- `harness/scenarios_077/registry_scenarios.py` and `harness/scenarios_077/registry_three_serve.json` (new).

## 3. Tests written

Unit tests in `src/registry_blobs.rs`:

| Test | What it asserts |
|---|---|
| `a_serve_node_pulls_every_missing_row_and_an_ordinary_node_pulls_none` | A serve node pulls every listed row. An ordinary node pulls none and still counts them. |
| `a_landed_pull_leaves_the_book_once_and_is_an_arrival` | A landed pull returns the project and version for the arrival and is not reported again. |
| `a_row_whose_blob_arrives_meanwhile_is_reported_gone_for_the_caller_to_check` | A row that leaves the listing between passes is reported once and not pulled. |
| `a_withdrawn_row_is_final_and_leaves_the_count` | Never pulled again; not counted as waiting. |
| `another_refusal_is_asked_again_only_after_its_retry` | Asked again only after `REFUSED_RETRY_PASSES`; still counted as waiting. |
| `a_pull_that_did_not_end_is_asked_again_next_pass` | A parked pull is asked again on the next pass. |
| `a_pass_starts_at_most_its_share_of_pulls` | At most 32 pulls per pass. |
| `the_catch_up_signs_each_held_row_until_a_receipt_is_settled` | Only `Signed` and `InForce` stop further asks. |
| `edge_ends_read_as_outcomes` | `withdrawn` is final, another word is a refusal, `Cancelled` is not an end. |

Unit tests in `src/registry_builds.rs`:

| Test | What it asserts |
|---|---|
| `an_approval_whose_tree_has_not_arrived_waits_and_only_verify_refuses_it` | Held → Held; no refusal → Waiting with what it lacks (`cited`, `blob`); Verify's token → Refused. |
| `a_row_that_waits_always_says_on_what` | The lacks list is never empty. |

Unit test in `src/registry_integrity.rs`:

| Test | What it asserts |
|---|---|
| `either_platform_configured_mounts_the_routes_and_neither_does_not` | Either platform configured → mounted; neither → not. |

Existing test affected: `tests/routes_897_v62.rs` now also probes the 19 newly listed routes on a booted node.

Harness scenario `registry_all_serve`, topology `registry_three_serve.json` (serve-1, serve-2, serve-3, alice):

| Stage | What it does |
|---|---|
| `registry_root` | Runs `genesis-ceremony dry-run --rehearsal-keys`; every node boots on that throwaway root (`CIRIS_TEST_GENESIS_BUNDLE`). |
| `boot`, `claim` | Built-in stages. |
| `registry_seat` | Each serve node answers `POST /v1/ceremony/pipeline/seat-drafts`; then `amend --add-seat` for all three, `sign-amend` by A1 and B1 (rehearsal seeds), `check-amend --import-out`, `POST /v1/trust-root/import` on every node. Each node must list all three in the head's `serve_nodes` (`GET /v1/trust-root/lineage-head`). |
| `registry_grant` | On serve-1: the pipeline and owner key records, the binding and its voice, A1's grant, B1's voice, the owner's acceptance. |
| `registry_on_serve` | `ciris-build-sign register-edition2 --tree` against serve-1. serve-2 and serve-3 must answer `stands: true, blob_held: true` within 480 s. |
| `registry_on_ordinary` | The same against alice, with a new version. All three serve nodes must answer it. |
| `registry_waiting_zero` | `data.host.builds.builds_waiting_for_blob` is 0 on every serve node. |

The scenario relies on these helpers, which I could not check:
- `ctx.mesh.canonicals` / `people`, `Node.must`, `Node.port` / `url`;
- the `check-amend` import body being accepted as is by the import route;
- the node-code `key_id` being equal to the seat identity reference in `serve_nodes`.

## 4. New reason ids, routes, feature words, settings

- **New reason ids** (localization check owed):
  - `builds.blob_too_large` (413);
  - `builds.approval_refused` (403, `refusal` = Verify's token).
- **Reason id no longer emitted:** `builds.tree_blob_not_held`.
- **Changed route:** `PUT /v1/builds/{row}/manifest` (public).
  - An approval whose tree row or blob has not arrived answers 202 `{waiting: true, lacks}`; before it answered 409.
  - Any blob over 1 MiB answers 413.
  - The released `ciris-build-sign` reads any 2xx on this call as success and then polls the read-back, so 202 serves it better than 409 did.
- **Routes now on every node:**
  - `/v1/builds/*`: `POST draft`, `POST /v1/builds`, `GET` and `PUT /v1/builds/{a}/{b}`, `GET /v1/builds/{version}`, `GET /v1/builds/hash/{hash}`;
  - `/v1/verify/binary-manifest/{version}`, `/v1/verify/function-manifest/{version}/{target}`, `/v1/verify/function-manifests/{version}`, `/v1/verify/key/{fingerprint}`, `/v1/revocation/{id}`;
  - `/v1/ceremony/pipeline/*` (loopback only).
- **Routes now conditional:** `/v1/integrity/*`, mounted only where its platform credentials are set.
- **Feature words:** none.
- **Settings:** `CIRIS_REGISTRY_BUILDS` removed. New fields in `GET /v1/federation/metrics` under `data.host.builds`:
  - `builds_waiting_for_blob` (rows plus approvals)
  - `build_rows_waiting_for_blob`
  - `build_approvals_waiting`
  - `build_blobs_landed`
  - `build_blob_pulls_withdrawn`
  - `build_blob_pulls_refused`
  - `build_receipts_signed`

## 5. Substrate calls added

Persist 63.3.1, uncommitted tree `/home/emoore/CIRISPersist-fin`. These lines moved while I read, because the tree was being edited.
- `Engine::build_blobs_missing`: `src/engine.rs:5467`
- `Engine::build_blobs_held`: `src/engine.rs:5494`
- `Engine::sign_manifest_receipt`: `src/engine.rs:5143`
- `ask::blobs::ManifestRowKind`: `src/ask/blobs.rs:101`
- `ask::blobs::ManifestBlobRow`: `src/ask/blobs.rs:1871`
- `ask::blobs::ManifestReceipt`: `src/ask/blobs.rs:2016`. All five variants are handled and logged.
- `ask::blobs::may_receive_blob` (`src/ask/blobs.rs:1833`): **not called by the server.** Edge's wire asks it before the pull and again when the bytes arrive (edge `dae06a6` `src/mesh/wire/blob.rs:130-134`, call sites 3759 and 3838).

Calls that already exist in 63.3.0 (cited from 63.3.1's tree):
- `Engine::blob_len`: `src/engine.rs:5514`
- `Engine::approval_standing`: `src/engine.rs:5347`
- `federation::blobs::DEFAULT_INLINE_BYTES_CAP`: `src/federation/blobs.rs:82`
- `federation::edition2::emit::family_of_dimension` and `ask::rows::rows_by_family`: pinned 63.3.0 `emit.rs:457` and `rows.rs:2331`.

Edge, candidate checkout `dae06a6`:
- `MeshHandle::blobs`: `src/mesh/node.rs:7911`
- `Blobs::pull(row, None) -> Result<Pull, PullError>`: `src/mesh/wire/blob.rs:760`
- `PullEnd { Complete, Refused(RefusalName), Cancelled }`: `blob.rs:487`. A gate refusal arrives as `PullEnd::Refused(<the Kernel's word>)` (`blob.rs:2764`, `3247`).
- `PullError`: `blob.rs:501`
- `RefusalName(pub Arc<str>)`: `src/store_port.rs:165`

How landing works, and how it differs from the brief:
- The brief says to land with `put_build_manifest_bytes` / `put_file_tree_bytes`. The server never holds the pulled bytes: edge adopts them itself, through `Engine::put_file_bytes` (`src/store_port/persist/blobs.rs:660`). That door runs the same check but signs nothing.
- Edge signs this node's `here` after an adopt (`blob.rs:135-137`).
- As a backstop, the loop calls `sign_manifest_receipt` on every landing. It answers `InForce` where edge already signed.
- The server never asks to fetch a withdrawn row's blob again: `withdrawn` is final in the book.

## 6. Edits outside the registry modules, and why

- `src/compose.rs`: the mount, the shared `Arrivals`, and the loop's spawn and teardown. The loop is supervised so that an embedded restart does not leave it running on the old engine.
- `src/lib.rs`: the module line.
- `src/loop_cadence.rs`: the `LOOPS` gate test requires every loop's name to be registered.
- `src/federation_surface.rs`: the counter, beside the node's other counters (#1074 item 4).
- `tools/gen_routes.py`, `routes.tsv`, `tools/check_server_localization.py`: the route list and localization checks.
- `CLAUDE.md`: two lines that named the switch.

## 7. Not verified

- **Build and route checks:** nothing is compiled.
  - Persist 63.3.1 and Edge 47.6.4 must be pinned.
  - Then run `python3 tools/gen_routes.py --check` (I edited `routes.tsv` by hand) and `tools/check_server_localization.py --strict`.
- **Harness gaps:**
  - It needs `CIRIS_HARNESS_CEREMONY_TOOL`, `CIRIS_BUILD_SIGN_BIN`, and a test-anchor build.
  - `ext/two_holder_scenarios.py` notes that Persist reads a pipeline grant only under the BAKED trust root. If that still holds, the draft on the throwaway root is refused (`pipeline_not_granted`) and the registration stages fail. The harness would then need a way to read grants under a test root.
  - The dry-run's dummy seat (`canonical-1=127.0.0.1:9`) stays in the successor, so nodes will dial an address that does not answer.
  - The scenario registers a file-tree row only: the harness has no builder for a binary-manifest blob.
- **Assumptions:**
  - A gate refusal reaches the host as `PullEnd::Refused` with the word `withdrawn`.
  - A seat's identity reference equals the node key id that `this_node_id` returns (the same comparison `mesh_runtime` makes).
- **Arrival timing:** a blob uploaded by PUT may be recorded as an arrival a second time on the next beat. That can push the old Verify paths' one-hour wait for that version back by up to 30 s.
- **Cost:** the approvals scan reads every `agent_files` row on each serve-node pass.
- **Serve-node detection delay:** a newly seated node is found as a serve node within one slow beat (up to about 5 minutes).
- **Acceptance test:** `tests/builds_on_all_seats.rs` is on branch `test/builds-on-all-seats` (9fe56f32), not in this tree.
- **Behaviour on more nodes:** the old `/v1/verify/*` and `/v1/revocation/*` paths are now answered by every node, including nodes with an attached assistant, which used to receive them.
- **Integrity routes on a host without credentials:** a registry host that ran with the switch on but has no integrity credentials now answers 404 on `/v1/integrity/nonce`, where before it issued a nonce and then answered 503 on verify.

## 8. Questions

- Should the receipt catch-up run on every node (as written) or only on serve nodes? Running it everywhere lets serve nodes pull from an ordinary node that took an upload before 63.3.1.
- #1046's last comment says "mount the registry when the node holds the duty". Is mounting it everywhere (the brief) the intended ruling?
