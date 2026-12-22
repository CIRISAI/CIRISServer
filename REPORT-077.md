# 0.7.7 package "accord-reads" (#1050, #1049): report

Nothing here was built or run (RULES). Persist sources are cited at 63.3.1 (`/home/emoore/CIRISPersist-fin`) and at
63.3.0 (`~/.cargo/git/checkouts/cirispersist-ee17113474614f52/ec5b228`); every call below has the same line in both
unless noted. Verify is cited at `~/.cargo/git/checkouts/cirisverify-c10a7667d5dd97a4/7118d79`.

## 1. Per issue

**#1050: DONE.** One composition needs a ruling (see section 8).

- `GET /v1/accord/waiting` needs the owner's session (not loopback only). It lists what waits on the owner and on the
  keys named in `?keys=`, each entry naming the row, the act, `who_may_act` and `for` (which of the asked keys may act).
  There are six kinds:
  - `accord_invocation`: the halt in force here, which any seated holder may answer.
  - `accord_lifecycle`, `root_grant`, `successor_bundle`, `owner_binding`: taken from persist's
    `Engine::pending_for` as it answers. On 63.3.1 that includes the held owner binding that lacks the proven voice of
    its node or its owner; nothing is computed here.
  - `grant_acceptance`: a counted pipeline grant whose grantee's owner is the caller and which the owner has not
    accepted.
- A met count leaves the list.
- Persist 63.3.1's `AskError::UndecidedAt { row, .. }` (and 63.3.0's `Undecided`, and `Waiting`), and
  `RootError::waited_row()`, are read as a **waiting state that names the row**, not as an error:
  - `/v1/accord/waiting` answers 200 `{answered: false, waiting: null, count: null, waits_on: {row, what}}`.
  - The history routes answer 409 `accord.history_waiting` with `waits_on`, because the app decodes any 2xx history
    without lists as an empty history (CSD-067 gap `history-absent-drawn-as-none`).
- `GET /v1/accord/events` and `GET /v1/accord/invocations` are served and open (as halt-status is). They answered 404
  before. Their shapes are the app's `AccordEventsResponse` and `AccordInvocationsResponse`
  (`client/shared/.../models/federation/Accord.kt:174-240`; the app's `jsonConfig` ignores unknown keys,
  `CIRISApiClient.kt:696`). The app's routes are `CIRISApiClient.kt:5968` and `:6057`.
- Every halt in these answers carries `in_force_here` and `standing_reading: "this_node"`, plus a CC 3.3.4 note
  (`halt_standing`). A halt is never labelled a plain "lapsed".

**#1049: PARTLY.**

- Done: `POST /v1/accord/{drill,halt}/draft` and `/submit`, over the owner's session.
  - The draft is persist's `halt::invocation_draft`, reached through a new `accord_invoke::draft_for_kid`. It is made
    for a holder the trust root seats, named by identity reference or by the token's Ed25519 key.
  - It answers `sign.message_representative_hex`, the 127 bytes the token signs (Verify's `message_representative`),
    and `show` (kind, target, expires_at, effect). It is kept under a single-use `draft_id` for the 15-minute
    presentation window.
  - Submit checks, in order:
    1. the draft is known, live and drafted by this owner;
    2. the kind matches the route;
    3. the slot key is the holder's Ed25519 half;
    4. the Ed25519 signature over the representative verifies;
    5. the seed's ML-DSA key is the holder's.
  - It then signs the ML-DSA-65 half (Verify's `SplitCompositeSigner`), assembles the row, re-checks that the holder is
    still seated, and puts the row through the existing accord door (`accord_halt_status::put_row`).
  - A refusal before the door leaves the draft usable. After the door the draft is marked used, so a replay is refused
    `accord.device.already_submitted`.
- **Not done: the wrapped layout.** Keyring v25.2.0 opens `usb_wrapped_mldsa65` only from a directory, with a signer
  it calls itself, and its `wrap_challenge` is private (`src/ciris-keyring/src/usb_wrapped_mldsa65.rs:75,248`).
  Opening it here would mean writing the file to disk, which the ruling forbids.
  - Submit refuses it: `accord.device.wrapped_not_served` (501).
  - The draft answers `wrap_challenge_hex: null` and `second_half_layouts: ["seed"]`.
  - What is missing in CIRISVerify: a public `wrap_challenge(key_id)`, and an open-from-bytes that takes a
    wrap-challenge signature made elsewhere.
- **Not done: the optional slot attestation.** It is not accepted, because Verify exposes no pinned Yubico root DER
  (only a hash, `src/ciris-verify-core/src/trust_anchor_store.rs:449`).

**How the ML-DSA half is never written to disk or logged** (checked path by path):

- **Body:**
  - The body is read as `Bytes`, moved into a `Vec` and parsed from it; the `Vec` is zeroized after the parse.
  - It is parsed into `SubmitBody`, which derives no `Debug` and whose `Drop` zeroizes `mldsa_seed_file_base64`,
    `mldsa_wrapped_file_base64` and `wrap_challenge_signature_hex`.
  - The base64 decode goes into `Zeroizing<Vec<u8>>`.
  - `seed_from_file` decodes with `hex::decode_to_slice` straight into `Zeroizing<[u8;32]>`.
  - The `SplitCompositeSigner` is created and dropped in one block (ml-dsa's key is ZeroizeOnDrop).
  - `Submission` and `SecondHalf` derive no `Debug`. No file is opened anywhere on the path.
- **Errors:**
  - Every refusal on the second half's path is a fixed sentence. The base64, hex and serde errors are never passed on,
    because each of them can quote the bytes it failed on.
  - `crate::http_log`, which logs every 4xx/5xx body, therefore records nothing of the half. There is a unit test that
    the refusal quotes nothing of a bad file, and a route test that a malformed second half is not echoed.
- **Logs:** the log lines carry the holder reference, kind, draft id, invocation id and status only. No
  request-body logger exists (checked `http_log.rs`, `compose.rs`, `proxy.rs`).
- **Limit:** hyper's own buffer for the request body is freed by it, unscrubbed (stated in the module doc).

## 2. Files changed

All paths are under `/home/emoore/CIRISServer-077w/accord-reads`.

- `src/accord_waiting.rs` (new): `waiting_for`, `history`, `invocations`, `ReadError` (waits named by row), and the
  three routes.
- `src/accord_device.rs` (new): `draft`, `submit`, `seed_from_file`, the single-use draft store, and the four routes.
- `src/accord_invoke.rs`: `draft_for` now calls the new `pub fn draft_for_kid` (same behaviour).
- `src/accord.rs`: a module-doc bullet, and `router_with_halt` merges `accord_waiting::router` and
  `accord_device::router`.
- `src/lib.rs`: `pub mod accord_device; pub mod accord_waiting;`.
- `src/conformance.rs`: four feature words.
- `python/ciris_server/routes.tsv`: seven lines, inserted in `tools/gen_routes.py`'s sort order. I did not run the
  generator; `tests/routes_897_v62.rs` runs `gen_routes.py --check`.
- `tests/accord_reads.rs` (new).
- `harness/scenarios_077/accord_reads_scenarios.py` (new).

## 3. Tests written

**Unit tests, `src/accord_waiting.rs`:**

- `the_wire_kinds_are_the_ones_the_app_reads`: the spellings `CONSTITUTIONAL`, `drill`, `notify`,
  `lifecycle:confirmed` and `lifecycle:active`.
- `a_halt_in_the_history_is_labelled_this_nodes_reading`: `in_force_here` and `standing_reading` are present, no
  `lapsed`; a drill has no standing.
- `a_read_that_waits_names_the_row_and_is_no_failure`: `UndecidedAt` gives a wait with the row named; `Undecided`
  gives a wait with no row; `SelfScoring` is a failure.
- `a_pending_row_names_who_may_act_and_who_was_asked`: `for` is the asked keys among `who_may_act`; `Other` is not
  listed.

**Unit tests, `src/accord_device.rs`:**

- `a_seed_file_reads_as_hex_text_or_raw_bytes_and_a_bad_one_names_nothing`.
- `a_draft_is_taken_once_and_a_second_take_is_already_submitted`: take, give back, take again, mark used, and an
  unknown id.
- `the_submit_body_scrubs_its_second_half_on_drop`: a compile-level guard on the field names.

**`tests/accord_reads.rs`:**

- `routes_answer_the_owners_session_from_off_the_box_and_refuse_without_one`. This test is not feature-gated; it uses
  a rooms_support claimed node and requests from 192.168.7.23 with a `ConnectInfo` extension.
  - The four device routes answer 401 `accord.device.owner_session_required` without a session.
  - `/waiting` answers 401 `accord.owner_session_required` without a session.
  - With the owner session, a draft for an unseated holder is judged (`not_a_holder` or `holders_not_judged`), so it
    is not a 401 and not `auth.loopback_only`. An empty body gives `accord.device.bad_request`.
  - A malformed second half gives `second_half_unreadable` and is not echoed.
  - `/waiting` answers either a list or the named waiting state.
  - A bad `keys` gives `accord.bad_request`. `/events` and `/invocations` are not 404.
- `#[cfg(feature = "test-anchor")] mod genesis`, on `Engine::with_signer_test_genesis`. The holders are
  `test_key(1..=3)`; the "token" is `SigningKey([n+100;32])`; the "stick" is a hex seed file of `[n;32]`.
  - `a_drill_signed_on_the_device_is_admitted_and_shows_in_the_history`:
    - the draft is made for the holder named by the token's key;
    - the representative equals Verify's over the draft's `sig_structure`;
    - the submit answers 200, family `invocation`, not latched;
    - the statement equals the one the whole composite key makes;
    - the row is in `history().events` and `drills`, and in `invocations()` with `quorum_met`;
    - a replay is refused 409 `already_submitted`.
  - `each_wrong_submit_is_refused_by_its_own_reason_and_the_draft_survives`. Each of these is refused with its own id
    and status:

    | Wrong submit | Refusal |
    |---|---|
    | holder not seated, named by ref | 403 `not_a_holder` |
    | holder not seated, named by key | 403 `not_a_holder` |
    | wrong signature | 422 `bad_signature` |
    | another holder's slot key | 409 `wrong_slot_key` |
    | another holder's stick | 409 `wrong_second_half` |
    | wrapped layout | 501 `wrapped_not_served` |
    | submitted to the halt route | 400 `kind_mismatch` |
    | another owner | 404 `draft_unknown` |
    | unknown draft id | 404 `draft_unknown` |

    After all of them the history is still empty, and the right submit is then admitted.
  - `a_halt_from_the_device_waits_on_the_other_holders`:
    - the halt latches;
    - `accord_invocation` is listed for holder 2 (`act: confirm_or_resume`, `standing_reading`) and not for a
      stranger;
    - the history halt is labelled `this_node`;
    - one `confirmed` voice (built as persist's own `tests/accord_history.rs` builds it) gives `accord_lifecycle` for
      holder 3, not for holder 2, and appears in `invocations` with `quorum_met: false`;
    - holder 3's further voice (`produce::further_voice`) clears it.
  - `bindings_grants_and_acceptances_wait_on_their_own_parties`, through `/v1/ceremony/pipeline/*` as
    `tests/ceremony_pipeline.rs` does:
    - `owner_binding` is listed for the pipeline key only, and cleared by its voice;
    - `root_grant` is listed for holder 2, not for its signer;
    - while the grant is short of its count, no `grant_acceptance` is listed;
    - after the second voice, `root_grant` is gone and `grant_acceptance` is listed for the owner and not for another
      owner;
    - after the acceptance, it is gone.
  - `a_later_trust_root_short_of_its_count_waits_on_the_other_holders`: `later_v2` with one voice gives
    `successor_bundle` for holder 2 (version, `voices_needed` 2), not for a stranger; the second voice clears it.
- Helpers I could not check by reading:
  - that a further voice of a lifecycle row counts on the same row id;
  - that `owner_of(pipeline).owner` equals the owner's `iss` string;
  - that the rooms_support node's genesis lets `accord_holders` answer (the assert accepts both outcomes).

**Harness: `harness/scenarios_077/accord_reads_scenarios.py`, scenario `accord_drill_device` (topology `pair`).**

- Stages: `accord_device_root`, `boot`, `claim`, `accord_device_drill`.
- Run: `CIRIS_HARNESS_CEREMONY_TOOL=<genesis-ceremony> ciris-harness server accord_drill_device --scenarios harness/scenarios_077`.
- Mint: `genesis-ceremony dry-run --rehearsal-keys --family humanity-accord`. The family must be the accord's own,
  because the server drafts every invocation for `humanity-accord` and persist's `halt_roster` matches the family.
- Checks, in order:
  1. The four feature words are present.
  2. A1's drill is drafted on alice's node by the token's key.
  3. It is signed by a scripted Ed25519 token: `cryptography` if it is installed, otherwise an RFC 8032 reference
     implementation in the file, self-checked against A1's public key.
  4. It is submitted with A1's seed file and admitted.
  5. A replay answers 409; a wrong signature answers 422.
  6. The drill appears in `/v1/accord/events` on every node (the row reaches every node).
  7. `/v1/accord/waiting` answers 200.

## 4. New reason ids, routes, feature words, settings

**New reason ids** (the localization check is owed for each):

- `accord.device.owner_session_required` (401)
- `accord.device.delegate_may_not_act` (403)
- `accord.device.bad_request` (400)
- `accord.device.no_randomness` (503)
- `accord.device.holders_not_judged` (503)
- `accord.device.not_a_holder` (403)
- `accord.device.draft_failed` (502)
- `accord.device.draft_unknown` (404)
- `accord.device.already_submitted` (409)
- `accord.device.kind_mismatch` (400)
- `accord.device.wrong_slot_key` (409)
- `accord.device.bad_signature` (422)
- `accord.device.wrong_second_half` (409)
- `accord.device.wrapped_not_served` (501)
- `accord.device.second_half_unreadable` (400)
- `accord.owner_session_required` (401)
- `accord.delegate_may_not_act` (403)
- `accord.waiting_not_read` (503)
- `accord.history_not_read` (503)
- `accord.history_waiting` (409, with `waits_on`)

Reused: `accord.bad_request`, and the door's own `accord.waiting` and `accord.row_refused`.

**Routes:**

- `GET /v1/accord/waiting?keys=<identity_ref>,…` (owner session; at most 16 keys).
  - The owner is always asked for. `keys` adds the holder or pipeline keys the person holds, because a node cannot
    tell which accord key is on the person's token.
  - Answers `{answered: true, count, waiting[], owner, keys, halt_standing}`.
  - While a read waits: `{answered: false, waiting: null, count: null, waits_on{row, what}}`.
- `GET /v1/accord/events?since_ms=` (open): `{since_ms, events[], drills[], announcements[], halt_standing}`.
- `GET /v1/accord/invocations?since_ms=` (open): `{invocations[], halt_standing}`.
- `POST /v1/accord/drill/draft` and `POST /v1/accord/halt/draft` (owner session).
  - Body: `{holder}` or `{ed25519_public_hex}`.
  - Answer: `{draft_id, kind, holder, accord_root, invocation_id, asserted_at_ms, valid_until_ms, sign{message_representative_hex, algorithm, piv_slot, ed25519_public_hex}, wrap_challenge_hex: null, second_half_layouts, show{kind, target, holder, expires_at, effect}, draft{protected, payload, sig_structure}}`.
- `POST /v1/accord/drill/submit` and `POST /v1/accord/halt/submit` (owner session).
  - Body: `{draft_id, ed25519_public_hex, ed25519_signature_hex, mldsa_seed_file_base64 | mldsa_wrapped_file_base64}`.
  - Answer: what `POST /v1/accord/rows` answers, plus `kind`, `holder`, `invocation_id`, `statement_hex` and `row_id`.

**Feature words** (in `features` of `GET /v1/federation/conformance`): `accord:waiting`, `accord:history`,
`accord:drill:device`, `accord:halt:device`.

**Settings:** none.

## 5. Substrate calls added

**Persist.** Each line is "63.3.0 location; 63.3.1 location" where they differ.

- `Engine::pending_for`: `src/engine.rs:7306`; 63.3.1 `:7865`.
- `Engine::accord_history`: `:7281`; 63.3.1 `:7841`.
- `Engine::accord_holders`: `:7547`; 63.3.1 `:8119`.
- `Engine::node_root_reader`: `:7491`; 63.3.1 `:8063`.
- `ask::seats::AskError::{Undecided, UndecidedAt, Waiting}`: 63.3.1 `src/ask/seats.rs:268-288`. `UndecidedAt` is new
  in 63.3.1 and is produced by `reader_unread`, `engine.rs:9399`.
- `ask::root::RootError::waited_row`: 63.3.1 `src/ask/root.rs:107`. It is new in 63.3.1, so the server needs 63.3.1 to
  compile.
- `ask::rows::rows_by_family`: `src/ask/rows.rs:2331` (both versions).
- `ask::root::grant_in_force`: `src/ask/root.rs:707`; 63.3.1 `:728`.
- `ask::accord_root::grant_confers_accepted`: `src/ask/accord_root.rs:719`, and `GrantRefusal::NotAccepted` at
  `:609`/`:610`.
- `ask::accord_root::owner_of`: `src/ask/accord_root.rs:280`.
- `ask::seats::Reader::Everyone`: `src/ask/seats.rs:2963` (63.3.0).
- `present::root::GRANT_FAMILY`: `src/present/root.rs:623`.
- `ask::pending::{PendingKind, PendingVoice}`: `src/ask/pending.rs:31,67` (63.3.1: `:36,73`; same fields).
- `ask::accord::{AccordEvent, AccordEventKind}`: 63.3.1 `src/ask/accord.rs:560` (same fields).
- `federation::edition2::halt::invocation_draft`: `halt.rs:386`; `put_accord_row` (through `put_row`): `halt.rs:273`.
- `emit::Draft::{assemble, to_json}`: `emit.rs:811,818`.
- `names::RowId::of_statement`: `names.rs:55`.
- No `AccordSet` struct literal exists in the server (grep), so the 63.3.1 field break does not touch it.

**Verify:**

- `ciris_crypto::composite::message_representative`: `src/ciris-crypto/src/composite.rs:99`.
- `SplitCompositeSigner::{new, public_key, assemble}`: same file, `:219,231,302`.
- `CompositePublicKey::{as_bytes, ed25519_half}`: same file, `:451,465`.
- `edition2::genesis::PlacedHolder`: `src/ciris-verify-core/src/edition2/genesis.rs:306`.
- `edition2::{identity_ref, is_identity_ref}`: `src/ciris-verify-core/src/edition2/mod.rs:591,613`.

**ed25519-dalek 2:** `VerifyingKey::from_bytes`, `VerifyingKey::verify_strict`, `Signature::from_bytes`.

## 6. Edits outside my own area

- `src/lib.rs`: the two `pub mod` lines.
- `src/conformance.rs`: four entries in the `features` vec.
- `python/ciris_server/routes.tsv`: seven lines, so `tests/routes_897_v62.rs` passes.

No changes to `Cargo.toml`, `src/compose.rs` (the new routers come in through `accord::router_with_halt`, which compose
already mounts) or any workflow.

## 7. Not verified

**Nothing is compiled.** Spots most likely to need a touch:

- `accord_device::take()`: a `get_mut` binding followed by `m.remove` in the expiry branch (should be fine under NLL).
- The `Copy` closure `fail` used in several `map_err` calls in `check_and_assemble`.
- The `Err(e @ ReadError::Waiting { .. })` pattern.
- `json!` objects with match/if values (I hoisted the one `if`).
- `holder.is_some_and(|r| r == h.identity_ref)` (`&str == String`).

**Behaviour assumed:**

- A held one-voice `confirmed` row is `count_short`, and `further_voice` adds to the same row.
- `grant_in_force` reads `Ok` after two voices with no acceptance, and `grant_confers_accepted` then answers
  `NotAccepted`.
- Owner equality is exact string equality on identity references. Persist's `stand_for_one_person` is `pub(crate)`,
  so another key of the same person will not match.
- An `Undecided` without a row is read as a wait, not a failure.

**Harness assumptions:**

- the dry run takes `--family humanity-accord`;
- the conformance body may be wrapped in `data` (both are handled);
- the pure-Python Ed25519 is RFC 8032 written from memory, guarded by a public-key self-check.

**The oldest-release check (#1049's third ruling).** I cannot run this; the integrator must, before any real drill row
goes out.

- **What to run:** `accord_drill_device`, with one people's node (bob) and, separately, the canonical on the **oldest
  server release still in the field**. My notes say at least 0.7.1, plus any 0.6.x still reporting; the fleet's own
  version list decides. Use the same throwaway trust root (family `humanity-accord`).
- **Which rows:** an `accord:invoke:drill` invocation (family `accord:invoke:drill`, accord_root `humanity-accord`,
  one seated holder's composite signature), arriving over the mesh, both as a pending (just-put) row and as an
  admitted one. Repeat later with a `constitutional` halt, and with a one-voice `accord:lifecycle:confirmed` row
  (pending).
- **What to look for on the old node:**
  - it neither crashes nor loops on the row;
  - `GET /v1/accord/halt-status` still answers `halted: false` after a drill;
  - its log shows no `undecided`, no refusal storm and no mesh restart;
  - it restarts with its mesh up;
  - chat still crosses both ways;
  - for a halt: its agent pauses, and the fuse lifts it on that node's own clock.

## 8. Questions

1. `grant_acceptance` is composed here from persist's per-grant readings (count, acceptance, owner), because
   `pending_for` has no acceptance kind. Should persist own a list read for it, given the "build no reading of your
   own" instruction? The accord-ceremony package plans to raise the same acceptance as an owner request; I told them,
   and offered to drop this kind.
2. `accord_invocation` (a halt in force that any holder may answer) is derived from `accord_history.in_force_here` plus
   the seated holders. Is that acceptable, or should persist list it?
3. Holder and pipeline keys reach `/waiting` through `?keys=`. Is that acceptable for the app, or should the node
   remember which keys its owner has used (for example from device drafts)?
4. The wrapped layout waits on CIRISVerify (see section 1), and on the owner's open decision whether the holders'
   sticks keep the plain seed.
5. While a read waits, the history routes answer 409 `accord.history_waiting` and `/waiting` answers 200
   `answered: false`. Should those match?
