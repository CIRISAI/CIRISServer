# 0.7.7 package "accord-reads" (#1050, #1049): report

The whole package, including the changes after commit f93c65dc: the seed is taken on loopback only, the
two-signature form is added, and the device feature words are no longer named. Nothing here was built or run
(RULES).

Sources are cited from:
- Persist 63.3.1: `/home/emoore/CIRISPersist-fin`
- Persist 63.3.0: `~/.cargo/git/checkouts/cirispersist-ee17113474614f52/ec5b228`
- Verify v25.2.0: `~/.cargo/git/checkouts/cirisverify-c10a7667d5dd97a4/7118d79`

## 1. Per issue

**#1050: DONE.** One composition needs a ruling (see section 8).

- `GET /v1/accord/waiting` needs the owner's session (not loopback only). It lists what waits on the owner and on
  the keys named in `?keys=`. Each entry names the row, the act, `who_may_act`, and `for` (which of the asked keys
  may act).
- There are six kinds:
  - `accord_invocation`: the halt in force here, which any seated holder may answer.
  - `accord_lifecycle`, `root_grant`, `successor_bundle`, `owner_binding`: taken from Persist's `Engine::pending_for`
    as it answers. On 63.3.1 this includes the held owner binding that lacks the proven voice of its node or its
    owner; nothing is computed here.
  - `grant_acceptance`: a counted pipeline grant whose grantee's owner is the caller and which the owner has not
    accepted.
- A met count leaves the list.
- A read that waits names the row instead of failing. These are read as waits: Persist 63.3.1's
  `AskError::UndecidedAt { row, .. }`, 63.3.0's `Undecided`, `AskError::Waiting`, and `RootError::waited_row()`.
  - `/waiting` answers 200 `{answered: false, waiting: null, count: null, waits_on: {row, what}}`.
  - The history routes answer 409 `accord.history_waiting` with `waits_on`, because the app decodes any 2xx history
    without lists as an empty history (CSD-067 gap `history-absent-drawn-as-none`).
- `GET /v1/accord/events` and `GET /v1/accord/invocations` are now served and open, as halt-status is. They answered
  404 before.
  - Their shapes are the app's `AccordEventsResponse` and `AccordInvocationsResponse`
    (`client/shared/.../models/federation/Accord.kt:174-240`). The app's JSON config ignores unknown keys
    (`CIRISApiClient.kt:696`), and its calls are at `CIRISApiClient.kt:5968` and `:6057`.
- Every halt carries `in_force_here` and `standing_reading: "this_node"` (CC 3.3.4, `halt_standing`). A halt is
  never labelled a plain "lapsed".

**#1049: PARTLY.**

Done: draft and submit, `POST /v1/accord/{drill,halt}/draft` and `/submit`, over the owner's session.
- The draft is Persist's `halt::invocation_draft`, called through the new `accord_invoke::draft_for_kid`. It is made
  for a holder the trust root seats, named by identity reference or by the token's Ed25519 key.
- The draft answers:
  - `sign`: the 127-byte message representative the token signs.
  - `sign_mldsa65`: the same bytes, the composite label as the FIPS 204 context (hex and text), and the signature
    length.
  - `what_each_half_signs`: the contract in words, from Verify's `VERIFY-composite-contract.md`, each line checked
    against `ciris-crypto/src/composite.rs`. Both halves sign the same 127 bytes (32-byte prefix, 30-byte label, 0x00,
    SHA-512 of `draft.sig_structure`; `:99-106`), never the `sig_structure` itself. Ed25519 is PureEdDSA (64 bytes).
    ML-DSA-65 uses FIPS 204 with the 30-byte label as its context (`:52`), 3309 bytes (`:58`); an empty context is
    refused. The node assembles over `draft.sig_structure`: `assemble_composite` takes `msg`, not the representative
    (`:343-382`).
  - `submit_forms`: which forms the node takes, and from where.
  - `show`: kind, target, expiry, effect.
- The draft is kept under a single-use `draft_id` for the 15-minute window.

Submit has two forms:
- **Two signatures**, from any connection: `mldsa_signature_hex` is the ML-DSA-65 half, made on the device.
  - The node assembles with Verify's `assemble_composite` under the holder's composite key. That key is kept from
    the seated holder record at draft time, never taken from the request.
  - A half under another context, by another key, or over another draft is refused `accord.device.bad_mldsa_signature`.
    One id covers all three, because Verify's check does not say which.
  - A wrong length is refused `accord.device.mldsa_signature_malformed`.
- **The seed**, on this device only.
  - The rule is Persist-independent and already in the tree: `caller_address::is_own_device`, which means a loopback
    peer (an IPv4-mapped one counts, through `to_canonical`) and no `x-forwarded-for`, `x-real-ip`, `forwarded` or
    `via` header.
  - From anywhere else, a request carrying `mldsa_seed_file_base64`, `mldsa_wrapped_file_base64` or
    `wrap_challenge_signature_hex` is refused 403 `accord.device.second_half_loopback_only`. The refusal comes
    before the secret is parsed or copied: the route first reads only the public fields, with the secret fields
    skipped in place by `serde::de::IgnoredAny`, then zeroizes its copy of the body and refuses.
  - `submit()` applies the same rule again (`Submission.from_own_device`), for any other caller.

Both forms then:
1. check the draft, owner and kind;
2. check that the slot key is the seated holder's Ed25519 half;
3. verify the Ed25519 signature over the representative;
4. re-check that the holder is still seated;
5. put the row through the existing accord door (`accord_halt_status::put_row`).

A refusal before the door leaves the draft usable. After the door the draft is used, and a replay is refused
`accord.device.already_submitted`.

Feature words: `accord:drill:device` and `accord:halt:device` are defined but **not named** in `features`. A unit
test fails if they are, until the owner decides the shape.

**Not done:**
- **The wrapped layout.** Keyring v25.2.0 opens `usb_wrapped_mldsa65` only from a directory, with a signer it calls
  itself, and its `wrap_challenge` is private (`src/ciris-keyring/src/usb_wrapped_mldsa65.rs:75,248`). It is refused
  by name: `accord.device.wrapped_not_served` on this device, and `second_half_loopback_only` from elsewhere.
  - **This blocks no real holder:** the genesis holders' sticks hold plain seeds (#1045's notes). My earlier report
    said otherwise; it is corrected here and in the module doc.
  - If the wrapped layout is ever wanted, CIRISVerify needs a public `wrap_challenge(key_id)` and an open-from-bytes
    that takes a wrap-challenge signature made elsewhere.
- **The slot attestation** is not accepted. Verify exposes no pinned Yubico root DER, only a hash
  (`src/ciris-verify-core/src/trust_anchor_store.rs:449`).

**How a seed, where taken, is never written to disk or logged.** I checked every path.
- Body handling:
  - The body is read with `to_bytes(…, 64 KiB)` into a `Vec`, which is zeroized on every path.
  - The secret path parses `SubmitBody`, which has no `Debug` and whose `Drop` zeroizes its three secret strings.
  - The base64 decode goes into `Zeroizing<Vec>`.
  - `seed_from_file` decodes with `hex::decode_to_slice` straight into `Zeroizing<[u8;32]>`.
  - The `SplitCompositeSigner` lives for one block (ml-dsa's key is ZeroizeOnDrop).
  - `Submission` and `SecondHalf` have no `Debug`. No file is opened.
- Refusals:
  - Every refusal on the path is a fixed sentence. A base64, hex or serde error can quote the bytes it failed on, so
    none is ever passed on.
  - `http_log`, which logs every error body, therefore records nothing of it.
- Log lines carry only the holder reference, kind, draft id, invocation id and status.
- Limit: hyper's own receive buffer is freed by hyper, unscrubbed.

**The reverse-proxy limit.** A proxy that adds a forwarding header makes the request "not this device", so it is
refused. A proxy on the same host that adds no header at all would read as local. That is a limit of the existing
rule, which I reused as instructed rather than writing a second one.

## 2. Files changed

All paths are in `/home/emoore/CIRISServer-077w/accord-reads`.

- `src/accord_waiting.rs` (new):
  - `waiting_for`, `history`, `invocations`;
  - `ReadError`, with waits named by row (`from_ask`, `from_root`);
  - the routes `/waiting`, `/events`, `/invocations`.
- `src/accord_device.rs` (new):
  - `draft`, `submit`, `seed_from_file`;
  - the `SecondHalf::{Signature, Seed, Wrapped}` forms;
  - the loopback-only rule for a secret half;
  - the single-use draft store and the four routes. The submit handlers take the whole `Request`, so they can read
    `ConnectInfo`.
- `src/accord_invoke.rs`: `draft_for` now calls `pub fn draft_for_kid` (same behaviour).
- `src/accord.rs`: a module-doc bullet, and `router_with_halt` merges `accord_waiting::router` and
  `accord_device::router`.
- `src/lib.rs`: `pub mod accord_device; pub mod accord_waiting;`.
- `src/conformance.rs`: adds `accord:waiting` and `accord:history` only.
- `python/ciris_server/routes.tsv`: seven lines, in `tools/gen_routes.py`'s order (I did not run the generator).
- `tests/accord_reads.rs` (new).
- `harness/scenarios_077/accord_reads_scenarios.py` (new).

## 3. Tests written

**Unit tests in `src/accord_waiting.rs`:**
- `the_wire_kinds_are_the_ones_the_app_reads`
- `a_halt_in_the_history_is_labelled_this_nodes_reading`
- `a_read_that_waits_names_the_row_and_is_no_failure`: `UndecidedAt` names the row, `Undecided` waits without one,
  `SelfScoring` fails.
- `a_pending_row_names_who_may_act_and_who_was_asked`

**Unit tests in `src/accord_device.rs`:**
- `a_seed_file_reads_as_hex_text_or_raw_bytes_and_a_bad_one_names_nothing`
- `a_draft_is_taken_once_and_a_second_take_is_already_submitted`
- `the_device_words_are_not_named_until_the_owner_decides_the_shape`: `include_str!("conformance.rs")` must not
  contain `accord_device::FEATURE_{DRILL,HALT}` or the two words. The comment says the owner decides first.
- `the_submit_body_scrubs_its_second_half_on_drop`

**`tests/accord_reads.rs`:**
- `routes_answer_the_owners_session_from_off_the_box_and_refuse_without_one`. Not feature-gated; it uses a
  rooms_support claimed node and requests carrying a `ConnectInfo` extension.
  - The device routes and `/waiting` answer 401 by name without a session.
  - With the owner session from 192.168.7.23, a draft is judged (`not_a_holder` or `holders_not_judged`), and an
    empty body is `bad_request`.
  - A seed body is refused 403 `second_half_loopback_only`:
    - from 192.168.7.23;
    - from 127.0.0.1 carrying `x-forwarded-for`.
    It is never echoed.
  - The same seed body from 127.0.0.1 passes the guard and reaches `second_half_unreadable`.
  - A two-signature body from 192.168.7.23 is judged as `draft_unknown`, so it was not blocked as a secret.
  - The `/waiting` answer is either a list or the named waiting state. A bad `keys` is `bad_request`, and the history
    routes are not 404.
- `#[cfg(feature = "test-anchor")] mod genesis`, on `Engine::with_signer_test_genesis`:
  - `a_drill_signed_on_the_device_is_admitted_and_shows_in_the_history` (seed form, own device):
    - the representative equals Verify's;
    - the row is admitted and not latched;
    - the statement equals the one the whole key makes;
    - it appears in the history, drills and invocations;
    - a replay is refused `already_submitted`.
  - `each_wrong_submit_is_refused_by_its_own_reason_and_the_draft_survives`. These are refused, nothing is sent, and
    the right submit is admitted afterwards:
    - `not_a_holder` (by reference and by key)
    - `bad_signature`
    - `wrong_slot_key`
    - `wrong_second_half`
    - `wrapped_not_served`
    - `kind_mismatch`
    - `draft_unknown` (another owner, and an unknown id)
  - `a_seed_is_taken_only_on_this_device`:
    - a seed with `from_own_device: false` is refused 403 `second_half_loopback_only` and the history stays empty;
    - so is the wrapped form;
    - the same seed from this device is admitted.
  - `two_signatures_made_on_the_device_are_assembled_and_admitted` (`from_own_device: false`):
    - the draft offers the form and the label;
    - the draft states the contract, and both `sign` blocks carry the same representative;
    - these ML-DSA-65 halves, made with the keyring's software signer, are each refused 422 `bad_mldsa_signature`:
      the **empty** context, another context, signed over the `sig_structure` instead of the representative, by
      another key (holder 2), and over another draft;
    - a 12-byte half is refused `mldsa_signature_malformed`;
    - nothing was sent;
    - the right half (label context, holder 1, this draft) is assembled and admitted, and equals the whole key's
      statement.
  - `a_halt_from_the_device_waits_on_the_other_holders`: the halt latches and waits on holder 2 (not a stranger).
    One `confirmed` voice waits on holder 3, and the third voice clears it.
  - `bindings_grants_and_acceptances_wait_on_their_own_parties`: `owner_binding`, `root_grant` and
    `grant_acceptance`, each for its own party only, each gone once done.
  - `a_later_trust_root_short_of_its_count_waits_on_the_other_holders`
- Helpers I could not check by reading:
  - that a further voice of a lifecycle row counts on the same row id;
  - that `owner_of(pipeline).owner` equals the owner's `iss` string;
  - that the rooms_support node's holders read (the test accepts both outcomes);
  - that `ciris_keyring::PqcSigner::sign_with_context` on `MlDsa65SoftwareSigner` produces the half
    `assemble_composite` accepts. The keyring's own composite test (`composite.rs`) does exactly this.

**Harness `accord_drill_device`** (`harness/scenarios_077/accord_reads_scenarios.py`, topology `pair`):
- Mint: `genesis-ceremony dry-run --rehearsal-keys --family humanity-accord`. The family must be the accord's own,
  because invocations are drafted for `humanity-accord` and Persist's `halt_roster` matches by family.
- Steps:
  1. `features` names `accord:waiting` and `accord:history`, and does not yet name the device words.
  2. A1's drill is drafted on alice's node.
  3. It is signed by a scripted Ed25519 token (`cryptography` if installed, else an RFC 8032 reference
     implementation, self-checked against A1's public key).
  4. It is submitted with A1's seed file. The harness reaches nodes from loopback, the node-on-the-device case.
  5. A replay answers 409 and a wrong signature 422.
  6. The drill appears in every node's `/v1/accord/events`.
  7. `/waiting` answers 200.
- The two-signature form needs ML-DSA-65 in Python, which the harness does not carry. It is proven by the Rust tests.
- Run: `CIRIS_HARNESS_CEREMONY_TOOL=<genesis-ceremony> ciris-harness server accord_drill_device --scenarios harness/scenarios_077`.

## 4. New reason ids, routes, feature words, settings

**New reason ids** (the localization check is owed for each):

| Reason id | Status | Note |
|---|---|---|
| `accord.device.owner_session_required` | 401 | |
| `accord.device.delegate_may_not_act` | 403 | |
| `accord.device.bad_request` | 400 | |
| `accord.device.no_randomness` | 503 | |
| `accord.device.holders_not_judged` | 503 | |
| `accord.device.not_a_holder` | 403 | |
| `accord.device.draft_failed` | 502 | |
| `accord.device.draft_unknown` | 404 | |
| `accord.device.already_submitted` | 409 | |
| `accord.device.kind_mismatch` | 400 | |
| `accord.device.wrong_slot_key` | 409 | |
| `accord.device.bad_signature` | 422 | |
| `accord.device.wrong_second_half` | 409 | |
| `accord.device.wrapped_not_served` | 501 | |
| `accord.device.second_half_unreadable` | 400 | |
| `accord.device.second_half_loopback_only` | 403 | new since f93c65dc |
| `accord.device.bad_mldsa_signature` | 422 | new since f93c65dc |
| `accord.device.mldsa_signature_malformed` | 400 | new since f93c65dc |
| `accord.owner_session_required` | 401 | |
| `accord.delegate_may_not_act` | 403 | |
| `accord.waiting_not_read` | 503 | |
| `accord.history_not_read` | 503 | |
| `accord.history_waiting` | 409 | carries `waits_on` |

Reused: `accord.bad_request`, and the door's own `accord.waiting` and `accord.row_refused`.

**Routes:**
- `GET /v1/accord/waiting?keys=<identity_ref>,…`
  - Who: the owner's session; at most 16 keys.
  - Answers `{answered: true, count, waiting[], owner, keys, halt_standing}`, or while a read waits
    `{answered: false, waiting: null, count: null, waits_on{row, what}}`.
- `GET /v1/accord/events?since_ms=`
  - Who: open.
  - Answers `{since_ms, events[], drills[], announcements[], halt_standing}`.
- `GET /v1/accord/invocations?since_ms=`
  - Who: open.
  - Answers `{invocations[], halt_standing}`.
- `POST /v1/accord/drill/draft` and `POST /v1/accord/halt/draft`
  - Who: the owner's session.
  - Body: `{holder}` or `{ed25519_public_hex}`.
  - Answers `{draft_id, kind, holder, accord_root, invocation_id, asserted_at_ms, valid_until_ms, sign{message_representative_hex, algorithm, piv_slot, ed25519_public_hex}, sign_mldsa65{message_representative_hex, fips204_context_hex, fips204_context_text, signature_len}, what_each_half_signs, submit_forms[], wrap_challenge_hex: null, show{kind, target, holder, expires_at, effect}, draft{protected, payload, sig_structure}}`.
- `POST /v1/accord/drill/submit` and `POST /v1/accord/halt/submit`
  - Who: the owner's session.
  - Two-signature form, from any connection: `{draft_id, ed25519_public_hex, ed25519_signature_hex, mldsa_signature_hex}`.
  - Seed form, from this device only: `{draft_id, ed25519_public_hex, ed25519_signature_hex, mldsa_seed_file_base64}`.
  - Answers what `POST /v1/accord/rows` answers, plus `kind`, `holder`, `invocation_id`, `statement_hex`, `row_id`.
  - The field is named `mldsa_signature_hex`, not `mldsa_signature`, to match `ed25519_signature_hex`. Renaming it is
    one line in `SubmitShape`.

**Feature words** in `features`: `accord:waiting`, `accord:history`. `accord:drill:device` and `accord:halt:device`
are defined (`accord_device::FEATURE_DRILL`, `FEATURE_HALT`) but not named, until the owner decides.

**Settings:** none.

## 5. Substrate calls added

Persist calls, cited at 63.3.0 and 63.3.1:

| Call | 63.3.0 | 63.3.1 |
|---|---|---|
| `Engine::pending_for` | `src/engine.rs:7306` | `:7865` |
| `Engine::accord_history` | `:7281` | `:7841` |
| `Engine::accord_holders` | `:7547` | `:8119` |
| `Engine::node_root_reader` | `:7491` | `:8063` |
| `ask::seats::AskError::{Undecided, UndecidedAt, Waiting, SelfScoring}` | (`UndecidedAt` is new) | `src/ask/seats.rs:268-292` |
| `ask::root::RootError::waited_row` | (new in 63.3.1) | `src/ask/root.rs:107` |
| `ask::rows::rows_by_family` | `src/ask/rows.rs:2331` | same |
| `ask::root::grant_in_force` | `src/ask/root.rs:707` | `:728` |
| `ask::accord_root::grant_confers_accepted` | `src/ask/accord_root.rs:719` | same |
| `GrantRefusal::NotAccepted` | `:609` | `:610` |
| `ask::accord_root::owner_of` | `:280` | same |
| `ask::seats::Reader::Everyone` | `src/ask/seats.rs:2963` | — |
| `present::root::GRANT_FAMILY` | `src/present/root.rs:623` | same |
| `ask::pending::{PendingKind, PendingVoice}` | — | `src/ask/pending.rs:36,73` (fields unchanged) |
| `ask::accord::{AccordEvent, AccordEventKind}` | — | `src/ask/accord.rs:560` |
| `halt::invocation_draft` | `src/federation/edition2/halt.rs:386` | same |
| `halt::put_accord_row` (through `put_row`) | `:273` | same |
| `emit::Draft::{assemble, to_json}` | `src/federation/edition2/emit.rs:811,818` | same |
| `names::RowId::of_statement` | `src/federation/edition2/names.rs:55` | same |

`RootError::waited_row` is new in 63.3.1, so the server needs 63.3.1 to compile. There is no `AccordSet` literal in
the server (checked with grep).

Verify calls:
- `ciris_crypto::composite::message_representative`: `src/ciris-crypto/src/composite.rs:99`
- `ciris_crypto::composite::LABEL`: `:52`
- `ciris_crypto::composite::MLDSA65_SIG_LEN`: `:58`
- `ciris_crypto::composite::assemble_composite`: `:343`. It checks both halves with `verify_with_context(ctx=[])`;
  the ML-DSA half is checked over M' with LABEL as its context (`:497-514`).
- `ciris_crypto::composite::SplitCompositeSigner::{new, public_key, assemble}`: `:219,231,302`
- `ciris_crypto::composite::CompositePublicKey::{from_bytes, as_bytes, ed25519_half}`: `:401,451,465`
- `edition2::genesis::PlacedHolder`: `src/ciris-verify-core/src/edition2/genesis.rs:306`
- `edition2::{identity_ref, is_identity_ref}`: `src/ciris-verify-core/src/edition2/mod.rs:591,613`

Tests only: `ciris_keyring::PqcSigner::sign_with_context` (`src/ciris-keyring/src/pqc.rs:129,384`).

Other:
- ed25519-dalek 2: `VerifyingKey::{from_bytes, verify_strict}`, `Signature::from_bytes`.
- In-tree: `crate::caller_address::is_own_device` (`src/caller_address.rs:60`). It is the existing "this device"
  rule, also used by the build registry.

## 6. Edits outside my own area

- `src/lib.rs`: two `pub mod` lines.
- `src/conformance.rs`: two feature words.
- `python/ciris_server/routes.tsv`: seven lines, for `tests/routes_897_v62.rs`.

No changes to `Cargo.toml`, `src/compose.rs` (the routers come in through `accord::router_with_halt`) or any
workflow.

## 7. Not verified

**Nothing is compiled.** These are the spots I would look at first:
- `take()`: a `get_mut` binding, then `remove` in the expiry branch. This should be fine under NLL.
- The `Copy` closure `fail` used in many `map_err` calls.
- The early `return Ok(…)` inside the `let seed = match` arm for `Signature`.
- `Option<serde::de::IgnoredAny>` with `#[serde(default)]`. I expect it to deserialize, and to skip a string without
  copying it (serde_json's `ignore_str`).
- The `Err(e @ ReadError::Waiting { .. })` pattern.
- In the route test, the `for (from, headers) in [...]` array of a `[u8; 4]` and a `&[(&str, &str)]`.

**Behaviour I assumed:**
- A one-voice `confirmed` row is held `count_short`, and `further_voice` adds to that row.
- `grant_in_force` reads Ok after two voices.
- `grant_confers_accepted` answers `NotAccepted` until the acceptance arrives.
- Owner equality is exact string equality; Persist's `stand_for_one_person` is `pub(crate)`.
- An `Undecided` without a row is a wait.

**Harness assumptions:**
- the dry run takes `--family humanity-accord`;
- the conformance body may be wrapped in `data`;
- the RFC 8032 code is guarded by a public-key self-check.

**The oldest-release check (#1049's third ruling).** The integrator must run this before any real drill row goes out.
- Setup: run `accord_drill_device` with bob's node, and separately the canonical, on the **oldest server release
  still in the field**. My notes say at least 0.7.1, plus any 0.6.x still reporting; the fleet's version list
  decides. Use the same throwaway trust root (family `humanity-accord`).
- Rows to send:
  - an `accord:invoke:drill` row (accord_root `humanity-accord`, one seated holder's composite signature), arriving
    over the mesh, sent once pending and once admitted;
  - later, a `constitutional` halt;
  - a one-voice `accord:lifecycle:confirmed` row.
- What to look for on the old node:
  - it does not crash or loop;
  - `GET /v1/accord/halt-status` stays `halted: false` after the drill;
  - no `undecided`, refusal storm or mesh restart in its log;
  - it restarts with its mesh up;
  - chat crosses both ways;
  - for a halt: its agent pauses and its own fuse lifts it.

## 8. Questions

1. **`grant_acceptance` is composed here** from Persist's per-grant readings. Should Persist own the list read?
   - The accord-ceremony package will raise the same acceptance as an owner request. I told them, and offered to drop
     this kind.
2. **`accord_invocation`** (a halt in force any holder may answer) is derived from `accord_history.in_force_here`
   plus the seated holders. Is that acceptable, or should Persist list it?
3. **Holder and pipeline keys reach `/waiting` through `?keys=`.** Is that acceptable for the app?
4. **The submit's final shape is the owner's to decide.** Until then the device feature words stay unnamed.
   - The seed form, loopback only: is it kept at all, now that the two-signature form exists?
   - The two-signature form: it needs ML-DSA-65 signing on the device. Today the app has none, and the stick is a
     plain seed.
   - The field name `mldsa_signature_hex`.
5. **A same-host reverse proxy that adds no forwarding header** reads as local under the existing rule. Should hosted
   nodes be required to set one, or should the seed form be off on them?
6. **While a read waits,** the history routes answer 409 `accord.history_waiting` and `/waiting` answers 200
   `answered: false`. Should they match?

## Round 3 (on wip/077/accord-reads-2 at 0e2c0406)

**The failure.** In 0.7.7, `POST /v1/ceremony/pipeline/grant-draft` requires the agreed plan (`ceremony.no_plan`,
`src/ceremony_pipeline.rs:201`). The grant step in `genesis::bindings_grants_and_acceptances_wait_on_their_own_parties`
now sends one. It is the shape `tests/ceremony_pipeline.rs::plan_for` sends:

```json
{"name": "rehearsal", "scope": "infra:attest", "pipelines": [{"pipeline": <pipe_iss>, "project": "ciris-verify"}]}
```

- It has no `bundle` and no `keeper`, so `check_node` passes.
- `project` is restated and equals the plan's value.
- The scope is the same bare `infra:attest` the grant carried before, so what the test proves is unchanged.
- The only edit is in `tests/accord_reads.rs`.

**Other ceremony routes the test calls, each checked against its handler at 0e2c0406:**

| Route | Body the test sends | Handler | Result |
|---|---|---|---|
| `key-record-draft` | `{ed25519_pub_hex, mldsa65_pub_hex, identity_type?}` | `KeyRecordBody`, `:90` | unchanged |
| `binding-draft` | `{pipeline, owner}` | `BindingBody`, `:128` | unchanged |
| `voice-draft` | `{statement, voicer}` | `VoiceBody`, `:300` | unchanged |
| `acceptance-draft` | `{owner, grant_row}` | `AcceptBody`, `:321` | unchanged |
| `statements` | `{statements, door: put \| voice \| owner_binding}` | `StatementsBody`, `:342` | unchanged; doors at `:363-367` |

The test does not call `seat-drafts`, `grant-status`, or any cosign or import route. The later trust root test imports
through Persist's `put_genesis_bundle` directly, not through a route.

**Where the test could meet the plan again, reading on from the grant step:**

- Holder 2's voice goes through `voice-draft`, which takes no plan.
- The acceptance goes through `acceptance-draft`, which takes no plan.
- There is no second project or second grant in this test.
- So the grant draft is the only place the plan applies. Everything after it is unchanged.

The ceremony package's own refusals (another project, another scope) are covered by its test
`a_grant_is_drafted_from_the_plan_and_nothing_else`, not by mine.

**Does the plan change my reading of a short grant? No.**

- The plan is checked on the node before the draft is shown (`compare_grant`). The signed grant row keeps the same
  shape (`scope`, `projects`, `refs.head`).
- Who a short grant waits on is still Persist's `pending_for` (the holders who have not voiced).
- Who a counted grant waits on is still the grantee's owner, through `grant_confers_accepted` and `owner_of`.
- A narrower plan scope (for example `infra:attest:provenance:build_manifest`) is still read correctly: I pass the
  grant's own duty as the scope asked for (`grant_confers_accepted(.., &g.duty, ..)`), which always covers itself.
- The only overlap remains the one already noted: the ceremony package's owner request for the same acceptance and my
  `grant_acceptance` kind (question 1).
