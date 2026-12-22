# claim-auth report (0.7.7)

## 1. Per issue

- **#1063: DONE.** The bare `err()` helper in `src/auth/session.rs` is gone. All eight of its callers go through `refuse` or `refuse_detail` and carry a reason id. Internal store and parser error text now goes in `detail`, never in `error`.
- **#1062: DONE.** All six refusals at `GET /v1/auth/oauth/{provider}/login` park `HandoffOutcome::Failed` for the request's `app_nonce` (new `HandoffStore::park_door_refusal`):
  - parked for that nonce only, never in the `recent` slot;
  - never displaces anything: a parked outcome, an in-flight exchange, or a flow `/login` already issued for that nonce is kept;
  - bounded at `ISSUED_NONCE_MAX` parked outcomes; past that nothing more is parked, and a real outcome is never evicted;
  - an ill-formed provider segment parks with `provider: ""` (not echoed, #424).
- **#1066: DONE (option 1, refuse).** When the node's owner binding names an owner (`ownership::node_owner` on `node_key::this_node_id`), `POST /v1/self/identity` with an alias the home does not hold answers 409 `self_identity.owner_held`, writes nothing, and names `owner_key_id`.
  - With no owner binding yet (first run, or a legacy ROOT before upgrade-owner) it still mints and adopts (`ActiveAlias::Adopt`).
  - If the owner reading fails, it fails closed: 503 `self_identity.owner_unreadable`.
  - The existing `alias_held` check still runs first.
- **#1043: DONE.** New `ownership::owners_repeat_claim(engine, node, policy, binding) -> Result<Option<AppliedOwnerBinding>>`.
  - `Ok(None)` when the node reads no owner, so the claim is a first claim.
  - `Err(OwnedByAnother)` when it reads a different owner; nothing is written.
  - When it reads the claimant as owner, it checks:
    - the binding's shape (`verify_signed_owner_binding`);
    - the signature, under the owner's key record held on the node, never the copy the claim brings (`verify_row_statement`);
    - that `iss` is the owner and `sub` is this node;
    - that `asserted_at` is within 15 minutes of now (up to 5 minutes ahead allowed).

    It then writes nothing and returns the row id of the earliest owner binding by that owner about this node.
  - Called before `apply_signed_owner_binding` in `POST /v1/setup/root` (`bootstrap.rs`) and in claim-remote's local record (`claim_remote.rs::record_claimed_target_locally`).
  - `apply_signed_owner_binding` itself is unchanged: the announce path in `owner_requests.rs` legitimately applies a second, federation-scope binding by the same owner.
  - In the test file, `rows_about` is replaced by `every_statement`, which walks the statement index.
- **#1079: DONE (one open question, Q2).** `accept_trust_roots_as_owner` (`src/mesh_genesis.rs`) is the only writer of an acceptance for the owner. Claim, repeat claim, upgrade-owner, claim-remote and the boot pass all go through it. It now skips every root in `withdrawals_that_stand`:
  - any root ever signed (live or withdrawn) by the owner's pen key or by `owner_key_id`; reading both carries a withdrawal over a change of key;
  - any root this node's own keys (wire identity and engine key) signed and withdrew, with none still live.

  A `Waiting` read is an error, never "none". New `roots_the_owner_withdrew`, whose result is named as `trust_roots_withdrawn` in the answers of `POST /v1/setup/root` and `POST /v1/self/upgrade-owner`. No ceremony code needed changes.
- **#1078: NOT DONE (stopped per the tripwire).** No code written.
  - **Signed nonce:** the issue wants a nonce signed by the issuing node's key. Play Integrity caps the nonce at about 500 base64url characters (my recollection; I did not check Google's docs). A composite signature (Ed25519 + ML-DSA-65, over 3 KB) cannot fit. Signing with the Ed25519 half only is a PQC-posture decision nobody has made.
  - **Shared App Attest key store:** the issue offers two options and picks neither.
    - "Held row every serve node receives": persist v63.3.0 has no row family or producer for an attested App Attest key. I searched `src/ask/produce.rs`, `src/federation/**` and edge `src` for app_attest / AppAttest / play_integrity.
    - "Lookup at the node that attested it": needs a new cross-node request, which belongs to edge or to an HTTP fan-out to the serve nodes. That is a decision.
  - **Single use across nodes:** still open.
  - `src/registry_integrity.rs` may also count among the off-limits "registry files".

## 2. Files changed

- `src/auth/session.rs`: `err()` removed; reason ids on login, me, refresh and owner-hint (literal English beside each id).
- `src/auth/oauth.rs`: `HandoffStore::park_door_refusal`, a free fn `park_door_refusal`, a call at each of the six `/login` refusals, and one unit test.
- `src/identity.rs`: `self_identity_handler` refuses a mint on an owned home.
- `src/auth/ownership.rs`: `owners_repeat_claim` plus `REPEAT_CLAIM_MAX_AGE_MS` / `REPEAT_CLAIM_MAX_SKEW_MS`.
- `src/auth/bootstrap.rs`: setup/root tries the repeat-claim check before apply; `SetupRootResponse.trust_roots_withdrawn`.
- `src/claim_remote.rs`: claim-remote's local record uses the repeat-claim check; upgrade-owner's answer carries `trust_roots_withdrawn`.
- `src/mesh_genesis.rs`: `withdrawals_that_stand`, `roots_the_owner_withdrew`, and the skip in `accept_trust_roots_as_owner`.
- `tests/login_identifier.rs`, `tests/oauth_surface_shapes.rs`, `tests/claim_v62.rs`, `tests/claim_keeps_one_first_key_record.rs`: tests (below).

## 3. Tests written

- `login_identifier::the_session_routes_refuse_with_a_reason_id`:
  - an unreadable login body gives 400 `auth.login.body_invalid`; the field name appears only in `detail`;
  - `me` and `refresh` with no bearer give 401 `auth.session.missing_bearer`;
  - a genuine token whose cert this node does not hold gives 401 `auth.session.inactive` on both routes.
- `oauth_surface_shapes::a_refusal_at_the_login_door_is_parked_for_its_nonce`:
  - `/login` for an unconfigured provider (github), then a poll, gives 200 failed `auth.oauth.provider_unavailable` with provider `github`;
  - a bogus intent gives `intent_invalid`; an unsafe redirect gives `unsafe_redirect`;
  - a hostile path segment parks with provider `""` and nothing containing "script" is echoed.
- `oauth_surface_shapes::a_door_refusal_never_ends_a_live_flow_or_reaches_another_app`:
  - a refused second tab with a live flow's nonce leaves that flow at 204;
  - an `allow_unbound` poll for another nonce gets 204 (no recent slot).
- `oauth::tests::door_refusals_are_bounded_and_displace_nothing` (unit): an already parked outcome is kept, an empty nonce is ignored, the cap holds, and `recent` stays empty.
- `claim_v62::the_owners_repeat_claim_finishes_the_first_run_with_one_binding`:
  - the binding is seated directly, with no ROOT; a freshly drafted binding POSTed to `/v1/setup/root` answers 201 naming the first binding id;
  - ROOT is made, the statement index is unchanged, there is exactly one ownership row about the node, and the owner reads;
  - (#1066) a no-label mint with the owner's session gives 409 `self_identity.owner_held` with `owner_key_id`; the active alias stays `qa-alice`, and no `qa-repeat-node-user` seed exists.
- `claim_keeps_one_first_key_record::the_owners_claim_drafted_again_writes_no_second_binding` (replaces `the_owners_claim_drafted_again_is_a_second_binding_and_one_owner`):
  - on an unowned node the check gives `None`;
  - a repeat gives the first row id; nothing is written; one binding; one key record.
- `claim_keeps_one_first_key_record::a_repeat_claim_that_is_not_the_owners_own_signature_is_refused`: a binding with a tampered signature and a binding about another node are both refused, and nothing is written.
- `claim_keeps_one_first_key_record::a_claim_by_another_person_on_an_owned_node_is_refused_and_writes_nothing` (changed):
  - it now compares the whole statement index;
  - the owner's repeat goes through `owners_repeat_claim` and writes nothing.
- `claim_keeps_one_first_key_record::an_owners_withdrawal_of_a_root_stands_through_a_repeat_claim_and_an_upgrade`:
  - claim, accept, withdraw, then (a) repeat claim plus the acceptance pass, (b) a binding at `self` plus the pass (the upgrade-owner sequence), (c) the pass under another key for the same owner;
  - after each: no acceptance written, no new acceptance row, nothing signed under the other key;
  - `roots_the_owner_withdrew` still lists the root, and no live acceptance exists.
- Helpers I could not check by reading:
  - that an in-memory `Engine::with_signer` has the baked root in force (`tests/trust_root_shipped.rs` suggests it does);
  - that sqlite implements `edition2_statement_ids_since`;
  - that `register_self_key` and the identity and bootstrap routers behave as in `a_node_is_claimed_and_owned_on_v62`.

## 4. New reason ids, routes, feature words, settings

New reason ids, each needing an en.json entry:
- `auth.login.body_invalid`: "The sign-in request couldn't be read, so nothing was signed in."
- `auth.session.inactive`: "unknown or inactive session"
- `auth.owner_hint.store_unavailable`: "This device could not read its identity store, so it cannot say who owns it right now."
- `self_identity.owner_held`: "This home already has an owner. A new key here would replace the owner's key as the one this home signs with, so none was made."
- `self_identity.owner_unreadable`: "This home couldn't read who owns it, so no key was made."

Existing ids reused: `auth.session.missing_bearer`, and `auth.login.store_unavailable` with its en.json text copied exactly.

Changed routes:
- `POST /v1/auth/login`, `GET /v1/auth/me`, `POST /v1/auth/refresh`, `GET /v1/auth/owner-hint` (as before): refusals now carry `reason_id`.
- `GET /v1/auth/oauth/{provider}/login` (any caller): a refusal parks `{status: "failed", reason_id, error, provider}` for the request's `app_nonce`, collected on `GET /v1/auth/oauth/handoff`.
- `POST /v1/self/identity` (owner session once owned): new 409 `self_identity.owner_held` with `owner_key_id`; new 503 `self_identity.owner_unreadable`.
- `POST /v1/setup/root` (first run, PIN): the owner's repeat claim answers 201 with the existing `owner_binding_attestation_id`; may carry `trust_roots_withdrawn: [root]`.
- `POST /v1/self/upgrade-owner` (owner session): the answer carries `trust_roots_withdrawn`.

No feature words or settings.

## 5. Substrate calls added

Persist `ec5b228`, verify `7118d79`.
- `ciris_persist::ask::accord_root::acceptances_signed`: `src/ask/accord_root.rs:101`
- `ciris_persist::ask::rows::decode_statement`: `src/ask/rows.rs:89` (fields: `src/federation/edition2/door.rs:97`)
- `RowId::hex`: `src/federation/edition2/names.rs`
- `ciris_verify_core::edition2::keys::check_key_record`: `src/ciris-verify-core/src/edition2/keys.rs:208`
- `ciris_verify_core::edition2::verify_row_statement`: `src/ciris-verify-core/src/edition2/mod.rs:1022`; `KeyDirectory for BTreeMap<Digest32, CompositePublicKey>` at `mod.rs:553`; `Verdict` at `mod.rs:351`
- `ciris_verify_core::edition2::thumbprint`: `mod.rs:585`
- Tests only: `ask::produce::accept_root_withdraw` (`src/ask/produce.rs:2810`), `ask::produce::Pen` (`produce.rs:51`), `accord_root::live_acceptances` (`accord_root.rs:76`)

## 6. Edits outside my own area

None. No changes to `lib.rs`, `compose.rs`, `Cargo.toml` or workflows.

## 7. Not verified

- Nothing was compiled.
- The withdrawal statement in the #1079 test (`accept_root_withdraw` signed by the owner) is assumed to pass the door, as it does in `withdraw_trust_acceptance`.
- A repeat claim signed with a rotated key of the owner fails the signature check, because it is checked against the owner's original held key record. I believe that case is rare.
- On a repeat claim the cohort scope sent is ignored; the first run's binding stands.
- The skip for a root this node's own key withdrew also applies to a first claim of an unowned node whose operator had withdrawn that root. I believe that is intended.
- `owner_requests.rs` still files "accept root" requests for a root the owner withdrew. It checks only for a live acceptance, and signing such a request is refused, so nothing is written. Left as is.
- The oauth tests assume `CallerLoopback` works without ConnectInfo on `/login`, as `start_flow` already does.

## 8. Questions

- **Q1 (#1078):**
  - Ed25519-only signed nonce, to fit Play Integrity's length limit?
  - Single use per node, or reuse allowed inside the expiry?
  - Key store as a persist row (needs a new family and producer in CIRISPersist) or a lookup at the attesting node (edge or HTTP)?
  - Is `registry_integrity.rs` in this package's scope?
- **Q2 (#1079):** after a withdrawal there is no route where the owner can accept a root again (`/v1/trust-root/import` places bundles but writes no acceptance). Should 0.7.7 add one (e.g. `POST /v1/trust-root/{root}/accept`, owner session, loopback), or is that left to the ceremony and accord package?
