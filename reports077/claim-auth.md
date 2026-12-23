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
- **#1079: DONE** (Q2 ruled 12-22; the owner's accept route is added, see "Update after the rulings" below). `accept_trust_roots_as_owner` (`src/mesh_genesis.rs`) is the only writer of an acceptance for the owner. Claim, repeat claim, upgrade-owner, claim-remote and the boot pass all go through it. It now skips every root in `withdrawals_that_stand`:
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

## Update after the rulings (on top of 5a063a31)

**What withdraws an acceptance today:** `DELETE /v1/trust-root/{root_key_id}` (`src/trust_root_api.rs::delete_root` → `mesh_genesis::withdraw_trust_acceptance`).
- Its gate is the trust-root router's loopback layer (`auth::loopback::require_loopback`) and nothing else. It takes no session, owner or delegated.
- Its signer is the owner's pen, opened for the request through `owner_signer_capsule::for_owned_node`, plus the node and engine keys.

**The accept mirrors it exactly:** `POST /v1/trust-root/{root_key_id}/accept`.
- Same router, so the same loopback layer; still no session.
- Signer: the owner's pen through `for_owned_node`. The node key never accepts on the owner's behalf.
- Answer shape: the withdrawal's, with `accepted` in place of `withdrawn`: `{root_key_id, accepted, entrenched, banner}`, 200.
- `accepted: false` when the owner already holds a live acceptance; nothing is written.

The ruling asked for "owner session, no delegated session". The withdraw route has no session gate, so I followed "mirror it exactly". If an owner session should be added, it belongs on both routes at once.

**Code (all in `src/mesh_genesis.rs`):**
- `write_owner_acceptance`, factored out of `accept_trust_roots_as_owner` with no change in behaviour: persist `produce::accept_root` at `self`, signed by the owner's key, put through the door, read back live.
- `accept_trust_root_by_owner` (the route: resolves the tip in force, then opens the pen through the capsule).
- `accept_trust_root_with_pen` (the write, given an open pen).
- `root_tip_in_force`.
- `AcceptRefusal { NotHeld, NotInForce, Unowned, PenUnavailable, Directory }`.

**"The latest act decides" (`withdrawals_that_stand`):**
- For the owner's keys (pen and identity), a root counts as withdrawn only when one of them signed an acceptance and NONE of them holds one live. A withdrawal retires only the edge it names, so an acceptance written after it is live and the root reads accepted.
- The node-key rule now applies only to a root no owner key ever signed; once the owner has signed for a root, the owner's own acts decide it.
- `accept_trust_roots_as_owner` also counts a live acceptance under `owner_key_id` as held when the pen is another key of the owner, so no duplicate edge is written.

**Refusals:**
- A root the node does not hold: 404 `trust_root.not_held`.
- Held but not in force (a Valid bundle that is not a tip in force, named by its object id, or another root's first bundle in `other_roots`): 409 `trust_root.not_in_force`.
- Note: persist's door stores only bundles Verify reads Valid, so a successor the holders have not yet made Valid is not held at all and answers `not_held`.

**First claim on a fresh node** (never accepted, never withdrawn): still writes the acceptance, as before. Covered by the first step of `an_owners_withdrawal_of_a_root_stands_through_a_repeat_claim_and_an_upgrade` and of `an_owner_accepts_a_withdrawn_root_again_by_their_own_act`, both of which assert `accept_trust_roots_as_owner` returns the root after the first claim. Nothing in the ceremony or accord files was needed.

**New tests (`tests/claim_keeps_one_first_key_record.rs`):**
- `an_owner_accepts_a_withdrawn_root_again_by_their_own_act`:
  - claim, accept, withdraw; a repeat claim plus the pass write nothing; the root is listed as withdrawn;
  - `accept_trust_root_with_pen("no-such-root")` gives `NotHeld` and writes nothing;
  - the owner accepts again, giving `true`; the root reads live and is no longer listed as withdrawn;
  - a second accept gives `false`;
  - a later repeat claim plus the pass leave the statement index unchanged and the root live.
- `the_accept_route_refuses_a_root_not_held_and_is_loopback_only`: the real router from loopback gives 404 `trust_root.not_held`; from off the machine it is refused by the guard, not by the handler.
- New helper `live_root`.

**New reason ids** (need en.json entries):
- `trust_root.not_held`: "This device doesn't hold that trust root, so it can't be accepted here."
- `trust_root.not_in_force`: "This device holds that trust root's records, but they are not in force here yet, so it can't be accepted."
- `trust_root.no_owner`: "This device has no owner yet, so there is no one to accept a trust root for."
- `trust_root.owner_pen_unavailable`: "The owner's key doesn't open on this device, so the trust root can't be accepted here. Accept it on a device that holds the owner's key."
- `trust_root.accept_failed`: "This device couldn't accept that trust root."
- `trust_root.no_root` (existing) is reused with its existing text.

**New route:** `POST /v1/trust-root/{root_key_id}/accept`, loopback only, answering as above. Added to `python/ciris_server/routes.tsv` by hand, in the sorted order `tools/gen_routes.py` writes. I did not run the generator; the integrator's `gen_routes.py --check` confirms it.

**Files changed in this round:** `src/mesh_genesis.rs`, `src/trust_root_api.rs`, `python/ciris_server/routes.tsv`, `tests/claim_keeps_one_first_key_record.rs`, this report.

**Substrate calls added:** `ciris_persist::ask::produce::accept_root` (`src/ask/produce.rs:2702`, already used here, now through the shared writer). `Engine::genesis_in_force` (`src/engine.rs:1040`) with `GenesisInForce.valid` / `.other_roots` (`src/federation/edition2/genesis.rs:489`) and `GenesisPlacement.object_id` / `.family_key_id` (verify `src/ciris-verify-core/src/edition2/genesis.rs:363`).

**Not verified:** nothing compiled. The off-machine case assumes `require_loopback` answers with something other than 200 or 404; I read that it uses FORBIDDEN.

**#1078:** stays NOT DONE per the ruling; `registry_integrity.rs` is not touched.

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
- **Q2 (#1079):** ruled: add the route. Built; see "Update after the rulings".
- **Q3 (new):** the withdraw and accept routes are loopback only, with no session. Should both also require the owner's session?

## Round 2 (CIRISServer#1092, second half): after a Reset the device stays unclaimed until somebody claims it

### New reason ids (for the Client to translate)

- `system_data.ownership_not_ended`: "Your data here was erased, but your ownership of this device could not be ended, because your key isn't on it. Until you end it, this device may still show as yours. To end it, open the app on a device that has your key and release this device from your devices."
  - It is given in the answer of Start over and of Erase everything, under `ownership_not_ended` as `{error, reason_id, detail}`, and the act itself still succeeds.
  - It replaces `system_data.reset.ownership_not_ended` from the first draft of round 2, which was never merged.
- `system_data.ownership_end_failed`: "Nothing was erased. This device could not end your ownership of it, and erasing it now would leave it showing as yours. Try again. If it keeps failing, this device's log says why."
  - It is a 409 refusal. Nothing is removed.

New feature word: `node:reset-ends-ownership`.

Names a person reads: **Start over** (route `reset-account`) and **Erase everything** (route `wipe-signing-key`).

### What was built (on `wip/077/claim-auth-3` at 0cef7e4a; nothing compiled here)

**1. The reset ends the owner's bindings.** `POST /v1/system/data/reset-account` (owner session, never delegated, as before) now does the following before anything is removed:
- reads this node's owner;
- opens the owner's key for the request through `owner_signer_capsule::for_owned_node_in` with the home's seed folder, which also checks that the key is the owner's;
- signs one end of each owner binding of this node by that owner, using persist's `ask::produce::revoke_owner_binding` with `revoked_after_ms: None`, placed at `Federation` as persist's own tests place it, naming the binding in `refs.head`.

This is `owner_binding_ends::sign_ends` in the new module `src/owner_binding_ends.rs`. It also keeps the owner's own `key:record`, so the door can check the ends in a cleared store.

**2. The ends are kept across the reset.** They go in `<home>/owner_binding_ends.json`, written whole (temp file, sync, rename).
- A reset does not remove the file; a wipe does (new `Item::OwnerBindingEnds`, in `WIPE` only).
- At every start, `compose` calls `owner_binding_ends::apply_at_start` right after `register_self_key`, before anything below it reads who owns the node. It loads the file, puts the owner's key record and the ends through the door, and keeps doing so every 60 s in the background until they conclude.
- "Concluded" means every end is held, and either a claim made here stands (the node has a ROOT again), or every binding the ends name is held and persist's own owner reading over exactly those bindings (`ownership::owner_reading_of`, new) names no owner. The file is removed then.
- A file that does not read is kept; nothing is guessed.

**3. They reach other nodes.** They are put in the store at the reset itself, in the 800 ms before the process exits, and again at the start.
- They are `key:revocation` rows, key-plane in persist (`StatementOutcome::KeyPlane`).
- Edge's driver treats every revocation family as one a node never refuses. Its test `a_device_never_refuses_a_revocation_from_an_automatic_have` (`src/mesh/driver.rs:3718`) shows them carried from any holder.
- I did not trace edge's offer path end to end for this exact row; see "Not verified".

**4. The owner's key does not open here** (a hosted node whose owner's key is elsewhere, or a store read failing). The reset goes on and answers:
- `ownership: "not_ended"`;
- `owner_bindings_ended: 0`;
- `ownership_not_ended: {error, reason_id: "system_data.reset.ownership_not_ended", detail}`.

The other two values of `ownership` are `"ended"` and `"unowned"`. A delegate never reaches this: the reset already refuses a delegated session.

**5. A reset cut off half way.** The order is:
1. sign the ends (nothing on disk yet);
2. write `reset_pending.json` naming every reset item;
3. keep the ends file and put the ends in the store;
4. clear.

So a stop after step 2 is finished at the next start (`finish_pending` clears the store before anything opens it), and the ends file is not among the items it removes. When the clear removes everything, the route deletes its own record, so a normal reset leaves no record behind, as before. A stop between steps 2 and 3 ends as a whole reset without ends; that is the 0.7.6 behaviour, not worse.

**6. No flash as "owned".** `ownership::node_owner_in`, the one owner reading behind `node_owner`, leaves out every binding a reset of this home ended (`owner_binding_ends::is_ended`, an in-process set loaded from the file and kept for the life of the process). So from the start, and before the end concludes at the door, the old binding coming back does not make this node read as owned. Every place I found reads through it:
- `GET /v1/setup/owned-nodes`: `is_steward_bound`, then `node_owner`.
- The ROOT made for an owner: `auto_mint_root_if_needed`, reached only from add-device after `node_owner`.
- The mail loop's pen and the session and background pens (`owner_signer_capsule`): all `node_owner`.
- `nodes_owned_by`, which uses `node_owner_in`.
- `owner_last_confirmed.json`: a reset removes it, and `node_owner` re-remembers what it reads.

Exceptions, all on other persons' or other nodes' reads:
- `rooms.rs:5297` reads persist's `audience::owned_nodes` directly for a person, which the in-process filter does not cover. It is right once persist holds the end.
- The Python binding `ciris_server.node_owner()`, if a host calls it before the node's compose has run, does not have the set loaded yet.

### Wipe
- A wipe removes the ends file. Everything else in the home was already covered in 0.7.6.
- **Imported skills are NOT in the node's home.** The assistant installs them under `Path.home()/.ciris/adapters/` and keeps drafts in `Path.home()/.ciris/skill_drafts/` (CIRISAgent `skill_import/converter.py` and `builder.py`). Those are the user's own home folder, not `CIRIS_HOME`, so neither a reset nor a wipe reaches them.
- I did not add `<home>/adapters`: on a hosted agent that path can be the assistant's own shipped code. Removing the person's skills needs the assistant to do it, or a ruling on deleting under `~/.ciris`.
- A wipe does not end the owner's bindings. The node key is destroyed, so the person's other nodes keep counting a node that no longer exists. Not asked for; say if it should.

### Tests
- `tests/reset_ends_ownership.rs` (new binary; real persist stores, invented persons; it needs the 8 MB stack you run with):
  - `after_a_reset_the_old_binding_coming_back_leaves_the_node_unclaimed`:
    - alice claims N; her other node U holds every row;
    - the ends are signed and kept; N starts on a cleared store; settling answers `Waiting` and N reads unowned;
    - U's rows arrive and N still reads unowned (no flash), with no ROOT;
    - persist's own reading over the old binding is `None`; settling answers `Done` and the file is gone;
    - U, given the end, reads the binding ended, and persist's `owned_nodes` for alice no longer lists N.
  - `the_same_person_claims_again_and_owns_it`.
  - `another_person_claims_it_and_the_first_ones_other_node_lets_it_go`: bob owns N, the file is dropped on his claim, and alice's U no longer lists N.
  - `offline_the_claim_after_a_reset_works`: no second store; the start puts the ends and alice claims again.
  - `a_key_that_is_not_the_owners_signs_no_end`: bob's key cannot end alice's binding, and an unowned node has nothing to end.
- `src/system_data.rs` unit tests:
  - `a_reset_keeps_the_owners_binding_ends_and_a_wipe_removes_them`.
  - `a_reset_cut_off_after_signing_is_finished_at_the_next_start_and_keeps_the_ends`: record plus ends file plus full home; `finish_pending` clears the store, keeps the node key and keeps the ends file.
  - `a_reset_that_could_not_end_the_ownership_says_so_by_its_own_id`.
- `src/owner_binding_ends.rs`: `the_file_round_trips_and_a_missing_file_is_none` (also checks `is_ended`).
- **Harness:** `harness/scenarios_077/claim_auth_scenarios.py`, scenario `reset_stays_unclaimed` on topology `new-device`, stages `boot, claim, add_device, reset_stays_unclaimed`:
  - the owner resets with her session; the answer must say `ownership: "ended"`;
  - the node is restarted and sampled every 10 s for 130 s (`CIRIS_HARNESS_RESET_HOLD_S`), with her second device up: `is_first_run` must stay true and `owned-nodes` must answer `owner: null`;
  - she claims again (`Node.claim()`) and must be the owner.
- The route itself (session, capsule, the whole answer) is not exercised by a Rust test; the harness scenario is what drives it end to end.

### Files
- New: `src/owner_binding_ends.rs`, `tests/reset_ends_ownership.rs`, `harness/scenarios_077/claim_auth_scenarios.py`.
- Changed:
  - `src/lib.rs`: one line, `pub mod owner_binding_ends;`.
  - `src/compose.rs`: one call after `register_self_key`.
  - `src/auth/ownership.rs`: the filter in `node_owner_in`; `owner_reading_of`.
  - `src/system_data.rs`: the item, the reset route, `ResetOwnership`, `end_ownership_for_reset`, `end_ownership_with_pen`, three tests.
  - This report.

### Changed route
`POST /v1/system/data/reset-account`: who may call it is unchanged. The answer adds three fields under `data`:
- `ownership`: `ended`, `unowned` or `not_ended`;
- `owner_bindings_ended`: a count;
- `ownership_not_ended`: an object, or `null`.

### Substrate calls added (persist v63.3.0, ec5b228)
- `ask::produce::revoke_owner_binding`: `src/ask/produce.rs:2581`, with `KeyRevocation` at `:2530` and `GrantPlacement` at `:2023`.
- `ask::seats::owner_reading`: `src/ask/seats.rs:5468`, already used in `node_owner_in`.
- `ask::audience::owned_nodes`: used in tests only, as persist's `tests/owner_revokes_binding.rs` uses it.
- `Engine::put_edition2_statement` (`src/engine.rs:6028`, returns `StatementOutcome`).

### Not verified
- Nothing was compiled or run.
- Whether persist's door keeps an end whose binding is not held yet, or refuses it until the binding arrives. Either way the start puts it again, and the in-process filter covers the gap.
- That persist's owner reading over the old binding answers `None` once the end with `revoked_after_ms: None` is held. Persist's own test uses `Some(at)`; the producer's docs say `revoked_after` is not read for a binding end.
- That edge offers a federation-placed `key:revocation` about a node key to the person's other nodes. I read the driver's revocation handling, not the offer path for this row.
- The harness scenario assumes, without checking, that:
  - `owned-nodes` answers `owner` at the top level or under `data`;
  - `Node.stop()` and `Node.start()` work after the process has already exited on its own;
  - `Node.claim()` works again on a home that already has the identity.

### Questions
- Should a wipe also end the owner's bindings of the node key it destroys?
- How are the person's imported skills under `~/.ciris` to be removed: by the assistant, or by the node outside its home?

### Round 2 additions (the Client's six points)

Where this section differs from the text above (the wipe removing the file, the old reason id, the two questions), this section stands: the questions are answered here.

**1. Feature word.**
- `node:reset-ends-ownership` (`system_data::FEATURE_RESET_ENDS_OWNERSHIP`) is named in `features` of `GET /v1/federation/conformance`, beside `node:reset-clears-assistant-files`.
- The test `system_data::tests::the_ownership_feature_is_named_only_with_the_ending_wired` ties the word to the code. It checks that:
  - both handlers call `end_ownership_then_clear` before anything is removed;
  - the start calls `owner_binding_ends::apply_at_start`;
  - the owner reading calls `owner_binding_ends::is_ended`;
  - conformance names the word.
- The harness scenario checks the word before the press.

**2. Nothing is cleared if the ending fails, except in the hosted case.** Both acts now run through `end_ownership_then_clear`:
- **The owner's key is not on this device:** the person key is missing (`CapsuleRefusal::NoFedIdentity`), or the one here is not the owner's (`CapsuleRefusal::NotTheOwner`). The act goes on, and the answer carries `ownership: "not_ended"` and `ownership_not_ended`.
- **Any other failure** refuses with 409 `system_data.ownership_end_failed` and removes nothing:
  - this node's id cannot be read;
  - the owner reading fails or waits;
  - a key that is here will not open (`CapsuleRefusal::Unavailable`);
  - drafting or signing fails;
  - the ends cannot be written to the file (the record the route wrote is removed again first).
- The answer's `ownership` is `ended`, `unowned` or `not_ended`.

**3. Where the person can end it in the hosted case.** `POST /v1/self/nodes/{node_key_id}/release`, with the owner's session, on any node where the owner's key opens.
- The app shows it as releasing a device from "My things > Devices"; the node is listed by `GET /v1/setup/owned-nodes` on that device.
- It refuses unless the caller owns the node (`self.not_your_node`).
- It ends the person's occurrences of the node, then the owner bindings (`self_devices::evict_device`, then `withdraw_bindings`).
- The English sentence for the hosted case names that.

**4. Erase everything ends the ownership too,** in the same way and before anything is removed, with the key it then destroys.
- The ends are put in the store at once, so the mesh can carry them in the 800 ms before the process exits.
- They are also kept in `<home>/owner_binding_ends.json`. Erase everything no longer removes that file (`Item::OwnerBindingEnds` is gone; neither act removes it).
- The next start, on the NEW node key, puts them in its store, and the mesh carries them from there (`Settle::Kept`).
- The file is now a list, so ends from an earlier Start over and an Erase everything can both wait in it.
- Its doc says what it holds: only public signed rows (each end and the owner's own public `key:record`), the rows every node of the person holds anyway; no secret and none of the person's data.
- An entry about the destroyed key is dropped once this store holds the binding and reads it ended; on a device that never shares rows that may be never, and then it is put at every start.
- What remains possible: if the device never meets the mesh again after Erase everything, and the ends did not leave in those 800 ms, the person's other devices keep listing a dead device until they release it with the route above.

**5. Imported skills.** They are not in the node's home, so neither act removes them.
- The assistant installs them in `Path.home()/.ciris/adapters/<name>/` and keeps drafts in `Path.home()/.ciris/skill_drafts/` (CIRISAgent `ciris_engine/logic/services/skill_import/converter.py`, `_USER_ADAPTERS_DIR`; `builder.py`, `_DRAFTS_DIR`).
- That is the user's own home folder, not `CIRIS_HOME`. It is the node's home only when the node's home is exactly `~/.ciris`, which no default uses.
- I did not add a removal: `<home>/adapters` in a hosted container can be the assistant's own code. Either the assistant removes them on its side of Erase everything, or the owner rules that the node may delete under `~/.ciris`.

**6. Names.** Every sentence a person reads in `system_data.rs` now says Start over or Erase everything, never "reset" or "wipe":
- the two `data.message` texts;
- the delegated and role refusals;
- the start's refusals (a new `act_name` maps the record's `reset`/`wipe`);
- the console line when the record does not read;
- the console line in `python.rs::finish_pending_reset`.

Routes, ids, features, the record's `kind` and log lines keep `reset`/`wipe`. A test checks the hosted-case sentence. I found no other person-readable sentence with these words in `src/`: the rest are log lines or tests.

**Tests added in this round:**
- `reset_ends_ownership::after_erase_everything_the_kept_ends_leave_from_the_new_key`: a new key and empty store give `Settle::Kept`; the file stays; the new key reads unclaimed; and, carried from the new store, alice's other node reads the old binding ended.
- `system_data::tests::both_acts_keep_the_owners_binding_ends` (replaces the one that expected Erase everything to remove the file).
- `system_data::tests::the_ownership_feature_is_named_only_with_the_ending_wired`.
- The hosted-case answer test now also checks that the sentence names neither act's old word.

**Files changed in this round:**
- `src/system_data.rs`
- `src/owner_binding_ends.rs` (the file is a list; `Settle::Kept`; `concluded` takes this node's id)
- `src/conformance.rs` (one line)
- `src/python.rs` (one console line)
- `tests/reset_ends_ownership.rs`
- `harness/scenarios_077/claim_auth_scenarios.py`
- this report

**Not verified:** nothing compiled. Whether `GET /v1/federation/conformance` puts `features` at the top level or under `data`: the scenario reads both. The rest is as in round 2.

## Round 2, last pass (on d910e0be)

### All reason ids of this package, and their English

| reason_id | English |
|---|---|
| `system_data.ownership_not_ended` | Your data here was erased, but your ownership of this device could not be ended, because your key isn't on it. Until you end it, this device may still show as yours. To end it, open the app on a device that has your key and release this device from your devices. |
| `system_data.ownership_end_failed` | Nothing was erased. This device could not end your ownership of it, and erasing it now would leave it showing as yours. Try again. If it keeps failing, this device's log says why. |
| `trust_root.not_held` | This device doesn't hold that trust root, so it can't be accepted here. |
| `trust_root.not_in_force` | This device holds that trust root's records, but they are not in force here yet, so it can't be accepted. |
| `trust_root.no_owner` | This device has no owner yet, so there is no one to accept a trust root for. |
| `trust_root.owner_pen_unavailable` | The owner's key doesn't open on this device, so the trust root can't be accepted here. Accept it on a device that holds the owner's key. |
| `trust_root.accept_failed` | This device couldn't accept that trust root. |
| `self_identity.owner_held` | This home already has an owner. A new key here would replace the owner's key as the one this home signs with, so none was made. |
| `self_identity.owner_unreadable` | This home couldn't read who owns it, so no key was made. |
| `auth.login.body_invalid` | The sign-in request couldn't be read, so nothing was signed in. |
| `auth.session.inactive` | unknown or inactive session |
| `auth.owner_hint.store_unavailable` | This device could not read its identity store, so it cannot say who owns it right now. |

New person-readable texts that carry no id:
- `data.message` of Start over: "Your data on this device was erased and its key was kept." followed by the existing restart sentence.
- `data.message` of Erase everything: "Everything on this device was erased, its key included. It cannot be recovered."
- `kept[].name` of Erase everything:
  - `imported_skills`: "Skills you imported into the assistant"
  - `skill_drafts`: "Drafts of skills you were importing"

Feature word: `node:reset-ends-ownership`.

### The crash between the two files: closed with one atomic write
- The record that finishes an act at the next start (`reset_pending.json`) now carries the signed ends (`Pending.ends`).
- The route's order:
  1. sign the ends (nothing on disk);
  2. COMMIT: one atomic write of the record with the act's items and the ends inside (temp file, sync, rename). An earlier unfinished record is merged into it, not overwritten. If this write fails, or an earlier record cannot be read while there are ends to keep, the act is refused with `system_data.ownership_end_failed` and nothing is removed;
  3. write the ends file. If this fails, the record still carries the ends and the next start moves them;
  4. put the ends in the store;
  5. clear;
  6. remove our own record, only when nothing is left AND the ends file landed.
- `clear_now`, when it rewrites a record, keeps the ends that record carries.
- `finish_pending` moves the record's ends to `owner_binding_ends.json` before it removes the record. If it cannot, the start refuses and the record stays, so the next start tries again.
- A stop before the commit leaves the device as it was: nothing removed, nothing ended. A stop at any point after it finishes the whole act with the ends.
- Tests in `system_data::tests`:
  - `a_stop_at_any_point_of_start_over_leaves_nothing_done_or_all_of_it_with_the_ends`: stops at (0) before the commit, (1) after it, (2) after the ends file, (3) after the clear;
  - `a_stop_after_the_commit_of_erase_everything_keeps_the_ends_and_takes_the_key`;
  - `a_record_rewritten_by_the_clear_keeps_its_ends`.

### Erase everything's answer names what it does not reach
- New field `kept: [{id, name, path}]` with `imported_skills` (`~/.ciris/adapters`) and `skill_drafts` (`~/.ciris/skill_drafts`).
- The node does not reach outside its home; the assistant removes its own.

### The person's own reads no longer count the device while the ends are held
- `rooms.rs::contact_ends` read persist's `audience::owned_nodes` directly. It now goes through `owner_binding_ends::without_ended`, which drops a node whose every live binding is ended here.
- This is a one-line change in `rooms.rs`, a file of the rooms package; you asked for it.

### Persist's two orders, tested
In `tests/reset_ends_ownership.rs`:
- `an_end_put_before_its_binding_ends_it_when_the_binding_arrives`;
- `an_end_put_after_its_binding_ends_it`, where the reading moves from alice to none.

Both read persist's own reading (`owner_reading_of`), not this server's filter.

### Harness
`reset_stays_unclaimed` now also asserts, after the two-minute hold and before the new claim, that each of her other devices' `GET /v1/setup/owned-nodes` no longer lists the reset device's key.

### The additions message
Items 1 (feature), 2 (clear nothing), 3 (the release route), 4 (Erase everything ends ownership) and 6 (names) were done in the section "Round 2 additions" above, before this pass.

### Files changed in this pass
- `src/system_data.rs`
- `src/owner_binding_ends.rs` (`without_ended`)
- `src/rooms.rs` (one line)
- `tests/reset_ends_ownership.rs`
- `harness/scenarios_077/claim_auth_scenarios.py`
- this report

### Not verified
Nothing compiled. The scenario reads `owned-nodes` with its `nodes[].key_id` at the top level or under `data`.

### What Erase everything leaves: listed by id (replaces `kept`)
The answer of `POST /v1/system/data/wipe-signing-key` carries `data.not_removed_places: [{"id": …}]`.
- It lists only what is really on this device; it is an empty list when nothing is.
- It is a different thing from `not_removed`, which lists files that were in use and are removed at the next start. These places stay.
- A key or a secret has its own id.
- The places were read in CIRISAgent at `~/CIRISAgent-3011-tag` (git grep, read only).

| id | English | Where the assistant keeps it |
|---|---|---|
| `imported_skills` | Skills you imported into the assistant are still on this device. | `~/ciris/adapters` (`ciris_engine/logic/services/skill_import/converter.py`, `_USER_ADAPTERS_DIR`); `~/.ciris/adapters` from older assistants. Listed even when the node's home is `~/ciris`: the node does not remove the assistant's files. |
| `skill_drafts` | Drafts of skills you were importing are still on this device. | `~/.ciris/skill_drafts` (`skill_import/builder.py`, `_DRAFTS_DIR`) |
| `assistant_signing_secret` | The secret the assistant signs its sign-ins with is still on this device. | `~/ciris/secrets` on a desktop (`ciris_engine/logic/utils/path_resolution.py::get_secrets_home`): `gateway.secret` / `gateway.secret.enc`. Listed only outside the node's home; inside it (phones, and a desktop whose home is `~/ciris`) Erase everything removes it already. |
| `assistant_keys` | The key the assistant protects its stored secrets with is still on this device. | `.ciris_keys/` relative to the assistant's working directory (`ciris_engine/schemas/config/essential.py`, `secrets_key_path` default `.ciris_keys`; `secrets_master.key`, audit signing keys). The node looks in the working directory of the process it runs in, which is the assistant's own when the assistant hosts the node. Listed only outside the node's home; `<home>/.ciris_keys` is removed already. |

Correction to the earlier rounds: imported skills are in `~/ciris/adapters`, not `~/.ciris/adapters`. The `.ciris` form is only the converter's out-of-date docstring; drafts are under `.ciris`.

Test: `system_data::tests::the_places_left_are_listed_by_id_and_only_when_there`.
- Nothing there gives an empty list.
- With all four present and outside the home, all four ids are listed, each by its own id.
- With the home at `~/ciris`, the secrets and keys inside it are not listed.

Not verified: an assistant run from a working directory other than the node's process (the node and the assistant as two processes) has its `.ciris_keys` where the node cannot see it, and it is then not listed.

## Round 5 (on `wip/077/claim-auth-5`): after Start over the node restarts with no mesh

No new reason id, route, setting or feature word.

### Fix 1: the binding is kept with its end
- `Ends.past` is a new serde-default field, so a file written before it still loads. It holds the hex statements of every binding the ends name (all voices) and of the rows those name, transitively, as far as the store held them (at most 256 rows), deepest first.
- `put_all` now puts, in this order:
  1. the owner's key record;
  2. the past, twice, with a further voice going in through `submit_voice`;
  3. the ends.
- So the end concludes at the first start with nobody else there. `settle_once` answers `Done` at the first start, and persist's key lane of the node (`ask::route_read::key_state_of`) no longer waits on a binding the cleared store lacks.
- An Erase everything entry now also concludes at once in the new store (`Done`, no longer `Kept`): the binding is with it, and the mesh carries the rows from there.
- The module docs are corrected, including what the file holds: each end, each binding with the rows it names, and the owner's key record; all public signed rows, no secret.

### Fix 2: each end has its binding's audience
- `sign_ends` reads the owner's bindings of the node as `delegates_to` rows authored by the owner. It leaves out:
  - `withdraws` rows. I checked this: a withdrawal copies its target's family and `sub` (`withdraw_of` in persist `ask/produce.rs`), so `edition2_statements_about(OWNERSHIP_FAMILY, node)` does return withdrawals beside the bindings.
  - in-room bindings;
  - bindings already ended, meaning named as `refs.target` by a held withdrawal, or as `refs.head` by a held `key:revocation` of the owner's about the node.
- How each binding is ended:
  - at `self`: `revoke_owner_binding` at `GrantPlacement::SelfScope`;
  - at `federation`: at `Federation` (an announced node has both rows, and both are ended);
  - at `species` / `biosphere`: at that placement;
  - addressed to a contact (`for_key_id`): `claim_withdraw` of the owner's statement of it, with `refs.head` set to the binding's own id, as persist's own test of ending a contact does (`tests/owner_ends_contacts.rs`).
- The pen is now persist's `signer_pen(dir, signer, false)`. A key bound under the person (a joined device) signs as the person; the round-4 code used the bare key's own reference.
- `concluded()` looks for each end among the `key:revocation` rows and among the ownership-family rows, where a withdrawal is kept.

**Two things found while doing Fix 2. Both need a decision or a persist bump; I changed neither.**
- **Withdrawal audience.** In the pinned persist v63.3.0 (`ec5b228`), `withdraw_of` copies `cohort_scope` and a room id but NOT `for_key_id`. Only 63.3.1 (the copy at `~/CIRISServer-mls/persist-26`) carries `for_key_id` onto the withdrawal.
  - On 63.3.0 a withdrawal of an addressed binding sits at `self` without the contact, so the contact never learns it. That is true for this reset and for `RoomsHost::end_contact` alike.
  - The rooms code already calls `Engine::contact_ends`, which exists only in 63.3.1. So the integration must already build on 63.3.1, though `Cargo.toml` and `Cargo.lock` in this worktree still say v63.3.0 at ec5b228. Please confirm which persist the integration builds.
- **`claim_withdraw` for a joined device's pen.** Persist's docs (`ask/produce.rs:4846-4911` in 63.3.1) say `claim_withdraw_voiced` names the signer's voice head "so the party it is read as is the person, not the bare key".
  - In `sign_ends` I use `claim_withdraw` when the pen's own key IS the person's identity key.
  - Where it is a bound device key, I use `claim_withdraw_voiced` with the voice and voice cites from persist's `ask::consent::consent_refs(dir, device_key, node)`. That is not verified: `consent_refs` is the consent producers' reading, and I assumed its `voice` is the right voice head for a withdrawal.
  - `RoomsHost::end_contact` (rooms package) uses `claim_withdraw(.., None, ..)` with the Writer's pen for every pen, a joined device's included. By the same docs, a withdrawal from a joined device may be read as the bare key and end nothing. It also passes `head: None` where persist's test passes the binding. Not changed here.

### Fix 3: a reset is not "contact removed"
- **Verified by reading.** Persist 63.3.1's `contact_ends` (`ask/person.rs:1110`) lists every end of an addressed binding on a node the person owns, by withdrawal or revocation. Its docs say "Ends on a node the person no longer owns are not listed", so once the same person claims the node again, the reset's ends ARE listed. `RoomsHost::contact_ends` fed `latest()` to the drop logic, so every other device of hers would drop every contact. The lead's reading is right.
- **The fix is in two parts:**
  - `owner_binding_ends::contact_ends_latest(ends, reset_at, live, now)` is a pure fold with unit tests.
  - `RoomsHost::contact_ends` (`src/rooms.rs`, a file of the rooms package; one function) now works from `r.ends`. It reads, per node, the instants of the person's own `key:revocation` rows about it, and the person's live addressed bindings (`person::contacts_of`), then folds.
- **What the fold does:**
  - An end on N at the instant of the person's own revocation about N is a reset's and is left out. `sign_ends` dates every row with one instant (`Ends.at_ms`); the docs say so and the code keeps it.
  - An end younger than 120 s (`RESET_RACE_MS`) while the contact still has a live binding on another of the person's nodes is held back, and the reading answers `complete: false`. Past that it counts.
  - No row is dated falsely.

### Tests
- **`tests/reset_ends_ownership.rs`, adapted:**
  - the first start now answers `Done`;
  - `an_end_put_before_its_binding...` uses a copy of the ends with `past` cleared, as a file from before this round;
  - the Erase everything test answers `Done`.
- **`tests/reset_ends_ownership.rs`, new:**
  - `after_a_reset_the_node_alone_reads_its_own_key_live`: after `settle_once` on the cleared store with no other node, `route_read::key_state_of(dir, node, now)` is `Ok(Live)`. This is the missing test.
  - `a_stranger_reads_a_reset_nodes_key_live_announced_or_not`: a third node given only key records and rows placed at `federation` that address no one reads N's key `Live`, for a node claimed at `self` only and for one also bound at `federation`.
  - `the_contacts_node_given_the_withdrawal_lets_the_binding_go`: alice's binding of N addressed to bob is withdrawn (not revoked) by the reset. Bob's node, given only that withdrawal, goes from 1 to 0 contacts for alice, by persist's `contacts_of`.
- **`owner_binding_ends::tests::a_reset_of_one_device_is_not_a_contact_removed_and_a_real_removal_is`** (unit, on the fold; one person, two devices, contact bob):
  - a reset end with its revocation is left out;
  - a withdrawal before its revocation is held back and incomplete;
  - the same end past the window counts;
  - a real removal on both devices counts at once.
- **Harness:** `reset_keeps_contacts_elsewhere` on `pair-plus-device`, with stages `boot, claim, codes, codes_chat, add_device, reset_keeps_contacts_elsewhere`:
  - alice's phone lists bob;
  - she starts over on her first device, which stays unclaimed for 30 s;
  - she claims it again as herself, and the owner is her;
  - for 150 s her phone must still list bob;
  - then her phone posts in the pair room and bob reads it.
  - `reset_alone` and `reset_alone_announced` are kept unchanged. `Node.start()` already fails when the mesh does not start, so they cover the deadlock.

### Files
- `src/owner_binding_ends.rs`: `Ends.past`; `sign_ends` with placements, withdrawals, skipping, persist's pen and the voice; `put_all` order; `concluded`; `contact_ends_latest`; `RESET_RACE_MS`; docs; a unit test.
- `src/rooms.rs`: `RoomsHost::contact_ends` only.
- `src/system_data.rs`: the test literal gains `past`.
- `tests/reset_ends_ownership.rs`.
- `harness/scenarios_077/claim_auth_scenarios.py`.

### Could not check
- Nothing compiled or ran.
- That `KeyState` prints as `Live…` with `{:?}`: the tests match on the Debug text because the type is generated in persist's `present::k5` and I could not find its definition.
- That a stranger in the real mesh receives exactly what `carry_public` gives it (key records plus `federation` rows with no `for_key_id`).
- That the door keeps an old owner binding put back with `put_edition2_statement` into a store that never had it. The existing tests' `carry` did the same and read the owner afterwards, so I expect it does.
- The voice for a joined device's withdrawal (above).
- Whether `contacts_of` on bob's node reads alice's contact from the rows carried. The test's premise asserts it is 1 before the withdrawal, so a wrong premise fails loudly instead of passing vacuously.
- The harness scenario assumes `codes_chat` leaves `ctx.values["room"]` and `add_device` leaves `device_owner` / `device_new` with a token, as the built-in `later_chat` reads them.
