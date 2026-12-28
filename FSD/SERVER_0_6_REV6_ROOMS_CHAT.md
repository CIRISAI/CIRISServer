# Server 0.6 rev 6: rooms, chat and files

Tree: `feat/0.6-v62-47`. Pins at the end of this rev: ciris-edge `000e2739` (release/47.0),
ciris-persist `d5c98b11`, CIRISVerify v23.8.2. One ciris-persist and one ciris-crypto in the lock;
the edge bump adds libcrux-kem / libcrux-sha3 for the onion tier with no version clash (the three
`sha3` versions in the lock were there before).

Commits (oldest first): `2da4d2f3` re-pin edge 05f4804b + persist d5c98b11; `99a00400` rooms core;
`37070f45` HTTP routes + deletions; `4bf91f02` tests; `e5f97221` edge 7f1090d9;
`4d0bf7f0` room notes + test diagnostics; `6d14b27a` onion hop key (custody, `NodeLinkKeys.onion_hop`, `onion_hop_xwing_pubkey` on the route row from `OwnHopKey::resolve`, since `publish_bind` runs before `Mesh::start`); then edge `000e2739` with `MeshConfig.onion = OnionConfig::default()` (the media plane is edge's default, not wired: calls are the next rev); the envelope-vocabulary and cadence gates; this FSD.

## 1. What is ported

`src/rooms.rs` (new) holds every verb; the routes are thin (`src/communities.rs`,
`src/membership_invites.rs`, `src/contacts_chat.rs` router). Rows are persist's drafts
(`ciris_persist::ask::produce`), signed by the person's key (public room) or the person's
room key (private room), put through `Engine::put_edition2_statement`. Reads are persist's
(`ask::seats::{group_view, roster_heads, wrap_set, rooms_of, devices_of}`, `ask::rows`).
Room crypto is edge's (`rooms::keys::Rooms` through `MeshHandle::rooms()`, `chat_aad`,
`Rooms::seal_to` / `open_sealed`, the mailbox).

| verb | how |
|---|---|
| found (public) | `produce::found_room`, founder = the person, `membership: public`, duty `moderate` held by the founder |
| found (private) | a room key is minted for (person, room) (composite signer + X-Wing seed, sealed at rest in `data/server-room-voices.db`); its `key:record` (`produce::key_record` with `RoomKeyFacts`: room, `kem_xwing_pubkey`, seat commitment = Verify `room::seat_commitment`); `found_room` with that key as founder, `membership: private`, `cites` + `voice` = the key's record row (a voice of one key); duty `moderate` held by the founder key |
| invite | (rev 6b) the inviting voice signs a `membership:proposal:v1` ROW (persist's `membership_acceptance::proposal_input` stated by `attestation_emit::produce_row` under the voice's own key; `expires_at` 7 days) and puts it; a sealed envelope (`SealedScope::Stranger`) to the invitee's identity thumbprint carries it, with the founding and the voice's `key:record`; sealed (`CEG-invitation/2`) to the `room_binding_xwing_pubkey` of EACH held occurrence of the invitee that carries one (`seats::devices_of`); when none does, the request's `binding_key` (test-path fallback, see G1) |
| accept / decline | B puts the carried rows through its door, then signs a `membership:acceptance:v1` ROW naming the proposal (`produce::accept_invitation`, `refs.answers`); in a private room under a fresh room key of the person's (its `key:record` carries `room`), `RoomVoice::Private` with that key's record as the voice head. The sealed answer (to the inviting voice's thumbprint, sealed to its `kem_xwing_pubkey`) carries the acceptance, the room key's record, the person's `key:record`, and the person's owner binding of this node at the room's scope (`produce::owner_binding` with `BindingScope::Community(room)`, the node's voice by `further_voice`). A decline is an envelope only (no decline producer in `ask::produce`) |
| admit | A puts every carried row through its door, then checks the admission conditions (CC): the acceptance is signed by the joiner K, names the room, answers (`refs.answers`) a proposal THIS node made for that room, and is held before the proposal's `expires_at`. Then the inviter's voice signs `produce::counted_widening` CITING THE ACCEPTANCE (`refs.also.cites`); the kernel seats K (a standing acceptance by K of scope `member` over the room, named by the offer), and A grants its CURRENT key to K (`grant_to_room_key`, one `key_grant:epoch:v1`, `GrantAt::PrivateRoom` with the roster head). An answer without an acceptance is refused `membership.answer_carries_no_acceptance`; nothing else is ever cited in its place (the rev 6 stand-in that cited the joiner's key record is removed) |
| remove | `produce::counted_removal`; every key held for the room is closed for sealing (`Rooms::require_fresh_epoch`), so the writer's next sealed write mints a new epoch that the removed key is not granted |
| leave | `produce::resign` (`ResignRefs::PrivateRoom` / `PublicRoom`) |
| public open door | `POST /v1/communities/{id}/join`: refused 409 `membership.open_door_unavailable` (G5): an open door seats on the founder's STANDING proposal, which needs a founding declaring `admission: open`; `found_room` states no `admission` and `ask::produce` has no standing-proposal producer |
| send | `produce::content_row` (`chat:message:v1`); public: the inner map in clear as `body`; private: `body = {epoch, minter, sealed}`, sealed by edge under the writer's own current mint, AAD = `chat_aad(room, author, minter, epoch, family)`; the minter is the writing voice with its own epoch count; mint + grant to the wrap set before the first sealed write |
| inner map | `{"t":"text","text"}`, `{"t":"reaction","emoji"}` (reply_to names the target), `{"t":"file","name","mime","size","sha256","data"}` up to 48 KiB, refused above as `chat.file_too_large_inline` (a small attachment INSIDE a chat message: an accepted feature, kept; in a public room the inner members are in clear by the earlier ruling) |
| reply | `refs.answers` |
| edit / withdraw / recant | `produce::content_edit` / `content_withdraw` / `content_recant` |
| list | held rows of the chat and file families placed in the room; edit chains folded to their head, a retraction by the target's own author sets `withdrawn` / `recanted`; private bodies opened by `(minter, epoch)` after installing every held grant addressed to the reader's room key |
| files | (rev 6b, CC) a `file:v1` row has NO bytes member: the file is one unchunked blob on edge's Blobs plane addressed by `digest`. A `file:v1` row (`produce::content_row`) is written ONLY after `Blobs::publish` took the bytes: public `{digest, size, format, name}`; private `{digest, size, epoch, minter, sealed}` (`format`, `name` inside `sealed`; the published blob is the bytes sealed under the writer's current key, `digest = "sha256:<hex>"` over it). No `data` is written in any room |
| the limit | on the real store `Blobs::publish` answers `Unavailable` (persist builds the blob verbs in v62.1), so every `file:v1` write is refused 503 `files_blob_plane_unavailable` at EVERY size, naming why (no mesh, no Files plane, or `Blobs::publish`'s own answer). Reading a file's bytes is refused the same way. The mesh starts with `WireConfig::blob = Some(BlobWireConfig::default())` |

Also in this rev: the mesh takes a `MailHost` (`rooms::Inbox`) and announces the identity
recipients this node answers for (the person and every room key it holds); `MeshRuntime`'s
handle is a tokio `RwLock` with an owned read guard so the room-key store can be used across
awaits; the onion hop key is wired (edge custody, `onion::hop_key::hop_seed_path` beside the
transit seed, `NodeLinkKeys.onion_hop`, `onion_hop_xwing_pubkey` on the route row).

Deleted (old model): the MLS pair room and its driver (`contacts_chat` chat half,
`PairRoomDriver`), `room_seat.rs`, `pair_intents.rs`, the v39 `communities.rs` and
`membership_invites.rs`, and the tests written against them (`community_crud`, `contacts_chat`,
`split_home_pair_room`, `self_room_key_package_is_found`; none compiled at rev 5). Calls and A/V
code are untouched.

Not ported here: the drive routes (`/v1/files`, `/v1/drive`, notes) stay as they were; message
history (`…/{row}/history`); the room limit; moderation; family rooms.

## 2. Tests and results

| test | result | stops at |
|---|---|---|
| `rooms_public_v62::a_public_room_on_one_node_below_the_owner_gate` | **PASS** (rev 6b) | found, list, text, reply, reaction, a `t:file` attachment inside a chat message (read back with its bytes), `file:v1` refused `files_blob_plane_unavailable` at 10 B and 200 KiB with no row written, edit, withdraw, recant, transcript |
| `rooms_public_v62::a_public_room_on_one_node` (HTTP) | FAIL | claim: G0 |
| `rooms_private_two_node_v62::a_private_room_across_two_nodes_below_the_owner_gate` | FAIL at step 4 (rev 6b) | steps 0-3 pass: link; private founding; the invitation (proposal row + founding + voice record, split into sealed parts) crosses and every carried row is admitted on B; B signs `membership:acceptance:v1` under its room key; the answer crosses, A admits the acceptance, room-key record, person record and both owner-binding voices with no refusal, and the widening citing the acceptance seats B's room key (asserted: the seated key IS B's acceptance key, the widening note names the acceptance). Step 4: B holds none of A's chat or key-grant rows: G3 |
| `rooms_private_two_node_v62::a_private_room_across_two_nodes` (HTTP) | FAIL | claim: G0 |
| `mesh_two_node::two_nodes_key_a_link_and_read_each_others_route` | PASS (2.3 s on 7f1090d9 with the onion hop key; PASS in the suite run on 000e2739) | |

The below-the-gate tests call `ciris_server::rooms` with each person's own pen (the key minted by
`POST /v1/self/identity`), so the rooms port is tested apart from G0; the HTTP tests are the same
flows through the routes and pass once G0 is closed.

## 3. HTTP changes for the client

Shapes are 0.5's. Added or changed:

- `POST /v1/communities`: `private` (bool, default **true**); `members` naming anyone but the
  caller answers 409 `membership.founding_member_unsigned` (invite instead). `tier` other than
  `community` answers 400 `community.tier_unknown`.
- Room JSON (`GET /v1/communities[/{id}]`, create): new `private`, `my_key_id` (the key that
  speaks for the caller: the person in a public room, the person's room key in a private one),
  `duty_holders`. In a **private room `members[].key_id` are room keys (voices), not persons**;
  `founded_at` is the founding's; `joined_at` is null; `max_people` is null; no `moderators`,
  `widenings`, `revocations`.
- `POST /v1/communities/{id}/invites` (and `…/members`): new optional `binding_key` (hex X-Wing
  key of the invitee; TEST-PATH FALLBACK, used only when no held occurrence of the invitee carries
  `room_binding_xwing_pubkey`; removed with G1); `proposal_id` is the envelope id (hex, 16 bytes),
  not a row id (the proposal ROW rides inside the envelope). 409
  `membership.invitee_has_no_binding_key` when neither an occurrence nor the request has one.
- `GET /v1/communities/{id}/invites`: always `[]` (rev 6b: the proposal row exists, but this list is
  not yet read from it).
- `DELETE /v1/communities/{id}/invites/{id}`, role change, `changes/{envelope,cosign,assemble}`,
  `DELETE /v1/communities/{id}`, `/v1/self/decisions*`: removed.
- New `POST /v1/communities/{id}/join` (`{binding_key?}`): a public room's open door; rev 6b
  answers 409 `membership.open_door_unavailable` (G5) until a standing proposal can be written.
- `POST /v1/chat`: founds a private room and invites `key_id` (optional `binding_key`); answers
  `invitation_id` (new); `member_key_ids` is the caller's room key.
- `POST /v1/chat/{id}/messages`: new `reply_to` (row id), `reaction` (emoji, with `reply_to`),
  `file` (`{name, mime?, data_base64}`, at most 48 KiB, else 413 `chat.file_too_large_inline`).
- Message JSON: new `reply_to`, `reaction`, `file` (`{name, mime, size, sha256}`), `dimension`;
  `author_kind` is `voice` in a private room; `unopened_reason` tokens are `key_not_held`,
  `open_failed`, `malformed_body`, `no_body`; no `moderation`, `takedown`, `attachment`,
  `message_id`.
- `GET /v1/chat/{id}/messages`: new `epoch` (the caller's current epoch in a private room).
- `GET …/messages/{row}/history`: removed (not ported).
- Room files (**rev 6b, client-facing change: the file routes refuse until persist v62.1**):
  `POST /v1/chat/{id}/files` (`{name, format?, data_base64}`) answers **503
  `files_blob_plane_unavailable` at every size** (rev 6 wrote small files inline with 201; a
  `file:v1` row carries no bytes, so nothing is written until the Blobs plane takes the blob; then
  201 `{attestation_id, size, inline: false}`). `GET /v1/chat/{id}/files` lists the `file:v1` rows
  held (`name`, `format`, `size`, `digest`; no `sha256` of plaintext on a new row).
  `GET /v1/chat/{id}/files/{row}` answers 503 `files_blob_plane_unavailable` (the bytes are a
  blob). A small attachment inside a chat message (`POST …/messages` with `file`, ≤ 48 KiB) is
  unchanged and is the way to share a small file in this rev.
- `GET /v1/self/invites`: `proposal_id` and `group_id` are the room id; new `private`;
  `contact_requests` is `[]`. `POST /v1/self/invites/{room}/accept|decline`: `reply_id` is the
  envelope id.
- New `GET /v1/self/room-binding-key` → `{key_id, key_hex}`: TEST-PATH FALLBACK, **remove when
  persist's occurrence producer takes `room_binding_xwing_pubkey`** (CC: the binding key is a
  member of each DEVICE's `identity:occurrence` row, never per person; an inviter seals to the
  key of each live occurrence it holds; an announced person's federation occurrence is readable
  before contact, an unannounced person is invited only after a contact exchange).

## 4. Gaps, ordered by what they block

| # | owner | call | first error line | test |
|---|---|---|---|---|
| G0 | persist | `Engine::submit_owner_binding` (claim, `POST /v1/setup/root`) | `owner-binding rejected: persist owner-binding: the owner binding is held, not seated: Waiting { row_id: "…", reason: "", detail: "" }` (also at rev 5; still on d5c98b11) | both HTTP tests; `claim_v62` |
| G3 | persist | `ask::audience::may_receive` (edge `PersistStore::may_receive`) | answers `Undecided` for every row that is not placed at the commons, so edge never advertises a room row (founding, widening, key grant, content) to a member's node: `MayReceive::Waiting(audience_undecided)`. Reached in rev 6b: after the widening seats B, B holds none of A's chat or key-grant rows (`chat:message:v1: 0, key_grant:epoch:v1: 0`); read from persist's docs at d5c98b11 ("every other answer of the crate is `Undecided` here") | `rooms_private_two_node_v62::…below_the_owner_gate` step 4 |
| G1 | persist | `produce::occurrence` | takes no `room_binding_xwing_pubkey` (CC: the binding key is a member of each DEVICE's `identity:occurrence` row; asked for v62.1), so `seats::devices_of(invitee)` yields none. `invite` already seals to every held occurrence's key when present; until then the per-person `GET /v1/self/room-binding-key` + request `binding_key` is a TEST-PATH FALLBACK: **remove when persist's occurrence producer takes `room_binding_xwing_pubkey`** | `invite` answers 409 `membership.invitee_has_no_binding_key` with neither |
| G4 | edge / persist | `Blobs::publish` → `PersistStore::begin_blob` | every blob verb of edge's persist adapter answers `Unavailable` at this pin (persist builds them in v62.1). Rev 6b: a `file:v1` row is written only after `publish` takes the blob, so EVERY file write is refused `files_blob_plane_unavailable` (503) and file bytes are unreadable | `rooms_public_v62` (the refusal at 10 B and 200 KiB) |
| G5 | persist | `produce::found_room` / no standing-proposal producer | an open public room seats on the founder's standing proposal (CC 3.2), which needs a founding declaring `admission: open`; `Founding` has no `admission`, and `ask::produce` has no producer for a standing `membership:proposal:v1`. `POST /v1/communities/{id}/join` refuses 409 `membership.open_door_unavailable` | none (join by invitation) |
| G6 | persist | `ask::produce` has no `membership:proposal:v1` draft | the proposal is stated through `attestation_emit::produce_row(proposal_input(..))` under the voice's key (persist's producer, the emit-input path) rather than an `ask::produce` draft with `refs.also.voice`; it is admitted on both nodes as is. A decline has no producer at all, so a decline stays envelope-only | none blocking |

Closed in rev 6b: **G2** (seating). The rev 6 stand-in that cited the joiner's room-key `key:record` (or the founding) in `refs.also.cites` is removed; the widening cites only the joiner's acceptance row, and an answer without one is refused. Transport note: edge carries a sealed envelope of at most 16 KiB (`frame::MAX_SEALED_LEN`, larger answers `NoRoute` at send); an invitation or answer carrying composite-signed rows is larger, so the server splits a plaintext past 12 KiB into sealed parts (`{t: "part", bundle, n, of, data}`) and the receiver reassembles them.

Ruled (rev 6b): a `file:v1` row has no bytes member (`data` is not in the text); an inline file is one unchunked blob addressed by `digest`.

## 5. The whole suite on this pin

Pins: edge `000e2739`, persist `d5c98b11`, Verify v23.8.2. Built through the guard
(`cargo build --keep-going --lib --tests --bins`, `CARGO_BUILD_JOBS=2`, debug info off), then each
test binary run on its own (`--test-threads=1`, 600 s bound; none hit it).

| | count |
|---|---|
| test targets that compile and ran (+ the lib's unit tests) | 90 + lib |
| targets that do not compile | 56 (section 5.2) |
| tests passed | 588 |
| tests failed | 110 (after two gate fixes re-run green: `envelope_vocabulary_single_source`, `loop_cadence_gate::no_two_loops_share_a_cadence_name`) |

Edge: no runtime failure is edge's. The mesh tests pass (`mesh_two_node`), the in-process
two-node rooms test keys its link, carries the sealed invitation and the sealed answer through
edge's mailbox (`delivered`), and the room-key store mints, seals and grants. The compile
failures that name edge (5.2) are tests of APIs edge 47 removed by design (`replication`,
`identity`, `sas`, `blob_swarm`, `WIRE_VOCABULARY_HASH`): server test-port debt, not edge
defects.

### 5.1 Failing tests

#### edge-caused (0)

None.

#### persist-caused (4)

| target | test | cause | first line |
|---|---|---|---|
| rooms_private_two_node_v62 | `a_private_room_across_two_nodes` | G0: `Engine::submit_owner_binding` → `VoiceOutcome::Waiting` (empty reason) | claim of node a: no owner, so the owner-gated room routes cannot be reached. PERSIST gap G0 (Engine::submit_owner_binding answers VoiceOutcome::Waiting with an  |
| rooms_private_two_node_v62 | `a_private_room_across_two_nodes_below_the_owner_gate` | G2: widening concludes, joiner not seated (no acceptance row from an envelope answer) | step 3: A's roster never seated B's room key (persist seats::group_view after the counted widening); A's view now: Ok(Some(RoomView { group: "group-bxNmxa9pupXu |
| rooms_public_v62 | `a_public_room_on_one_node` | G0: `Engine::submit_owner_binding` → `VoiceOutcome::Waiting` (empty reason) | claim: the node has no owner, so the owner-gated room routes cannot be reached. PERSIST gap G0 (Engine::submit_owner_binding answers VoiceOutcome::Waiting with  |
| claim_v62 | `a_node_is_claimed_and_owned_on_v62` | G0: `Engine::submit_owner_binding` → `VoiceOutcome::Waiting` (empty reason) | assertion `left == right` failed: claim: {"error":"owner-binding rejected: persist owner-binding: the owner binding is held, not seated: Waiting { row_id: \"f24 |

#### server-caused (106)

| target | test | cause | first line |
|---|---|---|---|
| lib (unit) | `accord_provision::tests::list_canonical_servers_returns_the_baked_genesis_on_a_fresh_node` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | assertion `left == right` failed: the baked genesis canonical server is ciris-canonical-1: {"servers":[{"identity_type":"node","key_id":"urn:ietf:params:oauth:c |
| lib (unit) | `accord_sign_bytes::tests::a_key_that_is_not_a_baked_holder_is_refused` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: holder_pubkeys used a substrate API that is gone ([E0599] no method named iter found for unit type () in the current scope: metho |
| lib (unit) | `accord_sign_bytes::tests::verify_accepts_only_the_bound_signature_over_the_exact_bytes` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: verify used a substrate API that is gone ([E0423] expected function, found module verify_bound_hybrid: not a function) |
| lib (unit) | `compose::own_key_ids_tests::every_prime_skips_the_nodes_own_keys` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | the runtime re-prime loop |
| lib (unit) | `conformance::tests::consumer_only_node_refuses_peering_and_announce` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: wire_vocabulary_sha256 used a substrate API that is gone ([E0277] the trait bound (): AsRef<[u8]> is not satisfied: the trait AsR |
| lib (unit) | `conformance::tests::empty_declaration_refuses_every_wire_op` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: wire_vocabulary_sha256 used a substrate API that is gone ([E0277] the trait bound (): AsRef<[u8]> is not satisfied: the trait AsR |
| lib (unit) | `conformance::tests::full_declaration_claims_every_op` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: wire_vocabulary_sha256 used a substrate API that is gone ([E0277] the trait bound (): AsRef<[u8]> is not satisfied: the trait AsR |
| lib (unit) | `conformance::tests::negotiate_accepts_our_own_wire_and_the_omitted_default` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: wire_vocabulary_sha256 used a substrate API that is gone ([E0277] the trait bound (): AsRef<[u8]> is not satisfied: the trait AsR |
| lib (unit) | `conformance::tests::negotiate_refuses_incompatible_and_malformed_wires` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: wire_vocabulary_sha256 used a substrate API that is gone ([E0277] the trait bound (): AsRef<[u8]> is not satisfied: the trait AsR |
| lib (unit) | `conformance::tests::the_capability_field_is_on_the_public_declaration` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: wire_vocabulary_sha256 used a substrate API that is gone ([E0277] the trait bound (): AsRef<[u8]> is not satisfied: the trait AsR |
| lib (unit) | `conformance::tests::unknown_capabilities_are_null_not_an_empty_list` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: wire_vocabulary_sha256 used a substrate API that is gone ([E0277] the trait bound (): AsRef<[u8]> is not satisfied: the trait AsR |
| lib (unit) | `sign_object::tests::arbitrary_bytes_never_have_to_satisfy_a_canonicalization_rule` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | the MANIFEST is canonicalized, never the artifact |
| tracing_sink | `bare_then_dir_retrofits_a_live_file_sink` | flaky in the suite run; passes alone (twice) | assertion `left == right` failed: first-write probe must verify bytes on disk |
| localization_gate | `localization_bundles_pass_the_guard` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | tools/check_server_localization.py --strict failed on the committed tree: |
| localization_gate | `localization_guard_self_test_proves_it_can_fail` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | the localization guard can no longer detect one of the breaks it claims to detect — every green run of it is therefore worthless: |
| egress_scrub_is_not_at_rest | `the_record_keeps_its_content_and_only_the_attestation_is_scrubbed` | test/server writes a v39 JSON key record or bound-hybrid signature; the v62 door refuses the earlier form by design | cross-register the agent key: MalformedRow { plane: "key_record", reason: "earlier_form_object", message: "an object of the earlier form (a JSON object signed o |
| diagnostics_surface | `the_listener_binds_before_the_loops_start` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | compose.rs stamps phase "edge_run" |
| shutdown_signals | `every_teardown_step_after_the_drain_is_bounded_and_named` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | missing named teardown step stop_step("retention loop" |
| capacity_read_route | `a_node_with_no_registered_key_answers_with_a_reason_not_an_error` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | answered 404 Not Found |
| capacity_read_route | `the_capacity_route_is_mounted_and_does_not_404` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | assertion `left != right` failed: the capacity read route is missing again — this is CIRISServer#580 |
| a_partial_reset_starts_a_new_node | `registering_a_second_pair_under_a_held_id_is_refused` | test/server writes a v39 JSON key record or bound-hybrid signature; the v62 door refuses the earlier form by design | the bare boot registers its node key: register node key cirisserver-testhost-node-a6jy4uv5as: an earlier-form (bound-hybrid Ed25519 + ML-DSA-65) signature at th |
| one_mls_store_per_node | `compose_opens_the_store_once_and_readdresses_at_boot` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | persisted rooms must be re-addressed at boot (CIRISEdge#676 §5) |
| one_mls_store_per_node | `no_room_opens_a_store_keyed_by_its_room_id` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | src/contacts_chat.rs no longer takes the node's store from crate::mls_state |
| coscrub_binds_its_subject | `both_caller_supplied_coscrub_paths_call_the_gate` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | expected the binding gate at BOTH caller-supplied co-scrub sites (cosign_canonical_impl and the batch partials loop); found 0. A caller-supplied SignedKeyRecord |
| blocked_upstream_gate | `blocked_upstream_predicates_still_hold` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | Cargo.lock has no git dependency on CIRISPersist — did the pin move? |
| replication | `signed_batch_replicates_and_verifies_across_independent_nodes` | test/server writes a v39 JSON key record or bound-hybrid signature; the v62 door refuses the earlier form by design | cross-register peer key in federation directory: MalformedRow { plane: "key_record", reason: "earlier_form_object", message: "an object of the earlier form (a J |
| blob_puller_uses_compose_edge | `compose_hands_its_own_edge_to_the_puller` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | compose spawns the puller from start_replication_runtime |
| blob_puller_uses_compose_edge | `the_puller_shim_never_resolves_the_process_global_edge` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | spawn_blob_puller is where the puller is built |
| no_key_material_is_copied | `associate_enrols_an_occurrence` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | associate must BIND the device as an occurrence — that is what gives it the identity's privileges without holding the identity's key: |
| egress_scrub_python_door | `detailed_actually_redacts_where_nullscrubber_passed_content_through` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: scrub_batch used a substrate API that is gone ([E0027] pattern does not mention field statement: missing field statement) |
| egress_scrub_python_door | `ner_ran_tracks_the_model_not_the_edit_count` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: scrub_batch used a substrate API that is gone ([E0027] pattern does not mention field statement: missing field statement) |
| egress_scrub_python_door | `no_relay_path_reaches_persist_through_python` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | no sources under /home/emoore/CIRISServer-06/crates/ciris-lens-core/src/role — the relay moved, so this gate is measuring nothing. A zero denominator is the err |
| egress_scrub_python_door | `the_declared_level_never_exceeds_the_label` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: scrub_batch used a substrate API that is gone ([E0027] pattern does not mention field statement: missing field statement) |
| egress_scrub_python_door | `the_level_is_never_relabelled_on_the_python_path` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: scrub_batch used a substrate API that is gone ([E0027] pattern does not mention field statement: missing field statement) |
| fold_consent_surface | `author_federation_consent_is_exported_to_the_fold` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | the fold's only consent path must stay exported from the pymodule — without it an embedded agent has no way to author consent at all, because start_and_hold mou |
| fold_consent_surface | `declining_to_be_scored_states_what_it_costs` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | the no-analyze WARN must exist — silence is how 240 peers got here |
| fold_consent_surface | `prefixes_are_optional_so_the_default_is_exercised_not_restated` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | the pyo3 signature line must exist |
| fold_consent_surface | `the_docstring_does_not_point_the_fold_at_a_route_the_fold_cannot_serve` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | signature present |
| fold_consent_surface | `the_fold_can_author_the_cc46_analyze_grant` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | the pyo3 signature line must exist |
| egress_scrub | `detailed_content_is_redacted_before_it_can_federate` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: scrub_batch used a substrate API that is gone ([E0027] pattern does not mention field statement: missing field statement) |
| egress_scrub | `generic_passes_through_untouched` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: scrub_batch used a substrate API that is gone ([E0027] pattern does not mention field statement: missing field statement) |
| egress_scrub | `the_level_a_row_claims_matches_the_scrub_it_received` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: scrub_batch used a substrate API that is gone ([E0027] pattern does not mention field statement: missing field statement) |
| federation_peers_announced | `an_admitted_key_supersedes_its_own_announce_bookmark` | test/server writes a v39 JSON key record or bound-hybrid signature; the v62 door refuses the earlier form by design | put_public_key: MalformedRow { plane: "key_record", reason: "earlier_form_object", message: "an object of the earlier form (a JSON object signed over its JCS im |
| every_act_passes_the_session_gate | `every_gated_act_calls_the_session_gate_first` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | src/self_room_drive.rs::drive_once: the act `add_members(` is not called here any more — update the FSD row |
| the_kick_carries_the_rows | `both_reconcile_loops_route_through_one_decision` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | read src/replication_reconcile.rs: No such file or directory (os error 2) |
| the_kick_carries_the_rows | `the_dek_binding_is_read_from_both_backends` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | ServerBlobChunkSource must resolve the community-DEK binding in one place |
| the_kick_carries_the_rows | `the_kick_admits_the_owner_before_it_rounds` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | kick_replication must refresh the publish-own set itself — a round publishes a self-plane row only if its attester is in that set, and the owner is resolvable o |
| the_kick_carries_the_rows | `the_publish_own_poll_carries_a_gain_and_retries_a_lost_kick` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | a GAIN must record a debt — an unconditional kick every 30s is a round per tick forever, and no kick at all leaves the owner's rows unadvertised |
| the_self_room_handshake_is_node_attested | `every_handshake_row_is_built_from_the_node_signer` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | no call to key_package_attestation_in( found — did it move? |
| the_self_room_handshake_is_node_attested | `the_handshake_rows_are_room_keyed_and_the_joiner_reads_its_own_welcome` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | src/self_room_drive.rs no longer calls `chat::key_package_attestation_in(` — did the handshake move? |
| the_self_room_handshake_is_node_attested | `the_owner_pen_remains_the_crossing_actor` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | a self-room row crosses as the OWNER even though the NODE attests it — the attester says which device produced it, the actor says whose authority places it (CC  |
| no_raw_roster_reads | `every_allow_list_entry_still_matches_code` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | allow-list entries that match nothing (remove them — an exemption that outlives its code silently covers the next raw read): ["src/family_api.rs fn leave_inner  |
| backend_parity | `every_exemption_still_names_a_real_file` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | EXEMPT names `src/memory_api.rs` (SqliteGraphBackend is built over a raw rusqlite `conn_handle()`; there is no postgres graph backend to dispatch to yet. TRACKE |
| audit_chain | `audit_chain_verifies_clean_and_fails_on_tamper` | fixture signs Ed25519 only; v62 takes one composite signature | record_entry: Signature("verify_component_signature: a 64-byte signature is a lone Ed25519 half, not the one composite (ML-DSA-65-Ed25519, 3373 bytes); the comp |
| hardware_class_admission | `attestation_bound_to_another_key_is_refused` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: admit_hardware_class_against_root used a substrate API that is gone ([E0061] this function takes 0 arguments but 3 arguments were |
| hardware_class_admission | `explicit_software_attestation_is_not_a_hardware_class` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: admit_hardware_class_against_root used a substrate API that is gone ([E0061] this function takes 0 arguments but 3 arguments were |
| hardware_class_admission | `forged_attestation_under_an_attacker_root_is_refused` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: admit_hardware_class_against_root used a substrate API that is gone ([E0061] this function takes 0 arguments but 3 arguments were |
| hardware_class_admission | `hardware_class_claim_with_no_attestation_is_refused` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: admit_hardware_class_against_root used a substrate API that is gone ([E0061] this function takes 0 arguments but 3 arguments were |
| hardware_class_admission | `no_attestation_evidence_is_admitted_as_software_class` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: admit_hardware_class_against_root used a substrate API that is gone ([E0061] this function takes 0 arguments but 3 arguments were |
| hardware_class_admission | `refused_claim_leaves_no_federation_key_row` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: admit_hardware_class_against_root used a substrate API that is gone ([E0061] this function takes 0 arguments but 3 arguments were |
| hardware_class_admission | `stale_attestation_nonce_is_refused` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: admit_hardware_class_against_root used a substrate API that is gone ([E0061] this function takes 0 arguments but 3 arguments were |
| hardware_class_admission | `unclaimed_key_still_registers_through_the_chokepoint` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: admit_hardware_class_against_root used a substrate API that is gone ([E0061] this function takes 0 arguments but 3 arguments were |
| hardware_class_admission | `unverifiable_hardware_class_is_refused` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: admit_hardware_class_against_root used a substrate API that is gone ([E0061] this function takes 0 arguments but 3 arguments were |
| hardware_class_admission | `valid_yubikey_attestation_admits_at_the_claimed_class` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: admit_hardware_class_against_root used a substrate API that is gone ([E0061] this function takes 0 arguments but 3 arguments were |
| health_contract_hashes | `plain_health_serves_contract_hashes` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: wire_vocabulary_sha256 used a substrate API that is gone ([E0277] the trait bound (): AsRef<[u8]> is not satisfied: the trait AsR |
| health_contract_hashes | `system_health_serves_contract_hashes` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: wire_vocabulary_sha256 used a substrate API that is gone ([E0277] the trait bound (): AsRef<[u8]> is not satisfied: the trait AsR |
| health_contract_hashes | `v1_health_serves_contract_hashes` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: wire_vocabulary_sha256 used a substrate API that is gone ([E0277] the trait bound (): AsRef<[u8]> is not satisfied: the trait AsR |
| split_keeps_the_registered_node_pair | `a_home_the_broken_split_already_re_keyed_heals_on_its_next_boot` | test/server writes a v39 JSON key record or bound-hybrid signature; the v62 door refuses the earlier form by design | the bare boot registers its node key: register node key cirisserver-testhost-node-gopbwr2yj3: an earlier-form (bound-hybrid Ed25519 + ML-DSA-65) signature at th |
| split_keeps_the_registered_node_pair | `a_registered_pair_no_seed_here_matches_is_refused_not_re_minted` | test/server writes a v39 JSON key record or bound-hybrid signature; the v62 door refuses the earlier form by design | the bare boot registers its node key: register node key cirisserver-testhost-node-jnfzpl5u4l: an earlier-form (bound-hybrid Ed25519 + ML-DSA-65) signature at th |
| split_keeps_the_registered_node_pair | `the_agent_boot_keeps_the_pair_the_bare_boot_registered` | test/server writes a v39 JSON key record or bound-hybrid signature; the v62 door refuses the earlier form by design | the bare boot registers its node key: register node key cirisserver-testhost-node-aha5smwlcq: an earlier-form (bound-hybrid Ed25519 + ML-DSA-65) signature at th |
| split_keeps_the_registered_node_pair | `without_the_store_the_old_path_mints_a_second_pqc_half` | test/server writes a v39 JSON key record or bound-hybrid signature; the v62 door refuses the earlier form by design | the bare boot registers its node key: register node key cirisserver-testhost-node-uprt2wvcbr: an earlier-form (bound-hybrid Ed25519 + ML-DSA-65) signature at th |
| resolve_bearer_binding | `a_missing_engine_or_runtime_is_not_a_verdict` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | the resolve_bearer binding must exist — CIRISServer#396 |
| resolve_bearer_binding | `a_store_outage_raises_rather_than_returning_none` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | the resolve_bearer binding must exist — CIRISServer#396 |
| resolve_bearer_binding | `scopes_use_the_wire_spelling_not_a_second_one` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | the resolve_bearer binding must exist — CIRISServer#396 |
| resolve_bearer_binding | `the_attribution_axis_is_returned` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | the resolve_bearer binding must exist — CIRISServer#396 |
| resolve_bearer_binding | `the_binding_is_exported_to_python` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | resolve_bearer must be added to the pyo3 module — an unregistered #[pyfunction] compiles fine and is simply absent at runtime, which reads to the caller as 'the |
| federation_tier_admission_witness | `hybrid_pending_federation_tier_row_is_refused` | test/server writes a v39 JSON key record or bound-hybrid signature; the v62 door refuses the earlier form by design | register hybrid key in the federation directory: MalformedRow { plane: "key_record", reason: "earlier_form_object", message: "an object of the earlier form (a J |
| federation_tier_admission_witness | `server_consent_grant_emit_admits_at_federation_tier` | test/server writes a v39 JSON key record or bound-hybrid signature; the v62 door refuses the earlier form by design | register hybrid key in the federation directory: MalformedRow { plane: "key_record", reason: "earlier_form_object", message: "an object of the earlier form (a J |
| the_drive_reads_need_a_session | `every_drive_route_goes_through_the_guard` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | async fn read_drive( must call `drive_auth::owner` before doing anything with the person's content — a route that answers on its own is how the READ side drifte |
| peer_replication | `consent_grant_states_its_whole_tuple` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| peer_replication | `forged_peer_record_is_rejected_and_not_stored` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| peer_replication | `peer_b_registered_admits_b_liveness_and_a_emits_directed_consent` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| peer_replication | `unregistered_peer_liveness_is_rejected` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| portable_occurrence | `portable_keyset_derives_self_enc_pubkeys_and_enters_the_dek_cascade` | test/server writes a v39 JSON key record or bound-hybrid signature; the v62 door refuses the earlier form by design | register self key: MalformedRow { plane: "key_record", reason: "earlier_form_object", message: "an object of the earlier form (a JSON object signed over its JCS |
| portable_occurrence | `portable_software_keyset_becomes_a_primary_authorized_occurrence_of_the_self` | test/server writes a v39 JSON key record or bound-hybrid signature; the v62 door refuses the earlier form by design | register self key: MalformedRow { plane: "key_record", reason: "earlier_form_object", message: "an object of the earlier form (a JSON object signed over its JCS |
| config_cohort_scope | `every_config_key_is_self_scoped` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| config_reconcile | `a_floor_at_or_above_the_target_falls_back_to_both_defaults` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| config_reconcile | `resolve_empty_corpus_is_baked_defaults` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| config_reconcile | `resolve_falls_back_on_bad_value_per_key` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| config_reconcile | `resolve_reflects_overrides_per_key` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| graph_config | `a_key_that_cannot_name_a_leaf_is_refused_with_the_reason` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| graph_config | `a_legacy_single_leaf_row_still_reads_and_is_shadowed_by_the_next_write` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| graph_config | `a_recanted_key_can_be_written_again` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| graph_config | `a_renewal_supersedes_the_row_it_replaces_on_the_keys_own_leaf` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| graph_config | `an_expired_snapshot_rescans` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| graph_config | `each_value_variant_round_trips` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| graph_config | `fifty_reads_are_one_scan_and_a_write_invalidates` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| graph_config | `list_configs_returns_latest_per_key_filtered_by_prefix` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| graph_config | `recanted_key_reads_as_absent` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| graph_config | `set_twice_increments_version_and_chains_previous` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| boot_error_names_its_cause | `no_pyo3_boundary_converts_an_error_by_display_alone` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | the chain-preserving conversion helper is gone; #586 will recur |
| a_claimed_node_reads_its_own_config | `a_claimed_node_reads_and_renews_its_own_config` | `todo!` stub (gone substrate API, not ported) | not yet implemented: 0.6 rev1: sign_hybrid used a substrate API that is gone ([E0599] no method named sign_hybrid found for reference &&ciris_persist::Engine in |
| an_unlabelled_bundle_is_refused_at_import | `the_baked_pre_v53_bundle_verifies_but_is_refused_as_unlabelled` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | the July bundle parses: Error("invalid type: map, expected unit struct GenesisBundle", line: 1, column: 0) |
| the_write_returns_a_readable_id | `readable_id_takes_the_id_from_the_crossing` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | readable_id must handle Shared::Placed explicitly — a crossing has three outcomes and only two of them placed anything |
| runtime_worker_cap_gate | `both_python_entry_points_accept_worker_threads` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | serve_with_python_adapter not found in src/lib.rs |
| loop_cadence_gate | `the_registry_and_the_call_sites_name_the_same_loops` | source/gate test reads code that 0.6 deleted or moved, or expects a v39 value | these names are in loop_cadence::LOOPS but no loop uses them — they hold a slot          that spreads the real loops no further apart than they need: ["equivoca |


### 5.2 Targets that do not compile (56)

All are server test-port debt against APIs gone at these pins (persist `HybridPolicy`,
`LocalSigner::sign_hybrid`, `genesis::canonical_genesis_bundle`,
`effective_accord_holder_records`, `rooting::*`; edge `replication`, `identity`, `sas`,
`blob_swarm`, `WIRE_VOCABULARY_HASH`; verify `humanity_accord`, `transport_binding` types; the
support fixtures). The same 60 as rev 5 less the four deleted here.

| target | first error at | first error |
|---|---|---|
| `a_consent_rides_scores` | `tests/a_consent_rides_scores.rs:69` | no method named `sign_hybrid` found for reference `&ciris_persist::prelude::LocalSigner` in the current scope |
| `a_node_carries_its_allegiance_facts` | `tests/a_node_carries_its_allegiance_facts.rs:58` | no method named `sign_hybrid` found for reference `&ciris_persist::prelude::LocalSigner` in the current scope |
| `a_persons_grant_names_the_machine` | `tests/a_persons_grant_names_the_machine.rs:75` | no method named `sign_hybrid` found for reference `&ciris_persist::prelude::LocalSigner` in the current scope |
| `a_second_device_joins` | `tests/a_second_device_joins.rs:29` | unresolved import `ciris_edge::replication` |
| `accord` | `tests/accord.rs:24` | unresolved import `ciris_verify_core::humanity_accord` |
| `accord_admit_node` | `tests/accord_admit_node.rs:22` | unresolved imports `ciris_persist::federation::rooting::root_binding_anchored`, `ciris_persist::federation::rooting::RootingVerdict` |
| `accord_ceremony_keys` | `tests/accord_ceremony_keys.rs:20` | cannot find function `effective_accord_holder_records` in module `ciris_persist::federation::genesis` |
| `an_owner_accepts_the_roots_the_node_accepted` | `tests/an_owner_accepts_the_roots_the_node_accepted.rs:57` | no method named `sign_hybrid` found for reference `&ciris_persist::prelude::LocalSigner` in the current scope |
| `authorization_digest_is_stable_under_co_scrub` | `tests/authorization_digest_is_stable_under_co_scrub.rs:52` | cannot find function `canonical_genesis_bundle` in module `ciris_persist::federation::genesis` |
| `canonical_relays_announced` | `tests/canonical_relays_announced.rs:40` | unresolved import `ciris_edge::replication` |
| `ceremony_preflight` | `tests/ceremony_preflight.rs:18` | cannot find function `canonical_genesis_bundle` in module `ciris_persist::federation::genesis` |
| `claim_remote` | `tests/claim_remote.rs:27` | unresolved import `ciris_persist::prelude::HybridPolicy` |
| `conformance_gate` | `tests/conformance_gate.rs:190` | no method named `sign_hybrid` found for reference `&ciris_server::Engine` in the current scope |
| `consent_is_authored_by_the_owner` | `tests/consent_is_authored_by_the_owner.rs:60` | no method named `sign_hybrid` found for reference `&ciris_persist::prelude::LocalSigner` in the current scope |
| `consent_survives_the_key_split` | `tests/consent_survives_the_key_split.rs:55` | no method named `sign_hybrid` found for reference `&ciris_persist::prelude::LocalSigner` in the current scope |
| `contact_flow` | `tests/support/owned_node.rs:120` | cannot find `identity` in `ciris_edge` |
| `drive_crud` | `tests/drive_crud.rs:2073` | unresolved import `ciris_edge::blob_swarm` |
| `drive_split_viewer_key` | `tests/support/drive_fixture.rs:56` | cannot find `identity` in `ciris_edge` |
| `every_emitted_dimension_is_versioned` | `tests/every_emitted_dimension_is_versioned.rs:63` | no method named `sign_hybrid` found for reference `&ciris_persist::prelude::LocalSigner` in the current scope |
| `family_crud` | `tests/support/owned_node.rs:120` | cannot find `identity` in `ciris_edge` |
| `federation_admin` | `tests/federation_admin.rs:37` | unresolved imports `ciris_persist::federation::rooting::root_binding_anchored`, `ciris_persist::federation::rooting::RootingVerdict` |
| `federation_peers_sideband` | `tests/federation_peers_sideband.rs:377` | cannot find `sas` in `ciris_edge` |
| `file_custody` | `tests/file_custody.rs:41` | unresolved import `ciris_persist::prelude::HybridPolicy` |
| `genesis_bundle_validate` | `tests/genesis_bundle_validate.rs:72` | cannot find function `canonical_genesis_bundle` in module `ciris_persist::federation::genesis` |
| `genesis_seed_save` | `tests/genesis_seed_save.rs:46` | struct `ciris_server::mesh_genesis::GenesisBundle` has no field named `version` |
| `halt_gate` | `tests/halt_gate.rs:27` | unresolved import `ciris_server::ingest_http` |
| `identity_states_its_kind` | `tests/identity_states_its_kind.rs:63` | no method named `sign_hybrid` found for reference `&ciris_persist::prelude::LocalSigner` in the current scope |
| `identity_ttl` | `tests/support/owned_node.rs:120` | cannot find `identity` in `ciris_edge` |
| `mesh_seed_keyplane_e2e` | `tests/mesh_seed_keyplane_e2e.rs:28` | unresolved import `ciris_edge::replication` |
| `node_crash` | `tests/node_crash.rs:63` | no method named `sign_hybrid` found for reference `&ciris_persist::prelude::LocalSigner` in the current scope |
| `node_key_is_not_the_actor_key` | `tests/node_key_is_not_the_actor_key.rs:397` | cannot find `HybridPolicy` in `prelude` |
| `occurrence` | `tests/occurrence.rs:41` | unresolved import `ciris_persist::prelude::HybridPolicy` |
| `occurrence_kex_e2e` | `tests/occurrence_kex_e2e.rs:41` | unresolved import `ciris_edge::replication` |
| `one_author_per_row` | `tests/one_author_per_row.rs:415` | no method named `sign_hybrid` found for reference `&ciris_persist::prelude::LocalSigner` in the current scope |
| `one_device_handles_each_exchange` | `tests/one_device_handles_each_exchange.rs:32` | unresolved import `ciris_persist::prelude::HybridPolicy` |
| `owner_key_record_rebind` | `tests/owner_key_record_rebind.rs:60` | no method named `sign_hybrid` found for reference `&ciris_persist::prelude::LocalSigner` in the current scope |
| `owner_lockout_recovery` | `tests/owner_lockout_recovery.rs:27` | unresolved import `ciris_persist::prelude::HybridPolicy` |
| `owner_requests` | `tests/owner_requests.rs:13` | unresolved import `ciris_persist::prelude::HybridPolicy` |
| `ownership` | `tests/ownership.rs:29` | unresolved import `ciris_persist::prelude::HybridPolicy` |
| `piv_preflight_fails_open` | `tests/piv_preflight_fails_open.rs:44` | cannot find function `effective_accord_holder_records` in module `ciris_persist::federation::genesis` |
| `release_gates` | `tests/release_gates/trust_root.rs:10` | unresolved import `ciris_persist::federation::genesis::canonical_genesis_bundle` |
| `replication_policy_gate` | `tests/replication_policy_gate.rs:280` | cannot find `replication` in `ciris_edge` |
| `root_bootstrap` | `tests/root_bootstrap.rs:26` | unresolved import `ciris_persist::prelude::HybridPolicy` |
| `sealing_engine_is_the_node` | `tests/sealing_engine_is_the_node.rs:72` | no field `key_id` on type `Arc<ciris_server::gone::edge::LocalSigner>` |
| `seed_digest_probe` | `tests/seed_digest_probe.rs:36` | cannot find `HybridPolicy` in `verify` |
| `self_identity_fold` | `tests/self_identity_fold.rs:43` | unresolved imports `ciris_server::admin_ops`, `ciris_server::memory_api`, `ciris_server::mesh_config_surface` |
| `self_node_release` | `tests/support/owned_node.rs:120` | cannot find `identity` in `ciris_edge` |
| `self_occurrence_envelope` | `tests/self_occurrence_envelope.rs:45` | unresolved imports `ciris_verify_core::transport_binding::EncryptionPubkeys`, `ciris_verify_core::transport_binding::TransportBinding`, `ciris_verify_core::transport_binding::Trans |
| `self_roster_key` | `tests/self_roster_key.rs:54` | no method named `sign_hybrid` found for reference `&ciris_persist::prelude::LocalSigner` in the current scope |
| `split_keeps_announce` | `tests/split_keeps_announce.rs:18` | unresolved import `ciris_persist::prelude::HybridPolicy` |
| `split_node_authors_consent_as_itself` | `tests/split_node_authors_consent_as_itself.rs:688` | cannot find function `canonical_genesis_bundle` in module `ciris_persist::federation::genesis` |
| `staged_owner_binding` | `tests/staged_owner_binding.rs:21` | unresolved import `ciris_persist::prelude::HybridPolicy` |
| `substrate_contract_gate` | `tests/substrate_contract_gate.rs:255` | cannot find `replication` in `ciris_edge` |
| `trust_root_bundle_is_served` | `tests/trust_root_bundle_is_served.rs:78` | cannot find function `canonical_genesis_bundle` in module `ciris_persist::federation::genesis` |
| `wire_vocabulary_gate` | `tests/wire_vocabulary_gate.rs:26` | cannot find value `WIRE_VOCABULARY_HASH` in crate `ciris_edge` |
| `withdrawing_a_root_withdraws_every_acceptance` | `tests/withdrawing_a_root_withdraws_every_acceptance.rs:53` | cannot find function `canonical_genesis_bundle` in module `ciris_persist::federation::genesis` |
