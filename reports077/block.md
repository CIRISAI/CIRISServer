# Package "block": report (CIRISServer 0.7.7)

Nothing was built or run. Every finding below comes from reading the code.

## 1. Per issue

- **#1023: PARTLY.** (Round 3: the refusal and the room leaving run only with `"refuse": true`; see Ruling A below.) `PUT /v1/federation/peers/{key_id}/trust` keeps the path and body the app already sends. The app's call is `CIRISApiClient.kt:1859-1887` (client tree), called from `NetworkPeerDetailViewModel.kt:181`. The app reads `data` as LocalPeerState and ignores unknown keys (`CIRISApiClient.kt:1535-1541`; `ignoreUnknownKeys` at `:696`).
  - **Block (`blocked`):**
    - writes one `config:refused_peer` row with persist's producer, signed by the node (CC 3.4 lets the node or its live owner sign);
    - then leaves every room of exactly two shared with the peer, through the existing `RoomsHost::leave` (unchanged);
    - a second block writes nothing;
    - a delegate is refused (`ChatAuthor`, never delegatable);
    - blocking oneself is refused.
  - **Any other word:**
    - while a refusal stands, the node withdraws every standing refusal row of the peer;
    - it rejoins no room;
    - then the word is kept as the old #261 label. An id that cannot be a config leaf (a person's `urn:` reference) keeps no label instead of answering 500.
  - **Peer list, card and appearance answer:** they read `blocked` only while a refusal stands.
  - **Gaps that remain (see 7 and 8):**
    - **The direct link is not ended.** Persist 63.3's `may_show_address` reads no refusal.
    - **A re-invitation is likely to reach the blocker.** Persist's door cannot tie B's fresh room key to B, and `hold_invitation` lists an invitation whatever the door says.
    - **The contact request may arrive.** CC 3.4 lists "an owner-binding of the peer" among the rows the node still takes.
- **Ruling A (lead, 12-22): the real block is opt-in until the word is named.**
  - A plain `{"trust": "blocked"}` (the released app's request) saves the label only, as in 0.7.6: no refusal, no room left. An old `blocked` label reads `blocked`, as before (the `untrusted` mapping of round 2 is gone).
  - The two acts run when the body says `"refuse": true`, or by default once `peer_block::BLOCK_REFUSES_BY_DEFAULT` (now `false`) is turned on.
  - `BLOCK_REFUSES_BY_DEFAULT` and the `peer:block` word in `conformance.rs` go on together, and only when `NOT_YET` is empty. A unit test fails otherwise.
  - Any word but `blocked` withdraws a standing refusal, whatever the body says. A plain `blocked` over a standing refusal leaves it standing.
  - LocalPeerState gains `refused` (bool) everywhere it is served (list, card, appearance answer, trust answer), so a caller can tell a label from a standing refusal. The app ignores unknown keys.
  - Tests and the harness scenario use `"refuse": true`.
- **Ruling B, answered by the Constitution session (12-22): invitations already held stay as they are.** A refusal "takes nothing new", "changes no count" and is "never a verdict on the peer". It signs nothing on the person's behalf and drops nothing held. A decline is the person's own signed act.
  - So the real block's answer (`"refuse": true`) now lists `block.held_invitations`: the invitations this node holds from the peer. Each entry carries `proposal_id`, `group_id`, `group_name`, `is_pair_room` and `decline: {method: "POST", path: "/v1/self/invites/{proposal_id}/decline"}`, the existing route in `src/membership_invites.rs:230`.
  - The server declines nothing.
  - An invitation counts as the peer's when it is their chat of two (`pair_with`), when its inviting voice is the peer, or when the inviting room key reaches one of the peer's nodes through the in-room binding the invitation carried (`RoomsHost::node_of_room_key`).
- **The Constitution's answer on the contact request (CC 3.4, rc24):** "A row addressed to the node's person as a request is none of the three, whatever its family, and it is not taken." So a refused peer's contact request IS refused by the text. It remains a gap below the server until Persist's `taken_anyway` excludes it.
- **`block.not_yet` now carries the reason for each gap.** It is `[{what, why}]`; the contact request's `why` quotes that CC 3.4 sentence, and the direct link's quotes CC 5.4.6.
- **#1035 step 0: DONE (read only).**
  - `SERVED` in `src/operations_catalogue.rs` is empty, and `served()` filters on it. So `GET /v1/operations` lists only operations the node serves, as shipped in 0.7.4.
  - Block is not added to that list. The list's own rule covers the graded `/v1/admin/*` POST acts that carry `selection` / `selection_hash`, and `tests/routes_897_v62.rs` checks that every listed op is mounted with POST. Block is a PUT on the peer route and has no tier, scope or selection.
- **#1035 step 1: PARTLY.** Same as #1023. On the lead's instruction (12-22) the feature word `peer:block` is **not** named. It stays a constant (`peer_block::FEATURE`), and a unit test fails if `conformance.rs` names it while the gaps stand.
- **What every block answer now says.** `block.refuses` = `["rows_they_sign_outside_a_shared_room", "rooms_of_two_left"]` and `block.not_yet` = `["invitation", "contact_request", "direct_link"]` (`peer_block::NOT_YET`). The app ignores unknown keys, so this is safe to add.

### Edge's part (the lead's note of 12-22), verified in edge candidate `dae06a6`

- **Edge never names `REFUSED_PEER`.**
  - `grep -rn "REFUSED_PEER\|refused_peer" src` finds only the unrelated call-shaping token `call_refused_peer_shaped_only` (`src/mesh/node.rs:3844`) and a request test about the host gate (`src/mesh/request.rs:1641`).
  - Edge takes persist's refusal generically: persist's statement door refuses the row (`ask/admit.rs:865` → `ask/refusal_door.rs:87`, `malformed_row::REFUSED_PEER`).
  - The edge store port maps any persist refusal to `PutOutcome::Refused { name }`: `refusal_name` at `src/store_port/persist.rs:1446`, `refusal_from` at `:1455`.
  - The row put path reaches that mapping through `finish` (`:1777`, mapping at `:1789`), and the genesis-bundle put does too (`:1697`).
  - Edge's 47.6.0 release notes (`docs/RELEASE_NOTES.md`, "v47.6.0") say: "The store refuses a row signed by a peer this node refuses (CC 3.4). Edge counts it locally and does not tell the sender why … Hosts change nothing."
- **No edge hook for the server to call.** So the server's job is to write and withdraw the row, leave the rooms of two, and report. That is what is built.
- **What edge's doors do not refuse, at both `d7e3a1c` and `dae06a6`:**
  - **Sealed mail** (invitation envelopes, rings, contact requests): the envelope is unsigned, and only its carried rows go through the door.
  - **The direct link:** `may_go_direct` asks persist's `may_show_address` (persist `ask/reads.rs:441-476`), which reads no refusal.

### Persist 63.3.1 (`/home/emoore/CIRISPersist-fin`, read only)

- `diff` against the pinned 63.3.0 checkout:
  - no change in `src/ask/moderation.rs`, `src/ask/claims.rs`, `src/ask/refusal_door.rs`, `src/ask/reads.rs` or `src/federation/mod.rs`;
  - `src/ask/produce.rs` differs only by the new `manifest_custody_ack` (CIRISServer#1074).
- So `refuse_peer`, `refusals_in_force`, `refused_list`, `claim_withdraw`, `refused_at`, `taken_anyway` and `may_show_address` are the same in 63.3.1. The code is written to both, and nothing changes for 63.3.1.
- **The three gaps at 63.3.1 (each read in `/home/emoore/CIRISPersist-fin`):**
  - **Direct link: unchanged.** `ask/reads.rs:476` `may_show_address`; the file is identical to 63.3.0 and has no reference to a refusal.
  - **Invitation: unchanged.** `ask/claims.rs:725` `refused_at` (identical) resolves a signer through `seats::person_of_key(dir, signer, Reader::Everyone)` and the signer's own owner bindings only. The door is `ask/refusal_door.rs:87` (identical).
  - **Contact request: unchanged.** `ask/refusal_door.rs:132` `taken_anyway` (identical) applies CC 3.4's "rows the node needs", which include an owner-binding of the peer. It does not yet apply rc24's exclusion of a row addressed to the node's person as a request.

## 2. Files changed

- `src/peer_block.rs` (new):
  - the trust PUT handler on the chat state;
  - refuse (persist `refuse_peer`), withdraw (persist `claim_withdraw`), leave the rooms of two;
  - `FEATURE = "peer:block"` (not named in conformance), `BLOCK_REFUSES_BY_DEFAULT = false`, `NOT_YET`, `REFUSES`;
  - the body field `refuse: Option<bool>`;
  - `refused_here()` (persist `refused_list`), read by the peer list and card;
  - two unit tests.
- `src/federation_peers.rs`:
  - the trust route and `set_peer_trust` removed (now `peer_block`);
  - new `pub(crate) write_trust_label` and `pub(crate) peer_state`;
  - `to_peer` takes a `refused` flag, with the overlay in the list, the card and the appearance answer;
  - new `trust_word()` (a `blocked` label reads `blocked`, as before);
  - new `refused: bool` field on LocalPeerState;
  - `TRUST_VOCAB` and `peer_not_found` made `pub(crate)`;
  - module docs updated.
- `src/graph_config.rs`: `plane_engine` and `node_pen` made `pub(crate)` (two words).
- `src/contacts_chat.rs`: one line, `.merge(crate::peer_block::routes())`.
- `src/conformance.rs`: no change at the end (the feature word was added and then taken out on the lead's instruction).
- `src/lib.rs`: `pub mod peer_block;`.
- `tests/federation_peers_sideband.rs`: the trust PUT left that router. Its round trip and its gate checks now use `/appearance`, and the trust assertions expect `trusted`.
- `tests/peer_block_v62.rs` (new).
- `tests/peer_block_held_invitation_v62.rs` (new; two-node mesh).
- `harness/scenarios_077/block_scenarios.py` (new).

## 3. Tests written

- **`peer_block::tests::the_feature_word_is_the_one_the_app_reads`:** `FEATURE == "peer:block"`.
- **`peer_block::tests::the_word_is_not_named_while_gaps_stand`:** fails if `conformance.rs` contains `peer_block::FEATURE` or `peer:block` while `NOT_YET` is non-empty. Its comment lists the three gaps.
- **`peer_block::tests::the_default_and_the_word_turn_on_together`:** fails if `BLOCK_REFUSES_BY_DEFAULT` differs from "conformance.rs names `peer_block::FEATURE`", or if it is on while `NOT_YET` is non-empty.
- **`peer_block::tests::a_plain_block_does_not_ask_for_the_refusal`:** a body without `refuse` asks for no refusal at the current default; `"refuse": true` parses.
- **`peer_block::tests::the_body_is_one_trust_word`:** the body parses, and an unknown member is refused.
- **`peer_block_v62::a_block_refuses_the_peer_and_leaves_the_room_of_two_only`:**
  - the block (`"refuse": true`) answers 200, `data.trust == "blocked"`, `data.refused == true`, one refusal row and `already_refused: false`;
  - `block.not_yet[].what == ["invitation", "contact_request", "direct_link"]`, and the contact request's `why` cites CC 3.4;
  - `block.held_invitations == []`;
  - persist's `refused_list` holds exactly that row for Bob;
  - the chat of two is in `left_rooms` and no longer in `GET /v1/communities`;
  - a one-member room is not left.
- **`peer_block_held_invitation_v62::a_block_lists_the_held_invitation_and_leaves_it_held`** (two nodes over the mesh, `rooms_support`):
  - B opens a chat of two with A, and A's inbox holds the invitation;
  - A blocks B with `"refuse": true`;
  - `block.held_invitations` lists the room, with the decline method `POST` and path `/v1/self/invites/{room}/decline`;
  - `GET /v1/self/invites` still lists it afterwards.
  - If A's directory lacks B's person record, the test copies it from B's node.
- **`peer_block_v62::a_plain_block_is_the_label_only`:** a plain `{"trust":"blocked"}` answers 200 with `data.refused == false` and `block.refused == false`; no `left_rooms`; no refusal in persist; the chat of two is still listed. `"refuse": false` writes no refusal either.
- **`peer_block_v62::a_plain_block_leaves_a_refusal_standing_and_an_unblock_lifts_it`:** after a real block, a plain `blocked` keeps the refusal (`data.refused == true`); `untrusted` with `"refuse": true` still withdraws it.
- **`peer_block_v62::a_second_block_writes_nothing_and_an_unblock_withdraws`:**
  - a second block gives `already_refused: true`, the same row, and still one refusal;
  - `trusted` withdraws that row, so `refused_list` is empty and trust is not `blocked`;
  - a second unblock withdraws nothing.
- **`peer_block_v62::a_delegate_may_not_block`:**
  - a delegated session's block gives 403 `peer.block_delegation_denied`, and nothing is written;
  - its unblock of the owner's block also gives 403, and the refusal still stands.
- **`peer_block_v62::a_block_names_a_known_peer_and_not_oneself`:**
  - an unknown peer gives 404 `PEER_NOT_FOUND`;
  - self gives 400 `peer.block_self`;
  - a bad word gives 400 `peer.trust_malformed`;
  - no refusal is written.
- **`peer_block_v62::the_node_does_not_name_peer_block_yet`:** `conformance::declared(engine).features` does not contain `peer:block`.
- **Harness `block_peer`:** topology `trio-codes-only`, stages `boot, claim, codes, codes_chat, codes_room3, block_peer`. It follows the tracker's first comment.
  - **Block:** A blocks B. The answer names the refusal and has the chat of two in `left_rooms`, not the room of three. A lists the room of three and not the chat.
  - **While blocked, B:**
    - writes in the chat of two;
    - rings it;
    - `POST /v1/chat` to A (the re-invitation);
    - founds a new room and invites A;
    - adds A by code after each removed the other (the contact request);
    - writes in the room of three.
  - **Quiet window:** for 60 s none of the first five may reach A (message, ringing, invites, contact_requests), and B's room-of-three message must reach A.
  - **Evidence only:** direct-link counters before and after.
  - **Unblock:** `withdrawn_rows` is not empty, and the chat is not rejoined.
  - **After the unblock:** B founds a room and invites A; the invitation arrives, A accepts, both are seated, and B's message opens on A.
- **Helpers relied on, not checked by running:**
  - `owned_node::Person` (`new`, `knows`, `delegated_session`, `call_on`), `assert_refused`;
  - a chat router built with `RoomsHost::new(engine, dir, None, Inbox::new())` over a Person;
  - the harness built-ins `_seated`, `_direct`, `_invited`, `_ringing`, `_reads`, `deliver` and `Node.say`.

## 4. New reason ids, routes, feature words, settings

- **Reason ids** (the localization check is owed):
  - `peer.trust_malformed`
  - `peer.block_delegation_denied`
  - `peer.block_self`
  - `peer.block_store_unavailable`
  - `peer.block_malformed`
- **Route changed:** `PUT /v1/federation/peers/{key_id}/trust`.
  - **Body:** `{"trust": word, "refuse"?: bool}` (`deny_unknown_fields`). `refuse` matters only with `blocked`; absent = `BLOCK_REFUSES_BY_DEFAULT` (false).
  - **Who:** an owner session on an owned node (`contacts_chat::require_owner`). The real block, and an unblock that lifts a refusal, also require `ChatAuthor` (no delegate). Label-only writes (a plain `blocked` included) are not verb-gated, as before.
  - **Answer:** `{data: LocalPeerState, block: {…}}`.
    - **Block:** `block` = `{refused, refusal_rows, already_refused, left_rooms, rooms_not_left: [{community_id, reason_id, detail}], refuses: [..], not_yet: [{what, why}] (what ∈ invitation, contact_request, direct_link), held_invitations: [{proposal_id, group_id, group_name, is_pair_room, decline: {method, path}}]}`.
    - **Otherwise (a label write, a plain block or an unblock):** `{refused, withdrawn_rows, label_kept}`. For a person's `urn:` id `label_kept` is `false`: no label is kept, where 0.7.6 answered 500.
  - **LocalPeerState** gains `refused` (bool).
  - **404:** `PEER_NOT_FOUND`, unchanged.
  - **Mounting:** it moved from the federation_peers router to the chat router (same path and method).
- **Feature word:** none named. `peer:block` is held back until `NOT_YET` is empty (lead's instruction, 12-22).
- **Settings:** none.

## 5. Substrate calls added (persist v63.3.0 `ec5b228`; identical in 63.3.1)

- `ask::moderation::refuse_peer` / `RefusedPeer`: `src/ask/moderation.rs:644` / `:621`
- `ask::claims::refusals_in_force`: `src/ask/claims.rs` (doc at `:561`, the function after it)
- `ask::claims::refused_list`: `src/ask/claims.rs:698`
- `ask::produce::claim_withdraw`: `src/ask/produce.rs:4812`
- `Engine::sign_draft`: `src/engine.rs:2206`
- `Engine::put_edition2_statement`: `src/engine.rs:6028`
- `FederationDirectory::edition2_voices`: `src/federation/mod.rs:1452`
- `RowId::of_statement` / `RowId::hex`: `src/federation/edition2/names.rs:55` / `:74`
- **Server helpers reused:**
  - `graph_config::{plane_engine, node_pen, invalidate_engine}`;
  - `mesh_runtime::wake_store`;
  - `communities::chat_pen_of`;
  - `RoomsHost::{rooms_of, pair_with, speaker, node_of_room_key, leave}`;
  - `auth::ownership::nodes_owned_by`.

## 6. Edits outside my own area

- `src/lib.rs`: the module line.
- `src/contacts_chat.rs`: one merge line (the route mount).
- `src/graph_config.rs`: two visibility changes, so the refusal is signed with the same node pen and plane a config write uses.
- `src/conformance.rs`: none in the end.
- `compose.rs`, `Cargo.toml` and the workflows are untouched.

## 7. Not verified

- **Node id.** I assumed `node_pen().iss`, the directory's `node_key_id()` (the door's "me") and `local_derived_key_id()` (the tests' node) are one id. If they differ, the door does not see the refusal and the tests' `refused_list` read fails.
- **Leaving a room with one member.** In the single-node test the pair room has only Alice seated. Leaving it relies on the rooms package making leave never fail. Otherwise it shows in `rooms_not_left` and the test's `left_rooms` assertion fails.
- **`POST /v1/chat` with no mesh.** The test assumes it still founds and remembers the pair room and answers 200 (as in `chat_pair_two_node_v62` step 1).
- **Bob's key record.** I assumed `lookup_public_key(bob.key())` finds the record `Person::knows` put there.
- **Re-invitations.** The founding and proposal of B's re-invitation are signed by a fresh room key. `refused_at` (`ask/claims.rs:725`) resolves a signer through `person_of_key` and owner bindings only. The inviter's key record and in-room owner binding are rows the node "needs" (CC 3.4 exceptions), so they are taken. `hold_invitation` (`src/rooms.rs:6030`) holds the invitation whatever `admit_carried` answered. So `blocked:reinvite_arrived` and `blocked:new_room_invite_arrived` are expected to FAIL.
- **Contact requests.** The addressed owner binding may be taken as "an owner-binding of the peer", so `blocked:contact_request_arrived` may FAIL.
- **The direct link** is not ended (see section 1).
- **Weak harness check.** Once A has left the chat of two, A's `messages(pair)` may be empty simply because A left, not because the row was refused.
- **An old test file was already stale.** `tests/federation_peers_sideband.rs` still calls the retired `/sas` routes and GETs the operator-gated peer routes with no session. I edited only its trust parts.
- **Peer named by a node key.** If the app names a node key rather than the person, the refusal names that node. Persist's `refused_at` then refuses that node and not the person's other devices.

- **Held invitations outside a chat of two.** For a room that is not a chat of two, an invitation is listed as the peer's only if `node_of_room_key(room, inviter)` resolves through the in-room binding the invitation carried (`note_in_room_binding`). I did not check that this binding is always present. The two-node test covers only the chat of two (`pair_with`).
- **The two-node test's directory step.** `lookup_public_key(b.person)` on B's node is assumed to return B's person record, which the test then copies to A.

## 8. Questions (each gap as an ask that can be handed on as it stands)

1. **To Persist: a refusal must end the direct-link yes.**
   - **Function:** `ask::reads::may_show_address`, `src/ask/reads.rs:476` (63.3.0 and 63.3.1, identical).
   - **What it reads today:** `Yes` where `peer` is a node of `me`'s person, where `me`'s person holds a live owner binding addressed to `peer`, or where a route row of `me`'s is addressed to `peer`. It reads no `config:refused_peer` row.
   - **What the Constitution says:** CC 5.4.6 ("Who may be shown an address", `part_5_transport_substrate.md:1235`): "A yes also ends when its giver's node refuses the peer (CC 3.4), and the link returns to its forwarder."
   - **The ask:** answer `No` when `refused_at(dir, me, peer)` is `Refused`, and `Waiting` when it waits. Edge's `may_go_direct` already asks this read (edge `src/store_port/persist.rs`), so nothing else changes.
2. **To Persist: a row signed by the blocked person's room key must resolve to that person.**
   - **Function:** `ask::claims::refused_at`, `src/ask/claims.rs:725` (identical in 63.3.1).
   - **What it reads today:** a signer resolves to a refused peer only as itself, through `seats::person_of_key(dir, signer, Reader::Everyone)` (a person's roster key), or through the signer's own owner bindings (a node).
   - **Why that misses re-invitations:** a re-invitation's founding and proposal are signed by a fresh private-room key of the blocked person. That key is in no roster the read sees, so `refused_at` answers `No` and the door (`ask/refusal_door.rs:87`) takes them.
   - **What the Constitution says:** CC 3.4 ("A node's refusal of a peer", `part_3_the_namespace.md:2788`): "the node takes nothing new from the peer, from a device of theirs or from a node they own. That is content, a request, an invitation …" and "A row is from the peer where its signer is the peer, a device of theirs or a node they own".
   - **The ask:** resolve a room key (a voice) to the person it speaks for, through the room key's key record, its in-room owner binding, or the person's device that holds it, so that an invitation's carried rows are refused.
   - **The server's half:** `hold_invitation` (`src/rooms.rs:6030`) holds an invitation whatever `admit_carried` answered. Once the door refuses the carried rows, the server must not hold the invitation. This small change in `src/rooms.rs` is to be made **when Persist's door refuses the carried rows**, and is deliberately **not made now** (lead, 12-22).
3. **To Persist (the Constitution has ruled): a refused peer's contact request must not be taken.**
   - **Function:** `ask::refusal_door::taken_anyway`, `src/ask/refusal_door.rs:132` (63.3.0 and 63.3.1, identical).
   - **What it reads today:** it takes a refused peer's row when it is one of CC 3.4's three "needed" kinds, which include "an owner-binding of the peer". A contact request is an owner binding addressed to this node's person, so it is taken.
   - **What the Constitution says:** CC 3.4 (rc24): "A row addressed to the node's person as a request is none of the three, whatever its family, and it is not taken."
   - **The ask:** exclude from the needed rows a row from the peer whose `for_key_id` (its addressee) is this node's person.
4. **Old "blocked" labels: settled by Ruling A.** They read `blocked` as before, and `refused: false` tells them from a standing refusal.
5. **Invitations already held: answered (Constitution session, 12-22).** They stay held. The block answer lists them with their decline route, and the client MAY offer "decline what this person sent you" at the moment of the block. Hiding a held invitation from a refused peer is the client's choice.
6. **To the app (CIRISClient), for information:**
   - the real block is `"refuse": true` until `peer:block` is named;
   - `refused` is on LocalPeerState;
   - `block.not_yet` and `block.held_invitations` are new in the block answer.

---

## Round 2 (branch `wip/077/block-2`, from ee4584a3): the room-key gate

Nothing was built or run; everything below comes from reading.

### What was written

The ruling is CC 3.4 rc24 (c477a5dd): "A node returns no room key to a sealed invitation that claims a refused peer", and "A claim is enough to refuse, proven or not."

**The gate, `peer_block::gate_claims`** (`src/peer_block.rs:157`):
- For each claim of an invitation, it asks persist's `ask::claims::refused_at(dir, node, claim)`.
  - `refused_at` is at `persist-snap/src/ask/claims.rs:725` and `RefusedAt` at `:657`. Both are identical in the pinned 63.3.0 checkout.
  - `node` is this node's id (see "The node id" below).
- It answers `Take`, `Refused { peer }`, `Waiting(rows)` or `Unreadable(e)`:
  - **`Refused`:** any claim is refused.
  - **`Waiting`:** `RefusedAt::Waiting`, or `AskError::Waiting`, with no refusal.
  - **`Unreadable`:** any other error.
  - **`Take`:** no claim at all (by the ruling: "while no binding or claim is held the answer is take").

**What an invitation claims.** `rooms.rs` `invitation_claims_of`, `src/rooms.rs:1462`, reads, from the opened envelope:
- `inviter_person`: new, sent from 0.7.7 by `invite_with` (`src/rooms.rs:6143`).
- `pair_with`: the person of a chat of two, sent by every 0.6/0.7 sender.
- `inviter`: the inviting voice. That is a person in a public room, a room key in a private one.
- The node of each in-room owner binding the envelope carries (`inviter_binding`, read with `room_binding::in_room_binding_of`). `refused_at` reads that node's owner.

These claims are stored on the held invitation, in a new field `Invitation.claims` (`#[serde(default)]`).
- **An invitation held from before 0.7.7** is read by `RoomsHost::invitation_claims` (`src/rooms.rs:6984`) from its stored `pair_with`, its `inviter`, and the node `node_of_room_key` gives.
- **An old sender's private-room invitation that is not a chat of two** claims only its fresh room key, which `refused_at` answers No for. So it is taken, as the ruling says for "no claim".
- **An invitation carrying nothing at all** claims nothing and is taken. This is pinned by the unit tests `rooms::invitation_claims_tests`.

**Counter.** `peer_block::invitations_refused()` counts invitations not held because they claim a refused peer (process-wide).

**The node id (round 1, section 7, settled by reading).**
- Persist's door uses the directory's `node_key_id()`. The server sets it once at boot in `compose.rs:3118-3131` (`arm_backend_node_key`): `node_key::node_engine(engine).local_derived_key_id()`. It reads it back and refuses to boot if it did not stick.
- `local_derived_key_id()` is `LocalSigner::federation_id()` (`persist-snap/src/signing/mod.rs:574`). For a hybrid signer that is `signer_identity()`, which is `identity_ref(thumbprint(composite_public_key(signer)))` (`federation/edition2/produce.rs:86`).
- `graph_config::node_pen` builds exactly `identity_ref(thumbprint(composite_public_key(composite_signer)))` over the same `node_engine` (`plane_engine`).
- So the three are one id on a hybrid node (every server node). The gate and the refusal row both use `node_pen().iss`.
- They would differ only on a signer with no ML-DSA half: `federation_id` then falls back to `derived_key_id`, while `node_pen` errors. The gate then answers `Unreadable`, which fails closed at accept.

### Each place a sealed invitation is opened or answered

| # | Where | What it does | Gate |
|---|---|---|---|
| 1 | `src/rooms.rs:6640` `hold_invitation`, called by the mail pass (`read_mail_locked`, `t: "invite"`) | opens the sealed invitation and holds it | **Gated at :6666**, before the carried rows go through the door and before `invitation_is_held`. Refused: not held, no carried row admitted, nothing answered or said to the sender, counted, one info line with the room only. Waiting: held as today, flag `inv_refusal_waits/{room}` set, nothing answered. Unreadable: held as today, warn, accept asks again. |
| 2 | `src/rooms.rs:6818` `take_passed_invitation`, from `add_device.rs:1655` (another device of the person passes its held invitation) | holds it | Same gate: it calls `hold_invitation`. |
| 3 | `src/rooms.rs:7003` `RoomsHost::answer(accept=true)` | mints and offers a room key (private), or signs an acceptance (public) | **Gated at :7019**, before any room key is minted or sent. Refused: 409 `block.inviter_refused`. Waiting: 409 `block.refusal_undecided` with the rows. Unreadable: 503 `block.refusal_unreadable`. The invitation stays held. On a private accept the claims are kept as `accepted_claims/{room}` for #5. Every accept path goes through here. |
| 3a | `src/membership_invites.rs:193`, `POST /v1/self/invites/{id}/accept` | the person presses accept | **Gated before** `add_device::claim_invitation_answer` asks the person's other devices to yield, so a refused accept does not make them drop their copy. Same reason ids. The 409 for Refused carries `routes.decline` (`POST /v1/self/invites/{room}/decline`) and `routes.unblock` (`PUT /v1/federation/peers/{peer}/trust` with `{"trust":"trusted"}`). |
| 3b | `src/communities.rs:833` `start_chat` (an automatic answer) | pressing "open chat" with someone who already invited you accepts their invitation | Gated by #3. With #1 such an invitation is not held in the first place. |
| 3c | `src/rooms.rs:6420` `settle_pair_races` (automatic, every mail pass) | accepts the other's pair invitation when both opened a chat | Gated by #3 (an info line, nothing sent). Not held anyway after #1. |
| 4 | `src/rooms/leave.rs:479` `leave_invitation`, `answer(accept=false)` | a decline | **No gate.** A decline returns no room key, and the person can always say no. |
| 5 | `src/rooms.rs:8048` `on_propose` | after a private accept, the inviter proposes the offered room key; this node's room key signs the acceptance that seats it | **Gated** on the `accepted_claims` kept at #3. A block made between the accept and the proposal stops the seat: refused or waiting gives a 409 refusal noted, and nothing is signed. An accept from before 0.7.7 kept no claims and is taken. |
| 6 | `src/rooms/device_add.rs:253` `accept_seat` | a later device of the same person is seated | **No gate.** The other party is the person's own device, never a peer. |
| 7 | `src/rooms.rs:7262` `on_answer` | the inviter's side: an invitee answered this node's invitation | **No gate.** It returns no room key to an invitation; it seats the invitee. When A invited B before blocking B, A's chat of two is left at the block; a larger room is a room both are in (CC 3.4 takes its rows). |

### Tests written (round 2)

- **`rooms::invitation_claims_tests::an_invitation_claims_its_person`:** an envelope with `inviter_person`, `pair_with` and `inviter` claims the person and the voice.
- **`rooms::invitation_claims_tests::an_old_invitation_with_no_claim_claims_nothing`:** an old shape with no inviter claims nothing, so it is taken.
- **`tests/peer_block_gate_v62.rs`** (mesh, `rooms_support`, serial):
  - **`a_blocked_persons_new_chat_is_never_held_and_after_unblock_it_is`:**
    - A blocks B (`"refuse": true`) and B opens a chat of two with A;
    - the gate's counter moves (the invitation arrived and was refused);
    - A's inbox never lists it for the whole quiet window;
    - B's room still reads 1 member (no room key came back);
    - A's room list is unchanged;
    - A unblocks, B founds a room and invites A: it is held, accepted (200), and B reads 2 members.
  - **`an_invitation_held_from_before_the_block_is_not_accepted_until_the_unblock`:**
    - A holds B's chat and B's other room, then blocks B;
    - accept answers 409 `block.inviter_refused` with the decline and unblock routes;
    - the invitation stays held, and B's room stays at 1;
    - a decline of the other invitation succeeds;
    - after the unblock, accept answers 200.
  - **`in_a_room_of_three_only_the_refused_persons_claim_is_refused`:**
    - B is seated in C's room, and A blocks B;
    - B's invitation to a new room is never held (counter moves);
    - C's invitation to the room B is in is held and accepted (200).
  - **`the_label_only_block_changes_nothing`:** a plain `{"trust":"blocked"}`; B's chat is held and accepted.
- **Updated:** `peer_block_v62` now expects `block.not_yet` = `contact_request`, `direct_link`.
- **Stack:** no new test runs a withdrawal except the unblocks (`claim_withdraw` of the refusal row) in `peer_block_gate_v62` and the earlier `peer_block_v62`. If the debug-build withdrawal door overflows libtest's thread, run those on a larger thread.

### Harness

`block_peer` now:
- states that the re-invitation and the new room's invitation are stopped by A's own node;
- adds `blocked:no_room_key`: B's new room must still read 1 member, with the count of A's gate log lines recorded as evidence;
- marks `blocked:contact_request_arrived` as expected FAIL until persist's `taken_anyway` exclusion lands.

Not checked by running: that edge delivers B's sealed invitation to A's node at all. The gate's counter and log line on A say whether it did.

### `block.not_yet` and the round-1 question

- **`not_yet` drops `invitation`.** Two gaps remain, both persist's and both coming in a 63.3.x commit:
  - `contact_request` (the `taken_anyway` exclusion, CC 3.4 rc24);
  - `direct_link` (`may_show_address`, CC 5.4.6).
- The doc comments on `NOT_YET` and on the guard test `the_word_is_not_named_while_gaps_stand` are updated. `peer:block` stays unnamed and `BLOCK_REFUSES_BY_DEFAULT` stays false.
- **The open question from round 1 (`held_invitations_from` outside a chat of two): yes.** The list now uses the claims read at arrival (`RoomsHost::invitation_claims`). An invitation is listed when any claim is the peer or one of the peer's nodes, so it no longer depends on `node_of_room_key`. That read remains only as the fallback for an invitation held before 0.7.7.

### New reason ids (localization owed)

`block.inviter_refused` (409), `block.refusal_undecided` (409), `block.refusal_unreadable` (503).

### Edits outside `peer_block`

- `src/rooms.rs`:
  - `Invitation.claims`;
  - `invitation_claims_of` and its unit tests;
  - `inviter_person` in `invite_with`;
  - the gates in `hold_invitation`, `answer` and `on_propose`;
  - `RoomsHost::invitation_claims`.
- `src/membership_invites.rs`: the accept pre-gate (8 lines).
- Nothing in the contacts package, `end_contact` or `contact_ends` was touched. `rooms/leave.rs` and `device_add.rs` are unchanged.

### Not done, and assumptions

- **Privacy.** `inviter_person` puts the inviter's person reference inside every sealed invitation (it was already there for a chat of two, as `pair_with`). It is sealed to the invitee alone, and the ruling reads such a claim. Please confirm it is wanted for rooms that are not chats of two.
- **The wait flag.** `inv_refusal_waits/{room}` is set but not shown in `GET /v1/self/invites`. Accept asks again anyway.
- **`on_propose`.** A gate refusal there is noted like other `on_propose` refusals. The inviter's proposal will come again (it is resent up to three times and after a restart). It is not accepted while the refusal stands.
- **Persist error type.** `AskError::Waiting` is matched as `ciris_persist::ask::seats::AskError::Waiting { lacks, .. }` with `lacks: Vec<RowId>` (`persist-snap/src/ask/seats.rs:269`).
- **The gate's own cost.** It calls `refused_at` once per claim (at most about four). That function returns `No` at once when no refusal is in force (`claims.rs:734`).

---

## Round 3 (branch `wip/077/block-3`, from 0e2c0406): `tests/peer_block_v62.rs` rewritten on `rooms_support`

Nothing was built or run.

### What changed

The file no longer pulls in `tests/support/owned_node.rs` (a 0.5 fixture that does not compile on persist 62/63). It uses `mod rooms_support;`, like `peer_block_gate_v62.rs` and `peer_block_held_invitation_v62.rs`. All seven tests are kept, with the same assertions on what the node did:
- a real block writes one refusal and leaves the room of two;
- a plain block is the label only;
- the mixed case;
- a second block writes nothing new, and an unblock withdraws;
- a delegate may do neither;
- `peer.block_self` / `peer.trust_malformed` / 404 `PEER_NOT_FOUND`;
- `block.not_yet` and the feature list.

Mechanics:
- Each test makes its node(s) with `rooms_support::node(name, seed, None)`: claimed, with an owner session, no mesh. It calls the trust route through `Node.chat`, the router built in `node_inner` (`tests/rooms_support/mod.rs:313`). That is `contacts_chat::router(…)`, which merges `crate::peer_block::routes()` (`src/contacts_chat.rs:1862`), so the route under test is the one really mounted.
- The peer is a second node's person.
- `refused()` reads persist's `refused_list` with `Node.node_key`. That is `engine.local_derived_key_id()` (`rooms_support` `node_inner`), the id the door uses on a node with no split.
- Every test is `multi_thread` and serialized by a file-local mutex, because `node_inner` sets the process's `CIRIS_HOME` for each node.

**One assertion changed, because the tree changed.**
- `src/auth/session.rs:867-874`, `resolve_bearer`, now refuses every delegated `dgrant:` bearer at the session (persist 63 reads no `delegates_to` row). So a delegate's block and unblock are answered by the owner gate: 401 `auth.owner_gate.invalid_session` (`src/contacts_chat.rs:329`). They no longer reach the route's own 403 `peer.block_delegation_denied`.
- The test now asserts the 401 and, as before, that nothing was written and nothing was withdrawn.
- The route's own `ChatAuthor` refusal stays in the code as the second line. No test reaches it on this tree.

### Helpers added (in the test file itself, not in `rooms_support`)

- `assert_refused`: copied, 8 lines.
- `two(..)`: two claimed nodes; the first is given the second's person record.
- `knows(on, of)`: copies `of`'s person `KeyRecord` into `on`'s directory, so the trust route finds the peer. The same helper already lives in `peer_block_gate_v62.rs`. I kept a copy rather than moving it into `rooms_support`, since the lead asked for no change there unless shared. Say if you want it moved.
- `refused(n)`.
- `put_trust` / `put_body`: through `rooms_support::call(&n.chat, "PUT", …)`.
- `delegated_session(n)`: `ciris_server::auth::session::register_delegated_grant(DelegatedGrant { … })`, every field public (`src/auth/session.rs:674-701`), with `owner_wa_id = "wa-{name}"` (the `wa_id` `node_inner` mints).
- `ids(list)`.

### Checked by reading

- **Every `rooms_support` item I use:** `node(name: &'static str, seed: u8, mesh: Option<…>)`, `Node.{name, engine, node_key, person, token, chat, claimed}`, `Node::{get, post}`, and `call(router, method, path, Option<&str>, Option<Value>)` (`tests/rooms_support/mod.rs:22-106`).
- **The other two block test files** (`peer_block_gate_v62.rs`, `peer_block_held_invitation_v62.rs`) use only `mod rooms_support;`. Neither has a `#[path]` or any other `tests/support/` file.

### Not checked

- **The chat of two with no mesh.** `POST /v1/chat` on a node with no mesh is assumed to found and remember the pair room and answer 200, with `invitation_refused` set; that is what `chat_pair_two_node_v62` step 1 allows.
- **Leaving a room with one member.** The block leaving that pair room (Alice the only seated member) relies on the rooms package's leave not failing for a lone member.
- **Lookup across nodes.** `lookup_public_key(&b.person)` on B's own node is assumed to return B's person record.
- **Stack.** The unblocks run persist's withdrawal door (about 1.07 MB of stack in debug). If a test overflows libtest's thread, give it a larger one.

---

## Round 4 (on 869e2c95): a person's record enters through the row door

Nothing was built or run.

### The fault

All five failures were at the same setup line: `knows` (and the same block inline in `peer_block_held_invitation_v62`) put the peer's person record with `FederationDirectory::put_public_key`. Edition-2 stores retired it: `persist-snap/src/store/sqlite.rs:3967` answers `Unsupported { method: "put_public_key" }`.

### What changed

The three files now do the same thing in `knows`:
- `tests/peer_block_v62.rs` and `tests/peer_block_gate_v62.rs` in their `knows` helper;
- `tests/peer_block_held_invitation_v62.rs` inline.

The steps:
1. Read the person's signed `key:record` statements from their own node with `edition2_statements_about("key:record", person)`. This is the read `RoomsHost::person_record` uses, `src/rooms.rs:7291`.
2. Put each into the other node with `Engine::put_edition2_statement(st, None)`.
3. Assert that `lookup_public_key(person)` now answers `Some`.

Why the lookup works afterwards: in edition 2, `lookup_public_key` reads `federation_keys` (`sqlite.rs:3978`). A key-plane statement admitted through the door upserts its row there (`sqlite_upsert_edition2_key`, `sqlite.rs:14036`). This matches how the passing two-node suites give one node another person's record: the person's key record travels as a signed row (the introduction's `rows_hex` from `/v1/self/device-rows`, whose first row is that same `key:record`).

### Other writes checked

Apart from that call, the three files write nothing to a directory directly. Every other store access is a read: `refused_list`, `lookup_public_key`, `conformance::declared`. Everything else goes through the routes.

### Not checked by running

- That the person's `key:record` statement is admitted on a node that holds nothing else of that person. A self-issued key record should need no prior row. The final assertion in `knows` says plainly if it does not.

---

## Round 5 (branch `wip/077/block-4`): the gate tests make the inviters' contacts first

Nothing was built or run.

### The fault

Three tests in `peer_block_gate_v62` stopped at a room invitation: 403 `community.not_a_contact` (CIRISServer#1072).
- **The rule:** `communities.rs:566` checks `RoomsHost::is_contact` before inviting into a room. It is the only place the rule is enforced (`POST /v1/chat` asks no contact).
- **What the log shows about test 1:** the run's failure in `a_blocked_persons_new_chat_is_never_held_and_after_unblock_it_is` was at the invite AFTER the unblock. So its blocked half had already passed: the gate's counter moved and A never held B's new chat.

### What changed (`tests/peer_block_gate_v62.rs` only)

- **New helper `contact(from, to)`:** `from.rooms.address_to_contact(&from.pen, &to.person, None)`. That is what `rooms_private_two_node_v62` step 2 does before it invites, and what `POST /v1/contacts` does after recording a code.
- **`pair()`:** B takes A as a contact (B is the inviter in every two-node case). A does not take B, so A holds no chat of two with B before a test opens one.
- **The room of three:** C takes B and A; B takes A.
- **`open_chat`** now also asserts `freshly_created == true` and a non-null `invitation_id`. So "B opens a NEW chat with A after the block" is proven to be a room founded at that moment, with its invitation sent. Taking a contact opens no chat (`address_to_contact` writes the addressed owner binding and device occurrence only), and `start_chat` founds a room only when `pair_room(B, A)` is none.

### Walk of each test against the handlers as they are

1. **`a_blocked_persons_new_chat_is_never_held_and_after_unblock_it_is`:**
   - block (refusal row; A has no room of two to leave);
   - B's fresh chat, founded with its invitation sent;
   - on A: arrival gate Refused, not held, counter moves;
   - B's room stays at 1;
   - unblock withdraws;
   - B founds a room and invites A (contact ✓, 202);
   - A holds it, accepts (gate Take, 200), and B reads 2.
2. **`an_invitation_held_from_before_the_block_is_not_accepted_until_the_unblock`:**
   - B's fresh chat and B's room "the other" (contact ✓) are both held by A;
   - block;
   - accept of the chat: `accept_gate` finds the claim `inviter_person = B`, so 409 `block.inviter_refused` with routes, still held, B's room at 1;
   - decline of the other (no gate) succeeds and drops it;
   - unblock;
   - accept 200.
3. **`in_a_room_of_three_only_the_refused_persons_claim_is_refused`:**
   - C invites B (contact ✓), B accepts, and C reads 2;
   - block(A, B);
   - B founds "b alone" and invites A (contact ✓): Refused at arrival, never held;
   - C invites A to the room B is in (contact ✓): its claims are C's person, C's room key and C's node, so No; held, and accept answers 200.
4. **`the_label_only_block_changes_nothing`:** unchanged and passing. B's contact of A changes nothing it asserts.

### Whether the contact step changes what the cases prove

- **It makes them stronger.** In cases 2 and 3 the refused inviter is someone who took the blocker as a contact. The gate still refuses them, because it reads only the refusal and the claim, never contact-ness. That is the field case: you block a person you know.
- **A side effect, asserted by nothing here:** B's addressed binding (a contact request) reaches A while blocked. Persist still takes it (`taken_anyway`, a gap in `block.not_yet`). None of these tests asserts on contact requests.

### Not checked by running

- That `address_to_contact` succeeds on a node whose directory holds nothing of the contact but their id. `rooms_private_two_node_v62` calls it the same way after only linking, and passes that step.

---

## Round 4 of the real-program runs (branch `wip/077/block-4b`): a blocked person's contact request was shown

Nothing was built or run.

### What it was

**Of your three possibilities, the first.** The contact-request READ had no block check.
- `contact_requests_split_of` (`src/contacts_chat.rs`) lists every owner binding addressed to the owner (`RoomsHost::inbound_contact_bindings`) whose author is not a contact on this device. It never read the refusal.
- It backs both `GET /v1/contacts/requests` and the `contact_requests` member of `GET /v1/self/invites`.

**Persist 7affd16b does have the door's request exclusion.** `src/ask/refusal_door.rs` `taken_anyway` / `is_request`: a row from a refused peer whose `for_key_id` names the node's person is not taken, unless it ends something held or is the peer's key or device-list row. So a binding B signs after the block should be refused at the door.

**What A's log shows** (`hv26b/block_peer/alice/node.log`, 22:46:50 to 22:47:00):
- no door refusal of a binding from B;
- B's request was listed 3.1 s after `blocked:b_adds_a`.

**The likely cause is a binding held from before the block.** B took A as a contact in `codes`, long before the block. A refusal drops nothing held (CC 3.4), and a binding that ends something held is still taken. Once A removed B (the scenario's `DELETE /v1/contacts/{B}`), A's own contact list no longer hid B's older binding, so it read as a request.

**Not proven by running:** which of B's bindings was listed (old or new). The report gives only the requester, and the run kept no row id for it.

### The fix (small, in the read only)

`contact_requests_split_of` now drops every entry whose requester or requester's node this node refuses (`peer_block::refused_here`, persist's `refused_list`, the same read the peer list uses).
- Nothing is withdrawn or declined, and nothing is told to the sender.
- After an unblock the held request is listed again.
- This covers `GET /v1/contacts/requests`, `GET /v1/self/invites` `contact_requests`, and both the pending and the ignored lists.
- No change in `start_chat`, the invite path, `contact_ends` or `end_contact`.

### Test

`peer_block_gate_v62::a_blocked_persons_contact_request_is_not_shown` (mesh, two nodes):
- B takes A as a contact (in `pair()`), and A's list shows B's request (the precondition, up to 90 s);
- A blocks B (`"refuse": true`): `GET /v1/contacts/requests` (pending and ignored) and `GET /v1/self/invites` `contact_requests` no longer name B;
- A unblocks: the request is shown again.

**Not checked by running:** that B's addressed binding reaches A's node in this two-node test. The real-program run shows it does between two linked nodes.

### Other ways in, checked by reading

The rule: with `refuse: true` nothing from the blocked person is shown, and nothing tells the sender.

| Way in | State |
|---|---|
| A new room invitation (any room, a chat of two included) | Refused at arrival by the server's gate (round 2). No room key is returned, and the sender hears nothing. |
| A contact request, new | Refused by persist's door (63.3.1 `taken_anyway`). |
| A contact request, held from before the block | Now hidden (this round). |
| A room invitation held from before the block | **Shown.** It is listed in `GET /v1/self/invites` and in the block answer's `held_invitations`, by the Constitution's ruling of 12-22: the refusal drops nothing held, the client MAY offer to decline, and "ceasing to show a held invitation from a refused peer is the client's choice". Accept is refused (`block.inviter_refused`). If "nothing is shown" is meant to override that ruling, the same one-line filter belongs in the inbox's `invites` list. That is a decision for you, and I did not make it. |
| Messages, rows and rings in a room both are in (a room of three) | Shown by the rule (CC 3.4: "still takes every row of a room both are in"). Hiding them is the client's. |
| The chat of two | Left at the block, so B's later messages and rings there do not reach A (the scenario's steps pass). |
| B's answer to an invitation A sent B before the block (a room other than the chat of two) | `on_answer` (`src/rooms.rs`) still seats B in A's room. It is no new item shown to A, but it is a way B enters a room A founded. I left it alone (the invite path is the `invites` package's); say if it should be gated. |
| B's display name, device list, key records | Taken as rows the node needs (CC 3.4). Shown only where B is otherwise shown (a shared room). |
| The direct link | Persist 7affd16b ("refusals end an address") reads the refusal ahead of every ground in `may_show_address`, so on that revision the yes ends. |
| A call ring outside a shared room | A ring is sealed to a room's members only; after the chat of two is left there is no room to ring A in. |

**On `block.not_yet`.** Both entries (`contact_request` and `direct_link`) look closed on Persist 7affd16b, but this branch's `Cargo.lock` still pins persist v63.3.0 (`ec5b228`). I have not emptied `NOT_YET`, because that turns on `peer:block` and the block-by-default together (the unit test holds them together). Once the pin moves to a persist carrying 7affd16b and `block_peer` passes, empty `NOT_YET`, name the word in `conformance.rs`, and set `BLOCK_REFUSES_BY_DEFAULT = true` in one change.
