# 0.7.7 package "contacts": report

Revision 2 (after the lead's rulings on the four questions): see "Rulings applied" at the end; sections below are updated.

Nothing here was compiled or run (RULES). Every substrate call was checked against the pinned source.

## 1. Per issue

- **The acceptance record (done first): DONE.** Each device keeps, in its sealed store, when it accepted each contact (`contact_accepted/{person}/{contact}`).
  - Set by `POST /v1/contacts` (which also covers accepting a request and adding again) and by `adopt_contacts_of_owner`.
  - Dropped when the contact is removed here (`set_contacts_removed`) or ended elsewhere (`drop_ended_contact`).
  - `accepted_contacts` reads it. A contact held from 0.7.6 or earlier is recorded once, at first read, from the hint's current `recorded_at_ms`, and never moved after that.
  - Comments explain what the instant means and why the hint's time cannot serve; nothing about consequences for ended bindings.
- **#956: DONE (code), one open point.**
  - Removal: `DELETE /v1/contacts/{id}` calls `RoomsHost::end_contact`. It revokes every live owner binding addressed to the contact, on every node of the person (persist `revoke_owner_binding`, at `self`), withdraws the addressed device occurrences persist's occurrence planner owes, and clears `addressed/{person}/{contact}` (also cleared by `set_contacts_removed`).
  - Who signs: the person's own key (`pen_of`); else the person's other node, asked over a new seat op `end_contact` (`end_via_own_node`); if that node does not answer, the device's own seated key (`seated_device_pen`, iss = person).
  - Other devices: the catch-up reads the person's ends (`RoomsHost::contact_ends`); an end later than this device's acceptance drops the contact (hints, peer wants, acceptance record, addressed mark). No removal mark is set there, so adding the contact again on any device brings it back.
  - Adoption guard: a live binding stated at or before an end is not adopted (covers the window before that binding's own end arrives).
  - The removal mark now carries the instant of the removal. A device that removed a contact adopts it again when the person's rows hold a live binding to it stated AFTER that instant (the person's new yes, on any device), and then clears its mark; a binding stated before it is not adopted. A mark kept before 0.7.7 (value `1`) states no instant and is read as never (`u64::MAX`): such a contact comes back only by an add on that device.
  - Removal logs which key signed (`signed_by` = `person_key`, `persons_other_node` or `this_devices_seated_key`) and answers it as `withdrawal_signed_by`.
  - Blocks: nothing in the removal or drop path reads or assumes a block. Removal touches only dial hints, the sealed-store marks and the person's addressed bindings and occurrences; the drop on other devices reacts only to the person's revocations of addressed bindings. It neither leaves rooms nor writes or reads refusals, so the block package's room-of-two exit and refusal row are independent of it.
  - Interim (asked of Persist by the lead): persist 63.3 has no read for "when did the person end contact C". `RoomsHost::contact_ends` reads persist's held rows and is marked at its head as an INTERIM COPY of `ask::owed::addressed_binding_duties` (persist ec5b228 `src/ask/owed.rs`: binding in the owner's name with `for_key_id` 524-531; revocation by the person or a person key 541-543; `refs.head` 545-547; latest end 557-561; end later than acceptance 564). The fold is a pure `fold_contact_ends` (now also checks the binding is in the owner's name, as 524-531 does), pinned by the unit test `the_ends_follow_persists_rule`.
  - Placement of the revocation (who learns of the end): the pinned source is unambiguous. A `key:revocation` is placed where the record of the key it revokes is placed, and its stated `cohort_scope` is not read (kernel a498906 `crates/ciris-kernel/src/audience.rs:21-27` and `:100-140`, `KEY_FAMILIES`, `key_room_of_records`; persist `src/ask/audience.rs:274-279`, `:364-379`, which presents the revoked key's records' rooms; `src/present/audience.rs:148-157`). A node key's `key:record` carries no `room`, so the revocation is placed at the commons and reaches every node, the contact's node included, whatever `placement` the draft states. No code change: `GrantPlacement::SelfScope` in `end_contact` is not read for this family. Consequence to note: the end of an addressed binding is a public row (it names the node key and the binding's row id; the binding itself stays served only to the person's nodes and the contact). The addressed occurrence's withdrawal is drafted by persist's planner with `for_key_id` at `self` (CC 6.1.9), so it reaches the person's nodes and the contact only.
- **#1020 point 3 / #1040: DONE.** An accepted contact with no addressed binding from this node is logged once when it starts (`warn`) and once when it ends (`info`), not every pass.
- **#1020 point 4: DONE.** Harness scenario (b). Also fixed: when an add could not address the rows, the contact sat out the 120 s settle window; `forget_contact_added` clears that note so the next catch-up pass (≤20 s) addresses it with the device's seated key.
- **#1086 remaining parts: DONE.** `accepted_contacts` no longer reads the hint's time; harness scenario (a) written.
- **#1060: DONE (issue's option 1).** A private, reversible ignore mark on this device (`contact_ignored/{owner}/{grant}`).
  - `GET /v1/contacts/requests` splits pending (each with `accept` and `ignore`) and `ignored` (each with `ignore_id`, `unignore`). `contact_requests_of` (also used by `/v1/self/invites`) leaves ignored ones out.
  - `POST …/ignore` 200 `{state: ignored, grant_attestation_id, ignore_id = grant id}`; `DELETE …/ignore` drops the mark, 200 `{state: pending, grant_attestation_id, withdrawal_id: null}`.
  - Dead 0.5 stubs removed: `contact_requests_split`, `live_ignores`, `insert_local`, `CONTACT_IGNORED_DIMENSION`.
- **#1059: DONE (issue's option 1).** `POST /v1/federation/announce` also keeps `announce: true` in the first-run choices (`setup_options::keep_announce`), so the next start is announced and the contact code offers the node from then on.
  - Anonymous mode kept: the announce refuses 409 `setup_anonymous_requires_unannounced` before anything is signed.
  - The answer gains `mesh_announced`, `next_start_announced`, `announce_choice_kept`.
  - Not taken: offering the node as soon as its binding is at federation. An unannounced mesh keys only a dialler that holds its route (edge `src/mesh/node.rs:501-504`), so a contact could not reach it through the code before the restart.
- **#944: NOT DONE; no server fault found at this commit.**
  - Adding a contact now also sends the request sealed through the mailbox (the canonical holds it while the contact is away), once a binding key of the contact is held from its announce package (`send_contact_rows_sealed`, `fetch_person_rows`). So a request should cross whenever the emulator node announced and its package is at the canonical. The timing-out dial (`routed=false`) is edge's.
  - Remaining server gap: a device joined by the code has no person key, so its add sends nothing sealed.
  - What would settle it, in a rerun:
    - requester log: "contacts: this person's rows for the contact went sealed through the mailbox" vs "asked the linked nodes for the contact's rows … fetched=false";
    - canonical: `mesh_mail_held` rising;
    - emulator: `POST /v1/federation/announce` 200 and `/v1/self/contact-code` listing a node.
    - Sealed and held but never in the emulator's `contact_requests`: the fault is in delivery to the emulator, not the server.

## 2. Files changed

- `src/rooms.rs`: sealed-store helpers (acceptance, addressed mark, request ignores); `note_contacts_accepted`, `contact_accepted_at`, `contact_request_ignores`, `set_contact_request_ignored`; `set_contacts_removed` drops acceptance and addressed mark on removal; `end_contact`, `withdraw_addressed_occurrences`, `contact_ends`, `row_asserted_at`, `drop_ended_contact`.
- `src/add_device.rs`: catch-up — `accepted_contacts` rewritten, `contact_ended_after`, once-per-change log (`UNADDRESSED`, `unaddressed_changes`), `forget_contact_added`; delegation — `end_via_own_node`, `end_for_own_node`; unit tests.
- `src/contacts_chat.rs`: requests split and ignore/un-ignore; acceptance on add and adopt; adoption guard; withdrawal on removal; forget the settle note when an add failed to address.
- `src/claim_remote.rs`: announce keeps the first-run choice; anonymous refusal; new answer fields.
- `src/setup_options.rs`: `KEPT_HOME` (set in `router`), `AnnounceKept`, `keep_announce`, `keep_announce_in`, `anonymous_kept`.
- `src/self_devices.rs`: doc comment on `contact_code` only.
- `tests/contact_acceptance_v077.rs` (new; no existing contacts test file uses `rooms_support`).
- `tests/chat_pair_two_node_v62.rs`: removal steps at the end of `an_invite_finds_the_invitees_rows_without_an_introduction`.
- `tests/setup_first_run.rs`: one new test.
- `harness/scenarios_077/contacts_scenarios.py` (new).

## 3. Tests written

- `rooms.rs` unit test `contact_ends_tests::the_ends_follow_persists_rule`: pins the interim copy against persist's `owed.rs` cases (owner or person-key revocation counts; others do not; binding must be in the owner's name and addressed; latest end stands; two heads end two contacts).
- `contacts_chat.rs` unit test `adopt_after_tests::a_removed_or_ended_contact_comes_back_only_by_a_later_binding`: adoption after a removal or an end only for a binding stated after both; a pre-0.7.7 mark is never undone by adoption.
- Harness `c077_remove_then_readd` (`pair-plus-device`, after `codes` and `add_device`): the first device removes the contact, the second drops it; the second adds it again and the first lists it again; removed again with nothing added, neither lists it for 60 s.
- `add_device.rs` unit tests:
  - `a_contact_ends_here_only_when_ended_after_this_devices_acceptance`: an end after the acceptance drops; at/before it, or none, does not.
  - `an_unaddressed_contact_is_said_once_per_change`: the log set reports only changes.
  - extended `a_contact_being_added_here_settles_for_its_time_and_no_longer`: a forgotten add stops settling.
- `the_acceptance_record_is_kept_moved_only_by_an_acceptance_and_dropped_on_removal` (`tests/contact_acceptance_v077.rs`): set; kept across later and earlier hint times; set anew on re-accept; dropped on removal; one-time fill never moves; ignore/un-ignore marks. Relies on `rooms_support::node(_, _, None)`.
- chat_pair additions: `end_contact` ends the one live binding to A; `contacts_of` lists none; `contact_ends` has A; `address_to_contact` writes again and A is listed again.
- `the_announce_keeps_the_choice_to_announce` (`tests/setup_first_run.rs`): `Already` when nothing kept (nothing written); `Kept` flips only `announce`; then `Already`; `Anonymous` leaves the file; no home gives `NotKept`.
- Harness (every person node hidden; links cross the canonical):
  - (a) `c077_contact_offline_device` (#1086, #1040): contact_request, contact away, add_device, contact returns. The phone must be addressed to Bob while Bob is away (`catch-up: this device is addressed to a contact now`), then accept Bob's direct link with no new `direct_request_refused_no_standing`.
  - (b) `c077_accept_while_first_away` (#1020 point 4): add_device, first device stops, Bob adds by the phone's code, the phone accepts, the catch-up addresses it, Bob and the phone go direct.
  - (c) `c077_remove_contact` (#956): `direct_after_accept`, then B removes A: `rows_withdrawn > 0`, `direct_link_retired_no_standing` on B (skipped if the punch never completed on this host), `direct_request_refused_no_standing` on B, B proposes nothing, A unlisted; add again → rows addressed again and direct again.
  - Rely on `scenarios._direct`, `_people`, built-in stages, a module `TOPOLOGIES` entry (`c077-hidden-pair-plus-device`). Read, not run; only parsed with `ast`.

## 4. New reason ids, routes, feature words, settings

- New reason ids: none. Reused: `contacts.store_unavailable`, `contacts.request_not_found`, `contacts.request_not_ignored`, `setup_anonymous_requires_unannounced` (first use on the announce route), `add_device.malformed_body`, `add_device.owner_binding_unavailable`.
- Routes changed:
  - `POST /v1/contacts/requests/{grant_id}/ignore` (owner, not delegate): 200 as above; 404 `contacts.request_not_found`; 503 `contacts.store_unavailable`.
  - `DELETE /v1/contacts/requests/{grant_id}/ignore`: 200 as above; 404 `contacts.request_not_ignored`; 503.
  - `GET /v1/contacts/requests`: entries gain `ignore`/`unignore`; `ignored` filled.
  - `DELETE /v1/contacts/{id}`: gains `rows_withdrawn`, `withdrawn_everywhere`, `withdrawal_signed_by`, `withdrawal_not_signed_reason`.
  - `POST /v1/federation/announce`: three new fields and the 409 above.
- New seat op `end_contact` (answered only for a node of the same person).
- Sealed-store keys: `contact_accepted/`, `contact_ignored/`; `contact_removed/` now holds the removal's instant (ms) instead of `1`.
- No feature words, no settings.

## 5. Substrate calls added (persist ec5b228 unless noted)

- `ask::produce::revoke_owner_binding` src/ask/produce.rs:2581; `KeyRevocation` :2530; `GrantPlacement` :2023; `Eviction` :2641
- `ask::occurrence_plan::plan_occurrences` src/ask/occurrence_plan.rs:636; `OwedWithdrawal::draft` :587; `OwedScope` :92; `PlannedDraft` :515
- `ask::person::contacts_of` src/ask/person.rs:1023 (`Contact` :760)
- `ask::audience::owned_nodes` src/ask/audience.rs:1495
- `ask::seats::person_keys` src/ask/seats.rs:4152
- `ask::rows::rows_about_in_family` src/ask/rows.rs:2266; `load_row` :274; `Loaded` :214; `PRow` fields src/present/row.rs:93
- `federation::edition2::contact::{list_dial_hints, remove_dial_hints}` (already used in the server)
- verify 7118d79 `namespace_match::family_id` src/ciris-verify-core/src/namespace_match.rs:92

## 6. Edits outside my area

- `src/add_device.rs` join code: `end_contact` added to the two op lists (`on_seat` ~line 959, and `on_own_node`'s `matches!`) plus one dispatch branch in `on_own_node`, so removal is delegated as adding is.
- `owed_pass`: `accepted_contacts` now runs before `address_owed_contacts`, so an ended contact is dropped before it could be addressed again.
- `src/claim_remote.rs`, `src/setup_options.rs`, `src/self_devices.rs` for #1059.
- No change to `lib.rs`, `compose.rs`, `Cargo.toml`, workflows.

## 7. Not verified

- (Asked of Persist by the lead, items below 1-3.) That persist's door admits `revoke_owner_binding` at `SelfScope` with `revoked_after: Some(now)` for an addressed binding (persist's tests use Federation, one uses Self), and that the node key stays live afterwards as persist's doc says.
- That a revocation signed by a joined device's seated key (iss = person, kid = device) counts as the person's end.
- That the planner-drafted addressed-occurrence withdrawal (template head = planner head or person record, cites = [person record]) is admitted for a person with several devices.
- That `contact_ends` matches persist's ends in every case; only `key:revocation` ends are read, not a `claim_withdraw` of a binding. Clock skew between devices affects the comparison (as in persist).
- Edge retiring the link and refusing a new proposal once standing ends: read in edge `src/mesh/direct.rs`, not run.
- Scenario (a): with Alice online the phone may already have standing through Alice's binding to Bob; the "addressed while away" log line is the sharp check.
- An ignore is per device (as 0.5.237's local row). New removal response fields are not read by the app yet.
- Unused imports left in `contacts_chat.rs` (`attestation_type`, `Attestation`, `HashMap` may now be unused) — warnings only, as the file already had some.

## 8. Questions (answered by the lead; see below)

1. Should "when did the person end contact C" become a persist read (e.g. `ask::person::contact_ends(person) -> {contact: ms}`) so `RoomsHost::contact_ends` stops mirroring `owed.rs`?
2. Revocation placement: `self` (used; reaches only the person's nodes) or `federation` (persist's tests)?
3. Removing on a device without the person's key: is the fallback to the device's seated key acceptable when the person's other node is away? (The brief said "the person's own key, else ask the other node".)
4. Should the device where a removal is done keep its permanent removal mark? Today it does, so it will not adopt the contact back if the person re-adds it on another device.

## Rulings applied (revision 2)

- Q1/Q2: `contact_ends` kept, marked as an interim copy of persist's rule with the `owed.rs` lines, refactored into the pure `fold_contact_ends` with a pinning unit test. Placement read from the source (section 1, #956): a key revocation is placed by the revoked key's record, so it reaches the contact's node; no code change.
- Q3: order kept (person's key, then the other node, then the device's seated key); which one signed is logged and answered (`withdrawal_signed_by`).
- Q4: the removal mark carries its instant; a later binding on any device brings the contact back on the removing device too, and clears the mark; tests added (unit `adopt_after`, `contact_removed_at` in `tests/contact_acceptance_v077.rs`, harness `c077_remove_then_readd`).
- Block check: the removal path assumes nothing about blocks (section 1, #956).
- Files changed in revision 2: `src/rooms.rs`, `src/contacts_chat.rs`, `tests/contact_acceptance_v077.rs`, `harness/scenarios_077/contacts_scenarios.py`, this report.

## Round 2 (persist 63.3.1, 7affd16b; branch wip/077/contacts-2 from 0cef7e4a)

Not compiled or run (rules). Read against `~/CIRISServer-mls/persist-2nd`. **The persist pin in `Cargo.toml` is still `v63.3.0`; everything below needs the integrator's pin of 63.3.1 (`Engine::contact_ends`, `ask::person::{ContactEnds, EndedBy}`, `counted_cites` naming resignations).** I did not touch `Cargo.toml`.

1. **Removing a contact is a withdrawal: DONE.** `RoomsHost::end_contact` drafts `ask::produce::claim_withdraw(&pen, <the person's statement of the binding>, None, now)` (produce.rs:4871) for each live owner binding addressed to the contact (`contacts_of`), in place of `revoke_owner_binding`. The target statement is the binding's voice whose `iss` is the person (`edition2_voices` + `rows::decode_statement`); a binding whose person statement is not held is refused by name (`chat.store_unavailable`). The withdrawal carries the binding's `for_key_id`, so it reaches the person's nodes and the contact only. `revoke_owner_binding` is no longer called by the contact code (it stays persist's verb for ending a node's ownership). The addressed-occurrence withdrawals via persist's planner are unchanged. Doc comments now say withdrawal.
2. **Reading ends: DONE.** The interim copy is gone: `HeldEnd`, `fold_contact_ends` and its unit test `contact_ends_tests` are deleted. `RoomsHost::contact_ends` now calls `Engine::contact_ends(person)` (engine/person_doors.rs:92) and answers `ContactEndsRead { latest: ContactEnds::latest(), complete }`, where `complete` is false when persist names `waiting` or `failed`.
   - Catch-up (`add_device::accepted_contacts`): acts on the ends it has (`latest`) and looks again next pass; an end later than this device's acceptance drops the contact before the contact pass, so nothing new is signed for it; an acceptance at or after the end is a fresh contact (unchanged `contact_ended_after`).
   - Adoption (`adopt_contacts_of_owner`): adopts nothing while the reading is incomplete or unread (an end may be among what is missing, and a contact adopted now would read as accepted after it); the next `GET /v1/contacts` looks again. Note: if persist kept waiting on a row for good, adoption on that device would stall; it logs `read in part` at info each time.
3. **Ends written the old way: DONE (test).** Persist reads both kinds into `ends` (`EndedBy::Withdrawal`, `EndedBy::Revocation`; owed.rs:434). The new two-node test writes a revocation the 0.7.7 test-build way after a withdrawal and checks both kinds are listed and `latest` is the revocation's instant.
4. **`counted_cites` names resignations itself: DONE.** `RoomsHost::cite_resignations` (`src/rooms/leave.rs`) and its two calls in `src/rooms.rs` (the counted widening and the counted removal) are removed, with the imports only it used. The server's `counted_cites` no longer returns early for a room that is not private: it asks persist in every room kind (persist names resignations in every room, key-list entries only in a private one). Every counted row the server drafts asks it first: `propose` (`propose_member`), the widening (`counted_widening`) and the removal (`counted_removal`); the server drafts no roster version. Behaviour change: in a community/household room a `counted_cites` read failure now refuses the row by name (`community.member_keys_unreadable`, 503) where it used to cite nothing. Proof tests named by the lead (`one_side_of_a_pair_leaves_and_is_invited_back`, `a_member_of_three_leaves_and_is_invited_back`) were not touched.
5. **Tests:**
   - New `a_removed_contact_ends_at_the_contact_and_no_stranger_gets_it` (`tests/chat_pair_two_node_v62.rs`, three in-process nodes A, B, C on one mesh): B addresses A and A holds B's binding (`inbound_contact_bindings`); B removes A by `end_contact`; persist lists a `Withdrawal` end; A stops reading B's binding as live and holds the withdrawal; C, a stranger linked to A, holds none of it after 20 s; adding A again writes the rows again; then an end the old way (owner's revocation) is listed beside the withdrawal and `latest` is its instant; adding again still works. Helpers relied on, read not run: `rooms_support::node`, `until`, `MeshRuntime::knows_peer`, `RoomsHost::fetch_person_rows` (to make A fetch B's rows before and after), `ask::rows::{rows_about, load_row}`.
   - Changed: `an_invite_finds_the_invitees_rows_without_an_introduction` reads `ends.latest`.
   - The person's second device drops the contact and signs nothing new: harness `c077_remove_then_readd` gains step `c077_readd:second_signs_nothing` (no new "addressed to a contact now" line for the contact on the second device after the second removal); it already checks the drop and that adding again on the second device brings the contact back on the first. Not a Rust test: two devices of one person need the add-device join, which the in-process suites only run in `add_device_v62`.
   - Removed: `contact_ends_tests::the_ends_follow_persists_rule` (pinned the deleted copy).
6. Stack: a withdrawal is drafted and signed per binding inside `end_contact`; nothing added runs on a small thread.

Substrate calls added in round 2 (persist 7affd16b): `ask::produce::claim_withdraw` src/ask/produce.rs:4871; `Engine::contact_ends` src/engine/person_doors.rs:92; `ask::person::{ContactEnds::latest, ContactEnd, EndedBy}` src/ask/person.rs:1042-1087, src/ask/owed.rs:434; `ask::seats::counted_cites` (resignations) src/ask/seats/counted_cites.rs. Removed: `revoke_owner_binding` (contacts), the generic row reads of the interim copy.

Files changed in round 2: `src/rooms.rs`, `src/rooms/leave.rs`, `src/add_device.rs` (one line: `.latest`), `src/contacts_chat.rs`, `tests/chat_pair_two_node_v62.rs`, `harness/scenarios_077/contacts_scenarios.py`, this report.

Not verified: that A receives B's withdrawal over the link without a fetch (the test fetches to be sure); that `claim_withdraw` by a joined device's seated pen (iss = person) is admitted (persist's `contact_removal.rs` tests a listed device signing it; the server path is unchanged); the 1 MB debug stack per withdrawal on the default test thread size (the lead runs with 8 MB).

## Round 3 (branch wip/077/contacts-3 from 7b3d4d17)

**Finding: it is the test's setup (1), not the product (2).** Read from the code and from the persist source; the run log (`chat_pair-run4.log`) has no node lines, only the panic at line 465.

- The test announced the WRONG node. It promoted B's owner binding to `federation` and not A's. A reaches B's binding addressed to A by asking B's node (`fetch_person_rows` → edge `fetch_person`). B's node serves a row addressed to A's person only to a node it reads as A's: persist's `may_receive` serves an addressed row to the peer when "the peer node's ONE live owner is (or is a key of the person of) a key in" the audience (persist `src/ask/audience.rs`, module doc on addressed rows). B reads A's node as A's only from A's owner binding at `federation`, and that binding stays at `self` until A announces. So B never served the row and A never held it.
- The passing test it was modelled on, `an_invite_finds_the_invitees_rows_without_an_introduction`, announces the CONTACT's node (the side the row is addressed to) and waits until the other node reads that node as the contact's (`owner_of`) before anything is addressed. The product does the same through the app: the first-run choice announces by default, the harness `codes` stage announces both nodes, and `POST /v1/contacts` records the contact's code (its dial hints) so A's node can dial B's. `rooms_private_two_node_v62` uses `address_to_contact(.., None)` too, but it hands B's device rows over as an introduction and never relies on the addressed rows crossing, so it says nothing either way.
- `inbound_contact_bindings` (point 3) lists every live `ownership:*` row held here whose `for_key_id` is the owner, by another person, from persist's addressed index (`edition2_rows_addressed_to`), whether or not the owner accepted that person. That is intended: those are the owner's contact requests (and `mutual` on a contact). It was never the obstacle: the row was not held.

**Fix (test only):** `a_removed_contact_ends_at_the_contact_and_no_stranger_gets_it` now announces both A and B, and waits (90 s) until B reads A's node as A's and A reads B's node as B's, before B addresses its rows to A. Nothing after the removal changed: A stops reading B's binding as live, C never holds the withdrawal, and both end kinds (withdrawal and the old revocation) are listed with adding again working after each. Also removed the unused `ck` binding that warned.

No product change. Not run.

## Round 4 (branch wip/077/contacts-4 from 4b547ee9; runs under ~/.cache/h077-runs/hv26b/)

Not run. `RoomsHost::contact_ends` NOT edited (claim-auth owns it now).

### 1. `c077_remove_contact` FAIL `c077_remove:still_direct_NOT`: the SCENARIO.
- Evidence: alice `node.log:233` `direct link LOST: the link is back on its earlier path … up_for_ms=1404` at 22:38:35.19 (bob `node.log:224` LOST at 22:38:34.25); the step's own `a`/`b` show `direct_up: 1` on both and `direct_down` only on bob. Edge's metrics are totals since boot (`direct_up` never decrements; edge `src/mesh/node.rs` `count_path_event` books `direct_down` only for a `DirectDown` path event, and the nudge-driven loss on alice was not booked as one). `_up_between` read "`direct_up` > 0 on both", which stays true forever after the first up.
- `c077_remove:direct_again` proved nothing: it passed in 0.0 s because `_up_between` was already true, and its counter deltas were never checked against a new up.
- Fix: the link's state is read from each node's own lines since its start, filtered to the peer (full key or edge's 8-char short form): `_established` counts `direct link ESTABLISHED`, `_direct_now` = ESTABLISHED > `direct link LOST`. `_up_between` = up now on both. `direct_again` now needs a NEW `ESTABLISHED` on both nodes after the add again AND up on both. The `refused` step's informational line now names A.

### 2. `c077_remove_then_readd` BROKEN `c077_readd:back_on_first_NOT`: the PRODUCT (adoption), not the end/acceptance instants.
- Evidence: alice `node.log:219-221` from 22:40:42 on, every `GET /v1/contacts`: `contacts: a contact of this person states no code; it is not dialled from here contact=…8FiOar0m…`. The second device added the contact again by fed ID (`POST /v1/contacts {key_id}`, exactly what accepting a request sends), so the new binding the first device signed for it states no `contact_code`, and `adopt_contacts_of_owner` skipped any contact without a code. The instants were fine: the removal mark (22:40:30) and the end are both before the new binding (22:40:41), so `adopt_after` said yes; the first device never got past the missing code. This is older than round 2: since #942 a contact accepted by request on one device never reached the person's other devices.
- Fix (`src/contacts_chat.rs`, `adopt_contacts_of_owner`): a contact whose binding states no code is recorded as an add by fed ID records it: the contact's nodes from their binding addressed to this person (`inbound_contact_bindings`), else the nodes this store reads as theirs (`nodes_owned_by`), this node left out, one dial hint record per node with no hint (edge dials the route the store holds). No node known yet: not adopted now, tried at the next read. The code is kept only when there is one.
- What I need from `contact_ends` (claim-auth's change): per contact, the latest instant of the ends that count as the person removing the contact (`ContactEndsRead.latest`), and a flag that the reading was complete (`ContactEndsRead.complete`: no `waiting`, no `failed`). Adoption compares `latest[contact]` with the live binding's `asserted_at` and this device's removal mark, and adopts nothing while the reading is incomplete; the catch-up compares `latest[contact]` with this device's acceptance. If device-reset ends are filtered out of `latest`, both callers are right as they are.

### 3. `c077_accept_while_first_away` FAIL `c077_accept:direct_NOT`: the SCENARIO.
- Evidence: bob added the person at 22:45:47 and proposed at once (bob `direct link: proposing` 22:45:48.33); the phone refused it at 22:45:52.42 (`direct_request_refused_no_standing`) BEFORE it accepted bob (accept 22:45:57.2, catch-up addressed at 22:46:02.61). That refusal is the rule (direct only after acceptance). The scenario took a metrics snapshot just before the accept and failed on `direct_request_refused_no_standing` 0 → 1: the counter is booked late, so a refusal made before the snapshot was read as one made after it. Bob's next proposal was scheduled `retry_in_ms=68760`, after the step had already failed.
- Fix: `_goes_direct(ctx, tag, x, y, wait)` takes its baseline from `y`'s own log lines naming `x` at the moment it is called (right after the device is addressed, or after the contact returns in the offline scenario), fails only on a NEW `direct link: refused a peer's request` naming `x`, and passes on a NEW `direct link ESTABLISHED` naming `x` (or up on both). Its wait is at least 180 s, so bob's retry after his back-off is inside it.

Files: `harness/scenarios_077/contacts_scenarios.py`, `src/contacts_chat.rs`, this report.

### Round 4, first item: the three-node test at `chat_pair_two_node_v62.rs:500` ("A still reads B's binding addressed to it as live after the withdrawal"): the PRODUCT, in the server's reading.

- `RoomsHost::inbound_contact_bindings` (what A's contact requests, `mutual` on a contact, the add-back by fed ID and this test read) never asked whether a binding is live. Its doc said "each live `ownership:*` row", but the code listed every row in persist's addressed index (`edition2_rows_addressed_to`) whose family starts `ownership:` and whose `for_key_id` is the owner, as written. A withdrawn binding stayed listed; and the withdrawal itself (same family, carrying the binding's `for_key_id`, `author` = B) was listed as one more "binding" from B. So whatever A's store held, A kept reading B as a person who addressed it: on a real node the removed contact goes on showing the remover as `mutual`, or as a pending request.
- The other three questions, from the code: B's node does serve the withdrawal to A (it carries A as `for_key_id`; persist's audience for an addressed row is the signer's self and the named party; nothing about the contact having ended enters it). The signer reads as the binding's author (same person pen; persist's `contact_removal.rs` tests exactly this). A does not have to ask: rows in A's audience cross on replication over the link (alice's harness log shows B's rows taken at 22:38:36, 2 s after the removal), and the test also asks (`fetch_person_rows`) in its wait loop after the removal. Whether A took the withdrawal row in the harness run is not logged on alice's side; the in-process test asserts it right after this step (`the contact's node holds the withdrawal`).
- Fix (`src/rooms.rs`, `inbound_contact_bindings`): rows of type `withdraws`/`recants` are skipped; the candidates are grouped by requester, and a binding is kept only while persist's `ask::person::contacts_of(requester)` lists it addressed to the owner (persist's liveness, which folds withdrawals and the owner's revocations). Where the requester's rows cannot be read (`contacts_of` errors), the bindings are listed as written and logged at debug, so a request is never hidden on a guess. One entry per requester, the newest live binding, as before.
- Not verified: that `contacts_of(requester)` on the contact's node lists a requester whose node is NOT announced (its owned nodes are read through the addressed binding itself); if it does not, such a requester's request would no longer list. The harness scenarios announce both sides, as the first-run default does.

### Round 4, the lead on `refs.head` and a joined device's pen

- **`refs.head` is not the cause.** Persist 63.3.1's own test of exactly this act (`tests/contact_removal.rs` in `~/CIRISServer-mls/persist-2nd`, the removal at :391, the joined device's at :992, and :1134) passes `head: None`, and it asserts that the CONTACT's node, once it holds the end, reads no live binding addressed to it (`contact_bindings(b, &w.p, &w.c)` empty, :474-477); persist's doc of `claim_withdraw` gives `None` for the author's own withdrawal. The test claim-auth cites (`tests/owner_ends_contacts.rs`, `Some(binding)`) is the earlier single-store test; both forms end the binding there. `end_contact` keeps `None`. (`/home/emoore/CIRISServer-mls/persist-26` is a CIRISServer checkout at 0.7.5, d8beb4f8, not persist; I read persist at `persist-2nd`.)
- **The cause of the failure at `:500` is the reading** (above): `inbound_contact_bindings` listed addressed rows as written, the withdrawal among them. Fixed there.
- **The joined device's pen: a real gap, fixed by a shared helper.** `crate::rooms::addressed_binding_withdrawal(dir, pen, node, owner_statement, head, at_ms)` drafts persist's `claim_withdraw` for the person's own key, and `claim_withdraw_voiced` with the device's voice head and its landing cites (`ask::consent::consent_refs(own_ref, node)`) for a key bound under the person (`kid` not the person's identity). `end_contact` uses it (head `None`). The reset path (`owner_binding_ends::sign_ends`, claim-auth's) can call the same helper with its own `head` in place of its inline match; that file on my branch is the older merge without that code, so I did not edit it.
- Persist calls added: `ask::produce::claim_withdraw_voiced` src/ask/produce.rs:4894; `ask::consent::consent_refs` src/ask/consent.rs:252 (persist 7affd16b).
- Not verified: that the contact's node reads a device-signed withdrawal naming the voice head as the person's when it does not hold the person's device list (persist's `contact_removal.rs` checks a device's withdrawal at the remover's node only).

### Round 4, scenario `c077_remove_on_joined_device` (pair-plus-device: boot, claim, codes, add_device, then the stage)

Steps: the phone lists Bob and is addressed to him; Bob reads Alice as `mutual`; Alice's first device is STOPPED, so the phone's removal cannot be signed by her other node and is signed with the phone's own seated key (the step requires `withdrawal_signed_by == ["this_devices_seated_key"]`, rows withdrawn > 0); within 60 s Bob's node lists Alice neither as `mutual` nor as a request; Alice's first device, started again, drops Bob; the phone adds Bob again by fed ID; within 180 s Alice's first device and the phone list Bob and Bob reads Alice as `mutual`.

Can it work, on reading: yes, if Bob holds what makes the phone's key a key of Alice. The withdrawals are `claim_withdraw_voiced` (iss Alice, kid the phone's key, naming the phone's voice head and its landing cites). Bob's reading (`inbound_contact_bindings` → `contacts_of(alice)`) counts them as Alice's only if Bob's store holds the phone's key record and its place on Alice's device list, which is placed at Alice's `self` and not addressed to Bob. Bob gets it from edge: "whoever holds a row that a device signed as its person is handed the person's list" (CC 3.3.6.4; edge 47.5.1 reads the lists a node lacks, #1178). The harness shows edge doing it: `c077_remove_contact` alice `node.log` 22:38:36 `device list: a person's list was taken`. If Bob lacks it, persist's reading waits, `inbound_contact_bindings` lists the bindings as written (never hidden on a guess) and the step `c077_joined_remove:ended_at_contact_NOT` fails: what the contact would need then is Alice's device list (the phone's `key:record` issued by Alice and its self-roster place), handed by edge with the rows the device signed.
