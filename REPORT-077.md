# 0.7.7 package "flags": report

Nothing in this package was compiled or run (RULES.md). Commits 0e91c52d and the seam commit already hold rounds 1 and 2. Round 3 adds the consent withdrawal (`/hide`), the seam comment's ruling text, its tests and its harness step, and is uncommitted.

## 1. Per issue

- **#911: PARTLY.**
  - Done:
    - Flag, clear, reveal and hide (the withdrawal of one's own consent) are served on the app's paths, each written by persist's producer and signed by the person's key in the room.
    - Reads: the flags of one item, and every flagged item of a room (who flagged, the class, when, cleared or not, `by_moderator`).
    - The hold seam: one function, `room_moderation::held_for_viewer`, takes a list of items. Every read path that returns a room item's content calls it once per list, through `hold_items`. A held item is answered in the app's shape.
  - Not done: the hold is not in force (`HOLD_IN_FORCE = false`). No reading of "is this item withheld for reader R" under a moderator's flag exists in Persist 63.3.0 or 63.3.1, nor in Kernel 0.8.3 or 0.8.4. Persist confirmed this: it is the Kernel's to read, then Persist's to present.
  - Until that reading lands, every item is shown as before, and the node warns once when the router is built.
  - `room:moderation` is NOT named: the word waits on that reading.
- **#1035 step 2: PARTLY**, for the same reason. The harness scenario is written. Its hold checks run only on a node that names the word and are skipped by name elsewhere.
- Not built, as asked: takedown, appeals, the members' check, reports, the admin ladder (steps 3 to 6). Rooms stay private-only.

## 2. Files changed

- `src/rooms/flags.rs` (new; a child module of `rooms`, so it can use the private `writer_in`, `head`, `speaks_as`, `sign_put`):
  - `RoomsHost::flag_item`, `clear_item`, `reveal_item`, `hide_item`, `item_flags`, `room_flags`;
  - `FlagView` (`flag_attestation_id`, `class`, `flagged_by`, `by_moderator`, `retractions`, `cleared`, `asserted_at_ms`), `ItemFlagsView`, `FLAG_CLASSES` = `reported`, `infohazard`.
- `src/room_moderation.rs` (new):
  - the six routes and `FEATURE = "room:moderation"`, defined and not named;
  - the seam: `HOLD_IN_FORCE`, `HeldBy`, `Hold {Shown, Held, ShownByChoice, Undecided{waits}, NotServed}`, `held_for_viewer`, `apply_hold`, `hold_items`;
  - the start-up WARN;
  - unit tests.
- `src/rooms.rs`: 4 lines, `mod flags;` and a `pub use`.
- `src/lib.rs`: 2 lines, `pub mod room_moderation;`.
- `src/contacts_chat.rs`: 2 lines, `.merge(crate::room_moderation::routes())` in `router()`.
- `src/communities.rs`: a `hold_items` call in `list_messages`, `list_files`, `download_file` (which also serves `/v1/files/{row}`) and `file_meta_by_row`.
  - Two of them build a one-element array and destructure it.
  - 14 lines added, 5 changed. No other function was touched.
- `python/ciris_server/routes.tsv`: 7 lines, in the generator's sort order.
- `tests/room_moderation_v62.rs` (new test binary).
- `harness/scenarios_077/flags_scenarios.py` (new).

## 3. Tests written

Unit tests, `room_moderation::tests`:
- `the_feature_word_is_the_apps`: `FEATURE == "room:moderation"`.
- `the_word_is_not_named_while_the_hold_is_not_served`: `conformance.rs` does not name `room_moderation::FEATURE`.
- `the_hold_is_not_in_force_on_this_build`: `HOLD_IN_FORCE` is false.
- `a_held_item_is_answered_as_held_not_with_its_content`:
  - a `Held` item keeps its envelope and loses `body`, `file`, `reaction` and `data_base64`;
  - it gets `unopened_reason: withheld_by_moderation` and `moderation{flag, item_attestation_id, flag_attestation_id, flagged_by, flagged_at_ms, withheld:true, revealed:false}`.
- `only_a_held_item_loses_its_content`: `ShownByChoice` keeps the body, with `revealed:true`; `Shown`, `Undecided` and `NotServed` leave the JSON unchanged.

Integration tests, `tests/room_moderation_v62.rs` (helpers: `rooms_support::node` with an in-process mesh, `until`):
- `a_moderators_flag_its_clear_and_a_reveal_on_one_node` (private room, one node), in order:
  1. An unknown class gives `moderation.class_unknown`; an unknown row gives `moderation.item_not_found`.
  2. With nothing flagged, clear gives `nothing_to_clear` and reveal gives `nothing_to_reveal`.
  3. The founder's flag reads `by_moderator: true` and is signed by the founder's room key.
  4. Reveal writes one consent. Hide withdraws it; a second hide gives `nothing_to_hide`.
  5. Clear writes one withdrawal, which persist lists in `retractions`. A second clear gives `nothing_to_clear`, and a reveal after the clear gives `nothing_to_reveal`.
- `the_apps_paths_flag_read_and_clear` (HTTP), in order:
  1. Flag answers 200 with `by_moderator: true`, one id in `written` and `hold_served: false`.
  2. `GET …/moderation` matches, with `asserted_at_ms` above 0 and `cleared: false`.
  3. `GET /v1/chat/{id}/flags` lists the one item.
  4. `GET …/messages` still shows the flagged message's body, with no `moderation` member, because the hold is not in force.
  5. A bad body or a non-hex item gives 400.
  6. Reveal, hide and clear each answer 200; a second clear gives 409 `moderation.nothing_to_clear`.
- `a_flag_counts_only_by_a_holder_at_the_head_it_names` (two nodes):
  - A's flag, written before B was seated (an older head), reads as a moderator's on A;
  - B's flag reads `by_moderator: false` on B and on A;
  - B cannot clear A's flag;
  - A's early flag on B is checked only if B holds it, and printed otherwise.
- `a_member_s_read_holds_a_moderator_s_flag_until_they_choose_to_see_it`: **`#[ignore]`**, with the reason in the attribute (it waits on the persist reading, CIRISServer#1035). On two nodes, over `held_for_viewer`:
  - A's flag is `Held` for B, naming the flag and its class, and an unflagged item is `Shown`;
  - B's own (no-duty) flag gives `Shown`;
  - B's reveal gives `ShownByChoice`; B's hide gives `Held` again;
  - A's clear gives `Shown` on B.

Harness (`ciris-harness server flags2|flags3 --scenarios harness/scenarios_077`, after `codes_chat` or `codes_room3`):
- The founder's flag reads as a moderator's on every member's node, and a no-duty member's flag reads as no moderator's.
- Where every node names `room:moderation`, it also checks:
  - other members' reads hold the item, and the no-duty flag holds nothing;
  - reveal shows the item to that member only, and hide holds it again;
  - clear releases it for all.
- Otherwise the hold is skipped by name.
- Relies on these harness pieces, which I could not check: `_people`, `_reads`, `Node.say`, `Node.messages`, `ctx.step.skip`, and where `features` sits in the conformance body.

## 4. New reason ids, routes, feature words, settings

Reason ids (all owe the localization check):

| reason id | status |
|---|---|
| `moderation.class_unknown` | 400 |
| `moderation.malformed` | 400 |
| `moderation.item_not_found` | 404 |
| `moderation.nothing_to_clear` | 409 (the id the app already names) |
| `moderation.nothing_to_reveal` | 409 |
| `moderation.nothing_to_hide` | 409 |
| `moderation.undecided` | 503 |
| `moderation.delegate_may_not_act` | 403 |
| `moderation.delegation_denied` | 403 |

Routes, all new:

| route | who may call | what it does |
|---|---|---|
| `POST /v1/chat/{community_id}/items/{item_id}/flag` `{"class": "reported"\|"infohazard"}` | a member with an owner session, never a delegate | writes a `content_class:{class}` flag |
| `POST …/items/{item_id}/clear` | the flag's own signer | withdraws each of the caller's standing flags on the item; anyone else's clear ends nothing (CC) |
| `POST …/items/{item_id}/reveal` | a member | writes the member's own `view_consent:{class}` with the class of each standing flag on the item |
| `POST …/items/{item_id}/hide` | a member | withdraws the member's own standing consents on the item |
| `GET …/items/{item_id}/moderation` | a member, or a delegate holding `chat_read` | the item's flags |
| `GET /v1/chat/{community_id}/flags` | a member, or a delegate holding `chat_read` | every flagged item of the room with its flags |

- Item routes answer `{community_id, item_attestation_id, flags:[FlagView], waiting, written, hold_served}`; the room route answers `{community_id, items:[…], hold_served}`.
- Paths and the flag body follow the app: CIRISClient `client/shared/src/commonMain/kotlin/ai/ciris/mobile/shared/api/CIRISApiClient.kt`, lines 3373-3394 (`moderateRoomItem`: `/flag` with `{"class"}`, `/clear`) and 3436-3446 (`revealRoomItem`).
- The held-item answer follows `models/chat/RoomModeration.kt` and `UNOPENED_TOKENS` (`models/chat/ChatEntryPresentation.kt:110`, `withheld_by_moderation`). `models/drive/Drive.kt:87` carries the same `moderation` object on a file.
- The app has nothing for `hide`, `GET …/moderation` or `GET …/flags`, and the app source has no `room:moderation` gate yet (no match).
- Changed reads: `GET /v1/chat/{id}/messages`, `GET /v1/chat/{id}/files`, `GET /v1/chat/{id}/files/{row}`, `GET /v1/files/{row}` and `GET /v1/files/{row}/meta` ask the seam. While it is off they answer exactly as before.
- Feature word: `room:moderation` is defined and NOT named; it waits on the persist reading. Settings: none.

## 5. Substrate calls added

Persist v63.3.0:
- `ask::moderation::content_class_flag`: `src/ask/moderation.rs:329` (`RoomAct` :130, `Flag` :294)
- `ask::moderation::view_consent`: :578
- `ask::moderation::content_class_flags`: :1508 (`FlagReading` :1451, `ItemFlags` :1479)
- `ask::produce::content_withdraw`: `src/ask/produce.rs:1775`, through `retract` :1719. A clear goes through the existing `RoomsHost::retract`. Hide calls it with `RoomVoice::Public`, because the consent names no voice and :1724 requires the retraction's privacy to match the target's.
- `FederationDirectory::edition2_rows_of_family`: `src/federation/mod.rs:1363`
- `FederationDirectory::edition2_rows_naming`: :1499
- `ask::seats::group_id32`: `src/ask/seats.rs:233`
- `ask::rows::decode_statement`: `src/ask/rows.rs:89`

Verify v25.2.0: `namespace_match::family_id`, `src/ciris-verify-core/src/namespace_match.rs:92`.

**The ask to Persist (and the Kernel)**, ready to hand over:
- Signature: `ask::moderation::items_view_for(dir, room: &GroupId32, items: &[RowId], viewer: &Key /* person */, now_ms: i64) -> Result<BTreeMap<RowId, ItemHold>, AskError>`.
- `ItemHold` is one of:
  - `Shown`
  - `Held { flag: RowId, signer: Key, class: String, asserted_at_ms: u64 }`
  - `ShownByChoice { flag, signer, class, asserted_at_ms }`
  - `Undecided { waits: Vec<RowId> }`
- The withhold (CC 4.5.13, the Constitution's ruling of 2026-12-22): a `content_class:{class}` row citing the item, at the room's scope, whose signer held `moderate` over the room at the head the row names (`content_class_flags` `by_moderator`, moderation.rs:1508).
  - Every class counts, `reported` included: the withhold is immediate and opens no window.
  - It ends only by its own signer's admitted withdrawal (today `FlagReading.retractions` are listed and not judged, :1460) or by the members' lift, and after a lift the item stays gated.
  - A second moderator's row is a second withhold.
- The reader's side: the Kernel's `moderation::held_for` with state `Gated`, over the reader's own `view_consent` of the flag's class naming the item, not withdrawn.
- Why it is missing at this pin:
  - `report_state` (:1226) passes `withhold: false`, and says so at :1214;
  - `item_view` (:2109) reads a flag only as a members' report;
  - `lifted_item_view` (:2052) answers only after a lift, and `act_standing` refuses a content_class row (:1913);
  - `view_of` (:2128) and `consent_seed` (:2236) are private;
  - in the Kernel, `seat::lone_act_duty` (kernel 0.8.3 `crates/ciris-kernel/src/seat.rs:1819`) knows `slash` and `takedown` only, so `seat::act_in_force` (:2097) answers "concluded" for a content_class row, which persist presents as `SeatKind::Other` (`src/present/seat.rs:920`). Persist says the same holds at 0.8.4.
- To land it in the server:
  1. Put the call in `held_for_viewer`'s body.
  2. Set `HOLD_IN_FORCE = true`.
  3. Remove the `#[ignore]` and flip the two "not in force / not named" unit tests.
  4. Push `room_moderation::FEATURE` in `conformance.rs`.

## 6. Edits outside my own area

- `src/lib.rs`: the module line.
- `src/contacts_chat.rs`: one `.merge` line. The routes need `ChatState`, which exists only in that router; `compose.rs` mounts the router whole, so `compose.rs` is not touched.
- `src/rooms.rs`: the `mod` and `pub use` lines.
- `src/communities.rs`: the four read call sites in 2.
- `python/ciris_server/routes.tsv`: edited by hand, because I could not run `tools/gen_routes.py`.
- No `Cargo.toml` change, no workflow change.

## 7. Not verified

- Nothing was compiled or run.
- Persist behaviour assumed:
  - a content row's payload carries `community_id` and `dimension` in the clear, as `RoomsHost::messages` reads them;
  - flag rows are filed under `family_id("content_class:{class}")`;
  - the role spellings `also:cites` and `target` in `AdmittedRow.names` and `edition2_rows_naming`;
  - `FlagReading.signer` equals the writer's `pen.iss`.
- Door and mesh behaviour assumed:
  - edge carries `content_class` and `view_consent` rows to the room's members;
  - the door admits a voiceless `withdraws` of a voiceless `view_consent` in a private room, signed by the room key.
- Reveal writes a new consent row on every call; there is no public way to see an existing one, short of the scan `hide` does.
- Reveal consents to the class of every standing flag on the item, moderator's or not; a consent to a no-duty flag binds nothing.
- Clear and hide count any withdrawal listed by persist as ending the row; persist does not judge them.
- `room_flags` walks every flag row on the node, one family index read plus one decode per flag. That is cheap while flags are few.
- While the hold is off, `hold_items` returns at once, so the read paths cost nothing extra.
- A held file download would answer with metadata and `data_base64: null`, not a refusal.
- Integration-test helpers whose behaviour I assumed: `rooms_support::node` with a mesh and no bootstrap (a private room needs edge's room keys, `RoomsHost::keys`), and the late joiner receiving a flag written before they were seated (test 3 step 6 only prints when it does not).

## 8. Questions

- Should a held file's download be a refusal (for example 403 `moderation.withheld`) rather than the file row with no bytes? I followed the app's model, which puts `moderation` on the file row.
- Does the app want `hide` under that name? It has no call for taking a reveal back yet; CC 4.5.13 gives the reader that act.
- Persist and the Kernel: the read in 5, preferably taking many items of one room in one call, as the seam does.
