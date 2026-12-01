# Server 0.6 rev 14: the traces merge, a second voice on a pending room change

Branch `feat/0.6-v62-47`. Rev 13 ended at `e6624b24`. No pins moved (edge `80bab6d9`,
persist `ba3b1580`, kernel `c2528757` through persist).

## 1. Commits

| commit | what |
|---|---|
| `7c610889` | merge `origin/feat/0.6-traces` (`c0056a93`) |
| `f11b8e04` | a further voice on a pending widening or removal (`further_voice`), the pending routes, the epoch close on a removal another member concludes, the admitted-row hook, the carry of the rows an unseated key's change names, and the three-node tests |
| (this commit) | this file |

## 2. The traces merge

`feat/0.6-traces` branched at `f504b501`, an older head of this branch (6 commits
behind). The merge applied without conflicts. It adds `src/traces/*`,
`tests/traces_local.rs`, `harness/traces_pairing/*` and
`FSD/SERVER_0_6_TRACES_LOCAL.md`, and touches `src/compose.rs`, `src/drive_auth.rs`,
`src/lib.rs` and `src/python.rs`.

These were run at the merge, before any rev 14 code, with `--test-threads=1` through
the build scheduler:

| test | result |
|---|---|
| `traces_local` | 26 passed. 7 of them are the expected-fail `should_panic` cases for persist 62.0.0: four "persist scrub rewrites digests (year_identifier)" and three "persist 62.0.0 lacks store_trace_blob impl". This matches the traces branch. |
| `claim_v62` | 2/2 |
| `rooms_public_v62` | 2/2 |
| `rooms_private_binding_v62` | 1/1 (40 s) |
| `calls_two_node_v62` | 2/2 (18 s) |

## 3. A second voice on a pending room change

### 3.1 The rule it serves

Kernel 0.6 (`c2528757`, `seat.rs`) works like this for a `majority` community:

- An admission is counted as a strict majority of the members, and the joiner is not
  a voice. With {A, B} seated, A's widening of C is 1 of 2.
- A removal is `Strict(1,2)` over the roster minus the removed key. `removal_floor_met`
  also needs at least 2 voices other than the removed one (COMMUNITY_FLOOR = 2).

So a room grows past two, and removes anyone, only with a second member's voice.

### 3.2 Persist APIs used (persist `ba3b1580`)

| API | use |
|---|---|
| `ask::produce::further_voice(statement: &[u8], pen: &Pen) -> Draft` (`src/ask/produce.rs:753`) | **the co-sign producer.** It drafts the member's statement over the payload of a held statement of the row. The payload is the same, so the row id is the same; only the protected header names the new signer (`pen.kid`, `pen.iss`). The server signs it with the member's ROOM KEY in a private room, or the person's key in a public one, and puts it through `Engine::put_edition2_statement`. |
| `ask::seats::pending_of(dir, &GroupId32) -> Vec<Pending { row, leaf, voices }>` (`src/ask/seats.rs:2074`) | the held widenings and removals the crate does not conclude. It is read on each node, and a row that drops out of it has concluded. |
| `FederationDirectory::edition2_voices(&RowId)` | the statement passed to `further_voice`, and the voices that are carried |
| `ask::rows::decode_statement` | the `member` of the change, and the `group`/`dimension` of the held removals |
| `ask::rows::rows_by_family(dir, family_of_dimension("membership:removal:v1"))` | the held removals. The family is `membership:.stage` for every stage, so they are filtered on `dimension`. |
| `FederationDirectory::edition2_statements_since(cursor: Option<&StatementCursor>, limit) -> Vec<ServedStatement { cursor, bytes }>` (`src/federation/mod.rs:2532`) | the admitted-row cursor, in this node's admission order (`(admitted_us, statement_id)`), MAX_PAGE 1000 |
| `ask::reads::feed_item(bytes) -> FeedItem { statement_id, row, class }` | names each admitted statement. **The family is not exposed, only the `FeedClass`.** `Membership` covers `group:roster`, `membership:.stage`, `key_grant:.axis` and consent. The coordinator has asked persist to add `family` to `FeedItem`. |

### 3.3 The door (`src/rooms.rs`, `src/communities.rs`)

- `RoomsHost::pending(room, person)` returns `PendingChange { row, leaf, member, voices, voiced, may_voice }`.
  `may_voice` means not yet voiced and not the subject.
- `RoomsHost::voice_pending(room, person, row)` does the following, in order:
  1. Looks up `writer_in` (this person's seated key).
  2. Checks the row is in `pending_of`.
  3. Checks this key has not voiced it.
  4. Checks this key is not the key the change names.
  5. Calls `further_voice` over the first held statement, then `sign_put`.
  6. Checks the put row id equals the pending row.
  7. Carries the row's voices (§3.5).
  8. Reads `pending_of` again. If the row has concluded:
     - **widening**: the voicer grants its current epoch key to the joiner
       (`grant_current_to`, the inviter's admission grant factored out of `on_answer`).
     - **removal**: `close_for_removal` runs.
- `GET /v1/chat/{room}/pending` returns `{community_id, pending: [...], waiting_on_you}`.
- `POST /v1/chat/{room}/pending/{row}/voice` returns `{community_id, attestation_id, leaf, concluded, voices}`.
- Gate: an owner session (not a delegate) and the person's pen (`writer()`, the room
  routes' gate), then a mail pass.

Refusals, all flat tokens:

| status | token | when |
|---|---|---|
| 404 | `community.not_found` | the room is not held here |
| 404 | `community.not_a_member` | the room is held, but the caller has no seated key in it |
| 409 | `community.not_pending` | no such pending change (concluded, unknown, or not a row id) |
| 409 | `community.already_voiced` | the caller's key has already voiced the change |
| 409 | `community.subject_may_not_voice` | the key a removal removes tries to voice it |
| 503 | `community.undecided` | the room's seat lane cannot present the room yet (a row it names is not held) |

The 503 is the seat lane's own answer, the same as every other room read. An unseated
joiner whose node does not hold the roster yet gets it (test (1) step 4).

### 3.4 The epoch close on a removal another member concludes

`close_for_removal(group, row)` calls `Rooms::require_fresh_epoch`. That closes every
key held for the room for sealing, so the next write mints a new epoch, granted to
the wrap set without the removed key. It does this **once per removal**: a
`removal_closed/<row>` marker in the sealed voices store means the verb that concluded
the removal, the hook, and a restart never close twice. `RoomsHost::remove` uses the
same path when a removal concludes on its own voice.

It is called from three places:

1. `remove`, when the removal concluded at once.
2. `voice_pending`, on the node whose voice concludes it.
3. The admitted-row hook, on every other member's node (§3.6). For each private room
   this node holds a seated voice in, it acts on each held removal of that room that
   is no longer in `pending_of` and whose member is off the roster.

The server has no separate "coalesced 2 s removal path". The close is
`require_fresh_epoch`, as in rev 6.

### 3.5 Carry: rows naming an unseated key do not replicate to the members

The first three-node run failed at step 4. B's whole room read went `community.undecided`
as soon as A wrote C's widening. Verbatim:

```
B's pending_of: Err(Waiting { lacks: [RowId(4a1b9d717fe0), RowId(7f56797e3091)], not_presentable: [] });
B lacks (as A holds them):
 4a1b9d71…1ceb: scores key:record iss=sub=<C's room key>
 7f56797e…8e7c: scores membership:.stage dim=membership:proposal:v1 iss=<A's room key> sub=<C's room key>
```

A held both rows: C's room-key `key:record`, and A's own proposal of C's key. Neither
reached B while C was unseated. Both have C as `sub`. A 120 s wait did not bring them.

A second run failed at step 6. C's node lacked B's room-key `key:record`
(`8ac2b9b8…a276`), so it could not verify B's voice on its own widening. B and C are
not linked (both bootstrap to A).

The server now carries these rows over the existing sealed `rows` envelope (the
receiver puts each through its door, `admit_carried`):

- **The inviter, at the widening** (`on_answer`, private room) sends two carries:
  - To every other seated key: the joiner's key record, the proposal, the acceptance
    and the widening.
  - To the joiner: the key records of the other seated members.
- **A voicer** (`voice_pending`) sends its own key record plus every held voice of the
  row to the other seated keys and to the key the change names.
- **A pending removal** (`remove`, 409) sends the removal's voices to the other seated keys.

The carry is best effort: a key with no held record, or a send edge refuses, is noted
and skipped. It works around replication: edge decides which rows a member's node is
served (§5, E1).

### 3.6 The admitted-row hook

On the coordinator's design note (edge and persist answers relayed), there is one hook:
`RoomsHost::on_admitted(&[FeedItem])`, "rows were admitted to this node's store",
whatever path they came by.

- **Fed by** `RoomsHost::admitted_pass()`, which runs at the end of every mail pass
  (the mail loop, and every route that reads mail):
  1. Reads `edition2_statements_since(saved cursor)`: pages of 500, at most 20 per pass.
  2. Names each statement with `feed_item`.
  3. Calls the hook.
  4. Then saves the cursor (`admitted/cursor` in the sealed voices store), so a crash
     between reading and acting re-reads rather than drops.
  The first pass after a start runs the membership step whatever it read.
- **Acts on** any `Membership`-class item. For every private room this node holds a
  voice in, it:
  1. Installs the held epoch grants (`install_grants`). This is the coordinator's
     "install on admission". Rev 13's `call_key_not_held` install stays as the fallback,
     unchanged.
  2. Closes the room's keys for each concluded removal not yet acted on (§3.4).
  A room the seat lane cannot decide yet is skipped. It no longer stops the others (an
  early run logged `admitted-row pass refused: community.undecided` on every pass).
- **Later wiring**: an edge admission event calls `on_admitted` directly, as a one-line
  change. When persist's `FeedItem` carries `family`, the class filter becomes a family
  filter (`membership:.stage`, `key_grant:.axis`).

## 4. Tests

Each test was run through the build scheduler (`GRACE_SCHED_OWNER=cirisserver`,
critical, `CARGO_BUILD_JOBS=2`), with `--test-threads=1`, at `f11b8e04`.

`rooms_private_two_node_v62`: **4 passed** (172 s).

| test | what it shows | result |
|---|---|---|
| `a_third_member_is_seated_on_a_second_voice` (new, three nodes, replaces the rev 13 placeholder `a_third_member_of_a_majority_room_waits_on_a_second_voice`) | <ol><li>A founds and seats B.</li><li>A's widening of C is pending with A's voice (`pending_of` verbatim).</li><li>B's `GET …/pending` lists it, with `may_voice: true` and `waiting_on_you: 1`. C's own GET, unseated, is 503 `community.undecided`.</li><li>B's `POST …/pending/{row}/voice` answers 200 `concluded: true`. A second POST answers 409 `community.not_pending`.</li><li>C is seated (roster 3) on A, B and C.</li><li>A sends; B and C read it over `GET /v1/chat/<room>/messages`.</li></ol> | PASS (63 s) |
| `a_removal_concludes_on_a_second_voice_and_the_epoch_turns` (new, three nodes) | <ol><li>The same seating, then C reads A under epoch 1.</li><li>A's `DELETE …/members/<C>` answers 409 `community.quorum_pending`.</li><li>B lists the removal as `may_voice`. C lists it with `may_voice: false`, and C's POST answers 409 `community.subject_may_not_voice`. A's POST answers 409 `community.already_voiced`.</li><li>B's voice answers `concluded: true`.</li><li>**A, which did not voice, closes its keys** (`removal <row> concluded` noted by the hook) and C leaves A's roster. A's next write is under epoch 2.</li><li>A and B read each other's post-removal messages.</li><li>C's node opens neither post-removal message within 30 s. C's messages route answers 404 `community.not_found`, since C is no longer seated.</li></ol> | PASS (94 s) |
| `a_private_room_across_two_nodes` (step 5) | a two-member removal is still 409 `community.quorum_pending`, closes no epoch, and B still reads | PASS |
| `a_private_room_across_two_nodes_below_the_owner_gate` (step 5) | the same below the gate | PASS |

On A, the concluding voice reaches the store by replication from B, by B's carried
`rows` envelope, or both. The test does not tell which. Either way, the close on A is
the hook's (A's own `remove` returned 409 and closed nothing).

Regression at `f11b8e04`:

| test | result |
|---|---|
| `rooms_private_binding_v62` | 1/1 (32 s) |
| `calls_two_node_v62` | 2/2 (14 s) |
| `rooms_public_v62` | 2/2 |
| `claim_v62` | 2/2 |
| `room_mail_loop_v62` | 2/2 |

The multi-node runs log the known `tokio-rt-worker` panic at persist
`src/host/rt.rs:322` at runtime teardown, after the test body returns (rev 13 §4).

Not run: the library unit tests (`src/vocabulary_surface.rs:144` does not compile on
this branch, traces FSD §7), a `SPLIT_HOME=fold` run, and repeated runs of the new
three-node cases (each passed once in the final suite and once alone).

## 5. Failures and gaps, with owners

| # | what | evidence | owner |
|---|---|---|---|
| E1 | Rows with an unseated key as `sub` (its `key:record`, the proposal of it) are not served to the room's other members' nodes, and the members' seat lane then answers `Waiting` for the WHOLE room (every room read is 503 `community.undecided`) until they arrive | §3.5, step 4 verbatim; worked around by the server's carry | EDGE (replication audience for a pending joiner's rows) / PERSIST (whether `concluded_room` should present the roster without a pending change's cited rows) |
| E2 | A joiner's node is not served the seated members' key records it needs to verify their voices on its own widening | §3.5, step 6: C lacked B's `key:record` `8ac2b9b8…a276` | EDGE; worked around by the inviter's carry |
| P1 | `ask::reads::FeedItem` carries the class, not the family, so the hook acts on every `Membership` item | `src/ask/reads.rs:661` | PERSIST (asked by the coordinator) |
| S1 | A resignation concluded on another node does not close the room's keys there. The hook acts on `membership:removal:v1` only. | code | SERVER, next: add `membership:resignation:v1` to `held_removals` |
| S2 | A node that joins after an old removal concluded closes its own keys once for it (no marker yet). This is harmless: it mints a new epoch on its next write. | code | SERVER, minor |
| S3 | The admitted-row pass runs only inside a mail pass, which needs the owner's pen. An unclaimed node runs no hook. | code | SERVER, when edge's event or a pen-free loop lands |

## 6. What is left

- Edge/persist answers on E1/E2. With either, the carry can come out.
- Persist `FeedItem.family` (P1). Edge's admission event, wired to `on_admitted`.
- S1 (resignation), then rev 13 §5 / rev 12 §9 unchanged: the final re-pin, the client
  release with the English texts (now also `community.not_pending`,
  `community.already_voiced`, `community.subject_may_not_voice` and
  `community.not_a_member` on the pending routes), the four proof-less rungs, and
  `KERNEL-PENDING(profile-digest)`.
