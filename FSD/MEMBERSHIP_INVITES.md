# MEMBERSHIP INVITES — nobody joins without their own consent

**Status:** design, 2026-09-30. **Ruling:** the maintainer, 2026-09-30: *adding someone
to a family or community requires their consent*; *reverse quorum is not a membership
rule*. **Normative text:** CIRISConstitution#133. **Substrate enforcement:**
CIRISPersist#955. **Client screens:** CSD-100..103 (to gain an invite inbox).

## 1. What is wrong today

Every roster-growing door adds a member on the EXISTING members' authority alone:

| Door | Today's gate | Asks the new member? |
|---|---|---|
| `POST /v1/families/{id}/members` | `check_addable`: a registered key, not already active | no |
| `POST /v1/communities/{id}/members` | `require_contact`: THIS node's live grant toward them covers `chat:` | no — that is our consent toward them, not theirs |
| `POST …/changes/{envelope,cosign,assemble}` (quorum) | M of N existing members | no |

CC 4.4.3.2.3's admit predicate checks only the current members' signatures under
`consensus_protocol` (geographic alone reads a newcomer-signed row, its
`location_proof`). So a founder can enrol any key they can name, and the
enrolled person's node begins receiving the group's rows and wraps.

## 2. The flow

```
inviter(s)                      invitee K                          group
─────────                       ─────────                          ─────
propose(K, role) ──────────────▶ inbox: pending proposal
  (ONE inviter signs: the founder
   under founder_only, any member
   otherwise)
                                 accept(proposal) — K's pen
                                                    │
  growth record (supersede / widening) under the ◀──┘
  group's consensus_protocol, citing the acceptance:
  founder_only = 1 signature; quorum:M/N = envelope
  → cosign → assemble, as today ──────────────────────────────────▶ member admitted
                                 decline(proposal) — K's pen ────▶ proposal closed
                                 (no act before expiry) ──────────▶ proposal expired
```

- **A proposal is not membership.** It grants nothing: no rows, no wraps, no
  room address. It names the group, K (in `subject_key_ids`; AV-84 keeps a
  targeted row's `attested_key_id` its producer), the offered role, the one
  inviter and an `expires_at` (bounded at 30 days), and persist serves it to K
  through a narrow read arm so K's node can see it.
- **The quorum stays on the growth record, not the invitation** (persist's
  #955 design): one inviter proposes; the supersede / widening that admits K
  carries the protocol's M-of-N exactly as today. One quorum check, not two
  that could drift. So under a quorum protocol K may accept and still not be
  admitted if the quorum never assembles.
- **Expiry is judged on signed instants** — the acceptance's and the growth
  record's `asserted_at` against the proposal's `expires_at` — never on a
  receiver's clock.
- **Acceptance is K's own act,** signed by K's person key through the server-side pen
  (the same authority `release_node` uses — a session bearer suffices). It binds the
  proposal (its attestation id / content hash) and the role; accepting a different role
  than offered is a new proposal, not an acceptance.
- **Only then** is the widening (community) or roster-growing supersede (family)
  written, citing the acceptance. The re-key of existing content to K
  (`rekey_family_member_add`) runs after admission, never before.
- **Decline and expiry are terminal.** A declined or expired proposal can never be
  admitted; inviting again is a new proposal.
- **Every protocol,** founder_only included: no quorum stands in for the joiner.
- **Leave is unchanged:** the member's own forward-only `withdraws`, no quorum.

## 3. Routes (server)

| Route | Who | Does |
|---|---|---|
| `POST /v1/families/{id}/invites`, `POST /v1/communities/{id}/invites` | the founder (founder_only) or any member | writes the proposal, signed by that one inviter |
| `GET /v1/families/{id}/invites`, `GET /v1/communities/{id}/invites` | members | pending / accepted / declined / expired, per invitee |
| `DELETE …/invites/{proposal_id}` | the proposer(s) | withdraws a pending proposal |
| `GET /v1/self/invites` | the invitee | the inbox: every proposal addressed to me, across families and communities |
| `POST /v1/self/invites/{proposal_id}/accept` | the invitee | signs the acceptance; the widening follows |
| `POST /v1/self/invites/{proposal_id}/decline` | the invitee | signs the decline |

`POST …/members` stops adding directly: it becomes an alias for `…/invites` that
answers `202 {state: "invited"}` and names the proposal, so no caller mistakes an
invitation for a membership.

## 4. Where the rule lives

The ADMISSION rule is persist's (every host would otherwise write it; one rule,
one implementation): CIRISPersist#955 asks for
the proposal and acceptance rows and a gate on both the local put and the
replication apply. It is a persist MAJOR (v52).

**Interim (the maintainer's choice, 2026-09-30): refuse, don't hold.** Until v52
the server has no way to deliver a proposal to a non-member or to record an
acceptance (the dimensions are not in the strict registry). So every
roster-growing door refuses with 409 `membership.consent_required`: a direct
add, a quorum envelope that adds, and a founding roster naming anyone besides
the founder. Creating a group, removing members, changing roles, leaving and
dissolving are unaffected. This keeps no server-side copy of the rule, only a
closed door.

**Founding members too** (same ruling): the founding record admits only the
founder; everyone else named in it joins by proposal → acceptance.

## 5. Not in scope

- **Reverse quorum** stays the commons objection brake (`/v1/commons/*`,
  CSD-070); `reverse_quorum:` is refused as a family or community protocol.
- **Subject take-back** (removing oneself from rows already shared) stays deferred.
- **Pair rooms** (1:1 chat) keep their own consent: the contact grant each side authors. Seeing a contact request
  someone else authored is §8.

## 6. Persist's contract, as the maintainer resolved it (CIRISPersist#955, 2026-09-30)

- **Signing the founding record is consent.** A founding member is admitted iff
  they signed it, as the authority or as a cosigner. A listed but unsigned member
  is refused as `membership_founding_member_unsigned`. `POST /v1/families` and
  `POST /v1/communities` sign with the founder alone, and the server has no
  founding-cosign flow, so the interim 409 on a founding roster beyond the
  founder stays correct. If the server gains a founding-cosign flow, co-signing
  founders are admitted.
- **A supersede never adds members.** Every addition is a widening; a quorum
  add is a widening carrying the M-of-N. A roster-growing supersede is refused
  as `membership_supersede_cannot_add`. **At v52 adoption the family quorum
  add (envelope → cosign → assemble, today `supersede_family_with_quorum`
  with a grown roster) must become a quorum-carrying widening.** It is
  refused by our 409 until then.
- **Leave and dissolve replicate** (CIRISPersist#956, in v52): leave is a roster
  supersede removing only its own signer, admitted on that one signature;
  dissolve is a quorum-verified terminal amendment. The ignored test
  `a_quorum_dissolve_replicates_as_an_amendment` (CIRISServer#700) is un-ignored
  at v52.

## 7. As built — persist v52.0.0 / edge v38.0.0 (0.5.218)

The interim 409 is gone; the flow of §2 is live. What shipped, and where it
differs from the design above:

### 7.1 Routes

| Route | Who | Answers |
|---|---|---|
| `POST /v1/{families,communities}/{id}/invites` `{key_id, role?, expires_in_days?}` | a founder under `founder_only`; any active member otherwise | 202 `{state: "invited", proposal_id, group_kind, group_id, invitee_key_id, role, expires_at}` |
| `POST /v1/{families,communities}/{id}/members` | same | the alias above, same 202 |
| `GET /v1/{families,communities}/{id}/invites` | members (a delegate may read) | `{invites: [{proposal_id, invitee_key_id, role, proposer_key_id, proposed_at, expires_at, state, reply_id}], seated_now: [...]}` — `state` ∈ `pending` / `accepted` / `joined` / `declined` / `expired` / `withdrawn` |
| `DELETE /v1/{families,communities}/{id}/invites/{proposal_id}` | the proposer | 200 `{state: "withdrawn", withdrawal_id}` (a `withdraws` of the proposal) |
| `GET /v1/self/invites` | the invitee (a delegate may read) | every live, unanswered, unwithdrawn proposal naming them (edge `membership::pending_proposals_for`), families, rooms and pair rooms |
| `POST /v1/self/invites/{proposal_id}/accept` / `…/decline` | the invitee's own session | 200 `{state: "accepted" \| "declined", reply_id, awaiting}` |

Rows are edge's (`membership::{propose, reply, widen_on_acceptance}`, built on
persist's own builders); the server keeps no copy of the admission rule.
`expires_in_days` is 1..=30 (default 14; persist bounds a proposal at 30 days).
A contact grant is NOT required to invite: an invitation reaches a stranger's
nodes under first contact (CIRISEdge#756). The invitee must be a registered key
for a family (the widening names it).

### 7.2 Who seats the member

- **`founder_only`** — the founder's single-signature widening. Written by
  edge's replication bridge when the acceptance arrives
  (`ReplicationRuntimeConfig::membership_widener`, set in `compose` to the
  owner's PERSON pen, because the roster counts seat keys), or by the server
  when a founder lists `…/invites` (covers a node claimed after its runtime
  started, which has no widener until restart). A household's existing
  content is re-wrapped to a member the LIST seats (`rekey_family_member_add`);
  one the bridge seats is not re-wrapped by the server — a gap (§7.5).
- **Any other protocol** — "accepted, awaiting the group" (persist FSD §4): the
  `add` of `…/changes/{envelope,cosign,assemble}`, now written as a co-signed
  WIDENING (persist Q2: a supersede never adds). Without the joiner's
  acceptance persist refuses it at assemble, `membership.awaiting_acceptance`,
  however many members signed. A family's record never grows; its stored
  `quorum:M/N` is not rescaled by an add.

### 7.3 Founding, leave, dissolve

- A create naming anyone but the founder is `membership.founding_member_unsigned`
  (409) — the server has no founding-cosign flow (persist Q1).
- **Quorum family leave** (CIRISPersist#956): `supersede_family_with_quorum`
  with the record minus the leaver, the envelope from
  `build_membership_change_envelope(remaining)`, signed by the leaver alone; the
  protocol is NOT rescaled ("nothing else may change"). It replicates. A member
  seated by a widening is not on the record; their revocation alone is the leave.
- **Quorum family dissolve** (#956): the change envelope pins `dissolved_at`;
  assemble writes the terminal amendment (every seat unchanged, `dissolved_at`
  set) through `supersede_family_with_quorum`. No removal rows. It replicates
  (`a_quorum_dissolve_replicates_as_an_amendment`, un-ignored). A
  `founder_only` dissolve is unchanged (revocations + the local supersede).

### 7.4 Pair rooms

`POST /v1/chat` no longer writes a two-founder record (persist refuses it):
the opener founds alone and proposes the peer as `founder`
(`chat::open_pair_room`); the peer's own `POST /v1/chat` accepts
(`chat::accept_pair_proposal`); the opener's node widens (bridge, or the
opener's next call with their pen). The answer gains `state` (`open` /
`invited` / `accepted` / `awaiting_invitation`) and `proposal_id`. A pair
room's invitation also appears in `GET /v1/self/invites`.

### 7.5 Reason ids (all 409 unless noted)

persist's rules, one each: `membership.awaiting_acceptance`,
`membership.invite_not_here_yet` (both retryable), `membership.declined`,
`membership.invite_expired` (410), `membership.acceptance_mismatch` (403),
`membership.already_answered`, `membership.founding_member_unsigned`,
`membership.supersede_cannot_add`; and `membership.refused` (any other refusal
of a membership row). The flow's own: `membership.invite_not_found` (404),
`membership.not_the_invitee` (403), `membership.not_the_proposer` (403),
`membership.invite_closed`, `membership.bad_expiry` (400),
`membership.owner_session_required` (401/403),
`membership.delegate_may_not_answer` (403), `membership.signer_unavailable`
(403), `membership.store_unavailable` (503). Queued for the client bundle
(`KNOWN_UNLOCALIZED`, CIRISClient#78).

Gaps named, not built: the bridge-seated member's content re-wrap (above); a
founding-cosign flow; the CSD for the inbox screens (CSD-100..103).

## 8. Contact requests — the one inbox covers people too (0.5.237)

**The gap (Eric × Francesco, 2026-10-24).** A contact is consent each side
authors: a live `consent:replication:v1` grant covering `chat:`. `GET /v1/contacts`
lists the grants the OWNER signed. Nothing listed the grants other people signed
naming the owner, so being added was invisible until the owner happened to add
the person themselves. Both people had to add each other blind.

**What a request is.** A live grant that:
- names the owner's fedID or one of this node's keys;
- is signed by someone else, resolved to a PERSON through edge's contact resolver
  (`contact::resolve`); infrastructure (a canonical) and the owner's own devices
  are never requests;
- covers `chat:`;
- is not withdrawn or recanted by its signer, and not expired;
- is unanswered: the person is not already the owner's contact. "Already a
  contact" is `contacts_chat::contact_persons`, the one rule `GET /v1/contacts`
  uses, so the two lists cannot disagree.

One entry per person, newest grant first. The read is persist's bounded
`AttestationQuery::to(key).dimension("consent:replication:v1")`, not an
every-row scan.

**Routes.**

| Route | Who | Answers |
|---|---|---|
| `GET /v1/contacts/requests` | the owner (a delegate may read) | `{requests: [{kind: "contact", requester_key_id, grant_attestation_id, granted_by_key_id, granted_to_key_id, requested_at, grant, accept}], total}` |
| `GET /v1/self/invites` | the invitee | unchanged `invites` (families/households, communities, affiliations, pair rooms) **plus** `contact_requests`, the same entries |

**What an entry says about the requester** (CSD-109 review):
- `requester_label` is the fedID's self-chosen label: a fedID key is
  `<label>-<fingerprint>`, and the label is what the person typed at mint. It is
  their own claim, never verified, and `null` for a key not in that form.
- One entry per person (the newest live grant), so a client need not collapse.
  An ignore answers one grant; a new grant is a new request.
- A request lasts as long as its grant: withdrawn, row-expired, or past the
  grant's own `valid_until` policy window, and it is gone. There is no separate
  request TTL.

**The requester's side.** Each `GET /v1/contacts` row carries `mutual`: whether
that person has added this owner back, read with the same inbound reader. A
requester sees `mutual: false` (their pending row) until the other side accepts,
then `true`. Ignore changes nothing the requester can see.

**Answering.** Accepting is adding the person back: `accept` is
`{method: "POST", path: "/v1/contacts", body: {key_id}}`, the existing route. A
contact has no proposal row, so it is never answered through
`/v1/self/invites/{id}/accept`. The request then leaves both lists by the rule
above; there is no separate "accepted" state to keep in step.

**Witnesses.**
- `tests/contacts_chat.rs::someone_who_added_you_is_a_request_until_you_add_them_back`
  and `a_withdrawn_request_is_not_offered`. Each filter is mutation-checked.
- `tests/community_crud.rs::a_contact_request_reaches_the_other_persons_inbox`:
  two nodes. Alice adds Bob, Bob's own inbox shows her, hers shows nothing, and
  Bob adding back clears it.

**Not yet (named, so nobody assumes them):**
- **Declining a contact** (telling the requester): see §8.2. It waits on
  persist's addressed placement.
- **Requests that need a link.** A grant reaches the owner's node only by
  replication. A transport fault between the two nodes holds it back. CIRISEdge#888
  (two keys claiming one destination) was exactly that.
- **Requests addressed to another device.** A grant naming the owner's OTHER
  device replicates to that device; this node lists the grants naming its own
  keys and the fedID.
- **The pair-room invite.** Only the person who opens the chat sends it (§7.4).
  A Joiner who added back must still wait for the Creator's open. The
  five-platform cross-platform chat stage (CIRISAgent, 2026-10-25) measures this
  and the request visibility above.

### 8.1 Ignore: private, reversible (0.5.237)

CC's read (CC 5.3.2.4.1; the steward's ruling is pending on the name):
ignoring is the owner's own row about their own inbox. It is a local-tier
`scores` row, dimension `contact:request:ignored:v1`, with
`references_attestation_id` → the request grant, attester = the owner, no
subject, cohort `self`. It is written through `attestation_insert_local`,
unsigned, and **never promoted**, so the requester learns nothing (the same as
silence). Un-ignore is a local `withdraws` under the same dimension citing the
ignore. The reader folds one over the other. An ignore answers one grant: a new
grant from the same person is a new request.

| Route | Who | Answers |
|---|---|---|
| `POST /v1/contacts/requests/{grant_attestation_id}/ignore` | the owner (a delegate may not) | 200 `{state: "ignored", grant_attestation_id, ignore_id}`; 404 `contacts.request_not_found` when it is not a pending request |
| `DELETE /v1/contacts/requests/{grant_attestation_id}/ignore` | the owner | 200 `{state: "pending", grant_attestation_id, withdrawal_id}`; 404 `contacts.request_not_ignored` |
| `GET /v1/contacts/requests` | the owner | adds `ignored: [...]`, entries as `requests` plus `ignore_id` |

Each request entry carries `ignore: {method: "POST", path}` beside `accept`.
`contacts.delegate_may_not_answer` (403) refuses a delegate.

Witnesses:
- `tests/contacts_chat.rs::ignoring_a_request_hides_it_privately_and_unignoring_restores_it`.
  It checks the row is local tier, not federation. The un-ignore fold is
  mutation-checked.
- `…::ignoring_something_that_is_not_a_request_is_refused`.

### 8.2 Decline: the requester learns (waits on CIRISPersist#1121)

CC's read: a single-signer answer, the shape of `membership:decline` (CC 3.1.3.2)
applied to a consent grant. It is a `scores` row, dimension
`contact:request:declined:v1`, with `references_attestation_id` → the grant,
subject and `for_key_id` = the requester, cohort `self`, at the **addressed**
placement (CC 6.1.9): held by the author's node and the requester's node only,
served to the recipient only, and refused by any other holder with
`federation_addressed_not_recipient`.

It informs only. The requester's node SHOULD withdraw its grant on receipt, but
nothing obliges it. The owner's inbox hides the request either way. A decline is
final for that grant.

The addressed placement is persist's CIRISPersist#1121 item 1, after v60. Its
witness is this row. **Decline is not shipped at any wider audience in the
meantime:** a `federation` decline would publish that X declined Y, and a `self`
row never reaches the requester.

Catalogue v6 (CC first, then the server re-vendors) adds `contact.request.{pending,
accepted, ignored, declined}`. T2 promises pending → accepted and ignored.
`declined` waits as AWAITING_ENTRY "CIRISPersist#1121" until the door lands.


## 9. Connect requests (0.7.7, feature `contacts:connect-request`)

Asking to connect with a person is the node's own work, not the call's. A record
is written first; a repeat joins it; it goes on after the caller, after the
session and after a restart. `src/connect_requests.rs` keeps the requests,
`src/rooms/connect.rs` does what each needs in the rooms.

- `x-ciris-request-id` (eight of `a-z0-9`) on `POST /v1/contacts` and
  `POST /v1/chat` names the call in the log and the record, and rides INSIDE the
  sealed invitation (`request_id`, read by name only, so an older receiver never
  sees it). It starts nothing.
- `connect_request: true` in the body of either route: the answer carries
  `request`. `POST /v1/chat` then answers as soon as the room is there
  (`state: "invited"`), or 202 with `community_id: null` after 20 s. Without it
  the answers are those of 0.7.6; the work outlives the caller all the same.

| Route | Who | Answers |
|---|---|---|
| `GET /v1/contacts/connect-requests[?key_id=]` | the owner's session (no delegate) | 200 `{requests: [entry], total}` |
| `POST /v1/contacts/connect-requests/{request_id}/try` | the same | 200 the entry; 404 `connect.not_found` |
| `DELETE /v1/contacts/connect-requests/{request_id}` | the same | 200 the entry, `stopped`; 404 `connect.not_found` |

An entry: `request_id, key_id, direction, stage, reason_id, since, started_at,
next_try_at, tries, community_id, waits_on: [{who, id, answer, reason?}]`.

- `out`: `preparing`, `finding_keys`, `sending`, `held_for_them` (a mail node took
  it: edge says "holds it or passed it on" and no more), `delivered` (their node
  took it), `accepted`, `declined` (their signed decline is held here), `stopped`
  (cancelled, contact removed, person blocked, id unreadable). A missing key never
  stops a request.
- `in`: `arrived`, `waiting`, `not_shown`, each with why. Kept on the receiving node
  and answered to its owner's session; nothing about it is sent, so to a sender a
  block looks like `delivered`.
- `rows_not_kept` carries `reason`: `not_landed_yet` where the offered rows, or rows
  they rest on, are not here; otherwise persist's own word for why it refuses to
  read what is (`undecided`, `unreadable_row`, `store_error`).

`sending` names no `next_try_at`: with nobody to hand it to, the invitation waits
(`connect.no_route_yet`) and leaves the moment their node or a mail node is linked.

A try is made when rows land, when a node links, when the app comes to the front,
and on a timer from 30 s growing to 10 min; at most two ask other nodes at once.
"A node offered the rows" is never read as "they are here": the search ends when an
invite key reads. No node is asked about one person twice within a minute (edge
answers such a repeat itself, with nothing), so where every node was asked the
first repeat is a minute later. A node that links is asked at once.
An invitation a mail node held for its two hours is sealed again, with the same
signed proposal, until that proposal closes. The room list says
`unfinished_chat: true` on a chat this device began, with nobody else in it, no
message, and no request working on it; the node never removes it.

The same worker sends this person's own rows to a contact just added
(`POST /v1/contacts`), sealed, once a key of theirs reads; it goes on after the call
and after a restart. The list of requests does not show it, the log does
(`contact rows <id> to <person>`).

A room of two remembered for the person is always the one used. What an earlier try
left unfinished in it is finished first, and it is not `unfinished_chat` while a
request is open.

The claim is proven first (`src/rooms/inviter_proof.rs`): `GET /v1/self/invites` and
the `in` entries carry `inviter_proven`, `true`, `false`, or `null` while it is not
known. A request, a pair race and "open a chat" accept an invitation only at `true`.

### A yes from somebody blocked meanwhile

An invitation sent before a block stays with the other person. When they accept it
while they are blocked, the inviting node seats nobody: it neither proposes the room
key they offer nor signs the row that lets them in (`src/rooms/blocked_answer.rs`).
It sends them nothing, drops the proposal it kept, and says one line in its own log.
An unblock alone does not seat them. A new invitation does, and the yes they gave is
its answer: their node holds a key for the room and shows no further invitation while
that yes has its time.

### Who a yes lets into a private room

`src/rooms/let_in.rs`. A yes seats somebody only where

1. the person is in the room already and this is a further key of theirs, or an
   invitation to them STANDS: a held proposal signed by somebody in the room now, open
   (persist `proposal_reading`: not declined, withdrawn or expired), not answered
   before, and newer than the last time they were let in, left or were removed; and
2. the key is PROVEN to be theirs: the node that vouches for it is theirs, or it
   answered this node's challenge to their device.

A member's later device does not come this way: the person's first device places its
key, on the person's own seat. The same acceptance again seats nobody.

What cannot be told yet waits, for two hours at most: the answer is kept, asked again
with every mail pass, and nobody is seated. The invitation is a row of the room, so
every member's node is served it; a joiner from 0.7.7 also brings it (`invitation` in
the answer, read by name only). The challenge goes out before the seat, to the joiner's
person too, so a joiner on 0.7.6 answers it.

A room key that was never seated is no seat: two hours after a yes that came to
nothing, the invitee's node shows a new invitation again.

### Mail that a mail node holds

`held` is not `delivered` (`src/rooms/held.rs`). A mail node passes an envelope on to
a link that answers for its recipient, says `held`, and keeps no copy; the link of a
node that was just killed still stands for some 17 seconds. So a held yes, proposal,
invitation or a contact's rows goes again in a fresh envelope after 30 seconds, a yes
and a proposal once more after 30 minutes, and stops when its effect is seen: the
proposal came, the key is let in, the person reads themselves in the room. A leave to
the person's own device goes again every two hours for as long as it lives. The same
yes twice is one answer, with one proposal.
