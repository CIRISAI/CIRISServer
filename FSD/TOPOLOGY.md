# TOPOLOGY — the trust topology a use case requires, from the root(s) down

**Owner:** CIRISServer (the state lives here). **Consumers:** the CSD/4 catalogue
(`FSD/CSD4.md` — LOCKED; a CSD names a catalogue id, never a block in this
vocabulary), `harness/native build`, the CSD checker. This document is the TYPING
of a catalogue entry.


> **0.6 line (2026-12-02):** `harness/native build` and the topology files it built were 0.5's builder and are not on the 0.6 line; the catalogue's declaration rules are `harness/csd4/rules.py`. 0.6's harness has its own small topology format (`FSD/SERVER_0_6_HARNESS.md` §3).

## 1. Why this exists

A CSD/3 states what a screen shows and which routes it reads. It does not state
who must exist, in what trust relation, for those states to be reachable. The
first day of the native harness (2026-09-29) found five faults, each in a
different layer of that unstated structure: a pair never Rooted (root layer),
`reachable_nodes=0` at contact time (owner-binding layer, CIRISServer#699), a
body that could not cross two relay hops (transport layer, CC 5.4.6), a
multi-fragment frame that never left a direct link (CIRISEdge#716), a chunk-DAG
served as its manifest (content layer, CIRISEdge#717). A fixture cannot be
derived from prose, and a red cannot be placed by it. So each use case declares
its topology in this vocabulary, the checker verifies it is realizable, and the
harness builds exactly it.

The vocabulary is ordered by dependency. Nothing in a lower layer can hold
unless the layer above it holds; a failed run names the first layer whose
predicate did not.

## 2. The layers

```yaml
topology:
  roots:        # 1. CC 3.2 — the same parameters as CIRISConstitution formal/trust_root/TrustRootVerdict.cfg
  canonicals:   # 2. the nodes that HOLD a root (charter, capability grant, trust edge)
  nodes:        # 3. every node, what it dials, which root it accepts, whether it announced
  persons:      # 4. owners: which nodes they own, which root THEY accept (the pair fact needs the owner)
  relations:    # 5. peering, rooting, reachability, contacts, rooms, grants, messages, files — in build order
  actor:        # 6. whose screen the flow drives
  negatives:    # what must NOT be true, by name
```

### 2.1 `roots`

Reviewed by CC (CIRISConstitution#131): the block is `TrustRootVerdict.cfg`'s
constants by another name, with these corrections applied.

| field | values | model constant | meaning |
|---|---|---|---|
| `id` | name | | referenced by `holds` / `accepts` |
| `kind` | `key` \| `infrastructure` | | a single holder key (the anchor today), or persist v51's infrastructure root under T7/T8. `family` (the accord family, CC 4.2.6) has NO model behind it and is refused |
| `holders` | int | | key roots: holder keys |
| `founders` | `{seated, conferrable, node_bearing}` | `Founders` = seated ∪ conferrable, `NodeKeys` | `seated` is the initial seated set (T7 needs `≥ M+1` active humans at founding); `conferrable` the unseated humans T7 recovery can widen in — without one the recovery never fires |
| `quorum` | int | `M` | absolute M of `quorum:M/N` |
| `witnesses` | `{n, independent_custody}` | `Witnesses`, `K` | **`k` is derived**, never declared: CC 3.2 T6 fixes `K = ⌊n/2⌋ + 1`; a declared `k` that differs is refused |
| `charter` | `{attach_window_secs, witness_cadence_secs}` | `AttachWindow = ⌈window / cadence⌉` | CC 2.1 charter members (rc6) |
| `lifecycle` | `{recipe, verdict}` | a value of V, not a constant | the ROWS that produce the state, and the verdict asserted after them: `{recipe: {}, verdict: rooted}` (active); `{recipe: {resignations: 1}, verdict: stalled}` (found at N = M+1, one resignation → `hard_case:community_liveness_stalled` once, widening refused); `{recipe: {halt: latched}, verdict: not_rooted}` |
| `custody` | `software_test` \| `hardware` | | what the anchor mints vs what a CSD reading holder evidence needs |

**Buildable today:** one `key` root, one holder, `software_test`, `lifecycle
{recipe: {}, verdict: rooted}` — the synthetic anchor (`test_bless`:
`test-accord-holder-0`, charter root→root, capability grant root→node, trust
edge node→root). An `infrastructure` root with seated/conferrable founders, a
witnessed head, or a non-empty recipe is declared and REFUSED by the builder
by name until the ceremony can mint it; the declaration stays true, and CC's
`tools/topology_to_cfg.py` (their generator) reads the same block.

### 2.2 `canonicals`

`{id, holds: <root>, serves: [infra:serve, infra:attest]}`. A canonical is a
node that holds the root; every other node dials at least one. The synthetic
anchor blesses exactly the nodes the builder tells it to.

### 2.3 `nodes`

`{id, dials: [<node ids>], accepts: <root>, announced: bool}`.

`dials` is the transport topology and it is load-bearing: scoped content (chat
bodies, files) reaches DIRECTLY-ATTACHED peers only (CC 5.4.6, CIRISEdge#499).
Two nodes that reach each other only through a canonical key a room but never
exchange a body. A node that dials another is its direct neighbour; on that
link, today, multi-fragment frames stall (CIRISEdge#716).

### 2.4 `persons`

`{id, owns: [<node ids>], joins?: [<node ids>], accepts: <root>}`. The first owned
node is claimed with a freshly minted identity; further owned nodes are that
person's other DEVICES (the owner's key material carried, then claimed — what
`POST /v1/self/associate` does with a portable keyset). A device listed in `joins`
is NOT carried: it boots unowned and joins by approval through the
`join_request` / `join_approve` / `join_complete` relations (FSD/ADD_DEVICE.md);
it is never the first owned node. `accepts` on the PERSON
is the acceptance `rooted_with` walks (CIRISEdge#659, CIRISServer#632): a node
that accepted a root whose owner did not is Attributed, never Rooted.

### 2.5 `relations` (build order)

| relation | builds / checks |
|---|---|
| `peered(A, B, prefixes?)` | production peering both ways: `GET /v1/federation/self-key-record` + `POST /v1/federation/peering` |
| `rooted_with(p, q)` | edge's pair verdict from the log (`rooted_with: a valid root in common`); `require: true` waits, else observed and recorded |
| `reachable(A, q) >= n` | `POST /v1/contacts` on A for q reports `reachable_nodes >= n` (q's owner→node binding held on A at federation scope); the gate CIRISServer#699 needs |
| `contact(p, q, via: owner\|code)` | p adds q by owner key or by q's contact code (`GET /v1/self/contact-code`) |
| `room(pair\|self, members, keyed: true, epoch?)` | the pair room opened on both sides and keyed; the self room joined by every device |
| `message(from, to, room)` | sent by `from`; the row AND its body on `to`'s node |
| `file(person, device, size, cohort)` | written on `device`; byte-identical on every other device of `person` |
| `custody(person, file: last\|<corpus name>, device?, cohort?)` | `GET /v1/files/{id}/custody` on the AUTHOR device (the one the `file`/`corpus` relation wrote on, unless `device` names another) names every other device of `person` with `holds: received` (a delivery receipt, CC 5.3.3.6) and `devices_total` = the person's device count; `last` = the most recent `file`, or the last file a `corpus` wrote; an inline (≤ 1 MiB) file fails by name (`receipts_supported: false`). `FSD/FILE_CUSTODY.md` |
| `session(person, device, require?)` | the person active on `device` (owner-bearer requests); `GET /v1/self/sessions` on EVERY device of `person` names the same handler for each listed exchange, and at least one is listed (CC 3.1.3.1, FSD/SESSION_CLAIMS.md) |
| `join_request(person, device, label?)` | the unowned `device` asks the person's first device (window opened, contact code); held there with the code it shows (FSD/ADD_DEVICE.md §1) |
| `join_approve(person, device)` | the owner approves; the new device verifies the approval offline and HOLDS it, `state: approved`, unapplied (§2.1) |
| `join_complete(person, device)` | `POST /v1/setup/add-device/complete` applies it, `claimed-session` collects the session; announced and peered as declared |
| `halt(id, from)`, `confirm(halt)`, `resume(halt)` | CSD-129's rows under the infrastructure root's ceremony holders, delivered to every node; latched / kept past the fuse / released everywhere (CC 4.2.1.1, 4.2.1.3) |
| `community(id, founder, protocol?, tier?)`, `household(id, founder, protocol?)` | `POST /v1/communities` / `POST /v1/families` by the founder, alone (founding members are refused) |
| `member(community\|household, invitee, role?)` | invited by the founder, ACCEPTED by the invitee on their own node (`/v1/self/invites/{id}/accept`), seated — founder_only by the founder's read, a quorum room by a 1-of-1 `add` change |
| `quorum_change(id, community, by, invitee)` | the invitee accepts; `by`'s `add` envelope is below quorum and assembling it answers 409 `community.quorum_pending` (held) |
| `cosign(change, community, by)` | `by` co-signs on their own node; the assembled change applies |
| `moderator(community, to)` | a `moderate`-scoped delegation from the founder, read back as an appointed moderator on the room |
| `guardian_bond`, `age_assurance`, `authority`, `delegation`, `agent`, `steward`, `wise_authority` | typed; the builder REFUSES each by name (`topology.REFUSED_RELATIONS`, FSD/CSD4.md §5) |

### 2.6 `actor` and `negatives`

`actor: {person, device}` names the screen the client flow drives; the
builder's `values.json` is written from its point of view (the client
fixture's `${PEER_KEY_ID}`, `${ROOM_ID}`, `${MESSAGE_ATTESTATION_ID}`, …).

`negatives` are checked last:

| negative | asserts |
|---|---|
| `cannot_list_room(p, room)` | person `p`'s node cannot list the room (a non-member reads nothing) |
| `holds_no_row(node, dimension, person)` | an outsider `node` holds none of `person`'s self-plane rows of `dimension`, with a NON-VACUOUS control: the same node must hold ≥ 1 of that person's public rows, or the negative fails as unproven |
| `no_wider_self_rows(person)` | every self-plane row on every device of `person` is at `cohort_scope: self` — nothing of the self plane was widened (CIRISPersist#919) |

## 3. Realizability rules (the checker refuses, by name)

1. `quorum: M` needs `founders.seated >= M + 1` (T7: active humans at
   founding) and `founders.conferrable >= 1` (or T7 recovery has nobody to
   widen in); a witnessed head derives `K = ⌊n/2⌋ + 1` and needs
   `independent_custody`; a declared `k` is refused.
2. A person `accepts` a root only if every node they own `accepts` it.
3. `rooted_with(p, q)` needs both persons to `accept` a common root.
4. Scoped content reaches a member over the room's DERIVED address, which
   is never announced (CC 5.4.6, CIRISEdge#499). So: a `self` or `family`
   room needs every other device to hold a direct link (`dials`) to the
   AUTHOR's node; a `community` room needs the member nodes to form a
   CONNECTED graph (any member node can relay, including a person's home
   node — CIRISEdge#718 is the witness); a pair room whose two members sit
   behind a non-member canonical with no direct link waits on a ruling
   (CIRISConstitution#132: may a scoped body ride the identity-plane link).
   The refusal is edge's admission gate, not reachability: both nodes can
   reach each other through the canonical as a Reticulum transport node.
5. `reachable(A, q)` needs one of q's nodes `announced: true`.
6. `contact(p, q, via: code)` needs q's node `announced` (the code names
   announced devices) and the route (0.5.218+).
7. Everything in `roots` must be within what the ceremony mints today, or the
   declaration is `buildable: false` and says which field.

## 4. Derivations

`nodes = |nodes| + |canonicals|`; `persons = |persons|`; `devices(p) =
|p.owns|`; the root ceremony from `roots`; `K` and `AttachWindow` from
`witnesses.n` and `charter`; the build order from the layers.

## 4.1 The row export

Every build writes, per node, `<work>/<node>/rows.jsonl`: each admitted
`federation_attestations` row with every column, in admission order, plus
`keys.jsonl` (the node's `federation_keys`) and `transport_destinations.jsonl`
(the signed routes it holds — the #393 item-2 operands, CIRISEdge#722). That is the fold-replayable form
CC replays `V(rows, t)` over for T8 (iii) offline, and turns a harness trace
into a TLC trace check (CIRISConstitution#131 §5). `report.json` carries, per
node, the count and the SHA-256 of the export. A
flow may not advance to `testable` while its fixture's topology is smaller than
its CSD's on any layer.

## 5. The proving set

The catalogue (`topologies/catalog/T0…T9`, FSD/CSD4.md) supersedes this list for
CSD testing; these stay as regression fixtures.

`harness/native/topologies/csd-091-user-chat.yaml`,
`csd-092-share-contact-code.yaml`, `csd-094-approve-new-device.yaml` (CSD-094's
post-state; CSD-093's own flow waits on CIRISServer#678) — the 0.5.218 flows. `python -m harness.native build --topology <file> --binary <test-anchor ciris-server>`.
