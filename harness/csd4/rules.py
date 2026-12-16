"""The CSD/4 catalogue's declaration rules (FSD/TOPOLOGY.md, FSD/CSD4.md):
`load` (parse + realizability rules) and `derive` (node count, root
ceremony, build order — what the CSD checker consumes), and the builder's
statements of what it can and cannot build, which the model reads.

The BUILDER that stood these declarations up drove 0.5's routes (the accord
ceremony, peering, consent, families, evictions) and is not on the 0.6 line
(FSD/SERVER_0_6_HARNESS.md §6). What it built is frozen here as
`BUILT_RELATIONS`, so the model's buildable prefixes and the release's
`csd4-traces.json` stay what they were; 0.6's own harness is `ciris-harness server`, in CIRISHarness.
"""
from __future__ import annotations

import hashlib
import re
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

# The relation kinds the 0.5 builder had a branch for, read from its source
# at its last commit on this line (070ac99e) with model.built_relations' own
# pattern. Frozen: there is no builder to read any more.
BUILT_RELATIONS = frozenset({
    "actor", "bigfile", "canonicals", "charter", "community", "confirm", "contact", "corpus", "cosign",
    "custody", "evict_cosign", "evict_propose", "file", "founders", "halt", "holders", "household", "id",
    "join_approve", "join_assent", "join_complete", "join_request", "kind", "lifecycle", "lose", "member",
    "message", "moderator", "nodes", "note", "peered", "persons", "quorum", "quorum_change", "reachable",
    "relations", "replication_withdraw", "resume", "room", "rooted_with", "roots", "roster", "session",
    "steal", "withdraw", "witnesses",
})

Decl = Dict[str, Any]

# What the harness mints today: the synthetic anchor's ONE key root, ONE
# software holder, lifecycle active (src/test_bless.rs); and, since 0.5.225
# (T8, CSD-129), an INFRASTRUCTURE root minted by the 0.5.220 ceremony over the
# routes with three software holders (`scenarios.mint_accord_root`). Everything
# else is declared and refused.
BUILDABLE_ROOT = {"kind": "key", "holders": 1, "custody": "software_test",
                  "lifecycle": {"recipe": {}, "verdict": "rooted"}}
BUILDABLE_ACCORD_ROOT = {"kind": "infrastructure", "custody": "software_test",
                         "lifecycle": {"recipe": {"ceremony": "final_genesis"}, "verdict": "rooted"}}


def _is_accord_root(r: Decl) -> bool:
    return all(r.get(k) == v for k, v in BUILDABLE_ACCORD_ROOT.items())

# What the builder states it CANNOT build, by name (FSD/CSD4.md §5). The
# model (harness/native/model.py) reads this map, never a copy of it, so a
# catalogue entry carrying one of these relations is built up to it and no
# further — every requirement whose states hold before it is still tested.
REFUSED_RELATIONS: Dict[str, str] = {
    "guardian_bond": "the guardian bond (CC 3.4.13): no server route writes it — family roles are free words "
                     "(src/family_api.rs), CSD-119 drives the route",
    "age_assurance": "POST /v1/safety/age-assurance is authorized by the x-ciris-* HYBRID request signature "
                     "(src/auth/verify.rs), which this harness has no signer for",
    "authority": "a licensing authority affiliation (CSD-120–126, the Registry fold): no server route",
    "delegation": "a delegates_to CHAIN between persons (CC 4.4.3.2.8): POST /v1/auth/device/delegate writes "
                  "owner→actor only, and sub-delegation is the delegate's own act",
    "agent": "a CIRISAgent process hard-bound to the node: the server serves no agent routes without one "
             "(src/py_adapter.rs proxy_routes); halt_agent drives an EXTERNAL agent",
    "steward": "the agent's steward bond (CSD-115): no route yet",
    "wise_authority": "a Wise Authority (CIRISAgent `wa`): no server route",
    # Catalogue v2 (CC topology vocabulary version 2).
    "consent_decay": "the agent's consent decay (identity_severed → patterns_anonymized → complete, CC 3.3.1) "
                     "is a self-report of a CIRISAgent process; no agent runs in this harness",
    "agent_bond": "the agent's bond to its node (CC 1.13.2): needs a CIRISAgent process",
    "agent_act": "the agent's halt gate (CC 4.2.1.1): needs a CIRISAgent process",
    "retirement": "retirement under the Standard (CC 7.5.5): the agent's own ladder; needs a CIRISAgent process",
    "seat_node_bearing": "a node-bearing seat on a SUCCESSOR family head: the anchor mints one family per mesh, "
                         "so there is no successor head to seat it on (one root per mesh, as T9)",
}
# Relations whose route the PRODUCT is missing, each with its open issue. The
# catalogue marks every such step `known_red: <the same issue>` (model.evaluate
# checks they agree), so a plan reports which states wait on which issue; the
# builder raises on them, naming the issue, when asked to build through.
AWAITING_ROUTE: Dict[str, str] = {
    # evict_propose / evict_cosign: built (CIRISServer#794, the quorum path).
    "evict_lone": "CIRISServer#794",      # lone path over W_self: waits on persist's test-anchor W_self seam
    "moderator_lapse": "CIRISServer#795",
    "merit_promote": "CIRISServer#795",
    "invite_window": "CIRISServer#796",   # CC 4.5.13 two-path invitation: window + approval floor
    "consent_grant": "CIRISServer#182",   # consent:state lifecycle; /v1/auth/consent wants a hybrid request signature
    "consent_revoke": "CIRISServer#182",
    "consent_expire": "CIRISServer#182",
    "community_trust": "CIRISServer#790",
    "community_trust_bound": "CIRISServer#790",
    "lineage_head": "CIRISServer#693",    # lineage-head cosign route; a stale head needs one
    "purge": "CIRISServer#756",           # the steward purge surface
    "delegation_withdraw": "CIRISServer#751",
    "delegation_expire": "CIRISServer#751",
}
# Relations whose route EXISTS and whose builder branch is not written yet —
# harness work, not a product defect. Named with the route a branch will drive.
PENDING_BUILDER: Dict[str, str] = {
    "resign": "POST /v1/accord/family/supersede + /cosign (a founder leaves the seated roster); the witness is "
              "persist's hard_case:community_liveness_stalled row, not /v1/trust-root's posture string",
    "confer": "POST /v1/accord/family/supersede + /cosign (a conferred human widens the roster: T7 recovery)",
    "holder": "the T8 accord machinery: honest signs, lost never signs, coerced signs an invocation the "
              "standing rule refuses, censored signs but its rows are withheld past the window",
    "deadmit": "POST /v1/admin/deadmit (preview/commit; `after` = revoked_after, omitted = revoked_all)",
    "invite": "POST /v1/communities/{id}/invites (a proposal, not yet accepted)",
    "accept": "the invitee's acceptance while the group's quorum is pending",
    "decline": "POST /v1/self/invites/{proposal_id}/decline",
    "remove": "DELETE /v1/communities/{id}/members/{key_id}",
    "leave": "POST /v1/communities/{id}/leave",
    "fail_secure": "POST /v1/safety/moderation with no resolving moderator chain (absence never admits)",
    "scoped_file": "POST /v1/files to a family or community cohort (src/drive.rs)",
    "key_grant": "persist emits key_grant:content:v1 per recipient on a sealed share; no read witnesses it yet",
}
# One root per mesh: `mint_accord_root` rewrites the mesh's base env (every
# later node boots on its bundle with no ceremony of its own), so a second
# canonical holding a DIFFERENT root cannot share the mesh with the first.
MAX_CANONICALS = 1

LAYERS = ["roots", "canonicals", "nodes", "persons", "relations", "actor", "negatives"]


class Unrealizable(ValueError):
    """The declaration cannot hold, by rule number (FSD/TOPOLOGY.md §3)."""


class StopBuild(Exception):
    """The runner asked the build to stop before a step (the first one the
    builder refuses): what was built so far stands, and is reported."""


# ── load + rules ────────────────────────────────────────────────────────────


def load(path: Path) -> Decl:
    doc = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    t = doc.get("topology", doc)
    for k in ("roots", "canonicals", "nodes", "persons", "relations", "actor"):
        if k not in t:
            raise Unrealizable(f"missing layer `{k}`")
    check(t)
    return t


def _ids(t: Decl, layer: str) -> Dict[str, Decl]:
    return {x["id"]: x for x in t[layer]}


def check(t: Decl) -> List[str]:
    """Realizability (§3). Returns the list of what the builder cannot mint yet
    (`buildable: false` items); raises on a contradiction."""
    roots, canon, nodes, persons = (_ids(t, k) for k in ("roots", "canonicals", "nodes", "persons"))
    not_yet: List[str] = []
    for r in roots.values():
        if r.get("kind") == "family":
            raise Unrealizable(f"root {r['id']}: kind `family` (the accord family, CC 4.2.6) has no model "
                               "behind it and is not a trust root the harness can mint — use `key` or `infrastructure`")
        if r.get("kind") == "infrastructure":
            f, m = r.get("founders", {}), r.get("quorum", 0)
            if f.get("seated", 0) < m + 1:
                raise Unrealizable(f"rule 1: root {r['id']} quorum {m} needs founders.seated >= {m + 1} (T7)")
            if f.get("conferrable", 0) < 1:
                raise Unrealizable(f"rule 1: root {r['id']} needs founders.conferrable >= 1, or T7 recovery has nobody to widen in")
            w = r.get("witnesses")
            if w:
                if "k" in w:
                    raise Unrealizable(f"rule 1: root {r['id']}: `k` is derived (CC T6: K = floor(n/2)+1), not declared")
                if not w.get("independent_custody"):
                    raise Unrealizable(f"rule 1: root {r['id']} witnesses need independent_custody")
        lc = r.get("lifecycle")
        if isinstance(lc, str):
            raise Unrealizable(f"root {r['id']}: lifecycle is a row recipe + asserted verdict, e.g. "
                               "{recipe: {resignations: 1}, verdict: stalled}, not the flag {lc!r}")
        if _is_accord_root(r):
            f, m = r.get("founders", {}), r.get("quorum", 0)
            if (f.get("seated"), m) != (3, 2):
                not_yet.append(f"root {r['id']}: founders.seated={f.get('seated')} quorum={m} "
                               "(the ceremony mints exactly three seated holders at quorum:2/3)")
            continue
        for k, v in BUILDABLE_ROOT.items():
            if r.get(k, v) != v:
                not_yet.append(f"root {r['id']}: {k}={r.get(k)!r} (the anchor mints {v!r})")
    if len(canon) > MAX_CANONICALS:
        not_yet.append(f"canonicals: {len(canon)} declared, the builder stands up {MAX_CANONICALS} per mesh "
                       "(one root per mesh)")
    for c in canon.values():
        if c["holds"] not in roots:
            raise Unrealizable(f"canonical {c['id']} holds unknown root {c['holds']}")
    for n in nodes.values():
        for d in n.get("dials", []):
            if d not in nodes and d not in canon:
                raise Unrealizable(f"node {n['id']} dials unknown {d}")
        if n.get("accepts") and n["accepts"] not in roots:
            raise Unrealizable(f"node {n['id']} accepts unknown root {n['accepts']}")
    for p in persons.values():
        for nid in p["owns"]:
            if nid not in nodes:
                raise Unrealizable(f"person {p['id']} owns unknown node {nid}")
            if p.get("accepts") and nodes[nid].get("accepts") != p["accepts"]:
                raise Unrealizable(f"rule 2: {p['id']} accepts {p['accepts']} but owns {nid} which does not")
    for p in persons.values():
        stray = [j for j in p.get("joins", []) if j not in p["owns"]]
        if stray:
            raise Unrealizable(f"person {p['id']} joins {stray}, which it does not own")
        if p.get("joins") and p["owns"][0] in p["joins"]:
            raise Unrealizable(f"person {p['id']}: the first owned node is claimed with a fresh identity; "
                               "only a LATER device can join by approval")
    owner_of = {nid: p["id"] for p in persons.values() for nid in p["owns"]}
    for rel in t["relations"]:
        kind = rel["rel"]
        if kind in ("halt", "confirm", "resume", "join_request") and not any(
                _is_accord_root(r) for r in roots.values()):
            raise Unrealizable(f"relation {kind} needs the infrastructure root (the ceremony's holders sign it; "
                               "a fresh device's record stays self-signed only under CIRIS_TEST_NO_CEREMONY)")
        if kind == "rooted_with":
            a, b = (persons[x] for x in rel["between"])
            if not (a.get("accepts") and a.get("accepts") == b.get("accepts")):
                raise Unrealizable(f"rule 3: rooted_with({a['id']},{b['id']}) needs a common accepted root")
        if kind in ("message", "file"):
            src = rel.get("from") or rel["person"]
            dsts = [rel["to"]] if kind == "message" else [q for q in persons if q == src]
            for q in dsts:
                for na in persons[src]["owns"]:
                    for nb in persons[q]["owns"]:
                        if na != nb and nb not in nodes[na].get("dials", []) and na not in nodes[nb].get("dials", []):
                            raise Unrealizable(f"rule 4: {kind} {src}->{q}: {na} and {nb} are not direct neighbours "
                                               f"(scoped content is one-hop, CC 5.4.6); add a `dials`")
        if kind == "reachable":
            q = rel["person"]
            if not any(nodes[n].get("announced") for n in persons[q]["owns"]):
                raise Unrealizable(f"rule 5: reachable(..., {q}) needs one of {q}'s nodes announced")
        if kind == "contact" and rel.get("via") == "code":
            q = rel["to"]
            if not any(nodes[n].get("announced") for n in persons[q]["owns"]):
                raise Unrealizable(f"rule 6: contact via code needs {q}'s node announced")
    t.setdefault("_owner_of", owner_of)
    return not_yet


def _root_derived(r: Decl) -> Decl:
    """The model constants CC derives from the block (CIRISConstitution#131)."""
    out: Decl = {}
    w = r.get("witnesses") or {}
    if w.get("n"):
        out["K"] = w["n"] // 2 + 1
    c = r.get("charter") or {}
    if c.get("attach_window_secs") and c.get("witness_cadence_secs"):
        out["AttachWindow"] = -(-c["attach_window_secs"] // c["witness_cadence_secs"])
    f = r.get("founders") or {}
    if f:
        out["Founders"] = f.get("seated", 0) + f.get("conferrable", 0)
        out["NodeKeys"] = f.get("node_bearing", 0)
    return out


def derive(t: Decl) -> Decl:
    persons = _ids(t, "persons")
    return {
        "nodes": len(t["nodes"]) + len(t["canonicals"]),
        "persons": len(persons),
        "devices": {p: len(v["owns"]) for p, v in persons.items()},
        "roots": [{**{k: r.get(k) for k in ("id", "kind", "holders", "founders", "quorum", "witnesses", "charter", "lifecycle", "custody")},
                   "derived": _root_derived(r)} for r in t["roots"]],
        "direct_links": [(n["id"], d) for n in t["nodes"] for d in n.get("dials", []) if d not in _ids(t, "canonicals")],
        "build_order": LAYERS,
        "not_buildable_yet": check(t),
    }


# ── build ───────────────────────────────────────────────────────────────────


