"""The 0.6 harness's topology format (FSD/SERVER_0_6_HARNESS.md §3).

A topology is a list of nodes. Each node:

    id         a name (the node's directory under the work dir)
    canonical  true: booted first, dials only other canonicals named in `dial`;
               every non-canonical node bootstraps to EVERY canonical
    claim      claim it over the console claim (default: true for a person's
               node, false for a canonical)
    dial       extra nodes this node dials directly, by id (each must be
               booted before it: listed earlier, or a canonical)
    fold       boot it the way agent 3.0 does (`fold_node.py` under a 0.6
               wheel) instead of the binary
    hidden     listen on the unspecified address and publish no dial hint
    droppable  every address it dials runs through a proxy the harness can cut
    wired      every address it dials runs through a wire (harness/native/wire.py)
               that logs the link to <work>/wire.jsonl and can impair it

The file form is JSON or YAML (`nodes: [...]`); the built-ins below are the
same shape. Boot order is: canonicals in the order given, then the rest in
the order given.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

Decl = Dict[str, Any]


class Unrealizable(ValueError):
    """The declaration cannot be booted, by rule."""


BUILTIN: Dict[str, Decl] = {
    # The default: a canonical, two people. Bob also dials Alice directly
    # (their pair room's rows ride that link; see `pair-via-canonical`).
    "pair": {"nodes": [
        {"id": "canonical", "canonical": True, "claim": True},
        {"id": "alice"},
        {"id": "bob", "dial": ["alice"]},
    ]},
    # The two people reach each other ONLY through the canonical.
    "pair-via-canonical": {"nodes": [
        {"id": "canonical", "canonical": True, "claim": True},
        {"id": "alice"},
        {"id": "bob"},
    ]},
    # Two people who CANNOT dial each other (`hidden`: no dial hint in their
    # route or codes, as behind NAT): their link crosses the canonical, so it
    # is the one a direct link is proposed on. `pair-via-canonical` on one
    # host is not that: the 127.0.0.1 hint connects and they are neighbours.
    "pair-hidden-via-canonical": {"nodes": [
        {"id": "canonical", "canonical": True, "claim": True},
        {"id": "alice", "hidden": True},
        {"id": "bob", "hidden": True},
    ]},
    # The same, and bob's one link to the mesh runs through a proxy the
    # harness can cut (`droppable`): a phone whose network comes and goes.
    "pair-hidden-droppable": {"nodes": [
        {"id": "canonical", "canonical": True, "claim": True},
        {"id": "alice", "hidden": True},
        {"id": "bob", "hidden": True, "droppable": True},
    ]},
    # The seat's shape: the canonical first, loaded by the `churn` stage; the
    # two people start only at the `arrive` stage, so they meet a full seat.
    "seat-pair": {"nodes": [
        {"id": "canonical", "canonical": True, "claim": True},
        {"id": "alice", "late": True},
        {"id": "bob", "late": True},
    ]},
    # No canonical: the proven 0.6 two-node recipe (Bob dials Alice).
    "pair-direct": {"nodes": [
        {"id": "alice"},
        {"id": "bob", "dial": ["alice"]},
    ]},
    # Two canonicals that dial each other; the people bootstrap to both.
    "pair-two-canonicals": {"nodes": [
        {"id": "canonical-1", "canonical": True, "claim": True},
        {"id": "canonical-2", "canonical": True, "claim": True, "dial": ["canonical-1"]},
        {"id": "alice"},
        {"id": "bob", "dial": ["alice"]},
    ]},
    # CODES ONLY: no canonical, nobody dials anybody. The only link between
    # the people's nodes is the contact code each gives the other (the
    # address the code carries). Eric 12-05: peer to peer must work by code
    # exchange alone while the canonical has not rolled.
    "pair-codes-only": {"nodes": [
        {"id": "alice"},
        {"id": "bob"},
    ]},
    # A NEW DEVICE on its first run: unclaimed, no bootstrap; the owner's
    # add-device code is its only way to the owner's node.
    "new-device": {"nodes": [
        {"id": "alice"},
        {"id": "phone", "claim": False},
    ]},
    # The field's shape (2026-12-09): the OWNER is a phone behind NAT (no dial
    # hint in its code), the new device is a fresh install; the only path
    # between them is the canonical both bootstrap to.
    "new-device-hidden-owner": {"nodes": [
        {"id": "canonical", "canonical": True, "claim": True},
        {"id": "alice", "hidden": True},
        {"id": "phone", "claim": False},
    ]},
    # An owner WITH a chat adds a device: two people on codes, and an unclaimed
    # first-run node the first of them adds.
    "pair-plus-device": {"nodes": [
        {"id": "alice"},
        {"id": "bob"},
        {"id": "phone", "claim": False},
    ]},
    # A seat-like node and a new node that dials it and is claimed at
    # federation scope from first run (as agent 3.0's setup does).
    "dial-fresh": {"nodes": [
        {"id": "alice"},
        {"id": "phone", "claim": False, "dial": ["alice"]},
    ]},
    "trio-codes-only": {"nodes": [
        {"id": "alice"},
        {"id": "bob"},
        {"id": "carol"},
    ]},
    # Two agent homes (the fold) that reach each other only through the
    # canonical: the agent's cross-NAT pair (#944), on one host.
    "fold-pair-via-canonical": {"nodes": [
        {"id": "canonical", "canonical": True, "claim": True},
        {"id": "alice", "fold": True},
        {"id": "bob", "fold": True},
    ]},
    # Agent 3.0's fold: Alice is a binary node, Bob boots as the agent does.
    "fold-pair": {"nodes": [
        {"id": "canonical", "canonical": True, "claim": True},
        {"id": "alice"},
        {"id": "bob", "dial": ["alice"], "fold": True},
    ]},
}


def load(spec: str) -> Decl:
    """A built-in name, or a .json/.yaml/.yml path."""
    if spec in BUILTIN:
        t = json.loads(json.dumps(BUILTIN[spec]))
        t.setdefault("name", spec)
    else:
        path = Path(spec)
        if not path.is_file():
            raise Unrealizable(f"no built-in topology {spec!r} ({', '.join(BUILTIN)}) and no file at {path}")
        text = path.read_text(encoding="utf-8")
        if path.suffix == ".json":
            t = json.loads(text)
        else:
            import yaml  # only a YAML file needs it
            t = yaml.safe_load(text)
        t = t.get("topology", t)
        t.setdefault("name", path.stem)
    check(t)
    return t


def check(t: Decl) -> None:
    nodes = t.get("nodes")
    if not isinstance(nodes, list) or not nodes:
        raise Unrealizable("a topology needs a non-empty `nodes` list")
    ids = [n.get("id") for n in nodes]
    if any(not isinstance(i, str) or not i for i in ids) or len(set(ids)) != len(ids):
        raise Unrealizable(f"node ids must be unique non-empty strings: {ids}")
    for n in nodes:
        unknown = set(n) - {"id", "canonical", "claim", "dial", "fold", "late", "hidden", "droppable", "wired"}
        if unknown:
            raise Unrealizable(f"{n['id']}: unknown keys {sorted(unknown)}")
    order = [n["id"] for n in boot_order(t)]
    for n in nodes:
        for d in n.get("dial", []):
            if d not in ids:
                raise Unrealizable(f"{n['id']} dials {d!r}, which is not a node")
            if order.index(d) >= order.index(n["id"]):
                raise Unrealizable(f"{n['id']} dials {d!r}, which boots after it (canonicals first, then in order)")
        if n.get("canonical") and n.get("fold"):
            raise Unrealizable(f"{n['id']}: a canonical boots the binary, not the fold")


def boot_order(t: Decl) -> List[Decl]:
    nodes = [{"canonical": False, **n} for n in t["nodes"]]
    return [n for n in nodes if n["canonical"]] + [n for n in nodes if not n["canonical"]]


def roll_order(t: Decl) -> List[str]:
    """The order a roll replaces binaries: the canonical(s) FIRST, then the
    rest, each in boot order."""
    return [n["id"] for n in boot_order(t)]
