"""A FIELD PEER: one real node, kept running, that a real device can talk to.

    python3 -m harness.native peer up --binary B --work W --name "Ada Test"
    python3 -m harness.native peer code   --work W          # this person's contact code
    python3 -m harness.native peer add    --work W --code CODE_OR_KEY_ID
    python3 -m harness.native peer chat   --work W --with PERSON_KEY_ID
    python3 -m harness.native peer accept --work W [--room ROOM]
    python3 -m harness.native peer say    --work W --room ROOM --text "hello"
    python3 -m harness.native peer name   --work W --name "New Name"
    python3 -m harness.native peer status --work W
    python3 -m harness.native peer down   --work W

What it is for: a check that needs a second PERSON on a given server build
(a contact's name, a chat, a call ring) when the first person is a phone or a
desktop app, not another harness node. The scenarios prove node against node
on loopback; this puts one of those nodes on the LAN and hands it to you.

How it stays apart from every other node on this machine:
- its own `--home` under `--work` (`<work>/peer/home`). A node's keys are
  `<home>/identity/…` and its store `<home>/data/…`; nothing is shared with
  another home, so any number of nodes run side by side.
- its own port pair from 4600–4799 (mesh on `p`, read API on `p + 1`).
- `--bootstrap none` unless `--production-mesh` is passed: it dials nobody,
  and is linked only by a contact code that carries its address.

How a device reaches it: the mesh listens on this machine's LAN address
(`--host`, found automatically), which the node writes into its contact code
as the dial hint. A device on the same network adds the code and dials it.
A device elsewhere needs `--production-mesh` (the node then starts with no
`--bootstrap`, so it dials the release's own canonicals and can be relayed).
That puts a throwaway identity on the production mesh: do it only when asked.

The owner's session token is kept in `<work>/peer/token` (mode 600), never in
`peer.json`, and is never printed.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .mesh import PORT_HI, PORT_LO, MeshError, Node, http, port_pair_free, wait_for

STATE = "peer.json"


def lan_address() -> str:
    """This machine's address on the network its default route uses. No
    packet is sent: a UDP socket is only pointed at a public address."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.0.2.1", 9))
            return s.getsockname()[0]
        except OSError:
            return "127.0.0.1"


def _state_path(work: Path) -> Path:
    return work / STATE


def _save(work: Path, n: Node, extra: Dict[str, Any]) -> None:
    st = {"name": n.name, "binary": str(n.binary), "home": str(n.home), "host": n.host, "port": n.port,
          "log": str(n.log_path), "dial": n.dial, "production_mesh": n.production_mesh,
          "person": n.person, "node_key_id": n.node_key_id, **extra}
    n.write_token()
    p = _state_path(work)
    p.touch(mode=0o600, exist_ok=True)
    p.chmod(0o600)
    p.write_text(json.dumps(st, indent=1), encoding="utf-8")


def _load(work: Path) -> Dict[str, Any]:
    p = _state_path(work)
    if not p.is_file():
        raise MeshError(f"no field peer under {work}: run `peer up --work {work}` first")
    return json.loads(p.read_text(encoding="utf-8"))


def _node(st: Dict[str, Any]) -> Node:
    n = Node(name="peer", binary=Path(st["binary"]), home=Path(st["home"]), port=int(st["port"]),
             log_path=Path(st["log"]), dial=list(st.get("dial") or []), env={"RUST_LOG": "info"},
             host=st["host"], production_mesh=bool(st.get("production_mesh")))
    # A `peer.json` written before CIRISServer#977 still carries the token;
    # the next save drops it.
    n.token = n.read_token() or st.get("token", "")
    n.person, n.node_key_id = st.get("person", ""), st.get("node_key_id", "")
    return n


def _pid(work: Path) -> Optional[int]:
    f = work / "peer" / "pid"
    try:
        pid = int(f.read_text().strip())
        os.kill(pid, 0)
        return pid
    except (OSError, ValueError):
        return None


def _free_port(host: str) -> int:
    for p in range(PORT_LO, PORT_HI, 2):
        if port_pair_free(p, host):
            return p
    raise MeshError(f"no free port pair in {PORT_LO}–{PORT_HI}")


def _session(n: Node) -> None:
    """A live owner session: the kept token if the node still takes it, else
    a fresh one (`ciris-server login`)."""
    if n.token and n.api("GET", "/v1/auth/me")[0] == 200:
        return
    n.login()


def _short(key: Optional[str]) -> Optional[str]:
    return key.rsplit(":", 1)[-1][:8] + "…" if key else key


def _code(n: Node) -> Dict[str, Any]:
    st, body = n.api("GET", "/v1/self/contact-code")
    body = body if isinstance(body, dict) else {}
    nodes = body.get("included_nodes") or []
    return {"status": st, "code": body.get("code"),
            "dial_hints": sum(int(x.get("dial_hints") or 0) for x in nodes),
            "reachable_without_directory": body.get("reachable_without_directory")}


def up(a: argparse.Namespace) -> Dict[str, Any]:
    work = a.work.resolve()
    if _state_path(work).is_file():
        st = _load(work)
        n = _node(st)
        if a.binary:
            n.binary = a.binary.resolve()  # the same home on another build
        started = None
        if _pid(work) is None:
            started = n.start()
        _session(n)
    else:
        if not a.binary:
            raise MeshError("peer up needs --binary the first time")
        binary = a.binary.resolve()
        if not binary.is_file():
            raise MeshError(f"no binary at {binary}")
        host = a.host or lan_address()
        if host.startswith("127.") and not a.host:
            raise MeshError("no LAN address found; pass --host (a device cannot dial loopback)")
        port = a.port or _free_port(host)
        dial = [x for x in (a.bootstrap or "").split(",") if x and x != "none"]
        n = Node(name="peer", binary=binary, home=work / "peer" / "home", port=port,
                 log_path=work / "peer" / "node.log", dial=dial, env={"RUST_LOG": "info"},
                 host=host, production_mesh=a.production_mesh)
        started = n.start()
        n.claim()
    n.node_code()
    out: Dict[str, Any] = {"started_secs": started, "binary": str(n.binary), "home": str(n.home),
                           "mesh": n.transport, "read_api": f"http://{n.host}:{n.port + 1}", "person": n.person, "node": n.node_key_id,
                           "bootstrap": "the release's own (production mesh)" if n.production_mesh
                           else (",".join(n.dial) or "none")}
    if not a.no_announce:
        # The owner's first-run step: their ownership of this node becomes
        # readable by a contact's node. With no bootstrap it goes no further
        # than the nodes this one is linked to.
        st, body = n.api("POST", "/v1/federation/announce", {})
        out["announce"] = st
    if a.name:
        st, body = n.api("PUT", "/v1/self/name", {"display_name": a.name})
        out["name_set"] = {"status": st, "display_name": (body or {}).get("display_name") if isinstance(body, dict) else None}
    out["self_name"] = n.api("GET", "/v1/self/name")[1]
    out["contact_code"] = _code(n)
    _save(work, n, {})
    return out


def _live(a: argparse.Namespace) -> Node:
    work = a.work.resolve()
    n = _node(_load(work))
    if _pid(work) is None:
        raise MeshError(f"the field peer under {work} is not running: `peer up --work {work}`")
    _session(n)
    _save(work, n, {})
    return n


def code(a: argparse.Namespace) -> Dict[str, Any]:
    n = _live(a)
    nc = n.node_code()
    return {"person": n.person, "contact_code": _code(n),
            "node_code": nc.get("contact_code"), "node": nc.get("key_id")}


def add(a: argparse.Namespace) -> Dict[str, Any]:
    """Add a person by their contact code, or by key id (an add back)."""
    n = _live(a)
    st, body = n.api("POST", "/v1/contacts", {"key_id": a.code.strip()})
    body = body if isinstance(body, dict) else {"body": body}
    return {"status": st, "identity": body.get("identity"), "node": body.get("node"),
            "device_rows_addressed": body.get("device_rows_addressed"),
            "reason": body.get("device_rows_not_addressed_reason"),
            "refusal": body.get("reason_id") or body.get("error")}


def chat(a: argparse.Namespace) -> Dict[str, Any]:
    n = _live(a)
    st, body = n.api("POST", "/v1/chat", {"key_id": getattr(a, "with")})
    body = body if isinstance(body, dict) else {"body": body}
    return {"status": st, "room": body.get("community_id"), "invitation_left": bool(body.get("invitation_id")),
            "invitation_refused": body.get("invitation_refused"), "refusal": body.get("reason_id")}


def _invites(n: Node) -> List[Dict[str, Any]]:
    st, body = n.api("GET", "/v1/self/invites")
    rows = (body or {}).get("invites") if isinstance(body, dict) else None
    return rows if isinstance(rows, list) else []


def accept(a: argparse.Namespace) -> Dict[str, Any]:
    """Accept one invitation (`--room`), or every one held."""
    n = _live(a)
    rooms = [a.room] if a.room else [i.get("group_id") or i.get("community_id") for i in _invites(n)]
    out = {}
    for r in filter(None, rooms):
        st, body = n.api("POST", f"/v1/self/invites/{r}/accept", {})
        out[r] = {"status": st, "body": str(body)[:200]}
    return {"accepted": out} if out else {"accepted": {}, "note": "no invitation is held"}


def say(a: argparse.Namespace) -> Dict[str, Any]:
    n = _live(a)
    st, body = n.say(a.room, a.text)
    return {"status": st, "body": body if st >= 300 else {k: (body or {}).get(k) for k in ("attestation_id", "fully_readable")}}


def name(a: argparse.Namespace) -> Dict[str, Any]:
    n = _live(a)
    st, body = n.api("PUT", "/v1/self/name", {"display_name": a.name or None})
    return {"status": st, "body": body}


def status(a: argparse.Namespace) -> Dict[str, Any]:
    """What this person sees: who they are, who they are linked to, their
    contacts and rooms by name, and each room's last words."""
    n = _live(a)
    st, peers = n.api("GET", "/v1/federation/peers")
    _, contacts = n.api("GET", "/v1/contacts")
    _, reqs = n.api("GET", "/v1/contacts/requests")
    _, rooms = n.api("GET", "/v1/communities")
    room_rows = (rooms or {}).get("communities") or (rooms or {}).get("rooms") or [] if isinstance(rooms, dict) else []
    out_rooms = []
    for r in room_rows:
        rid = r.get("community_id")
        msgs = [m for m in n.messages(rid) if m.get("body")][-a.last:] if rid else []
        out_rooms.append({
            "room": rid, "display_name": r.get("display_name"), "name": r.get("name"), "label": r.get("label"),
            "pair": r.get("is_pair_room"), "members": [
                {"display_name": m.get("display_name"), "person": _short(m.get("person")), "me": m.get("is_me")}
                for m in r.get("members") or []],
            "last": [{"from": m.get("author_name") or _short(m.get("author_person")), "mine": m.get("mine"),
                      "body": m.get("body"), "at": m.get("asserted_at")} for m in msgs]})
    return {
        "self": {"person": n.person, "name": n.api("GET", "/v1/self/name")[1], "node": n.node_key_id,
                 "mesh": n.transport, "version": (n.api("GET", "/health", token=None)[1] or {}).get("version")},
        "linked_nodes": json.dumps(peers).count('"key_id"') if st == 200 else None,
        "contacts": [{"display_name": c.get("display_name"), "given_name": c.get("given_name"),
                      "alias": c.get("alias"), "fed_id": c.get("fed_id"), "mutual": c.get("mutual"),
                      "chat": c.get("chat_community_id")} for c in ((contacts or {}).get("contacts") or [])],
        "contact_requests": (reqs or {}).get("requests") if isinstance(reqs, dict) else reqs,
        "invitations": _invites(n),
        "rooms": out_rooms,
    }


def down(a: argparse.Namespace) -> Dict[str, Any]:
    work = a.work.resolve()
    pid = _pid(work)
    if pid is None:
        return {"stopped": None, "note": "not running"}
    os.killpg(pid, signal.SIGTERM)
    try:
        wait_for("the field peer to exit", lambda: _pid(work) is None, 30, every=0.5)
    except MeshError:
        os.killpg(pid, signal.SIGKILL)
    (work / "peer" / "pid").unlink(missing_ok=True)
    return {"stopped": pid, "home_kept": str(work / "peer" / "home")}


ACTIONS = {"up": up, "code": code, "add": add, "chat": chat, "accept": accept, "say": say, "name": name,
           "status": status, "down": down}


def main(argv: List[str]) -> int:
    ap = argparse.ArgumentParser(prog="python3 -m harness.native peer", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=sorted(ACTIONS))
    ap.add_argument("--work", type=Path, required=True, help="this peer's directory (its home is <work>/peer/home)")
    ap.add_argument("--binary", type=Path, help="up: the ciris-server to run")
    ap.add_argument("--name", default="", help="up, name: the display name this person states")
    ap.add_argument("--host", default="", help="up: the address the mesh listens on (default: this machine's LAN address)")
    ap.add_argument("--port", type=int, default=0, help="up: the mesh port (read API on port + 1); default: a free pair")
    ap.add_argument("--bootstrap", default="none", help="up: host:port[,...] to dial, or none (default)")
    ap.add_argument("--production-mesh", action="store_true",
                    help="up: start with no --bootstrap, so the node dials the release's own canonicals. "
                         "Puts a throwaway identity on the production mesh: only when asked")
    ap.add_argument("--no-announce", action="store_true", help="up: skip the owner's announce")
    ap.add_argument("--code", default="", help="add: a contact code, or a person's key id")
    ap.add_argument("--with", default="", help="chat: the person's key id")
    ap.add_argument("--room", default="", help="accept, say: the room id")
    ap.add_argument("--text", default="", help="say: the words")
    ap.add_argument("--last", type=int, default=5, help="status: messages shown per room")
    a = ap.parse_args(argv)
    need = {"add": ["code"], "chat": ["with"], "say": ["room", "text"]}.get(a.action, [])
    missing = [f"--{k}" for k in need if not getattr(a, k)]
    if missing:
        ap.error(f"peer {a.action} needs {' '.join(missing)}")
    try:
        print(json.dumps(ACTIONS[a.action](a), indent=1, default=str))
        return 0
    except MeshError as e:
        print(json.dumps({"error": str(e)[:2000]}, indent=1))
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
