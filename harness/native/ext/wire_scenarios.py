"""The wire layer in a running mesh (harness/native/wire.py).

`wire_view`: a canonical and two people, every node hidden and every link a
wire, so the only way one node reaches another is through a forwarder the
harness owns. After a pair chat: (a) every node-to-node TCP socket is one
end of a wire connection and the kernel's byte counters for it equal the
wire's (`wire.interposition`), and no direct UDP path formed; (b) a burst of
messages from A to B shows on A's uplink and on B's downlink in
`<work>/wire.jsonl`, above the same links' bytes over an idle window of the
same length.

`wire_impair`: the same mesh; A's uplink is capped (250 kbit/s, 100 ms) while
A writes a 200 KB room file and B pulls it, and a burst of messages crosses.
The wire's measured rate on that link stays under the cap, and the mesh
still delivers.

In this topology the two people's nodes punch a direct UDP path after the
contact is accepted (each probes the canonical's facilitator through its
wire), and the pair room's traffic moves onto it; the wires map that path
(wire.UdpSwitch), so it is logged ("path": "punched") and impaired with the
sender's uplink. The checks count a node's uplink and downlink over every
wire, TCP and punched UDP.

`wire_shaped` turns shaping on in every home (the first-run choice) and
reports how the records are sized per link.

A wired mesh cannot be `--keep`: its wires live in the harness process.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import time
from typing import Any, Dict, List

from ..mesh import MeshError, Node, wait_for
from ..scenarios import Ctx, _linked_to, _people, _reads, deliver
from .. import wire as wl

TOPOLOGIES: Dict[str, Any] = {
    # Every node hidden (no dial hint anywhere, so nobody dials anybody by
    # hint) and every dial a wire: each person reaches the mesh only through
    # its wire to the canonical.
    "wired-pair-hidden": {"nodes": [
        {"id": "canonical", "canonical": True, "claim": True, "hidden": True, "wired": True},
        {"id": "alice", "hidden": True, "wired": True},
        {"id": "bob", "hidden": True, "wired": True},
    ]},
}


def _wire(ctx: Ctx, n: Node) -> wl.WireLink:
    ws = ctx.mesh.wires.get(n.name) or []
    if not ws:
        raise MeshError(f"{n.name} has no wire in this topology (use wired-pair-hidden)")
    return ws[0]


def _records(ctx: Ctx) -> List[Dict[str, Any]]:
    ctx.mesh.wire_log.flush()
    return wl.read_log(ctx.mesh.wire_log.path)


def _host(n: Node) -> Dict[str, Any]:
    st, m = n.api("GET", "/v1/federation/metrics", token=None)
    d = (m or {}).get("data") or {}
    tot = d.get("metrics_totals") or {}
    return {"direct_links": (d.get("host") or {}).get("direct_links"),
            "media_links": (d.get("host") or {}).get("media_links"),
            "direct_tokens": {k: v for k, v in tot.items() if k.startswith("direct_")}}


def stage_wire_interposition(ctx: Ctx) -> None:
    """No node-to-node byte off the wires, now. TCP: wire.interposition
    matches every mesh socket to a wire connection and compares the kernel's
    counters with the wire's. UDP: every node UDP socket other than its
    facilitator ports is a direct-link socket the wires map (it reached its
    facilitator through a wire), so the only address its peers learn and
    punch is the wire's mapping."""
    tag = f"wire:interposition{ctx.values.get('wire_pass', '')}"
    ctx.values["wire_pass"] = ctx.values.get("wire_pass", 1) + 1
    got = wl.interposition(ctx.mesh)
    rs = _records(ctx)
    punched = {}
    for r in rs:
        if r.get("path") == "punched" and r.get("ev") == "data" and r.get("side") == "in":
            punched[r["link"]] = punched.get(r["link"], 0) + r.get("n", 0)
    hosts = {n.name: _host(n) for n in ctx.mesh.nodes.values()}
    ctx.step(tag, proves="every node-to-node TCP socket is one end of a wire connection, the kernel's bytes "
             "for it equal the wire's, and every direct-link UDP socket is mapped by a wire",
             matched=got["matched"], wire_connections=got["wire_connections"], per_node=got["per_node"],
             bypass=got["bypass"], mismatch=got["mismatch"], udp_sockets=got["udp_other"],
             punched_bytes=punched, direct_links={k: v["direct_links"] for k, v in hosts.items()},
             direct_tokens={k: v["direct_tokens"] for k, v in hosts.items() if v["direct_tokens"]})
    if not got["ok"]:
        ctx.step.fail(f"{tag}_NOT", "a node holds a mesh socket that is not a wire connection, or the "
                      "kernel's bytes for one differ from the wire's", list(ctx.mesh.nodes.values()),
                      r"dial|link|direct", bypass=got["bypass"], mismatch=got["mismatch"])
    if got["udp_unmapped"]:
        ctx.step.fail(f"{tag}:udp_NOT", "a node holds a UDP socket no wire maps: a direct path on it may not "
                      "cross a wire", list(ctx.mesh.nodes.values()), r"direct link|punch|facilitat",
                      udp_unmapped=got["udp_unmapped"])


def _burst(ctx: Ctx, a: Node, b: Node, room: str, count: int, tag: str) -> Dict[str, Any]:
    """`count` messages from a to b; the window from the first send to the
    last open on b (monotonic), and how long."""
    texts = [f"{tag} {i} {os.urandom(4).hex()}" for i in range(count)]
    t0 = time.monotonic()
    for t in texts:
        st, body = a.say(room, t)
        if st >= 300:
            ctx.step.fail(f"{tag}:send_NOT", "the sender refused a message", [a], r"chat|room", status=st,
                          body=str(body)[:200])
            raise MeshError(f"send {st}")
    try:
        wait_for(f"{b.name} to open all {count}", lambda: all(_reads(b, room, t) for t in texts) or None,
                 ctx.args.arrive_wait, every=0.5)
    except MeshError:
        opened = sum(1 for t in texts if _reads(b, room, t))
        ctx.step.fail(f"{tag}:arrive_NOT", f"only {opened} of {count} messages opened on the receiver",
                      [a, b], r"room|deliver|chat")
        raise
    return {"t0": t0, "t1": time.monotonic(), "secs": round(time.monotonic() - t0, 2)}


def stage_wire_burst(ctx: Ctx) -> None:
    """A burst of messages A → B: on A's wire (fwd) and on B's wire (rev),
    above the same links over an idle window of the same length."""
    a, b = _people(ctx, 2)
    room = ctx.values.get("room")
    if not room:
        raise MeshError("wire_burst follows a chat stage (no room)")
    wa, wb = _wire(ctx, a), _wire(ctx, b)
    count = int(ctx.values.get("wire_burst", 20))
    w = _burst(ctx, a, b, room, count, "wire_burst")
    span = w["t1"] - w["t0"]
    # The idle window: the same length, right after the burst settled.
    time.sleep(2)
    i0 = time.monotonic()
    time.sleep(span)
    i1 = time.monotonic()
    rs = _records(ctx)
    busy = wl.per_link(rs, w["t0"], w["t1"])
    idle = wl.per_link(rs, i0, i1)
    a_up, b_down = wl.node_bytes(rs, a.name, "up", w["t0"], w["t1"]), wl.node_bytes(rs, b.name, "down", w["t0"], w["t1"])
    a_idle, b_idle = wl.node_bytes(rs, a.name, "up", i0, i1), wl.node_bytes(rs, b.name, "down", i0, i1)
    first = min((r["m"] for r in wl.node_records(rs, a.name, "up", "in") if r["m"] >= w["t0"]), default=None)
    ctx.step("wire:burst", proves="the message burst shows on A's uplink and on B's downlink, above an idle "
             "window of the same length", messages=count, secs=w["secs"], busy=busy, idle=idle,
             a_uplink=a_up, a_uplink_idle=a_idle, b_downlink=b_down, b_downlink_idle=b_idle,
             first_byte_on_a_uplink_ms=round((first - w["t0"]) * 1000) if first else None,
             path="punched (direct UDP)" if any("punched" == r.get("path") for r in rs
                                                if w["t0"] <= r["m"] <= w["t1"]) else "through the canonical")
    # Each message is a sealed row of well over 100 bytes on each hop.
    need = count * 100
    if a_up - a_idle < need or b_down - b_idle < need:
        ctx.step.fail("wire:burst_NOT", f"the burst is not on the links it must cross (A's uplink and B's "
                      f"downlink, each at least {need} bytes over idle)", [a, b], r"room|deliver",
                      a_uplink=a_up, a_idle=a_idle, b_downlink=b_down, b_idle=b_idle)


def stage_wire_impair(ctx: Ctx) -> None:
    """A's uplink capped at 250 kbit/s with 100 ms: a 200 KB room file and a
    burst of messages cross; the wire's rate on the link stays under the cap."""
    a, b = _people(ctx, 2)
    room = ctx.values.get("room")
    if not room:
        raise MeshError("wire_impair follows a chat stage (no room)")
    wa = _wire(ctx, a)
    kbit = float(ctx.values.get("wire_cap_kbit", 250))
    delay = float(ctx.values.get("wire_delay_ms", 100))
    wa.impair(rate_kbit=kbit, delay_ms=delay, direction="fwd")
    # A's direct UDP path (if one forms) is mapped by this same wire, so its
    # uplink cap covers A's TCP link to the canonical and the punched path.
    ctx.step("wire:impair", link=wa.name, direction="fwd", rate_kbit=kbit, delay_ms=delay)
    data = os.urandom(int(ctx.values.get("wire_file_bytes", 200_000)))
    digest = hashlib.sha256(data).hexdigest()
    t0 = time.monotonic()
    st, up = a.api("POST", f"/v1/chat/{room}/files", {"name": "wire.bin",
                                                      "data_base64": base64.b64encode(data).decode()})
    fid = (up or {}).get("attestation_id") if isinstance(up, dict) else None
    if st != 201 or not fid:
        ctx.step.fail("wire:file_upload_NOT", "the room file was not written", [a], r"file|blob", status=st)
        raise MeshError(f"upload {st}")
    try:
        got = wait_for(f"{b.name} to pull the file", lambda: (lambda r: r if r[0] == 200 else None)(
            b.api("GET", f"/v1/chat/{room}/files/{fid}")), ctx.args.arrive_wait, every=1)
        same = got[1].get("sha256") == digest
    except MeshError:
        same = None
    t1 = time.monotonic()
    rs = _records(ctx)
    up = wl.node_records(rs, a.name, "up", "out")
    tp = wl.throughput(up, f"{a.name}:up", "fwd", "out", t0, t1)
    peak = wl.peak_rate([r for r in up if t0 <= r["m"] <= t1], f"{a.name}:up", "fwd", window=2.0)
    by_link = wl.per_link(rs, t0, t1, side="out")
    ctx.step("wire:file_capped", proves=f"a {len(data):,}-byte room file crosses A's capped uplink, and the "
             "wire's rate on it stays under the cap", same=same, secs=round(t1 - t0, 1),
             uplink_bytes=tp["bytes"], uplink_kbit_s=tp["kbit_s"], peak_2s_kbit_s=peak, cap_kbit_s=kbit,
             by_link=by_link, udp_lost=sum(1 for r in rs if r.get("ev") == "lost" and t0 <= r["m"] <= t1),
             floor_secs=round(len(data) * 8 / 1000 / kbit, 1))
    if not same:
        ctx.step.fail("wire:file_capped_NOT", "the room file never opened on B through the capped link", [a, b],
                      r"blob|file|bulk")
    if peak is None or peak > kbit * 1.10 or tp["bytes"] < len(data):
        ctx.step.fail("wire:cap_NOT", "the wire's measured rate exceeded the cap, or the file's bytes did not "
                      "cross A's uplink", [a], r"blob|file", peak=peak, bytes=tp["bytes"])
    w = _burst(ctx, a, b, room, 10, "wire_impair_burst")
    ctx.step("wire:burst_capped", proves="messages still cross with A's uplink capped", messages=10, secs=w["secs"])
    wa.clear()
    w = _burst(ctx, a, b, room, 10, "wire_cleared_burst")
    ctx.step("wire:burst_cleared", proves="after clear() messages cross", messages=10, secs=w["secs"])


def stage_wire_shaped(ctx: Ctx) -> None:
    """Turn shaping on (the first-run choice, kept in <home>/setup_options.json
    and read at mesh start) on every node, restart the mesh on the same
    homes and wires, send a burst each way, sit idle, and report how the
    wire's records are sized: whether a shaped link's cells show as one
    record per cell."""
    a, b = _people(ctx, 2)
    room = ctx.values.get("room")
    if not room:
        raise MeshError("wire_shaped follows a chat stage (no room)")
    position = str(ctx.values.get("wire_shaping", os.environ.get("HARNESS_WIRE_SHAPING", "offering")))
    order = list(ctx.mesh.nodes.values())
    for n in reversed(order):
        n.stop()
    for n in order:
        (n.home / "setup_options.json").write_text(json.dumps(
            {"announce": not n.canonical, "shaping": position, "relay": True, "anonymous": False}))
    mark = time.monotonic()
    for n in order:
        n.start(health_timeout=ctx.args.ready_wait)
        n.login()
    shaped_lines = {n.name: [line[-220:] for line in n.grep(r"(?i)shap")[-3:]] for n in order}
    ctx.step("wire:shaped_restart", proves="every node restarted with the shaping choice kept",
             position=position, log=shaped_lines)
    for x, y in ((a, b), (b, a)):
        wait_for(f"{x.name} linked to {y.name} again", lambda x=x, y=y: _linked_to(x, y), ctx.args.arrive_wait)
    for src, dst in ((a, b), (b, a)):
        deliver(ctx, src, dst, room, f"{src.name} to {dst.name} shaped {os.urandom(3).hex()}",
                ctx.args.arrive_wait, label=":shaped")
    idle = float(ctx.values.get("wire_shaped_idle", 20))
    i0 = time.monotonic()
    time.sleep(idle)
    i1 = time.monotonic()
    rs = [r for r in _records(ctx) if r["m"] >= mark]
    links = sorted({r["link"] for r in rs if r.get("ev") == "data"})
    report = {}
    for lk in links:
        mine = [r for r in rs if r["link"] == lk]
        tcp = wl.chunk_report(mine, size=0)
        udp: Dict[int, int] = {}
        for r in mine:
            if r.get("proto") == "udp" and r.get("ev") == "data" and r.get("side") == "in":
                udp[r["n"]] = udp.get(r["n"], 0) + 1
        idle_bytes = wl.per_link(mine, i0, i1).get(lk, {})
        report[lk] = {"tcp_in_records": tcp["records"], "tcp_top_sizes": tcp["top"],
                      "udp_top_sizes": sorted(udp.items(), key=lambda kv: -kv[1])[:6],
                      "idle_bytes": idle_bytes, "idle_secs": round(i1 - i0, 1)}
    tokens = {}
    for n in order:
        st, m = n.api("GET", "/v1/federation/metrics", token=None)
        tot = ((m or {}).get("data") or {}).get("metrics_totals") or {}
        tokens[n.name] = {k: v for k, v in tot.items() if "shap" in k or "cell" in k or "cover" in k}
    ctx.step("wire:shaped_sizes", proves="how the wire's records are sized on each link after shaping is on "
             "(a shaped link writes one 1400-byte cell per write)", links=report, shaping_tokens=tokens)


def stage_wire_mark(ctx: Ctx) -> None:
    """Mark the wire log: `wire_since` reports what crossed after this."""
    ctx.values["wire_mark"] = time.monotonic()
    ctx.step("wire:mark")


def stage_wire_since(ctx: Ctx) -> None:
    """Bytes per link and path since `wire_mark` (TCP, and punched UDP), and
    the datagram sizes on each punched path."""
    m0 = float(ctx.values.get("wire_mark", 0.0))
    rs = [r for r in _records(ctx) if r["m"] >= m0]
    links: Dict[str, Dict[str, Any]] = {}
    for r in rs:
        if r.get("ev") != "data" or r.get("side") != "in":
            continue
        key = f"{r['link']} {r['proto']}{' punched' if r.get('path') == 'punched' else ''}"
        d = links.setdefault(key, {"fwd": 0, "rev": 0, "records": 0, "sizes": {}})
        d[r["dir"]] += r.get("n", 0)
        d["records"] += 1
        if r["proto"] == "udp":
            d["sizes"][r["n"]] = d["sizes"].get(r["n"], 0) + 1
    for d in links.values():
        d["sizes"] = sorted(d["sizes"].items(), key=lambda kv: -kv[1])[:6]
    lost = sum(1 for r in rs if r.get("ev") == "lost")
    ctx.step("wire:since_mark", proves="which wire, and which path on it, carried the bytes since the mark",
             secs=round(time.monotonic() - m0, 1), links=links, lost=lost,
             media_links={n.name: _host(n)["media_links"] for n in ctx.mesh.nodes.values()},
             direct_links={n.name: _host(n)["direct_links"] for n in ctx.mesh.nodes.values()})


STAGES = {
    "wire_mark": stage_wire_mark,
    "wire_since": stage_wire_since,
    "wire_interposition": stage_wire_interposition,
    "wire_burst": stage_wire_burst,
    "wire_impair": stage_wire_impair,
    "wire_shaped": stage_wire_shaped,
}

SCENARIOS = {
    "wire_view": ("wired-pair-hidden", ["boot", "claim", "contact_request", "codes_chat", "wire_interposition",
                                        "wire_burst", "wire_interposition"]),
    "wire_impair": ("wired-pair-hidden", ["boot", "claim", "contact_request", "codes_chat", "wire_impair",
                                          "wire_interposition"]),
    # A call of two (relay_cost: 15 s of video, then of voice, A -> B) on the
    # wired mesh: which wire and which path carried the media.
    "wire_call": ("wired-pair-hidden", ["boot", "claim", "contact_request", "codes_chat", "wire_mark", "relay_cost",
                                        "wire_since", "wire_interposition"]),
    "wire_shaped": ("wired-pair-hidden", ["boot", "claim", "contact_request", "codes_chat", "wire_shaped",
                                          "wire_interposition"]),
}

PLANS = {
    "wire_mark": "mark the wire log",
    "wire_since": "bytes per wire and path (TCP or punched UDP) since the mark",
    "wire_shaped": "shaping on every node (setup_options.json, restart on the same wires); a message each way, "
                   "then idle; how the wire's records are sized per link",
    "wire_interposition": "every node-to-node TCP socket is one end of a wire connection and the kernel's "
                          "byte counters for it equal the wire's; no direct UDP path",
    "wire_burst": "20 messages A -> B: the burst shows on A's uplink and B's downlink in wire.jsonl, above an "
                  "idle window of the same length",
    "wire_impair": "A's uplink capped (250 kbit/s, 100 ms): a 200 KB room file reaches B and the wire's rate "
                   "stays under the cap; messages cross capped and after clear()",
}
