"""The ground truth a traffic stage writes beside the wire log, for `gpa.py`.

One JSON object per line in `<work>/truth.jsonl`; `t` is unix seconds
(time.time()), the clock `wire.jsonl`'s `t` uses. Records:

    {"t", "ev": "phase", "name": "idle"|"busy"|"saturated"|<any>|"end"}
        a phase lasts until the next mark; "end" closes the last one. Cover
        checks compare phases by name, so every idle stretch must be "idle".
    {"t", "ev": "send", "id", "src": <node>, "dst": <node or room>, "n": <payload bytes>}
    {"t", "ev": "recv", "id", "src": <sending node>, "dst": <node that received it>, "n"}
        one per receiving node; a room message has one send and a recv per member
        that opened it. `id` joins them; it must be unique per send.
    {"t", "ev": "hop", "id", "layer": 1|2|3, "relay": <node>}
        optional: an onion hop, when a node exposes its path.
    {"t", "ev": "layers", "layers": [[relays of layer 1], [layer 2], [layer 3]]}
        optional: the layer deal; else it is read off the hop records.
    {"t", "ev": "shape", "link": "<dialer>><listener>", "class": "server"|..., "rate": <B/s>}
        optional: the shaping class of a wire link (`rate` defaults from the class);
        without it the rate check has no expected rate.
    {"t", "ev": "param", "name": "mix_mean_s"|"hops"|..., "value": ...}
        optional: what the observer is assumed to know.

A traffic stage uses it like this:

    from ..truth import Truth
    truth = Truth(ctx.mesh.work)
    truth.shape("bob>canonical", "server")
    truth.phase("idle"); time.sleep(600)
    truth.phase("busy")
    for i in range(n):
        mid = f"m{i}"
        truth.send(mid, a.name, b.name, len(text))
        ...post the message...
        ...when B reads it: truth.recv(mid, a.name, b.name, len(text))
    truth.phase("end")

Standard library only; safe to call from several threads.
"""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any, List, Optional, Sequence


class Truth:
    def __init__(self, work: Path, name: str = "truth.jsonl") -> None:
        self.path = Path(work) / name
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def write(self, ev: str, t: Optional[float] = None, **fields: Any) -> dict:
        rec = {"t": time.time() if t is None else float(t), "ev": ev, **fields}
        line = json.dumps(rec, default=str) + "\n"
        with self._lock, self.path.open("a", encoding="utf-8") as f:
            f.write(line)
        return rec

    def phase(self, name: str, t: Optional[float] = None) -> dict:
        return self.write("phase", t, name=name)

    def send(self, id: str, src: str, dst: str, n: int, t: Optional[float] = None, **extra: Any) -> dict:
        return self.write("send", t, id=str(id), src=src, dst=dst, n=int(n), **extra)

    def recv(self, id: str, src: str, dst: str, n: int, t: Optional[float] = None, **extra: Any) -> dict:
        return self.write("recv", t, id=str(id), src=src, dst=dst, n=int(n), **extra)

    def hop(self, id: str, layer: int, relay: str, t: Optional[float] = None) -> dict:
        return self.write("hop", t, id=str(id), layer=int(layer), relay=relay)

    def layers(self, layers: Sequence[Sequence[str]], t: Optional[float] = None) -> dict:
        return self.write("layers", t, layers=[list(x) for x in layers])

    def shape(self, link: str, cls: str, rate: Optional[float] = None, t: Optional[float] = None) -> dict:
        extra = {} if rate is None else {"rate": float(rate)}
        return self.write("shape", t, link=link, **{"class": cls}, **extra)

    def param(self, name: str, value: Any, t: Optional[float] = None) -> dict:
        return self.write("param", t, name=name, value=value)

    def read(self) -> List[dict]:
        if not self.path.exists():
            return []
        return [json.loads(x) for x in self.path.read_text(encoding="utf-8").splitlines() if x.strip()]
