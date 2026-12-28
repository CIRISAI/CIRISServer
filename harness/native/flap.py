"""A link the harness can drop: a TCP forwarder between a node and the
address it dials.

A node's link to the mesh is one TCP connection to its bootstrap address.
`LinkProxy` listens on a local port and forwards every connection to the real
address, so the harness can cut the link (`drop`) the way a phone's network
does: every live connection is closed at once and new ones are refused for
`hold` seconds. No root, no firewall rule; the node sees a peer that went away
and redials.

    p = LinkProxy(("127.0.0.1", 4600), port=4700)   # node dials 127.0.0.1:4700
    p.drop(hold=20)                                  # link gone for 20 s
    p.close()
"""
from __future__ import annotations

import socket
import threading
import time
from typing import List, Tuple


class LinkProxy:
    def __init__(self, target: Tuple[str, int], port: int, host: str = "127.0.0.1", source: str = "") -> None:
        self.target = target
        # `source`: the local address the forwarded connection leaves from
        # (mesh.Node's loopback door to a node bound to a LAN address).
        self.source = source
        self.host, self.port = host, port
        self._lock = threading.Lock()
        self._conns: List[socket.socket] = []
        self._refuse_until = 0.0
        self._closed = False
        self.drops = 0
        self.accepted = 0
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind((host, port))
        self._srv.listen(16)
        threading.Thread(target=self._accept, name=f"link-proxy-{port}", daemon=True).start()

    @property
    def address(self) -> str:
        return f"{self.host}:{self.port}"

    def _accept(self) -> None:
        while not self._closed:
            try:
                c, _ = self._srv.accept()
            except OSError:
                return
            if time.monotonic() < self._refuse_until:
                self._shut(c)
                continue
            try:
                u = socket.create_connection(self.target, timeout=5,
                                             source_address=(self.source, 0) if self.source else None)
            except OSError:
                self._shut(c)
                continue
            u.settimeout(None)
            with self._lock:
                self._conns += [c, u]
                self.accepted += 1
            for a, b in ((c, u), (u, c)):
                threading.Thread(target=self._pump, args=(a, b), daemon=True).start()

    def _pump(self, src: socket.socket, dst: socket.socket) -> None:
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        for s in (src, dst):
            self._shut(s)
        with self._lock:
            self._conns = [s for s in self._conns if s not in (src, dst)]

    @staticmethod
    def _shut(s: socket.socket) -> None:
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            s.close()
        except OSError:
            pass

    def drop(self, hold: float = 0.0) -> int:
        """Close every live connection now and refuse new ones for `hold`
        seconds. Returns how many connections were cut."""
        with self._lock:
            self._refuse_until = time.monotonic() + hold
            cut, self._conns = self._conns, []
            self.drops += 1
        for s in cut:
            self._shut(s)
        return len(cut) // 2

    def live(self) -> int:
        with self._lock:
            return len(self._conns) // 2

    def close(self) -> None:
        self._closed = True
        self.drop()
        try:
            self._srv.close()
        except OSError:
            pass
