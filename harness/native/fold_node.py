#!/usr/bin/env python3
"""A harness node that boots the way agent 3.0 does on 0.6: the FOLD.

    <python with the 0.6 ciris_server wheel> -I harness/native/fold_node.py \
        --home H --listen 127.0.0.1:P --bootstrap a,b|none

On 0.6 the agent is the brain only (agent 2.24+ runs with
`CIRIS_EDGE_DISABLED=true`): the NODE owns the mesh and the identity. In one
Python process the agent

1. opens persist's `ciris_server.Engine` on the node's store, keyed by its
   federation alias (`CIRIS_AGENT_ID`, default `ciris-agent-bootstrap`), with
   `create_identity_if_missing=True` (CIRISAgent persistence/db/core.py);
2. calls `ciris_server.serve_with_python_adapter(adapter, home, alias)`,
   which composes the node on THAT open Engine (one pool) and serves the
   node's read API, proxying the brain's prefixes to the adapter's upstream
   (CIRISAgent runtime/node_fold.py, brain_adapter.py).

The adapter is the agent's own `BrainAdapter` when `HARNESS_AGENT_DIR` names
a CIRISAgent checkout importable from this Python; otherwise a stub with the
same 14 brain prefixes (FSD/SERVER_0_6_REV21_ADAPTER_MEMORY.md §1) whose
upstream is a local echo server. The first line printed names which.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BRAIN_PREFIXES = ["/v1/agent", "/v1/interact", "/v1/audit", "/v1/telemetry", "/v1/tools", "/v1/wa",
                  "/v1/tickets", "/v1/transparency", "/v1/scheduler", "/v1/emergency", "/v1/dsar",
                  "/v1/partnership", "/v1/billing", "/v1/connectors"]


class _Brain(BaseHTTPRequestHandler):
    """The brain's stand-in upstream: echoes what it was asked."""

    def _echo(self) -> None:
        out = json.dumps({"brain": "harness-stub", "method": self.command, "path": self.path}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _echo

    def log_message(self, *a: object) -> None:
        pass


class _StubAdapter:
    adapter_type = "harness-brain-stub"
    enabled = True

    def __init__(self, upstream: str) -> None:
        self.upstream = upstream

    def proxy_routes(self):
        return [{"prefix": p, "upstream": self.upstream} for p in BRAIN_PREFIXES]

    def start(self):
        return None

    def stop(self):
        return None


def log(msg: str) -> None:
    print(f"[fold] {msg}", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--home", required=True)
    ap.add_argument("--listen", required=True)
    ap.add_argument("--bootstrap", default="none")
    a = ap.parse_args()
    home = Path(a.home)
    os.environ.setdefault("CIRIS_EDGE_DISABLED", "true")
    alias = os.environ.get("CIRIS_AGENT_ID", "ciris-agent-bootstrap")

    stub = ThreadingHTTPServer(("127.0.0.1", 0), _Brain)
    threading.Thread(target=stub.serve_forever, daemon=True).start()
    upstream = f"http://127.0.0.1:{stub.server_address[1]}"
    adapter = None
    agent_dir = os.environ.get("HARNESS_AGENT_DIR", "").strip()
    if agent_dir:
        sys.path.insert(0, agent_dir)
        try:
            from ciris_engine.logic.runtime.brain_adapter import BrainAdapter  # type: ignore
            adapter = BrainAdapter(upstream=upstream)
            log(f"adapter=agent BrainAdapter from {agent_dir}")
        except Exception as e:  # noqa: BLE001
            log(f"adapter=stub (the agent's BrainAdapter did not import from {agent_dir}: "
                f"{type(e).__name__}: {str(e)[:200]})")
    if adapter is None:
        adapter = _StubAdapter(upstream)
        if not agent_dir:
            log("adapter=stub (no HARNESS_AGENT_DIR)")

    import ciris_server
    if hasattr(ciris_server, "edge"):
        log("refused: this ciris_server has `.edge` — a 0.5 wheel, not 0.6")
        return 3
    (home / "data").mkdir(parents=True, exist_ok=True)
    ident = home / "identity"
    ident.mkdir(parents=True, exist_ok=True)
    engine = ciris_server.Engine(
        f"sqlite:///{home / 'data' / 'ciris_engine.db'}",
        alias,
        identity_dir=str(ident),
        keystore_alias=alias,
        create_identity_if_missing=True,
    )
    log(f"engine open (alias {alias}); the node composes on it")
    # As agent 3.0 does: the engine's own key is registered as "agent" before
    # the node composes, so the node splits off a minted node key
    # (CIRISServer#947). HARNESS_FOLD_AGENT_KEY=0 keeps the unsplit fold.
    if os.environ.get("HARNESS_FOLD_AGENT_KEY", "1") != "0":
        try:
            kid = engine.register_self_federation_key("agent")
            log(f"engine key registered as agent: {kid}")
        except Exception as e:  # noqa: BLE001
            log(f"engine key NOT registered as agent: {type(e).__name__}: {str(e)[:200]}")
    boot = [] if a.bootstrap in ("", "none") else [p for p in a.bootstrap.split(",") if p]
    log(f"serve_with_python_adapter(home={home}, key_id={alias}, listen={a.listen}, bootstrap={boot})")
    ciris_server.serve_with_python_adapter(adapter, str(home), alias, listen=a.listen, bootstrap=boot)
    del engine
    return 0


if __name__ == "__main__":
    sys.exit(main())
