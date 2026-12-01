"""Smoke test for the THIN ``ciris_server`` Python module (0.6 rev 4a).

Run it against a wheel built from this tree, in a fresh venv (never the system
Python). From the repo root:

    GUARD="GRACE_SCHED_OWNER=cirisserver GRACE_SCHED_PRIORITY=critical \\
      GRACE_SCHED_PEAK_GB=10 CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 \\
      CARGO_TARGET_DIR=$HOME/.cache/cirisserver-06-target \\
      $HOME/CIRISGrace/bin/cargo_guard.sh"
    env $GUARD maturin build --profile dev --offline --auditwheel skip \\
      -i python3 -o /tmp/claude-1000/ciris06-wheel
    python3 -m venv /tmp/claude-1000/ciris06-venv
    /tmp/claude-1000/ciris06-venv/bin/pip install --no-deps \\
      /tmp/claude-1000/ciris06-wheel/ciris_server-*.whl
    /tmp/claude-1000/ciris06-venv/bin/python -I tests/python_module_smoke.py

(``--no-deps``: the wheel's ``ciris-client`` dependency is the desktop UI
package, not needed to import the module.) Exit 0 and a last line ``SMOKE
OK`` is a pass. What it checks:

1. ``import ciris_server`` works and carries persist's ``Engine``;
2. an Engine opens on a temp sqlite home with a composite (Ed25519 +
   ML-DSA-65) local key;
3. one plain-storage method round-trips (``task_upsert`` / ``task_get``);
4. ``sign()`` returns ``(classical, pqc)`` and ``verify_hybrid()`` accepts
   its own output (and refuses a tampered message);
5. ``node_owner()`` is ``None`` on an unclaimed home;
6. the mesh stubs raise ``NotImplementedError`` (``crate_version`` and
   ``signer_key_id`` answer);
7. (rev 11) ``verify_ffi_path()`` names a file that exists and
   ``nm -D --defined-only`` on it lists ``ciris_verify_*`` symbols (counted);
8. (rev 11) ``init_tracing`` is callable (called with a temp log dir);
9. (rev 11) the deferral functions the agent imports exist with the agent's
   parameter names (``emit_deferral_request``, ``emit_deferral_response``,
   ``emit_identity_amendment``, ``deferrals_of``, ``deferral_rows``);
10. (rev 11) persist's module functions ``reset_engine`` and
    ``set_caller_scope`` are exposed (on ``ciris_server`` and on
    ``ciris_server.persist``).
"""

import inspect
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile

import ciris_server


def main() -> int:
    print("ciris_server", ciris_server.__version__, "persist", ciris_server.persist_version)
    assert hasattr(ciris_server, "Engine"), "persist's Engine is not re-exported"
    from ciris_server.persist import Engine as PersistEngine

    assert PersistEngine is ciris_server.Engine, "one Engine type, one registry"

    home = tempfile.mkdtemp(prefix="ciris06-smoke-")
    ed_seed = os.path.join(home, "node.ed25519.seed")
    pqc_seed = os.path.join(home, "node.mldsa65.seed")
    for path in (ed_seed, pqc_seed):
        with open(path, "wb") as f:
            f.write(secrets.token_bytes(32))
        os.chmod(path, 0o600)

    engine = ciris_server.Engine(
        f"sqlite:///{os.path.join(home, 'persist.db')}",
        "smoke-node",
        local_key_id="smoke-node",
        local_key_path=ed_seed,
        local_pqc_key_id="smoke-node-pqc",
        local_pqc_key_path=pqc_seed,
        replication_sweeper_enabled=False,
    )
    print("engine open on", home)

    # 3. one plain-storage method.
    now = "2026-11-30T00:00:00Z"
    task = {
        "task_id": "smoke-task-1",
        "channel_id": "smoke",
        "description": "the module smoke test",
        "status": "pending",
        "priority": 0,
        "created_at": now,
        "updated_at": now,
        "agent_occurrence_id": "default",
    }
    outcome = json.loads(engine.task_upsert(json.dumps(task)))
    got = engine.task_get("smoke-task-1")
    assert got is not None and json.loads(got)["description"] == task["description"], got
    print("task_upsert ->", outcome["outcome"], "; task_get round-trips")

    # 4. sign + verify_hybrid on its own output.
    msg = b"ciris_server 0.6 smoke"
    classical, pqc = ciris_server.sign(msg)
    assert len(classical) == 64, len(classical)
    assert len(pqc) == 3309, len(pqc)
    ed_pub = bytes.fromhex(_ed_pub_hex(engine))
    pqc_pub = _pqc_pub(engine)
    ok = ciris_server.verify_hybrid(msg, classical, pqc, ed_pub, pqc_pub)
    bad = ciris_server.verify_hybrid(msg + b"!", classical, pqc, ed_pub, pqc_pub)
    print("sign ->", len(classical), "+", len(pqc), "bytes; verify_hybrid(own) =", ok, "; tampered =", bad)
    assert ok is True and bad is False

    # 5. unclaimed home: no owner.
    owner = ciris_server.node_owner()
    print("node_owner() =", owner)
    assert owner is None

    # 6. mesh verbs.
    print("crate_version() =", ciris_server.crate_version())
    print("signer_key_id() =", ciris_server.signer_key_id())
    unknown = "urn:ietf:params:oauth:ckt:sha-256:" + "A" * 43
    calls = {
        "knows_peer": (unknown,),
        "resolve_peer_kex_pubkeys": (unknown,),
        "list_peers": (),
        "metrics_snapshot": (),
    }
    for name, args in calls.items():
        try:
            getattr(ciris_server, name)(*args)
        except NotImplementedError as e:
            assert "mesh not started" in str(e), e
        else:
            raise AssertionError(f"{name} did not raise")
    assert ciris_server.close() is None  # a no-op when no mesh runs
    print("mesh verbs raise NotImplementedError before start_mesh; close() is a no-op")

    print("canonical_servers() =", _try(ciris_server.canonical_servers))

    # 7. the folded Verify FFI.
    ffi = ciris_server.verify_ffi_path()
    assert os.path.isfile(ffi), f"verify_ffi_path() = {ffi!r} is not a file"
    nm = shutil.which("nm")
    assert nm, "nm is not on PATH"
    out = subprocess.run([nm, "-D", "--defined-only", ffi], capture_output=True, text=True, check=True).stdout
    verify_syms = sorted({ln.split()[-1] for ln in out.splitlines() if ln.split() and ln.split()[-1].startswith("ciris_verify_")})
    print("verify_ffi_path() =", ffi, "; defined ciris_verify_* symbols:", len(verify_syms))
    assert verify_syms, "no ciris_verify_* symbol is defined in the native library"

    # 8. init_tracing.
    assert callable(ciris_server.init_tracing)
    log_dir = os.path.join(home, "logs")
    tr = ciris_server.init_tracing(log_dir=log_dir)
    print("init_tracing(log_dir) ->", tr)

    # 9. the deferral functions, with the parameter names the agent passes.
    want = {
        "emit_deferral_request": ["deferral_id", "task_id", "thought_id", "reason_digest", "domain_hint", "room_id"],
        "emit_deferral_response": ["request_id", "approved", "bearer", "amendment_digest"],
        "emit_identity_amendment": ["amendment_digest", "authorized_by", "request_id", "prev"],
        "deferrals_of": ["agent"],
        "deferral_rows": ["ids"],
    }
    for name, params in want.items():
        fn = getattr(ciris_server, name, None)
        assert callable(fn), f"{name} is not exposed"
        assert name in ciris_server.__all__, f"{name} is not in __all__"
        got = list(inspect.signature(fn).parameters)
        assert got == params, f"{name}{tuple(got)} != the agent's {tuple(params)}"
        print(f"{name}{inspect.signature(fn)}")

    # 10. persist's module functions.
    import ciris_server.persist as persist_mod

    for name in ("reset_engine", "set_caller_scope"):
        assert callable(getattr(ciris_server, name, None)), f"ciris_server.{name} is not exposed"
        assert callable(getattr(persist_mod, name, None)), f"ciris_server.persist.{name} is not exposed"
        print(f"{name} exposed:", _sig(getattr(ciris_server, name)))

    print("SMOKE OK")
    return 0


def _ed_pub_hex(engine) -> str:
    import base64

    return base64.b64decode(engine.local_public_key_b64()).hex()


def _pqc_pub(engine) -> bytes:
    import base64

    return base64.b64decode(engine.local_pqc_public_key_b64())


def _sig(fn):
    try:
        return str(inspect.signature(fn))
    except (TypeError, ValueError):
        return "(no text signature)"


def _try(fn):
    try:
        return fn()
    except Exception as e:  # report, do not fail: the read may not exist yet
        return f"{type(e).__name__}: {e}"


if __name__ == "__main__":
    sys.exit(main())
