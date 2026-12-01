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
    ``ciris_server.persist``);
11. (rev 12) ``init_tracing()`` with no log_dir writes nothing to stdout (a
    child process opens an Engine, which logs; its stdout must be empty and
    its stderr carries the lines);
12. (rev 12) ``emit_deferral_response`` with no owner pen in the process
    raises ``PermissionError("deferral.resolver_has_no_key: ...")``;
13. (rev 12) ``amendment_digest`` and ``reason_digest`` take bare lowercase hex:
    a ``sha256:`` prefix raises ``ValueError``, ``None`` for the amendment's
    required digest raises ``TypeError``;
14. (rev 12) the TEST-ONLY probe claim: a release wheel has no ``_test_claim``
    (``_test_anchor`` is False). With ``CIRIS_SMOKE_EXPECT_TEST_ANCHOR=1`` (the
    test-anchor wheel) it must be there, and the probe runs request ->
    approved response -> amendment -> ``deferrals_of`` -> ``amendment_profile``
    end to end.
15. (rev 15) ``amendment_profile()`` answers the kernel's profile shape; a bad
    agent id raises ``ValueError``.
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

    # 11. init_tracing() with no log_dir: never stdout.
    child = (
        "import os, secrets, ciris_server as c\n"
        "h = os.environ['SMOKE_HOME']\n"
        "c.init_tracing()\n"
        "e = os.path.join(h, 'c.ed'); p = os.path.join(h, 'c.pq')\n"
        "[open(x, 'wb').write(secrets.token_bytes(32)) for x in (e, p)]\n"
        "c.Engine('sqlite:///' + os.path.join(h, 'child.db'), 'child', local_key_id='child',"
        " local_key_path=e, local_pqc_key_id='child-pqc', local_pqc_key_path=p,"
        " replication_sweeper_enabled=False)\n"
    )
    child_home = tempfile.mkdtemp(prefix="ciris06-smoke-child-")
    env = dict(os.environ, SMOKE_HOME=child_home, RUST_LOG="debug")
    r = subprocess.run([sys.executable, "-I", "-c", child], capture_output=True, text=True, env=env, timeout=120)
    assert r.returncode == 0, f"child failed: {r.stderr[-2000:]}"
    print(f"init_tracing() child: stdout {len(r.stdout)} bytes, stderr {len(r.stderr)} bytes")
    assert r.stdout == "", f"init_tracing() with no log_dir wrote to stdout: {r.stdout[:500]!r}"
    assert r.stderr.strip(), "the child logged nothing to stderr (expected the Engine's log lines)"

    # 12. no owner pen in this process -> PermissionError(resolver_has_no_key).
    try:
        ciris_server.emit_deferral_response("00" * 32, True)
    except PermissionError as e:
        assert str(e).startswith("deferral.resolver_has_no_key"), e
        print("emit_deferral_response with no owner pen -> PermissionError:", str(e)[:80])
    else:
        raise AssertionError("emit_deferral_response with no owner pen did not raise")

    # 13. digests are bare lowercase hex.
    good = "ab" * 32
    for fn, args in (
        (ciris_server.emit_identity_amendment, ("sha256:" + good, "00" * 32)),
        (ciris_server.emit_identity_amendment, (good.upper(), "00" * 32)),
        (ciris_server.emit_deferral_request, ("d-1", None, None, "sha256:" + good)),
        (ciris_server.emit_deferral_request, ("d-1", None, None, None)),
    ):
        try:
            fn(*args)
        except ValueError as e:
            assert str(e).startswith("deferral.bad_input"), e
        else:
            raise AssertionError(f"{fn.__name__}{args} did not raise ValueError")
    try:
        ciris_server.emit_identity_amendment(None, "00" * 32)
    except TypeError:
        pass
    else:
        raise AssertionError("emit_identity_amendment(None, ...) did not raise TypeError")
    print("digests: 'sha256:' prefix and upper case -> ValueError; None -> ValueError / TypeError")

    # 15. (rev 15) amendment_profile: the kernel's profile over held rows. On
    #     this engine no amendment is held: unanchored, an empty chain, no digest.
    prof = ciris_server.amendment_profile()
    print("amendment_profile() ->", prof)
    assert set(prof) == {"state", "undecided_on", "chain", "digests", "profile_sha256", "rows"}, prof
    assert prof["state"] == "unanchored" and prof["chain"] == [] and prof["profile_sha256"] is None, prof
    try:
        ciris_server.amendment_profile("not-an-identity-ref")
        raise AssertionError("amendment_profile(bad) did not raise ValueError")
    except ValueError as e:
        print("amendment_profile(bad):", e)

    # 14. the test-only probe claim.
    expect_anchor = os.environ.get("CIRIS_SMOKE_EXPECT_TEST_ANCHOR") == "1"
    has_claim = hasattr(ciris_server, "_test_claim") or hasattr(ciris_server._native, "_test_claim")
    print("_test_anchor =", ciris_server._test_anchor, "; _test_claim present =", has_claim)
    if not expect_anchor:
        assert ciris_server._test_anchor is False, "a release build carries the test-anchor surface"
        assert not has_claim, "a release build carries _test_claim"
    else:
        assert ciris_server._test_anchor is True and has_claim, "the test-anchor wheel lacks _test_claim"
        probe_home = os.path.join(home, "probe")
        c = ciris_server._test_claim(probe_home, "42" * 32)
        print("_test_claim ->", {k: (v if k != "bearer" else "<session>") for k, v in c.items()})
        assert ciris_server.node_owner() == c["owner"], ciris_server.node_owner()
        req = ciris_server.emit_deferral_request("probe-1", None, None, "11" * 32)
        resp = ciris_server.emit_deferral_response(req, True, bearer=c["bearer"], amendment_digest=good)
        am = ciris_server.emit_identity_amendment(good, resp)
        of = json.loads(ciris_server.deferrals_of())
        print("probe: request", req[:12], "response", resp[:12], "amendment", am[:12], "; deferrals_of", of)
        assert of["requests"] == [req] and of["responses"] == [resp] and of["amendments"] == [am], of
        rows = json.loads(ciris_server.deferral_rows([resp]))
        assert rows[0]["iss"] == c["owner"] and rows[0]["amendment_digest"] == good, rows
        prof = ciris_server.amendment_profile()
        print("probe: amendment_profile ->", prof)
        # persist 62.0.2's response names no refs.head: the kernel reads the
        # approval as unseated, so the amendment is unauthorized (rev 15 FSD).
        assert prof["rows"][am]["reason"] == "identity_amendment_unauthorized", prof
        assert prof["state"] == "unanchored", prof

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
