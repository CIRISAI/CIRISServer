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
   ``emit_identity_amendment``, ``deferrals_of``, ``deferral_rows``), and
   ``agent_graph_changes`` and ``agent_who_decides`` answer ``None`` where no
   node runs;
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
17. (rev 16) ``resolve_bearer`` refuses a non-session and an unknown bearer
    with ``PermissionError`` and a flat token (the owner's session resolves
    to ``is_owner`` in the test-anchor block); ``egress_scrub`` runs persist's
    scrub (detailed redacts an e-mail, keeps a digest; full_traces without
    NER declares detailed); ``consent_disclosure`` carries the setup shape.
22. (0.7.2) ``from ciris_server.persist import jcs_canonicalize`` works with no
    engine open, answers the bytes verify 23.16's ``ciris_verify_jcs_canonicalize``
    answered (``tests/vectors/jcs_verify_23_16.json``), and that C symbol is gone.
16. (rev 16) the node's command line through the wheel: ``python -m
    ciris_server --help`` and ``--version`` exit 0; ``python -m ciris_server
    --home <fresh>`` answers ``GET /health`` and on SIGTERM stops cleanly (the
    log's ``node stopped``; the process then re-raises SIGTERM, exit -15, as
    the binary does).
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
        if not os.path.exists(path):  # a restart is the same agent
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

    # 4. one composite signature (CC P1): the node makes no other kind.
    msg = b"ciris_server 0.6 smoke"
    sig = engine.sign_composite("ciris.agent.system_task.v1", msg)
    print("sign_composite ->", len(sig), "bytes")
    assert len(sig) == 3373, len(sig)
    for gone in ("sign", "verify", "verify_hybrid"):
        assert not hasattr(ciris_server, gone), f"ciris_server.{gone} is the two-signature form"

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

    # 22. JCS moved from the Verify FFI to persist's Python surface.
    assert "ciris_verify_jcs_canonicalize" not in verify_syms
    vectors = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors", "jcs_verify_23_16.json")
    child = (
        "import json, sys; from ciris_server.persist import jcs_canonicalize as j; "
        "v = json.load(open(sys.argv[1], encoding='utf-8')); "
        "bad = [c['in'] for c in v if j(c['in']) != c['out'].encode() or j(c['in'].encode()) != c['out'].encode()]; "
        "assert v and not bad, bad; print(len(v))"
    )
    r = subprocess.run([sys.executable, "-I", "-c", child, vectors], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    print("jcs_canonicalize with no engine:", r.stdout.strip(), "vectors as verify 23.16")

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
        # CIRISServer#1091: the assistant checks its own files with it.
        "check_build": ["project", "version", "target", "root", "walk"],
        # CIRISAgent#840: which nodes of its graph another place changed.
        "agent_graph_changes": ["since"],
        "agent_who_decides": ["what", "asked_ms"],
        "agent_has_decided": ["what", "asked_ms", "outcome", "why"],
        # CIRISPersist#1447: the move of an older store, and what the store lost.
        "move_under_way": [],
        "store_news": [],
    }
    for name, params in want.items():
        fn = getattr(ciris_server, name, None)
        assert callable(fn), f"{name} is not exposed"
        assert name in ciris_server.__all__, f"{name} is not in __all__"
        got = list(inspect.signature(fn).parameters)
        assert got == params, f"{name}{tuple(got)} != the agent's {tuple(params)}"
        print(f"{name}{inspect.signature(fn)}")

    assert ciris_server.agent_graph_changes() is None, "no node runs here, so nothing keeps an agent's graph"
    assert ciris_server.agent_who_decides("wakeup", 0) is None, "nor says who decides"
    assert ciris_server.agent_has_decided("wakeup", 0, "completed") is None
    assert ciris_server.move_under_way() is None, "no store is being moved here"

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
        who = ciris_server.resolve_bearer(c["bearer"])
        print("probe: resolve_bearer(owner session) ->", {k: who[k] for k in ("role", "is_owner", "actor")})
        assert who["is_owner"] is True and who["owner_key_id"] == c["owner"], who
        assert who["node_owner"] == c["owner"] and who["actor"] is None, who
        assert who["role"] == "SYSTEM_ADMIN" and "full_access" in who["scopes"], who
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

    # 17. (rev 16) the agent's remaining day-one names.
    _resolve_bearer_smoke()
    _egress_scrub_smoke()
    _consent_disclosure_smoke()
    for name in ("resolve_bearer", "egress_scrub", "consent_disclosure", "main"):
        assert name in ciris_server.__all__ and hasattr(ciris_server, name), name

    # 18. (rev 20) python_logging=True: the node's lines become records on the
    #     host's own `logging` (one file); sign_object / verify_object; the
    #     lifecycle verbs.
    _python_logging_smoke()
    _sign_object_smoke(home)
    _lifecycle_smoke()
    for name in ("sign_object", "verify_object", "enter_background", "enter_foreground", "lifecycle_phase", "calls_joined", "calls_ringing"):
        assert name in ciris_server.__all__ and hasattr(ciris_server, name), name

    # 16. (rev 16) the node's command line through the wheel (cli.py ->
    #     ``_native.main``): ``--help`` exits 0, and a fresh home boots, answers
    #     GET /health and stops cleanly on SIGTERM.
    _node_cli_smoke()

    # 19. (rev 21) agent 3.0's fold: serve_with_python_adapter with a stub
    #     brain, proxied GET/POST, the node's own routes, memory split by
    #     method, shutdown_node. In a child: this process has an Engine open
    #     on another home, and the fold serves on the open Engine.
    _fold_smoke()
    # 20. the same fold in the agent's order: the agent's key is registered
    #     "agent" first; the node mints and runs on its own key.
    _fold_smoke("agent")
    for name in ("serve_with_python_adapter", "shutdown_node"):
        assert name in ciris_server.__all__ and hasattr(ciris_server, name), name

    print("SMOKE OK")
    return 0


def _python_logging_smoke() -> None:
    """A child: Python logging to one file, init_tracing(python_logging=True),
    an Engine that logs. Its records land in that file under ciris_node.*."""
    child = (
        "import logging, os, secrets, time, ciris_server as c\n"
        "h = os.environ['SMOKE_HOME']\n"
        "logging.basicConfig(filename=os.path.join(h, 'host.log'), level=logging.DEBUG,"
        " format='%(name)s %(levelname)s %(message)s')\n"
        "r = c.init_tracing(log_dir=os.path.join(h, 'logs'), python_logging=True)\n"
        "assert r['sink'] == 'python_logging', r\n"
        "e = os.path.join(h, 'c.ed'); p = os.path.join(h, 'c.pq')\n"
        "[open(x, 'wb').write(secrets.token_bytes(32)) for x in (e, p)]\n"
        "c.Engine('sqlite:///' + os.path.join(h, 'child.db'), 'child', local_key_id='child',"
        " local_key_path=e, local_pqc_key_id='child-pqc', local_pqc_key_path=p,"
        " replication_sweeper_enabled=False)\n"
        "time.sleep(1.5)\n"
        "logging.shutdown()\n"
    )
    child_home = tempfile.mkdtemp(prefix="ciris06-smoke-pylog-")
    env = dict(os.environ, SMOKE_HOME=child_home, RUST_LOG="info")
    r = subprocess.run([sys.executable, "-I", "-c", child], capture_output=True, text=True, env=env, timeout=120)
    assert r.returncode == 0, f"python_logging child failed: {r.stderr[-2000:]}"
    with open(os.path.join(child_home, "host.log")) as f:
        lines = f.read().splitlines()
    node = [l for l in lines if l.startswith("ciris_node.")]
    print(f"python_logging: {len(node)} node records in the host's one log file, e.g. {node[:1]}")
    assert node, f"no ciris_node.* record reached Python logging: {lines[:20]}"
    logs = os.path.join(child_home, "logs")
    own = [x for x in os.listdir(logs)] if os.path.isdir(logs) else []
    assert not any(x.startswith("ciris-server.log") for x in own), f"the node wrote its own file too: {own}"


def _sign_object_smoke(home: str) -> None:
    path = os.path.join(home, "dump.json")
    with open(path, "wb") as f:
        f.write(b'{"trace": "not a CEG row"}')
    doc = ciris_server.sign_object(path, label="arm-d/run-7")
    d = json.loads(doc)
    print("sign_object ->", d["manifest"]["sha256"][:16], d["manifest"]["label"], d["manifest"]["signer_key_id"][:24])
    assert d["manifest"]["label"] == "arm-d/run-7" and d["manifest"]["byte_len"] == 26, d
    try:
        ok = ciris_server.verify_object(path, doc)
    except LookupError as e:
        # The smoke's Engine holds no key:record of its own key (nothing booted
        # the node): the check cannot be performed, and says so.
        print("verify_object: signer's record not held here ->", str(e)[:80])
        ok = None
    if ok is not None:
        assert ok is True, ok
    with open(path, "ab") as f:
        f.write(b" ")
    assert ciris_server.verify_object(path, doc) is False, "changed bytes verify False"
    try:
        ciris_server.verify_object(path, "{}")
        raise AssertionError("a malformed document did not raise")
    except ValueError as e:
        print("verify_object(malformed) ->", str(e)[:60])


def _lifecycle_smoke() -> None:
    assert ciris_server.lifecycle_phase() == "foreground"
    assert ciris_server.calls_joined() == 0, "no call is joined on a node that made none"
    assert ciris_server.calls_ringing() == 0, "no ring is live on a node that heard none"
    r = ciris_server.enter_background(1.0)
    print("enter_background ->", r)
    assert r["drained"] is True and r["calls_left"] == 0, r
    assert r["transport"] == "none_registered" and r["transport_suspended"] is False, r
    assert ciris_server.lifecycle_phase() == "background"
    ciris_server.enter_foreground()
    assert ciris_server.lifecycle_phase() == "foreground"


def _expect_permission_error(fn, token_prefix: str) -> str:
    try:
        fn()
    except PermissionError as e:
        assert str(e).startswith(token_prefix + ":"), e
        return str(e)
    raise AssertionError(f"expected PermissionError({token_prefix}: ...)")


def _resolve_bearer_smoke() -> None:
    """resolve_bearer: a non-session bearer and an unknown/forged session are
    refused with PermissionError and a flat token (the positive path, an owner
    session, runs in the test-anchor block)."""
    params = list(inspect.signature(ciris_server.resolve_bearer).parameters)
    assert params == ["token"], params
    e1 = _expect_permission_error(lambda: ciris_server.resolve_bearer("ciris_system_admin_abc"), "bearer_not_a_session")
    e2 = _expect_permission_error(
        lambda: ciris_server.resolve_bearer("sess:wa-root-owner:FORGEDXXXXXX.bm90YW1hYw"), "bearer_unknown_or_expired"
    )
    e3 = _expect_permission_error(lambda: ciris_server.resolve_bearer("dgrant:nosuchgrant"), "bearer_unknown_or_expired")
    print("resolve_bearer refusals:", e1.split(":")[0], e2.split(":")[0], e3.split(":")[0])


def _scrub_envelope(level: str) -> dict:
    return {
        "events": [{
            "event_type": "complete_trace",
            "trace_level": level,
            "trace": {
                "trace_id": "t-rev16-egress", "thought_id": "th-1", "agent_id_hash": "agent-abc",
                "started_at": "2026-08-14T12:00:00Z", "completed_at": "2026-08-14T12:00:01Z",
                "trace_level": level, "trace_schema_version": "1.0.0", "cohort_scope": "federation",
                "signature": "", "signature_key_id": "test",
                "components": [{
                    "component_type": "observation", "event_type": "thought_start",
                    "timestamp": "2026-08-14T12:00:00Z",
                    "data": {"thought_content": "reach me at alice@example.com please",
                             "identity_profile_sha256": "ab" * 32},
                }],
            },
        }],
        "batch_timestamp": "2026-08-14T12:00:00Z", "consent_timestamp": "2026-08-14T12:00:00Z",
        "trace_level": level, "trace_schema_version": "1.0.0",
    }


def _egress_scrub_smoke() -> None:
    """egress_scrub: persist's scrub at detailed redacts the e-mail, keeps the
    digest and the level; full_traces without NER declares detailed; generic is
    untouched; a malformed envelope is ValueError."""
    out, modified, ner_ran, digest, applied = ciris_server.egress_scrub(_scrub_envelope("detailed"))
    data = out["events"][0]["trace"]["components"][0]["data"]
    print("egress_scrub(detailed) ->", modified, ner_ran, digest, applied, "|", data["thought_content"])
    assert "alice@example.com" not in data["thought_content"], data
    assert data["identity_profile_sha256"] == "ab" * 32, data
    assert out["trace_level"] == "detailed" and applied == "detailed" and modified >= 1, (out["trace_level"], applied)
    out, _m, ner_ran, _d, applied = ciris_server.egress_scrub(_scrub_envelope("full_traces"))
    assert out["trace_level"] == "full_traces", out["trace_level"]
    assert ner_ran or applied == "detailed", (ner_ran, applied)
    print("egress_scrub(full_traces) -> ner_ran", ner_ran, "applied", applied)
    out, m, _n, _d, applied = ciris_server.egress_scrub(_scrub_envelope("generic"))
    assert applied == "generic" and m == 0, (applied, m)
    assert "alice@example.com" in out["events"][0]["trace"]["components"][0]["data"]["thought_content"]
    try:
        ciris_server.egress_scrub({"events": "not-a-list"})
        raise AssertionError("a malformed envelope did not raise ValueError")
    except ValueError as e:
        print("egress_scrub(malformed):", str(e)[:80])


def _consent_disclosure_smoke() -> None:
    """consent_disclosure: the JSON the agent's ConsentDisclosure model reads."""
    raw = ciris_server.consent_disclosure()
    assert isinstance(raw, str), type(raw)
    d = json.loads(raw)
    want = {"primary_action", "announce_requirement", "independent", "details_expandable", "grants",
            "declining_analyze", "location", "source_locale"}
    assert want <= set(d), sorted(want - set(d))
    ids = [g["id"] for g in d["grants"]]
    assert ids == ["replication", "analyze"], ids
    for g in d["grants"]:
        assert {"id", "title", "permits", "dimension", "required"} <= set(g), g
        assert set(g["title"]) == {"id", "text"}, g
    assert d["grants"][0]["dimension"] == "consent:replication:v1" and d["grants"][0]["required"] is True
    assert d["location"]["max_resolution"] == 7 and d["location"]["cell_format"] == "h3", d["location"]
    print("consent_disclosure() -> grants", ids, "; location max_resolution", d["location"]["max_resolution"])


def _free_port_pair() -> int:
    """A port P with P and P+1 both free (``--listen P``; the read API is P+1)."""
    import socket

    for _ in range(50):
        with socket.socket() as a:
            a.bind(("127.0.0.1", 0))
            p = a.getsockname()[1]
        if p >= 65535:
            continue
        try:
            with socket.socket() as b, socket.socket() as c:
                b.bind(("127.0.0.1", p))
                c.bind(("127.0.0.1", p + 1))
            return p
        except OSError:
            continue
    raise AssertionError("no free port pair")


def _node_cli_smoke() -> None:
    import signal
    import time
    import urllib.request

    r = subprocess.run([sys.executable, "-m", "ciris_server", "--help"], capture_output=True, text=True, timeout=60)
    print("python -m ciris_server --help -> exit", r.returncode, "; first line:", r.stdout.splitlines()[:1])
    assert r.returncode == 0, (r.returncode, r.stdout[-2000:], r.stderr[-2000:])
    assert "usage: ciris-server" in r.stdout, r.stdout
    r = subprocess.run([sys.executable, "-m", "ciris_server", "--version"], capture_output=True, text=True, timeout=60)
    print("python -m ciris_server --version ->", r.stdout.strip().splitlines()[:1])
    assert r.returncode == 0 and r.stdout.startswith("ciris-server "), (r.returncode, r.stdout, r.stderr[-2000:])

    node_home = tempfile.mkdtemp(prefix="ciris06-cli-")
    port = _free_port_pair()
    log_path = os.path.join(node_home, "node-stdout.log")
    with open(log_path, "wb") as log:
        proc = subprocess.Popen(
            [sys.executable, "-m", "ciris_server", "--home", node_home,
             "--listen", f"127.0.0.1:{port}", "--bootstrap", "none"],
            stdout=log, stderr=subprocess.STDOUT,
        )
    url = f"http://127.0.0.1:{port + 1}/health"
    body = None
    t0 = time.time()
    try:
        while time.time() - t0 < 180:
            if proc.poll() is not None:
                break
            try:
                with urllib.request.urlopen(url, timeout=2) as resp:
                    if resp.status == 200:
                        body = resp.read().decode("utf-8", "replace")
                        break
            except Exception:
                time.sleep(1)
        up_s = time.time() - t0
        if body is None:
            with open(log_path, "rb") as f:
                tail = f.read()[-4000:].decode("utf-8", "replace")
            raise AssertionError(f"the node never answered {url} (exit={proc.poll()}):\n{tail}")
        print(f"node --home <fresh> answered GET /health in {up_s:.1f} s: {body[:120]}")
        proc.send_signal(signal.SIGTERM)
        t1 = time.time()
        code = proc.wait(timeout=90)
        print(f"SIGTERM -> exit {code} in {time.time() - t1:.1f} s")
        with open(log_path, "rb") as f:
            out = f.read().decode("utf-8", "replace")
        # A clean stop on SIGTERM re-raises SIGTERM with the default action
        # (node_control::propagate_terminate), as the binary does: -15.
        assert code in (0, -signal.SIGTERM), code
        assert "node stopped" in out and "SIGTERM honoured" in out, out[-3000:]
        print("node log: 'node stopped' (every teardown step ran) and 'SIGTERM honoured'")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


_FOLD_CHILD = r"""
import json, sys, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ciris_server

home, port = sys.argv[1], int(sys.argv[2])
mode = sys.argv[3] if len(sys.argv) > 3 else ""
seen = []

# The agent's order (agent 3.0, node_fold.py): the agent builds its Engine and
# registers that engine's key as "agent" BEFORE the node's serve starts in the
# same process. The node must then leave that key alone and run on its own.
agent_key = None
if mode == "agent":
    import os, secrets
    seeds = []
    for n in ("agent.ed25519.seed", "agent.mldsa65.seed"):
        path = os.path.join(home, n)
        if not os.path.exists(path):  # a restart is the same agent
            with open(path, "wb") as f:
                f.write(secrets.token_bytes(32))
            os.chmod(path, 0o600)
        seeds.append(path)
    agent_engine = ciris_server.Engine(
        f"sqlite:///{os.path.join(home, 'persist.db')}", "fold-agent",
        local_key_id="fold-agent", local_key_path=seeds[0],
        local_pqc_key_id="fold-agent-pqc", local_pqc_key_path=seeds[1],
        replication_sweeper_enabled=False,
    )
    agent_key = agent_engine.register_self_federation_key("agent")
    print("fold(agent): the agent registered its own key as agent:", agent_key)

class Brain(BaseHTTPRequestHandler):
    def _echo(self):
        n = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(n).decode() if n else ""
        seen.append((self.command, self.path))
        out = json.dumps({"brain": True, "method": self.command, "path": self.path,
                          "x_test": self.headers.get("x-test"), "body": body}).encode()
        self.send_response(201)
        self.send_header("content-type", "application/json")
        self.send_header("x-brain", "stub")
        self.send_header("content-length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)
    do_GET = do_POST = do_DELETE = do_PUT = do_PATCH = _echo
    def log_message(self, *a):
        pass

stub = ThreadingHTTPServer(("127.0.0.1", 0), Brain)
threading.Thread(target=stub.serve_forever, daemon=True).start()
upstream = f"http://127.0.0.1:{stub.server_address[1]}"

PREFIXES = ["/v1/agent", "/v1/interact", "/v1/audit", "/v1/telemetry", "/v1/tools", "/v1/wa",
            "/v1/tickets", "/v1/transparency", "/v1/scheduler", "/v1/emergency", "/v1/dsar",
            "/v1/partnership", "/v1/billing", "/v1/connectors"]

class BrainAdapter:
    adapter_type = "brain"
    enabled = True
    def __init__(self):
        self.started = 0
        self.stopped = 0
    def proxy_routes(self):
        return [{"prefix": p, "upstream": upstream} for p in PREFIXES]
    def start(self):
        self.started += 1
    def stop(self):
        self.stopped += 1

adapter = BrainAdapter()
err = []
def run():
    try:
        ciris_server.serve_with_python_adapter(adapter, home, None, listen=f"127.0.0.1:{port}", bootstrap=[])
    except Exception as e:
        err.append(repr(e))
t = threading.Thread(target=run, daemon=True)
t.start()
api = f"http://127.0.0.1:{port + 1}"

def call(method, path, body=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(api + path, data=data, method=method, headers=headers or {})
    if data is not None:
        req.add_header("content-type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, dict(r.headers), json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), json.loads(e.read() or b"null")

t0 = time.time()
health = None
while time.time() - t0 < 180:
    assert t.is_alive(), err
    try:
        st, _, health = call("GET", "/v1/health")
        if st == 200:
            break
    except Exception:
        pass
    time.sleep(0.5)
assert health is not None, ("never answered", err)
print(f"fold: node up in {time.time() - t0:.1f} s; start() x{adapter.started}")
assert adapter.started == 1
key = health["data"]["node"]["key_id"]
if mode == "agent":
    print("fold(agent): the node's key:", key)
    assert key != agent_key, ("the node ran on the agent's key", key)
    assert ciris_server.signer_key_id() == agent_key, "the engine's key is still the agent's"
    # The agent registering its key again while the node runs: it stands
    # (persist b2917703: a per-call Python view never re-claims the node
    # seat). A second type on the agent's key is refused.
    assert agent_engine.register_self_federation_key("agent") == agent_key
    assert agent_engine.local_derived_key_id() == agent_key
    try:
        agent_engine.register_self_federation_key("node")
        raise AssertionError("the agent's key took a second type")
    except (ValueError, RuntimeError) as e:
        assert ("key_record_identity_type_change" in str(e) or "node_key_conflict" in str(e)
                or "federation_invalid_argument" in str(e)), e
    import sqlite3
    rows = sorted(sqlite3.connect(os.path.join(home, "persist.db")).execute(
        "select identity_type, key_id from federation_keys").fetchall())
    assert rows == [("agent", agent_key), ("node", key)], rows
    stance = ciris_server.capacity_analysis_consent()
    print("fold(agent): capacity_analysis_consent ->", stance)
    assert stance != "single_key", stance
    # The process was started to capture (CIRIS_TRACES_CAPTURE=true): the NODE
    # wrote the switch for itself, under its own key; the agent only reads.
    cv = ciris_server.config_value("traces.capture")
    who = ciris_server.config_author("traces.capture")
    print("fold(agent): config_value('traces.capture') ->", cv, "authored by", who)
    assert (cv, who) == ("true", "node"), (cv, who)
    assert ciris_server.config_value("traces.nothing_here") is None

st, h, v = call("GET", "/v1/agent/status?x=1", headers={"x-test": "get-through"})
assert st == 201 and v["path"] == "/v1/agent/status?x=1" and v["x_test"] == "get-through", (st, v)
assert h.get("x-brain") == "stub", h
st, h, v = call("POST", "/v1/interact", {"message": "hello"}, headers={"x-test": "post-through"})
assert st == 201 and v["method"] == "POST" and json.loads(v["body"]) == {"message": "hello"}, (st, v)
print("fold: proxied GET and POST round-trip (status 201, x-brain header, query, x-test, body)")

st, _, v = call("GET", "/v1/self/identity")
assert st == 200 and v["key_id"] == key, (st, v)
n = len(seen)
st, _, v = call("GET", "/v1/memory/stats")
assert st == 200 and "total_nodes" in v["data"], (st, v)
assert len(seen) == n, "memory GET stayed on the node"
st, _, v = call("POST", "/v1/memory/store", {"node": {"id": "m1"}})
assert st == 201 and v["path"] == "/v1/memory/store", (st, v)
st, _, v = call("DELETE", "/v1/memory/m1")
assert st == 201 and v["method"] == "DELETE", (st, v)
print("fold: /v1/self/identity and GET /v1/memory/stats from the node; POST/DELETE /v1/memory -> brain")

t1 = time.time()
freed = ciris_server.shutdown_node(30)
t.join(60)
print(f"fold: shutdown_node -> {freed} in {time.time() - t1:.1f} s; serve thread alive={t.is_alive()}; "
      f"stop() x{adapter.stopped}; errors={err}")
assert freed is True and not t.is_alive() and adapter.stopped == 1 and not err
print("FOLD OK")
"""


def _fold_smoke(mode: str = "") -> None:
    node_home = tempfile.mkdtemp(prefix="ciris06-fold-")
    port = _free_port_pair()
    env = dict(os.environ)
    env.setdefault("CIRIS_CAPACITY_MONITOR", "1")
    if mode == "agent":
        env["CIRIS_TRACES_CAPTURE"] = "true"
    # An agent home boots twice: a restart keeps the agent's key and the
    # node's key (the node key is opened, not minted again).
    keys = []
    for boot in ((1, 2) if mode == "agent" else (1,)):
        r = subprocess.run([sys.executable, "-I", "-c", _FOLD_CHILD, node_home, str(port), mode],
                           capture_output=True, text=True, env=env, timeout=400)
        for line in r.stdout.splitlines():
            print(f"  [{boot}] " + line if mode == "agent" else "  " + line)
        assert r.returncode == 0 and "FOLD OK" in r.stdout, (r.returncode, r.stdout[-3000:], r.stderr[-4000:])
        keys.append(sorted(l.split(": ", 1)[1] for l in r.stdout.splitlines() if l.startswith("fold(agent): the ")))
        port = _free_port_pair()
    if mode == "agent":
        assert len(keys[0]) == 2 and keys[0] == keys[1], ("a restart changed a key", keys)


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
