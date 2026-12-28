"""Stop smoke for the ``ciris_server`` wheel (CIRISServer#923): a SIGTERM ends
the node within a bound, on the Python entry point and in the agent's fold.

Run it against a wheel built from this tree, in a fresh venv (never the system
Python), as ``tests/python_module_smoke.py`` says how to build and install it:

    <venv>/bin/python -I tests/python_stop_smoke.py [--base-port 4900]

Exit 0 and a last line ``STOP SMOKE OK`` is a pass. It uses loopback ports
``base .. base+40`` and kills only the process groups it starts. What it checks:

1. ENTRY POINT: two nodes started as ``<venv>/bin/ciris-server --home H
   --listen 127.0.0.1:P --bootstrap ...`` (B dials A, so the mesh stop has a
   live link to end), each given SIGTERM, exit within ``ENTRY_BOUND_S`` and
   leave both ports free.
2. FOLD, host owns SIGTERM: a host that installs its own SIGTERM handler, then
   runs ``serve_with_python_adapter`` on a thread with a stub brain adapter.
   On SIGTERM the host's handler runs, the adapter's ``stop()`` is called, the
   serve call RETURNS within ``FOLD_BOUND_S`` and the host exits on its own.
3. FOLD, a brain whose ``stop()`` never returns: the serve call still returns
   within ``FOLD_BOUND_S`` (the node leaves the adapter's stop behind by name
   after its step budget, and the runtime's shutdown does not wait on it).
"""

import argparse
import os
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
import urllib.request

# A node's teardown is bounded step by step (compose STOP_STEP_BUDGET = 10 s,
# the read-API drain 5 s, the mesh's own deadline, the runtime's 5 s). These
# bounds are what a host may rely on; well under the 30 s a service manager
# waits before SIGKILL.
ENTRY_BOUND_S = 25.0
FOLD_BOUND_S = 30.0

FOLD_HOST = textwrap.dedent(
    r'''
    import os, signal, sys, threading, time, http.server
    import ciris_server
    home, port, mode = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    t0 = time.time()
    def say(*a):
        print(f"[{time.time() - t0:7.2f}] host:", *a, flush=True)
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200); self.end_headers(); self.wfile.write(b"{}")
        def log_message(self, *a):
            pass
    brain = http.server.ThreadingHTTPServer(("127.0.0.1", port + 10), H)
    threading.Thread(target=brain.serve_forever, daemon=True).start()
    never = threading.Event()
    class Brain:
        adapter_type = "brain"
        enabled = True
        def proxy_routes(self):
            return [{"prefix": "/v1/agent", "upstream": f"http://127.0.0.1:{port + 10}"}]
        def start(self):
            say("adapter.start")
        def stop(self):
            say("adapter.stop called")
            if mode == "stop_never_returns":
                never.wait()
            say("adapter.stop returns")
    asked = threading.Event()
    def on_term(sig, frm):
        say(f"handler ran: signal {sig}")
        asked.set()
    signal.signal(signal.SIGTERM, on_term)
    returned = threading.Event()
    def node():
        try:
            ciris_server.serve_with_python_adapter(
                Brain(), home, None, listen=f"127.0.0.1:{port}", bootstrap=[])
        except Exception as e:
            say("serve raised", repr(e))
        returned.set()
        say("serve RETURNED")
    threading.Thread(target=node, daemon=True).start()
    while not asked.is_set():
        time.sleep(0.1)
    returned.wait(60)
    say("exit", "returned" if returned.is_set() else "NOT returned")
    sys.exit(0 if returned.is_set() else 3)
    '''
)


def healthy(port: int, wait: float) -> bool:
    t = time.time()
    while time.time() - t < wait:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port + 1}/health", timeout=3) as r:
                if r.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(0.5)
    return False


def port_free(port: int) -> bool:
    import socket

    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def start(argv, log_path):
    log = open(log_path, "w")
    return subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)


def stop_within(p, bound: float):
    t = time.time()
    p.send_signal(signal.SIGTERM)
    try:
        code = p.wait(timeout=bound)
        return True, time.time() - t, code
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        p.wait()
        return False, time.time() - t, None


def tail(path: str, n: int = 15) -> str:
    try:
        with open(path, errors="replace") as f:
            return "".join(f.readlines()[-n:])
    except OSError:
        return ""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-port", type=int, default=4900)
    args = ap.parse_args()
    base = args.base_port
    venv_bin = os.path.dirname(sys.executable)
    entry = os.path.join(venv_bin, "ciris-server")
    work = tempfile.mkdtemp(prefix="ciris-stop-smoke-")
    failures = []
    started = []
    try:
        # 1. The entry point, two linked nodes.
        a_port, b_port = base, base + 2
        a = start([entry, "--home", os.path.join(work, "a"), "--listen", f"127.0.0.1:{a_port}",
                   "--bootstrap", "none"], os.path.join(work, "a.log"))
        started.append(a)
        if not healthy(a_port, 120):
            raise SystemExit("entry A never answered /health:\n" + tail(os.path.join(work, "a.log")))
        b = start([entry, "--home", os.path.join(work, "b"), "--listen", f"127.0.0.1:{b_port}",
                   "--bootstrap", f"127.0.0.1:{a_port}"], os.path.join(work, "b.log"))
        started.append(b)
        if not healthy(b_port, 120):
            raise SystemExit("entry B never answered /health:\n" + tail(os.path.join(work, "b.log")))
        time.sleep(3)  # let B's link to A come up
        for name, p, port in (("B", b, b_port), ("A", a, a_port)):
            ok, secs, code = stop_within(p, ENTRY_BOUND_S)
            free = port_free(port) and port_free(port + 1)
            print(f"entry {name}: SIGTERM -> exit {'within' if ok else 'NOT within'} "
                  f"{ENTRY_BOUND_S:.0f} s ({secs:.1f} s, code {code}); ports free: {free}", flush=True)
            if not ok or not free:
                failures.append(f"entry {name}")
                print(tail(os.path.join(work, f"{name.lower()}.log")), flush=True)

        # 2 and 3. The fold.
        host = os.path.join(work, "fold_host.py")
        with open(host, "w") as f:
            f.write(FOLD_HOST)
        for i, mode in enumerate(("plain", "stop_never_returns")):
            port = base + 20 + 10 * i
            log = os.path.join(work, f"fold-{mode}.log")
            p = start([sys.executable, "-u", host, os.path.join(work, f"fold-{mode}"), str(port), mode], log)
            started.append(p)
            if not healthy(port, 120):
                failures.append(f"fold {mode}: never healthy")
                print(tail(log), flush=True)
                continue
            ok, secs, code = stop_within(p, FOLD_BOUND_S)
            with open(log, errors="replace") as fh:
                text = fh.read()
            handler = "handler ran: signal 15" in text
            stop_called = "adapter.stop called" in text
            returned = "serve RETURNED" in text
            print(f"fold {mode}: host handler ran {handler}; adapter.stop called {stop_called}; "
                  f"serve returned {returned}; host exited {'within' if ok else 'NOT within'} "
                  f"{FOLD_BOUND_S:.0f} s ({secs:.1f} s, code {code})", flush=True)
            if not (ok and code == 0 and handler and stop_called and returned):
                failures.append(f"fold {mode}")
                print("\n".join(l for l in text.splitlines() if "host:" in l or "teardown" in l)[-3000:], flush=True)
    finally:
        for p in started:
            if p.poll() is None:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except OSError:
                    pass
    if failures:
        print("STOP SMOKE FAILED: " + ", ".join(failures), flush=True)
        return 1
    print("STOP SMOKE OK", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
