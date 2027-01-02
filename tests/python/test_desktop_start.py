"""The desktop start waits for a node that moves its store, and says why one ended
(CIRISServer#1180). The node here is a small process that does what the real one does:
it writes ``start-status.json`` beside its store, then serves or ends."""

import importlib.util
import json
import os
import socket
import subprocess
import sys
import time

CLI = os.path.join(os.path.dirname(__file__), "..", "..", "python", "ciris_server", "cli.py")
_spec = importlib.util.spec_from_file_location("ciris_server_cli_alone", CLI)
cli = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cli)

NODE = r"""
import http.server, json, os, sys, time
home, port, seconds, refuse = sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), sys.argv[4]
file = os.path.join(home, "data", "start-status.json")
def say(move, refused=None):
    with open(file + ".new", "w") as f:
        json.dump({"pid": os.getpid(), "at_ms": int(time.time() * 1000), "store_move": move, "store_refused": refused}, f)
    os.replace(file + ".new", file)
end = time.time() + seconds
n = 0
while time.time() < end:
    n += 1
    say({"step": "copying", "part": "statements", "done": n, "of": 100})
    time.sleep(0.2)
if refuse:
    say(None, {"reason_id": refuse, "need_bytes": 50_000_000, "free_bytes": 10_000_000})
    sys.exit(3)
if os.path.exists(file):
    os.remove(file)
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"{}")
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", port), H).serve_forever()
"""


def _node(tmp_path, seconds, refuse=""):
    os.makedirs(tmp_path / "data", exist_ok=True)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    return subprocess.Popen([sys.executable, "-c", NODE, str(tmp_path), str(port), str(seconds), refuse]), f"http://127.0.0.1:{port}"


def test_a_move_longer_than_the_wait_is_waited_for(tmp_path, capsys):
    node, url = _node(tmp_path, seconds=4)
    try:
        assert cli._wait_for_node_health(url, node, timeout=2.0, home=str(tmp_path))
        out = capsys.readouterr().out
        assert "Updating your data" in out and "%" in out and "Node ready" in out
    finally:
        node.kill()
        node.wait()


def test_without_the_file_the_same_start_is_given_up(tmp_path):
    """The other side: what the wait did before, so the test above proves the file."""
    node, url = _node(tmp_path, seconds=4)
    try:
        assert not cli._wait_for_node_health(url, node, timeout=2.0)
    finally:
        node.kill()
        node.wait()


def test_a_refusal_is_read_after_the_node_has_ended(tmp_path):
    node, url = _node(tmp_path, seconds=0.5, refuse="store_move.no_room")
    assert not cli._wait_for_node_health(url, node, timeout=10.0, home=str(tmp_path))
    node.wait()
    why = cli._why_not_moved(cli._start_status(str(tmp_path), node.pid)["store_refused"])
    assert "41 MB" in why and "Nothing was changed" in why


def test_another_node_s_word_and_an_old_one_count_for_nothing(tmp_path):
    os.makedirs(tmp_path / "data")
    file = tmp_path / "data" / "start-status.json"
    now = int(time.time() * 1000)
    move = {"step": "checking", "part": "questions", "done": 5}
    file.write_text(json.dumps({"pid": 7, "at_ms": now, "store_move": move, "store_refused": None}))
    assert cli._start_status(str(tmp_path), 7)["store_move"] == move
    assert cli._start_status(str(tmp_path), 8) == {}
    file.write_text(json.dumps({"pid": 7, "at_ms": now - 60_000, "store_move": move, "store_refused": None}))
    assert cli._start_status(str(tmp_path), 7) == {}
    for broken in ("", "[1]", '{"pid": 7, "store_move": {"step": "copying"}}'):
        file.write_text(broken)
        assert cli._start_status(str(tmp_path), 7) == {}


def test_every_reason_of_the_node_has_words_that_help():
    for reason in ("no_room", "in_use", "key_store_silent", "start_again"):
        assert "report" not in cli._why_not_moved({"reason_id": f"store_move.{reason}"})
    for reason in ("damaged", "two_stores", "not_our_store", "report_it"):
        assert f"store_move.{reason}" in cli._why_not_moved({"reason_id": f"store_move.{reason}"})
