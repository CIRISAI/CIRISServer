"""TEST ONLY: the installed harness learns two things. HARNESS_OBEY=1: the sender cuts its pictures to the target it was
last told, as an encoder does. And a cell says every target with its time, and how the sound was, five seconds each."""
import pathlib
import ciris_harness.server as pkg

root = pathlib.Path(pkg.__file__).parent


def sub(name, pairs):
    p = root / name
    s = p.read_text()
    for a, b in pairs:
        assert s.count(a) == 1, (name, a[:60], s.count(a))
        s = s.replace(a, b)
    p.write_text(s)


sub("av_member.py", [
    ('        body = ms.HDR.pack(ms.MAGIC, ms.VERSION, kind, tag, i, now) + c["frames"][i % n]\n',
     '        frame, told = c["frames"][i % n], rec.get("told")\n'
     '        obey = os.environ.get("HARNESS_OBEY")\n'
     '        if media != "audio" and obey == "2" and not told:\n'
     '            told = min(60000000, int(1500000 * 1.5 ** int((now - rec.setdefault("began", now)) / 3.5e9)))\n'
     '        if media != "audio" and told and obey in ("1", "2"):\n'
     '            per = max(400, int((told - 80000) / 8 / c["fps"]))\n'
     '            frame = frame[:per * 4 if key else per]\n'
     '        quiet = float(os.environ.get("HARNESS_PICTURES_END_AFTER") or 0)\n'
     '        if media != "audio" and quiet and now - rec.setdefault("first", now) > quiet * 1e9:\n'
     '            frame = frame[:30]\n'
     '        body = ms.HDR.pack(ms.MAGIC, ms.VERSION, kind, tag, i, now) + frame\n'),
    ('                rec["events"].append((t, ev))\n',
     '                rec["events"].append((t, ev))\n'
     '                if ev.get("type") == "video_limits":\n'
     '                    rec["told"] = ev.get("target_bps")\n')])
sub("ext/call_scale_scenarios.py", [
    ('    row["events"] = ev\n',
     '    row["events"] = ev\n'
     '    row["targets"], row["by_5s"] = {}, {}\n'
     '    for name, r in recs.items():\n'
     '        row["targets"][name] = [[round((t - start) / 1e9, 1), None if e.get("target_bps") is None else round(e["target_bps"] / 1e6, 1)]\n'
     '                                for t, e in r["events"] if e.get("type") == "video_limits" and t >= start]\n'
     '    for rx in nodes:\n'
     '        for tx in nodes[:senders]:\n'
     '            if rx is tx:\n'
     '                continue\n'
     '            out = []\n'
     '            have = {(m, q): (r - s) / 1e6 for m, q, s, r, _ in recs[rx.name]["got"].get(tx.name, [])}\n'
     '            for b in range(int((stop_ns - start) / 5e9)):\n'
     '                lo, hi = start + b * 5e9, start + (b + 1) * 5e9\n'
     '                snd = [x for x in recs[tx.name]["sent"] if lo <= x[2] < hi]\n'
     '                au = [have.get(("a", x[1])) for x in snd if x[0] == "a"]\n'
     '                vi = [x for x in snd if x[0] == "v"]\n'
     '                lat = [x for x in au if x is not None]\n'
     '                out.append([round(100 * len(lat) / max(1, len(au))), _pct(lat, 50), _pct(lat, 95),\n'
     '                            round(100 * sum(("v", x[1]) in have for x in vi) / max(1, len(vi))),\n'
     '                            round(sum(x[3] for x in vi) * 8 / 5e6, 1)])\n'
     '            row["by_5s"][tx.name + ">" + rx.name] = out\n')])
sub("ext/call_scale_scenarios.py", [
    ('TOPOLOGIES = {"scale-codes-only": {"nodes": [{"id": f"p{i:02d}"} for i in range(_need())]}}',
     'TOPOLOGIES = {"scale-codes-only": {"nodes": [{"id": f"p{i:02d}"} for i in range(_need())]}}\n'
     'if os.environ.get("HARNESS_SCALE_RELAY") == "1":\n'
     '    TOPOLOGIES["scale-codes-only"]["nodes"] = [{"id": "canonical", "canonical": True, "claim": True}] + [\n'
     '        {"id": f"p{i:02d}", "hidden": True} for i in range(_need())]\n')])
sub("av_clip.py", [
    ('        k, d = (int(x) for x in name[3:].split("x"))\n',
     '        slow = name.endswith("f15")\n'
     '        k, d = (int(x) for x in name[3:].removesuffix("f15").split("x"))\n'),
    ('        return {"fps": 30, "frames": [blob[:k]] + [blob[:d]] * 59, "keys": {0}}\n',
     '        return {"fps": 15 if slow else 30, "frames": [blob[:k]] + [blob[:d]] * (29 if slow else 59), "keys": {0}}\n')])
SHARE = """
def _share(job, rec):
    # TEST ONLY: a second stream beside the camera, as a shared screen: HARNESS_SHARE="key bytes,picture bytes,fps,a key every n"
    import urllib.request
    from ciris_harness.server.mesh import WebSocket
    turn = Path("/tmp/share_turn")
    nth = int(turn.read_text()) if turn.exists() else 0
    turn.write_text(str(nth + 1))
    each = os.environ["HARNESS_SHARE"].split(";")
    what, fps = each[nth % len(each)], 5
    rec["share_what"] = what
    # Measured by the client with its real encoders over a minute, 1280x720, five a second (27 December).
    def shape(i):
        every = 9 if what.endswith("text") else 10
        key = i % every == 0
        if what == "computer-text":     # still for 11 s, then a second of scrolling
            if i == 0: return 213000, True
            if key: return 62000, True
            at = i % 60
            return (181000 if at == 55 else 85000) if at >= 55 else 43, False
        if what == "computer-film":
            if i == 0: return 201000, True
            return (62000, True) if key else ({4: 43000, 7: 23500}.get(i % every, 2500), False)
        if what == "phone-text":
            return (16200, True) if key else (20300 if i % 60 == 56 else 7500, False)
        return (13400, True) if key else (17100 if i % 60 == 56 else 5700, False)
    rec["share_sent"], rec["share_ended"] = [], None
    try:
        q = urllib.request.Request(job["url"] + "/v1/chat/" + job["room"] + "/call/share", data=b"{}", method="POST",
                                   headers={"Authorization": "Bearer " + os.environ["AV_TOKEN"], "Content-Type": "application/json"})
        rec["share_opened"] = json.loads(urllib.request.urlopen(q, timeout=20).read()).get("kind")
        sock = ms.MediaSocket.__new__(ms.MediaSocket)
        ws = WebSocket(job["url"], "/v1/chat/" + job["room"] + "/call/share/frames", os.environ["AV_TOKEN"])
        sock.sock, sock.buf, sock.send_lock, sock.closed = ws.sock, ws.buf, threading.Lock(), False
        sock.sock.settimeout(None)
    except Exception as e:
        rec["share_ended"] = "open: " + repr(e)[:200] + " " + (e.read().decode(errors="replace")[:200] if hasattr(e, "read") else "")
        return
    def drain():
        try:
            while sock.sock.recv(65536):
                pass
        except OSError:
            pass
    threading.Thread(target=drain, daemon=True).start()
    tag, t0 = (job["name"] + "+s").encode().ljust(8, bytes(1))[:8], job["start_ns"] / 1e9 + 0.06
    blob, i = os.urandom(220000), 0
    while True:
        due = t0 + i / fps
        if due * 1e9 >= job["stop_ns"]:
            return
        time.sleep(max(0.0, due - time.time()))
        (size, key), now = shape(i), time.time_ns()
        body = ms.HDR.pack(ms.MAGIC, ms.VERSION, ms.KIND_KEY if key else ms.KIND_VIDEO, tag, i, now) + blob[:size]
        try:
            sock.send(0x2, ms.outgoing(ms.CODEC_VIDEO, body))
        except (OSError, EOFError) as e:
            rec["share_ended"] = "send: " + repr(e)[:160]
            return
        rec["share_sent"].append((i, now, len(body), int(key)))
        i += 1


def main(path: str) -> int:
"""
sub("av_member.py", [
    ("\ndef main(path: str) -> int:\n", SHARE),
    ("    rx.start()\n", "    rx.start()\n"
     "    if os.environ.get('HARNESS_SHARE') and job['name'] == 'p00':\n"
     "        threading.Thread(target=_share, args=(job, rec), daemon=True).start()\n"),
    ('    names = {bytes.fromhex(t): n for t, n in job["tags"].items()}\n',
     '    names = {bytes.fromhex(t): n for t, n in job["tags"].items()}\n'
     '    names.update({(n + "+s").encode().ljust(8, bytes(1))[:8]: n + "+s" for n in job["tags"].values()})\n'),
    ("                if c and zlib.crc32(body)", "                if c and not who.endswith('+s') and zlib.crc32(body)")])
sub("ext/call_scale_scenarios.py", [
    ('    row["targets"], row["by_5s"] = {}, {}\n',
     '    row["targets"], row["by_5s"] = {}, {}\n'
     '    for name, r in recs.items():\n'
     '        if not r.get("share_sent"):\n'
     '            if r.get("share_ended"):\n'
     '                row["share"] = r["share_ended"]\n'
     '            continue\n'
     '        for rx in nodes:\n'
     '            if rx.name == name:\n'
     '                continue\n'
     '            at = {q: (t - s) / 1e6 for m, q, s, t, _ in recs[rx.name]["got"].get(name + "+s", [])}\n'
     '            whole, shown = False, 0\n'
     '            for i, _, _, key in r["share_sent"]:\n'
     '                whole = i in at and (bool(key) or whole)\n'
     '                shown += whole\n'
     '            n = len(r["share_sent"])\n'
     '            row["share"] = {"what": r.get("share_what"), "sent": n, "arrived_pct": round(100 * len(at) / n), "shown_pct": round(100 * shown / n),\n'
     '                            "p95_ms": _pct(list(at.values()), 95), "kbit": round(sum(x[2] for x in r["share_sent"]) * 8e6 / max(1, r["share_sent"][-1][1] - r["share_sent"][0][1])),\n'
     '                            "ended": r.get("share_ended")}\n')])
print("the harness obeys now")
