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
print("the harness obeys now")
