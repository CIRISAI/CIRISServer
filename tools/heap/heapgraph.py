#!/usr/bin/env python3
"""Read-only ownership graph of a live glibc heap, BY SIZE CLASS, via /proc/PID/mem.

Aggregates only: which size class points at which (and at what field offset),
a word-kind map of the heavy classes (pointer / static / small int / zero),
and counts of chunks holding known PUBLIC vocabulary tokens. Never prints
memory contents beyond 8-byte prefixes shared by hundreds of chunks.
"""
import os, re, struct, sys, json, collections, time, bisect
from array import array

HEAP_MAX = 64 << 20
pid = int(sys.argv[1])
FOCUS = [int(x) for x in sys.argv[2].split(",")] if len(sys.argv) > 2 else []
TOKENS = [b"urn:ietf", b"key:record", b"identity:occurrence", b"delegates_to", b"scores", b"ownership",
          b"config:", b"infra:", b"transport", b"provenance", b"consent", b"ML-DSA", b"Ed25519", b"http"]
maps = []
for line in open(f"/proc/{pid}/maps"):
    f = line.split()
    a, b = (int(x, 16) for x in f[0].split("-"))
    maps.append((a, b, f[1], f[5] if len(f) > 5 else ""))
try:
    EXE = os.readlink(f"/proc/{pid}/exe")
except OSError:
    EXE = ""
so = [(a, b) for a, b, p, n in maps if "_native" in n or n.endswith("/t") or (EXE and n == EXE)]
so_lo, so_hi = (min(a for a, _ in so), max(b for _, b in so)) if so else (0, 0)
fd = os.open(f"/proc/{pid}/mem", os.O_RDONLY)

def rd(addr, n):
    try:
        return os.pread(fd, n, addr)
    except OSError:
        return b""

def walk(buf, first, end_off):
    off, out, L = first, [], len(buf)
    while off + 16 <= end_off and off + 16 <= L:
        size = struct.unpack_from("<Q", buf, off + 8)[0]
        sz = size & ~7
        if sz == 16 and end_off - off <= 64 and len(out) > 2:
            return True, out
        if sz < 32 or sz & 15 or off + sz > end_off:
            return False, out
        nxt = off + sz
        inuse = struct.unpack_from("<Q", buf, nxt + 8)[0] & 1 if (nxt + 16 <= L and nxt < end_off) else 0
        out.append((off, sz | inuse))
        off = nxt
    return off == end_off, out

t0 = time.time()
regions = []   # [base, length, starts array, sizes array]
def add(base, length, ch):
    regions.append([base, length, array("Q", [c[0] for c in ch]), array("Q", [c[1] for c in ch])])

for a, b, perms, name in maps:
    if not perms.startswith("rw"):
        continue
    if name == "[heap]":
        buf = rd(a, b - a)
        for first in (0, 16):
            ok, ch = walk(buf, first, len(buf))
            if ok or len(ch) > 1000:
                add(a, len(buf), ch)
                break
        continue
    if name:
        continue
    base = (a + HEAP_MAX - 1) // HEAP_MAX * HEAP_MAX
    while base + 4096 <= b:
        hdr = rd(base, 48)
        if len(hdr) == 48:
            ar_ptr, prev, size, mprot = struct.unpack_from("<QQQQ", hdr)
            if 0 < size <= HEAP_MAX and size % 4096 == 0 and 0x10000 < ar_ptr < (1 << 47) and ar_ptr % 16 == 0 \
                    and (prev == 0 or prev % HEAP_MAX == 0) and base + size <= b:
                buf = rd(base, size)
                cands = [0x20, 0x30]
                if base < ar_ptr < base + 0x100:
                    cands = [((ar_ptr - base) + s + 15) // 16 * 16 for s in (0x898, 0x888, 0x8a8, 0x878, 0x8b8)] + list(range(0x800, 0xa00, 16))
                for first in cands:
                    ok, ch = walk(buf, first, len(buf))
                    if ok and len(ch) > 2:
                        add(base, size, ch)
                        break
        base += HEAP_MAX
regions.sort(key=lambda r: r[0])
bases = [r[0] for r in regions]
his = sorted({r[0] >> 32 for r in regions} | {(r[0] + r[1] - 1) >> 32 for r in regions})
pats = [re.compile(re.escape(struct.pack("<I", h))) for h in his]
hiset = set(his)

def cls(sz):
    if sz <= 4096 or sz in (262160, 524304):
        return sz
    return -(1 << (sz.bit_length() - 1))       # negative = power-of-two bucket

edges = collections.Counter()
refd = [bytearray(len(r[2])) for r in regions]
fieldmap = {s: [collections.Counter() for _ in range(min(s, 1024) // 8)] for s in FOCUS}
fieldn = collections.Counter()
prefix = {s: collections.Counter() for s in FOCUS}
tok = {s: collections.Counter() for s in FOCUS}
fills = collections.Counter()
sovt = {s: collections.Counter() for s in FOCUS}
focus = set(FOCUS)
unp = struct.unpack_from

for ri, (base, length, starts, sizes) in enumerate(regions):
    buf = rd(base, length)
    L = len(buf)
    # 1. pointer edges
    for pat in pats:
        for m in pat.finditer(buf):
            w = m.start() - 4
            if w < 0 or w & 7:
                continue
            v = unp("<Q", buf, w)[0]
            ti = bisect.bisect_right(bases, v) - 1
            if ti < 0:
                continue
            tb, tl, ts, tz = regions[ti]
            toff = v - tb
            if toff >= tl:
                continue
            ci = bisect.bisect_right(ts, toff) - 1
            if ci < 0:
                continue
            cz = tz[ci]
            csz = cz & ~7
            cst = ts[ci]
            if not cz & 1 or toff < cst + 16 or toff >= cst + csz:
                continue
            pi = bisect.bisect_right(starts, w) - 1
            if pi < 0:
                continue
            pz = sizes[pi]
            psz = pz & ~7
            pst = starts[pi]
            if not pz & 1 or w < pst + 16 or w >= pst + psz + 8:
                continue
            if ti == ri and ci == pi:
                continue
            if refd[ti][ci] < 255:
                refd[ti][ci] += 1
            edges[(cls(psz), (w - pst - 16) if psz <= 1024 else -1, cls(csz), toff == cst + 16)] += 1
    # 2. field maps, shared prefixes, tokens, fills for the focus classes
    for i in range(len(starts)):
        z = sizes[i]
        if not z & 1:
            continue
        sz = z & ~7
        if sz not in focus:
            continue
        st = starts[i]
        body = buf[st + 16: st + sz + 8]
        if sz >= 262144:
            b0 = body[:1]
            fills["%d:%s" % (sz, ("fill_%02x" % b0[0]) if body.count(b0) == len(body) else "zero_frac_%.1f" % (body.count(b"\0") / max(1, len(body))))] += 1
            continue
        prefix[sz][body[:8]] += 1
        for t in TOKENS:
            if t in body:
                tok[sz][t.decode()] += 1
        if fieldn[sz] < 4000:
            fieldn[sz] += 1
            fm = fieldmap[sz]
            for k in range(len(fm)):
                v = unp("<Q", body, k * 8)[0] if k * 8 + 8 <= len(body) else 0
                if v == 0:
                    c = "0"
                elif so_lo <= v < so_hi:
                    c = "S"
                    sovt[sz][(k * 8, v - so_lo)] += 1
                elif (v >> 32) in hiset:
                    c = "P"
                elif v < (1 << 32):
                    c = "n"
                else:
                    c = "x"
                fm[k][c] += 1
    del buf

print(json.dumps({"pid": pid, "regions": len(regions), "chunks": sum(len(r[2]) for r in regions), "seconds": round(time.time() - t0, 1), "so_base": hex(so_lo)}))
# unreferenced (root-held or held from stacks/statics/mmap) by class
tot = collections.Counter(); unref = collections.Counter(); byts = collections.Counter()
for ri, r in enumerate(regions):
    rf = refd[ri]
    for i, z in enumerate(r[3]):
        if z & 1:
            c = cls(z & ~7)
            tot[c] += 1; byts[c] += z & ~7
            if not rf[i]:
                unref[c] += 1
print("# class chunks MB unreferenced_from_heap")
for c, bt in byts.most_common(24):
    print(f"{c:>9} {tot[c]:>9} {bt / 2**20:>8.1f} {unref[c]:>9}")
print("# edges: parent_class field_off -> child_class exact count   (field_off -1 = parent over 1 KiB)")
kb = collections.Counter({k: v * abs(k[2]) for k, v in edges.items()})
for k, _ in kb.most_common(70):
    print(f"{k[0]:>9} +{k[1]:<5} -> {k[2]:>9} {'exact' if k[3] else 'inner'} {edges[k]:>9}")
for s in FOCUS:
    if s >= 262144:
        continue
    n = fieldn[s]
    if not n:
        continue
    line = "".join((fm.most_common(1)[0][0] if fm.most_common(1)[0][1] >= 0.8 * n else fm.most_common(1)[0][0].lower() if fm.most_common(1)[0][0] in "PS" else "?") if fm else "-" for fm in fieldmap[s])
    print(f"# {s}: words (P heap ptr, S static, n small int, 0 zero, x other; lower/?: mixed) n={n}\n  {line}")
    shared = [(p.hex(), c) for p, c in prefix[s].most_common(4) if c >= max(200, tot[s] // 100)]
    print(f"  shared 8-byte prefixes: {shared}; tokens: {dict(tok[s].most_common(8))}; static ptrs (off,so_off): {[(o, hex(a), c) for (o, a), c in sovt[s].most_common(4)]}")
print("# big buffers:", dict(fills))
