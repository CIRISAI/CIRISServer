#!/usr/bin/env python3
"""Read-only walk of a live glibc process's malloc heaps via /proc/PID/mem.

Prints AGGREGATES ONLY: chunk-size histogram (in use / free), and for each
size class a tally of what the first bytes of the user data look like
(a signature class, never the bytes). No memory contents are printed.
"""
import os, struct, sys, json, collections, time, hashlib

HEAP_MAX = 64 << 20
pid = int(sys.argv[1])
TOP = int(sys.argv[2]) if len(sys.argv) > 2 else 45
maps = []
for line in open(f"/proc/{pid}/maps"):
    f = line.split()
    a, b = (int(x, 16) for x in f[0].split("-"))
    maps.append((a, b, f[1], f[5] if len(f) > 5 else ""))
fd = os.open(f"/proc/{pid}/mem", os.O_RDONLY)

def rd(addr, n):
    try:
        return os.pread(fd, n, addr)
    except OSError:
        return b""

def sig(b):
    """A signature CLASS for the first bytes of an allocation."""
    if not b:
        return "unread"
    c = b[0]
    if b[:4] == b"urn:":
        return "text:urn"
    if b[:2] == b"\xd8\x62":
        return "cbor:cose_sign"
    if c == 0xd2:
        return "cbor:cose_sign1"
    head = b[:48]
    if not any(head):
        return "zero"
    pr = sum(1 for x in head if 32 <= x < 127)
    if pr >= len(head) * 0.9:
        if c in b"{[":
            return "text:json"
        hexy = sum(1 for x in head if x in b"0123456789abcdef")
        if hexy >= len(head) * 0.95:
            return "text:hex"
        return "text:other"
    # pointer-shaped words: struct / Vec<Box> / hash table of pointers
    words = [head[i:i + 8] for i in range(0, len(head) - 7, 8)]
    ptr = sum(1 for w in words if w[5:8] == b"\x7f\x00\x00" or w[5:8] == b"\x55\x00\x00" or w[5:8] == b"\x56\x00\x00")
    small = sum(1 for w in words if w[3:8] == b"\x00" * 5)
    if ptr >= 2:
        return "struct:ptrs"
    if 0x80 <= c <= 0x9b:
        return "cbor:array?"
    if 0xa0 <= c <= 0xbb:
        return "cbor:map?"
    if small >= len(words) - 1:
        return "ints/lens"
    return "binary"

# B-tree node classes: chunk size -> offset of the parent pointer in the node
# (keys and values first, then parent, parent_idx:u16, len:u16).
BT = {3024: 2992, 3120: 2992, 384: 352, 480: 352}
bt = collections.defaultdict(collections.Counter)
btd = collections.defaultdict(collections.Counter)   # size -> hash of keys+values -> count
hist = collections.Counter()      # (size, inuse) -> count
sigs = collections.defaultdict(collections.Counter)   # size -> sig -> count
tot = collections.Counter()
dups = collections.defaultdict(collections.Counter)   # bucket -> content hash -> count
arenas = collections.Counter()

def walk(buf, base, first, end_off, tag):
    """Walk chunks in buf from offset `first` to `end_off`. Returns (ok, n)."""
    off, n, local = first, 0, []
    L = len(buf)
    while off + 16 <= end_off and off + 16 <= L:
        size = struct.unpack_from("<Q", buf, off + 8)[0]
        sz = size & ~7
        if sz == 16 and end_off - off <= 64 and n > 2:
            return True, n, local
        if sz < 32 or sz & 15 or off + sz > end_off:
            return False, n, local
        nxt = off + sz
        if nxt + 16 <= L and nxt < end_off:
            inuse = struct.unpack_from("<Q", buf, nxt + 8)[0] & 1
        else:
            inuse = 0      # the top chunk
        local.append((off, sz, inuse))
        n += 1
        off = nxt
    return off == end_off, n, local

def account(buf, chunks, tag):
    for off, sz, inuse in chunks:
        hist[(sz, inuse)] += 1
        tot["inuse_bytes" if inuse else "free_bytes"] += sz
        if inuse:
            arenas[tag] += sz
            if sz >= 64:
                sigs[sz][sig(buf[off + 16: off + 16 + 64])] += 1
            if sz in BT:
                P = BT[sz]
                parent, pidx, ln = struct.unpack_from("<QHH", buf, off + 16 + P)
                if ln <= 11:
                    bt[sz]["nodes"] += 1
                    bt[sz]["entries"] += ln
                    bt[sz]["roots" if parent == 0 else "children"] += 1
                    if parent == 0:
                        bt[sz]["root_entries"] += ln
                else:
                    bt[sz]["not_a_node"] += 1
                btd[sz][hashlib.blake2b(buf[off + 16: off + 16 + P], digest_size=8).digest()] += 1
            if sz >= 256:
                bk = 1 << (sz.bit_length() - 1)
                dups[bk][hashlib.blake2b(buf[off + 16: off + min(sz, 8192)], digest_size=8).digest()] += 1

t0 = time.time()
report = {"pid": pid, "heaps": 0, "heaps_walked": 0, "unwalked": []}
for a, b, perms, name in maps:
    if not perms.startswith("rw"):
        continue
    if name == "[heap]":
        buf = rd(a, b - a)
        # the main arena: chunks from the start; the top chunk ends at brk
        for first in (0, 16):
            ok, n, ch = walk(buf, a, first, len(buf), "main")
            if ok or n > 1000:
                account(buf, ch, "main")
                report["main_chunks"] = n
                report["main_ok"] = ok
                break
        continue
    if name:
        continue
    base = (a + HEAP_MAX - 1) // HEAP_MAX * HEAP_MAX
    while base + 4096 <= b:
        hdr = rd(base, 48)
        if len(hdr) < 48:
            base += HEAP_MAX
            continue
        ar_ptr, prev, size, mprot = struct.unpack_from("<QQQQ", hdr)
        plausible = 0 < size <= HEAP_MAX and size % 4096 == 0 and 0x10000 < ar_ptr < (1 << 47) and ar_ptr % 16 == 0 \
            and (prev == 0 or prev % HEAP_MAX == 0) and base + size <= b + 0
        if not plausible:
            base += HEAP_MAX
            continue
        report["heaps"] += 1
        buf = rd(base, size)
        done = False
        cands = [0x20, 0x30]
        if base < ar_ptr < base + 0x100:
            cands = [((ar_ptr - base) + s + 15) // 16 * 16 for s in (0x898, 0x888, 0x8a8, 0x878, 0x8b8)] + list(range(0x800, 0xa00, 16))
        for first in cands:
            ok, n, ch = walk(buf, base, first, len(buf), hex(ar_ptr))
            if ok and n > 2:
                account(buf, ch, hex(ar_ptr))
                report["heaps_walked"] += 1
                done = True
                break
        if not done:
            report["unwalked"].append([hex(base), size >> 20])
        base += HEAP_MAX

report["seconds"] = round(time.time() - t0, 1)
report["inuse_mb"] = tot["inuse_bytes"] >> 20
report["free_mb"] = tot["free_bytes"] >> 20
report["arenas_inuse_mb"] = {k: v >> 20 for k, v in arenas.most_common(12)}
print(json.dumps(report))
by = collections.Counter()
cnt = collections.Counter()
for (sz, inuse), n in hist.items():
    if inuse:
        by[sz] += sz * n
        cnt[sz] += n
print("# in-use by chunk size: size count MB  | first-bytes classes")
for sz, bts in by.most_common(TOP):
    s = ", ".join(f"{k}:{v}" for k, v in sigs[sz].most_common(5))
    print(f"{sz:>9} {cnt[sz]:>10} {bts / 2**20:>8.1f} | {s}")
# coarse buckets
buck = collections.Counter()
for sz, bts in by.items():
    k = "<=64" if sz <= 64 else "<=256" if sz <= 256 else "<=1K" if sz <= 1024 else "<=4K" if sz <= 4096 else "<=16K" if sz <= 16384 else "<=64K" if sz <= 65536 else ">64K"
    buck[k] += bts
print("# in-use MB by bucket:", {k: round(v / 2**20, 1) for k, v in buck.items()})
allsig = collections.Counter()
for sz, c in sigs.items():
    for k, v in c.items():
        allsig[k] += v * sz
print("# in-use MB by first-bytes class (chunks >= 64 B):", {k: round(v / 2**20, 1) for k, v in allsig.most_common()})

print("# duplicate content, in-use chunks >= 256 B, by size bucket: bucket chunks distinct most_repeated MB")
for bk in sorted(dups):
    c = dups[bk]; n = sum(c.values())
    mb = sum(sz * k for (sz, iu), k in hist.items() if iu and sz >= 256 and (1 << (sz.bit_length() - 1)) == bk) / 2**20
    print(f"{bk:>9} {n:>9} {len(c):>9} {max(c.values()):>7} {mb:>8.1f}")
print("# b-tree nodes by class: size nodes entries roots root_entries children not_a_node | distinct_key_value_content most_repeated copies_histogram")
for sz in sorted(bt):
    c = bt[sz]; d = btd[sz]
    rep = collections.Counter(d.values())
    print(sz, c["nodes"], c["entries"], c["roots"], c["root_entries"], c["children"], c["not_a_node"], "|", len(d), max(d.values()), sorted(rep.items())[:12])
