import subprocess, sys, os, struct
child = subprocess.Popen(["./t"], stdout=subprocess.PIPE); child.stdout.readline()
pid = child.pid; fd = os.open(f"/proc/{pid}/mem", os.O_RDONLY)
for line in open(f"/proc/{pid}/maps"):
    f = line.split(); a, b = (int(x, 16) for x in f[0].split("-"))
    if f[1].startswith("rw") and len(f) < 6 and b - a > (1 << 20):
        base = (a + (64 << 20) - 1) // (64 << 20) * (64 << 20)
        h = os.pread(fd, 48, a)
        print(hex(a), hex(b), (b - a) >> 20, "aligned" if a % (64 << 20) == 0 else "unaligned", [hex(x) for x in struct.unpack("<QQQQQ", h[:40])])
child.kill()
