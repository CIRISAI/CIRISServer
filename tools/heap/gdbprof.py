# A sampling profiler for a process no profiler may attach to (perf is off for
# users here, and only a parent may ptrace): gdb STARTS the process, a ticker
# sends it SIGUSR2 once a second, and on each stop every thread's stack is
# read. Threads waiting in the kernel are left out, so the counts are on-CPU
# samples. Usage (as the harness's seat wrapper):
#   gdb -q -batch -x gdbprof.py --args <program> <args…>
# Env: GDBPROF_OUT (file), GDBPROF_WARM (s before the first sample, default 20),
# GDBPROF_EVERY (s, default 1.0), GDBPROF_DEPTH (frames read, default 48).
import collections, json, os, subprocess, time
import gdb

OUT = os.environ.get("GDBPROF_OUT", "/tmp/gdbprof.json")
WARM = float(os.environ.get("GDBPROF_WARM", "20"))
EVERY = float(os.environ.get("GDBPROF_EVERY", "1.0"))
DEPTH = int(os.environ.get("GDBPROF_DEPTH", "48"))
IDLE = ("futex", "epoll_wait", "epoll_pwait", "nanosleep", "clock_nanosleep", "poll", "ppoll", "select",
        "pselect", "accept", "accept4", "recv", "recvfrom", "recvmsg", "read", "sigtimedwait", "sigwaitinfo",
        "pthread_cond_wait", "pthread_cond_timedwait", "syscall", "__lll_lock_wait", "wait4", "pause",
        "io_uring_enter", "park", "sem_wait")

for c in ("set pagination off", "set confirm off", "set print thread-events off", "set debuginfod enabled off",
          "handle SIGUSR2 stop print nopass", "handle SIGTERM nostop pass noprint", "handle SIGPIPE nostop pass noprint",
          "handle SIGCHLD nostop pass noprint", "handle SIGINT nostop pass noprint", "handle SIGHUP nostop pass noprint",
          "handle SIGUSR1 nostop pass noprint"):
    gdb.execute(c)

leaf = collections.Counter()        # innermost named frame of an on-CPU thread
incl = collections.Counter()        # every distinct function on an on-CPU stack
by_thread = collections.Counter()   # on-CPU samples by thread name
stacks = collections.Counter()      # the innermost 12 frames, joined
state = {"samples": 0, "oncpu": 0, "threads_seen": 0, "t0": time.time()}


def names(thread):
    thread.switch()
    out, f, n = [], gdb.newest_frame(), 0
    while f is not None and n < DEPTH:
        try:
            out.append(f.name() or "?")
            f = f.older()
        except gdb.error:
            break
        n += 1
    return out


def short(n):
    # drop generic arguments and hashes, keep the path
    out, depth = [], 0
    for ch in n:
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth -= 1
        elif depth == 0:
            out.append(ch)
    s = "".join(out)
    return s[:-19] if len(s) > 19 and s[-19:-16] == "::h" else s


def sample():
    state["samples"] += 1
    for t in gdb.selected_inferior().threads():
        state["threads_seen"] += 1
        try:
            st = [short(x) for x in names(t)]
        except gdb.error:
            continue
        if not st:
            continue
        head = " ".join(st[:3])
        if any(w in head for w in IDLE):
            continue
        state["oncpu"] += 1
        by_thread[t.name or "?"] += 1
        leaf[st[0]] += 1
        for fn in set(st):
            incl[fn] += 1
        stacks[" < ".join(st[:12])] += 1


def dump():
    with open(OUT + ".tmp", "w") as fh:
        json.dump({**state, "secs": round(time.time() - state["t0"]), "by_thread": by_thread.most_common(12),
                   "leaf": leaf.most_common(60), "inclusive": incl.most_common(400), "stacks": stacks.most_common(60)}, fh)
    os.replace(OUT + ".tmp", OUT)


gdb.execute("starti")
pid = gdb.selected_inferior().pid
subprocess.Popen(["bash", "-c", f"sleep {WARM}; while kill -USR2 {pid} 2>/dev/null; do sleep {EVERY}; done"],
                 start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
while True:
    try:
        gdb.execute("continue")
    except gdb.error:
        break
    if gdb.selected_inferior().pid == 0:
        break
    try:
        sample()
    except gdb.error:
        pass
    if state["samples"] % 10 == 0:
        dump()
dump()
