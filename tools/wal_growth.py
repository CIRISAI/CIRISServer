#!/usr/bin/env python3
"""Does a SQLite WAL keep growing with only short, overlapping reads?

No long reader is ever open. SQLite starts the WAL again from its beginning
only when no reader is using it, so readers that overlap keep it growing even
when nearly every page has been copied back. persist's pragmas, a 26 MB
database, a VACUUM every 4 s, 40 s a run; 2026-12-16, SQLite 3.45.1:

    no readers                                WAL  29 MB
    6 readers, longest read 0.03 s            WAL 343 MB
    the same, TRUNCATE after each VACUUM      WAL  12 MB

CIRISPersist#1319, CIRISServer#1025. Usage: wal_growth.py [FOLDER]
"""
import sqlite3, threading, time, os, struct, sys, random, tempfile
D=sys.argv[1] if len(sys.argv)>1 else tempfile.mkdtemp(prefix='wal-growth-'); DB=f'{D}/t.db'
PR="PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA wal_autocheckpoint=1000; PRAGMA journal_size_limit=67108864; PRAGMA busy_timeout=5000;"
def conn():
    c=sqlite3.connect(DB,isolation_level=None,check_same_thread=False); c.executescript(PR); return c
def shm():
    b=open(DB+'-shm','rb').read(136); mx=struct.unpack_from('<I',b,16)[0]; bf=struct.unpack_from('<I',b,96)[0]; return bf,mx
def run(label,readers,truncate,secs=40):
    for s in('','-wal','-shm'):
        if os.path.exists(DB+s): os.remove(DB+s)
    w=conn(); w.execute("create table t(id integer primary key,k int,b blob)"); w.execute("create index i on t(k)")
    w.execute("begin"); w.executemany("insert into t(k,b) values(?,?)",((random.random()*1e6,os.urandom(900)) for _ in range(25000))); w.execute("commit")
    w.execute("pragma wal_checkpoint(TRUNCATE)")
    stop=False; longest=[0.0]; n=[0]
    def rd():
        c=conn()
        while not stop:
            t=time.monotonic(); c.execute("select count(*),sum(length(b)) from t where id>?",(random.randint(0,15000),)).fetchall()
            longest[0]=max(longest[0],time.monotonic()-t); n[0]+=1
    th=[threading.Thread(target=rd) for _ in range(readers)]; [t.start() for t in th]
    t0=time.monotonic(); vac=0; peak=0; tr=[]
    nextv=2
    while time.monotonic()-t0<secs:
        w.execute("insert into t(k,b) values(1,?)",(os.urandom(900),)); w.execute("delete from t where id=(select min(id) from t)")
        if time.monotonic()-t0>nextv:
            w.execute("VACUUM"); vac+=1; nextv+=4
            if truncate:
                a=time.monotonic(); r=w.execute("pragma wal_checkpoint(TRUNCATE)").fetchone(); tr.append((r[0],round(time.monotonic()-a,2)))
        peak=max(peak,os.path.getsize(DB+'-wal')); time.sleep(0.005)
    bf,mx=shm(); end=os.path.getsize(DB+'-wal')
    stop=True; [t.join() for t in th]
    print(f"{label}: db {os.path.getsize(DB)/1e6:.0f} MB, vacuums {vac}, WAL peak {peak/1e6:.0f} MB, at end {end/1e6:.0f} MB, copied back {bf} of {mx}, reads {n[0]}, longest read {longest[0]:.2f}s"+(f", truncate busy/secs {tr}" if tr else ''),flush=True)
    w.close()
print(sqlite3.sqlite_version)
run('no readers',0,False); run('6 overlapping readers',6,False); run('6 readers + TRUNCATE after each VACUUM',6,True)
