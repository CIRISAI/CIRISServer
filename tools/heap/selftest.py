import subprocess, sys
child = subprocess.Popen(["./t"], stdout=subprocess.PIPE)
_unused = ("""
import threading, time
keep=[]
def w(i):
    keep.append([bytes([65+i])*3300 for _ in range(4000)])
    keep.append([b'urn:ietf:params:oauth:ckt:sha-256:'+bytes(40) for _ in range(20000)])
ts=[threading.Thread(target=w,args=(i,)) for i in range(4)]
[t.start() for t in ts]; [t.join() for t in ts]
print('ready',flush=True); time.sleep(60)
""")
child.stdout.readline()
sys.argv = ["heapwalk.py", str(child.pid), "8"]
try:
    exec(open("heapwalk.py").read())
finally:
    child.kill()
