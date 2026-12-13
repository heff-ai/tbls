#!/usr/bin/env python3
"""once.py TIMEOUT BIN ARGS... : run once, print wall/user/sys/maxrss/exit (getrusage via wait4)."""
import os, sys, time, subprocess, signal
to = float(sys.argv[1]); cmd = sys.argv[2:]
t = time.time()
p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
while True:
    pid, st, ru = os.wait4(p.pid, os.WNOHANG)
    if pid: break
    if time.time() - t > to:
        p.kill(); pid, st, ru = os.wait4(p.pid, 0); print("TIMEOUT", end=" "); break
    time.sleep(0.05)
print("%s wall %.2f user %.2f sys %.2f rss %d MB exit %d %s" % (os.path.basename(cmd[0]), time.time()-t, ru.ru_utime, ru.ru_stime, ru.ru_maxrss//1024, os.waitstatus_to_exitcode(st), p.stderr.read()[:300]))
