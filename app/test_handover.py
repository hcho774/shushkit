#!/usr/bin/env python3
"""Replacing a running gateway: sessions keep being answered through an update, an older copy never
replaces a newer one, and sessions starting together start one gateway without errors.
Throwaway HOME and port. Run: python3 test_handover.py"""
import http.client
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.join(HERE, "..", "plugin", "shushkit", "lib")
home = tempfile.mkdtemp(prefix="shushkit-handover-")
_s = socket.socket()
_s.bind(("127.0.0.1", 0))
PORT = _s.getsockname()[1]
_s.close()
ENV = dict(os.environ, HOME=home, SHUSHKIT_PORT=str(PORT), ANTHROPIC_BASE_URL=f"http://127.0.0.1:{PORT}")
_p = _f = 0


def check(name, cond, detail=""):
    global _p, _f
    if cond:
        _p += 1
    else:
        _f += 1
        print(f"  ✗ {name}" + (f"  — {str(detail)[:400]}" if detail else ""))


def copy(name, touch=False):
    d = os.path.join(home, name)
    shutil.copytree(LIB, d)
    if touch:                                    # a new build of the engine
        with open(os.path.join(d, "shushkit-gateway.py"), "a") as f:
            f.write("\n# build " + name + "\n")
        t = time.time() + 5
        os.utime(os.path.join(d, "shushkit-gateway.py"), (t, t))
    return os.path.join(d, "shushkit-gateway.py")


def ensure(gw):
    return subprocess.run([sys.executable, gw, "ensure"], env=ENV, capture_output=True, text=True, timeout=60)


def pid():
    try:
        c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=1)
        c.request("GET", "/shushkit/status")
        import json
        return json.loads(c.getresponse().read()).get("pid")
    except OSError:
        return None


old, new = copy("old"), copy("new", touch=True)
ensure(old)
p1 = pid()
check("first gateway started", p1)

# hammer it while it is replaced
fails, done = [], []


def hammer():
    while not done:
        try:
            c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=2)
            c.request("GET", "/shushkit/status")
            c.getresponse().read()
        except OSError as e:
            fails.append(type(e).__name__)
        time.sleep(0.005)


th = threading.Thread(target=hammer)
th.start()
ensure(new)
time.sleep(0.3)
done.append(1)
th.join()
p2 = pid()
check("newer build replaced the running gateway", p2 and p2 != p1, (p1, p2))
check("no request refused during the handover", not fails, fails[:5])

ensure(old)
check("an older copy doesn't replace a newer one", pid() == p2, (p2, pid()))

# sessions starting together, no gateway running
os.kill(p2, 15)
for _ in range(100):
    if not pid():
        break
    time.sleep(0.05)
procs = [subprocess.Popen([sys.executable, new, "ensure"], env=ENV, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
         for _ in range(6)]
for p in procs:
    p.wait(timeout=60)
time.sleep(0.5)
ps = subprocess.run(["pgrep", "-f", os.path.join(home, "new", "shushkit-gateway.py") + " serve"], capture_output=True, text=True).stdout.split()
check("six sessions at once: one gateway", pid() and len(ps) == 1, ps)
log = open(os.path.join(home, ".shushkit", "gateway.log")).read()
check("no tracebacks in the log", "Traceback" not in log, log[-600:])

for p in ps:
    os.kill(int(p), 15)
subprocess.run(["pkill", "-f", home], capture_output=True)
print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
