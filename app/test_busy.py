#!/usr/bin/env python3
"""A busy machine must not cost a working gateway:
- `launchctl` failing or timing out does not count as "the service isn't running" (no reinstall);
- a gateway that holds its port but answers slowly is not killed; only a refused connection means it's gone;
- every exit, kill and service start leaves a timestamped reason in gateway.log.
Throwaway HOME and port; never touches the real service. Run: python3 test_busy.py"""
import importlib.util
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
home = tempfile.mkdtemp(prefix="shushkit-busy-")
os.environ["HOME"] = home
s = socket.socket()
s.bind(("127.0.0.1", 0))
PORT = s.getsockname()[1]
s.close()
os.environ["SHUSHKIT_PORT"] = str(PORT)
os.environ["SHUSHKIT_NO_SERVICE"] = "1"
spec = importlib.util.spec_from_file_location("gw", os.path.join(HERE, "shushkit-gateway.py"))
GW = importlib.util.module_from_spec(spec)
spec.loader.exec_module(GW)
LOG = os.path.join(home, ".shushkit", "gateway.log")
os.makedirs(os.path.dirname(LOG), exist_ok=True)
_p = _f = 0


def check(name, cond, detail=""):
    global _p, _f
    if cond:
        _p += 1
    else:
        _f += 1
        print(f"  ✗ {name}" + (f"  — {str(detail)[:300]}" if detail else ""))


# 1) launchctl: only "not found" means not running
open(GW._plist(), "w").close() if os.path.isdir(os.path.dirname(GW._plist())) else (
    os.makedirs(os.path.dirname(GW._plist())), open(GW._plist(), "w").close())
for code, want in ((0, True), (113, False), (None, True), (1, True)):
    GW._launchctl = lambda *a, c=code: c
    check(f"launchctl print -> {code}: running={want}", GW.service_running() is want, GW.service_running())
calls = []
GW._launchctl = lambda *a: calls.append(a) or None
GW.service_install()
check("launchctl undetermined: the service is not booted out", not any(a[0] == "bootout" for a in calls), calls)

# 2) a gateway that holds the port but is slow to answer is not killed
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", PORT))
srv.listen(16)
held = []
def _accept():
    try:
        while True:
            held.append(srv.accept())
    except OSError:
        pass


threading.Thread(target=_accept, daemon=True).start()
sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)", "shushkit-gateway.py", "serve"])
open(os.path.join(home, ".shushkit", "gateway.pid"), "w").write(str(sleeper.pid))
check("probe: a listener that doesn't answer is busy, not gone", GW._probe(timeout=1) == "busy", GW._probe(timeout=1))
t = time.time()
GW.ensure(now=True)
check("ensure while busy: the busy gateway is left alone", sleeper.poll() is None)
check("…and no second gateway is started", not subprocess.run(["pgrep", "-f", home + ".*serve"], capture_output=True).stdout.strip())
log = open(LOG).read() if os.path.exists(LOG) else ""
check("…and the log says so", "busy" in log, log[-300:])
srv.close()
time.sleep(0.3)
check("probe: nothing listening is gone", GW._probe(timeout=1) == "gone", GW._probe(timeout=1))
sleeper.kill()

# 4) a throwaway HOME never touches the real service, whatever command it runs
real = []
GW._launchctl = lambda *a: real.append(a) or 0
os.environ.pop("SHUSHKIT_SERVICE_LABEL", None)
os.environ.pop("SHUSHKIT_NO_SERVICE", None)
GW.service_remove()
GW.service_install()
check("throwaway HOME: service_remove and service_install don't call launchctl for the real label", not real, real)
os.environ["SHUSHKIT_NO_SERVICE"] = "1"

# 3) reasons in the log
GW._log("x")
check("log lines are timestamped", open(LOG).read().splitlines()[-1][:4].isdigit())
src = open(os.path.join(HERE, "shushkit-gateway.py")).read()
check("ensure --now from the service logs to gateway.log, not /dev/null",
      '"ensure", "--now"], stdin=subprocess.DEVNULL,\n                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL' not in src)
check("a gateway logs why it stops", "stopping: asked to (SIGTERM)" in src)
check("the service logs how the previous one ended", "previous service" in src)
print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
