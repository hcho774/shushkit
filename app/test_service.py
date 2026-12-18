#!/usr/bin/env python3
"""The background service (macOS launchd) owns the gateway: it brings a killed gateway back, survives its
own restart, moves to a new release without refusing a request, and `stop` ends it. Uses a throwaway HOME,
port and launchd label, so the real service is never touched. Run: python3 test_service.py"""
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid

if sys.platform != "darwin":
    print("(not macOS: skipped)")
    raise SystemExit(0)

HERE = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.join(HERE, "..", "plugin", "shushkit", "lib")
home = tempfile.mkdtemp(prefix="shushkit-service-")
cli = os.path.join(home, ".shushkit", "cli")
shutil.copytree(LIB, cli)
GW = os.path.join(cli, "shushkit-gateway.py")
_s = socket.socket()
_s.bind(("127.0.0.1", 0))
PORT = _s.getsockname()[1]
_s.close()
LABEL = "dev.shushkit.test-" + uuid.uuid4().hex[:8]
ENV = dict(os.environ, HOME=home, SHUSHKIT_PORT=str(PORT), SHUSHKIT_SERVICE_LABEL=LABEL,
           SHUSHKIT_UPSTREAM="http://127.0.0.1:9")
ENV.pop("ANTHROPIC_BASE_URL", None)
ENV.pop("CLAUDE_CONFIG_DIR", None)
ENV.pop("SHUSHKIT_NO_SERVICE", None)
FRONT = bool(os.environ.get("FRONT"))                    # FRONT=1: the same with the front on (0.26.0)
if FRONT:
    os.makedirs(os.path.join(home, ".shushkit"), exist_ok=True)
    with open(os.path.join(home, ".shushkit", "config.json"), "w") as f:
        json.dump({"front": True}, f)
    print("  (with the front on)")
_p = _f = 0


def check(name, cond, detail=""):
    global _p, _f
    if cond:
        _p += 1
    else:
        _f += 1
        print(f"  ✗ {name}" + (f"  — {str(detail)[:400]}" if detail else ""))


def cli_run(*a, gw=GW):
    return subprocess.run([sys.executable, gw, *a], env=ENV, capture_output=True, text=True, timeout=90)


def pid():
    try:
        c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=1)
        c.request("GET", "/shushkit/status")
        return json.loads(c.getresponse().read()).get("pid")
    except (OSError, ValueError):
        return None


def wait(cond, secs=10):
    end = time.time() + secs
    while time.time() < end:
        v = cond()
        if v:
            return v
        time.sleep(0.1)
    return None


def loaded():
    return subprocess.run(["launchctl", "print", f"gui/{os.getuid()}/{LABEL}"], capture_output=True).returncode == 0


def supervisor():
    out = subprocess.run(["pgrep", "-f", GW + " supervise"], capture_output=True, text=True).stdout.split()
    return [int(x) for x in out]


try:
    o = cli_run("on")
    check("on: the service is installed and loaded", loaded(), o.stdout + o.stderr)
    p1 = wait(pid, 20)
    if not p1:
        print(open(os.path.join(home, ".shushkit", "gateway.log")).read()[-1500:])
        raise SystemExit(1)
    check("the service started the gateway", p1)

    if FRONT:
        check("the front listens behind the gateway", wait(lambda: "front: listening" in
              open(os.path.join(home, ".shushkit", "gateway.log")).read(), 15))
    killed = []

    def during_kill():
        while not killed:
            try:
                c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=3)
                c.request("GET", "/shushkit/status")
                d = json.loads(c.getresponse().read())
                during.append("front" if d.get("front") else "gateway")
            except ConnectionRefusedError:
                during.append("refused")
            except (OSError, ValueError):
                during.append("other")
            time.sleep(0.02)
    during = []
    kt = threading.Thread(target=during_kill)
    kt.start()
    os.kill(p1, 9)
    t = time.time()
    SLOW = 3 if os.getloadavg()[0] > 20 else 1               # a loaded machine: allow more time, and say so
    if SLOW > 1:
        print(f"  (load average {os.getloadavg()[0]:.0f}: time limits x{SLOW})")
    p2 = wait(lambda: pid() if pid() not in (None, p1) else None, 10 * SLOW)
    check("a killed gateway is back within seconds", p2, time.time() - t)
    check(f"  …within {5 * SLOW} seconds", p2 and time.time() - t < 5 * SLOW, round(time.time() - t, 1))
    time.sleep(0.5)
    killed.append(1)
    kt.join()
    if FRONT:
        check("with the front, nothing refused while the gateway was away", "refused" not in during,
              (during.count("refused"), during.count("front"), during.count("gateway")))
        check("  …the front answered meanwhile, the gateway again after", "front" in during and during[-1] == "gateway",
              (during.count("front"), during[-3:]))
    print(f"  killed gateway: {during.count('refused')} status checks refused, {during.count('front')} answered by "
          f"the front, back after {round(time.time() - t, 1)} s")

    sv = supervisor()
    for x in sv:
        os.kill(x, 9)
    back = wait(lambda: [x for x in supervisor() if x not in sv], 10)
    check("launchd restarts the service itself", back, sv)
    check("the gateway keeps running through that", pid() == p2)

    # a new release lands in ~/.shushkit/cli while requests keep coming
    fails, done = [], []

    def hammer():
        while not done:
            try:
                c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=3)
                c.request("GET", "/shushkit/status")
                c.getresponse().read()
            except OSError as e:
                fails.append(type(e).__name__)
            time.sleep(0.01)

    th = threading.Thread(target=hammer)
    th.start()
    data = open(GW).read() + "\n# a newer build\n"
    with open(GW + ".tmp", "w") as f:
        f.write(data)
    os.replace(GW + ".tmp", GW)
    p3 = wait(lambda: pid() if pid() not in (None, p2) else None, 20 * SLOW)
    time.sleep(0.5)
    done.append(1)
    th.join()
    check("a new release replaces the gateway", p3, (p2, pid()))
    check("no request refused while it does", not fails, fails[:5])

    old = os.path.join(home, "old")
    shutil.copytree(LIB, old)
    t = time.time() - 3600
    for fn in os.listdir(old):
        if os.path.isfile(os.path.join(old, fn)):
            os.utime(os.path.join(old, fn), (t, t))
    cli_run("ensure", gw=os.path.join(old, "shushkit-gateway.py"))
    check("an older copy of the plugin doesn't replace it", pid() == p3, (p3, pid()))

    procs = [subprocess.Popen([sys.executable, GW, "ensure"], env=ENV, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) for _ in range(8)]
    for p in procs:
        p.wait(timeout=90)
    gws = subprocess.run(["pgrep", "-f", home + ".*shushkit-gateway.py serve"], capture_output=True, text=True).stdout.split()
    check("eight sessions starting at once: still one gateway", pid() == p3 and len(gws) == 1, gws)
    if len(gws) > 1:
        print(subprocess.run(["ps", "-o", "pid,lstart,command", "-p", ",".join(gws)], capture_output=True, text=True).stdout)
        print("p2", p2, "p3", p3)
        print(open(os.path.join(home, ".shushkit", "gateway.log")).read()[-1500:])

    cli_run("stop")
    time.sleep(3)
    check("stop: service gone, nothing restarts the gateway", not loaded() and not pid() and
          not os.path.exists(os.path.join(home, "Library", "LaunchAgents", LABEL + ".plist")))
    log = open(os.path.join(home, ".shushkit", "gateway.log")).read()
    check("no tracebacks in the log", "Traceback" not in log, log[-800:])
    check("the front never answered while a gateway ran", "was answering while a gateway runs" not in log)
finally:
    subprocess.run(["launchctl", "bootout", f"gui/{os.getuid()}/{LABEL}"], capture_output=True)
    subprocess.run(["pkill", "-f", home], capture_output=True)

if _f:
    try:
        print("--- test gateway.log tail ---\n" + open(os.path.join(home, ".shushkit", "gateway.log")).read()[-2500:])
    except OSError:
        pass
print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
