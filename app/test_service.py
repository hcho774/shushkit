#!/usr/bin/env python3
"""The background service (macOS launchd) owns the gateway: it brings a killed gateway back, survives its
own restart, moves to a new release without refusing a request, and `stop` ends it. 0.27.0: it runs at normal
priority (its summary process in the background band), moves an older service out of the background band, and
a gateway that ends is always explained in gateway.log. Uses a throwaway HOME,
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


def pri(p):
    """Scheduling priority (macOS: 31 a program started from a terminal, 4 the background band)."""
    try:
        return int(subprocess.run(["ps", "-o", "pri=", "-p", str(p)], capture_output=True, text=True).stdout.strip())
    except ValueError:
        return None


def logtext():
    try:
        return open(os.path.join(home, ".shushkit", "gateway.log")).read()
    except OSError:
        return ""


def summary_seen(secs=15):
    """The gateway's summary process (started soon after the gateway starts): its priority while it runs."""
    end = time.time() + secs
    while time.time() < end:
        out = subprocess.run(["ps", "-axo", "pid=,pri=,command="], capture_output=True, text=True).stdout
        for line in out.splitlines():
            if os.path.realpath(GW) in line and line.rstrip().endswith(" summarize"):
                return int(line.split()[1])
        time.sleep(0.03)
    return None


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
    # 0.27.0: the gateway serves at normal priority; what it starts for itself stays in the background band
    check("the service runs at normal priority (not the background band)", all((pri(x) or 0) >= 20 for x in supervisor()),
          [(x, pri(x)) for x in supervisor()])
    check(f"the gateway it started runs at normal priority ({pri(p1)})", (pri(p1) or 0) >= 20, pri(p1))
    sp = summary_seen(45)                                # the first summary: 30 s after the gateway starts
    check(f"the gateway's summary process runs in the background band ({sp})", sp is not None and sp < 20, sp)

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
    check(f"the gateway started after the kill runs at normal priority ({pri(p2) if p2 else None})",
          p2 and (pri(p2) or 0) >= 20)
    check("the kill is in gateway.log (the service saw it end without a reason)",
          wait(lambda: f"gateway pid {p1} is gone without a reason logged" in logtext(), 10 * SLOW))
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

    # a service installed before 0.27.0 ran as a launchd "Background" job: its gateway at the lowest priority
    plist = os.path.join(home, "Library", "LaunchAgents", LABEL + ".plist")
    import plistlib
    with open(plist, "rb") as f:
        d = plistlib.load(f)
    d["ProcessType"] = "Background"
    with open(plist, "wb") as f:
        plistlib.dump(d, f)
    subprocess.run(["launchctl", "bootout", f"gui/{os.getuid()}/{LABEL}"], capture_output=True)
    subprocess.run(["launchctl", "bootstrap", f"gui/{os.getuid()}", plist], capture_output=True)
    sv = wait(supervisor, 10)
    os.kill(pid(), 9)                                    # the gateway it starts now is in the background band
    p4 = wait(lambda: pid() if pid() not in (None, p3) else None, 15 * SLOW)
    check(f"(set up) an old service: its gateway in the background band ({pri(p4) if p4 else None})",
          p4 and (pri(p4) or 99) < 20)
    fails, done = [], []
    th = threading.Thread(target=hammer)
    th.start()
    o = cli_run("ensure")                                # a session starts with this release
    p5 = wait(lambda: pid() if pid() not in (None, p4) else None, 30 * SLOW)
    time.sleep(0.5)
    done.append(1)
    th.join()
    with open(plist, "rb") as f:
        check("a session moves the service out of the background band", plistlib.load(f).get("ProcessType") == "Interactive")
    check("the service then replaces its gateway with one at normal priority",
          p5 and (pri(p5) or 0) >= 20 and all((pri(x) or 0) >= 20 for x in supervisor()),
          (p5, pri(p5) if p5 else None, [(x, pri(x)) for x in supervisor()]))
    check("no request refused meanwhile", not fails, fails[:5])
    check("that gateway's end was a handover, not a vanishing", f"gateway pid {p4} is gone without" not in logtext())
    # a signal that ends it without a word before 0.27.0: now said in gateway.log, and the service brings it back
    os.kill(p5, 1)
    p6 = wait(lambda: pid() if pid() not in (None, p5) else None, 15 * SLOW)
    log = logtext()
    check("SIGHUP: the gateway says so before it ends", f"gateway pid {p5} ending: signal SIGHUP" in log)
    check("  …and the service doesn't call it a vanishing", f"gateway pid {p5} is gone without" not in log)
    check("  …and a gateway at normal priority is back", p6 and (pri(p6) or 0) >= 20, p6)

    cli_run("stop")
    time.sleep(3)
    check("stop: service gone, nothing restarts the gateway", not loaded() and not pid() and
          not os.path.exists(os.path.join(home, "Library", "LaunchAgents", LABEL + ".plist")))
    log = open(os.path.join(home, ".shushkit", "gateway.log")).read()
    check("no tracebacks in the log", "Traceback" not in log and "Fatal Python error" not in log, log[-800:])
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
