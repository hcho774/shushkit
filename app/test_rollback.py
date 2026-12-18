#!/usr/bin/env python3
"""`shushkit rollback` (0.22.0): back to a release kept on this computer and forward again, while requests keep
coming. The older release is the real 0.21.2 (from git), which knows nothing about rollbacks: the newer copy
does the handover. Requests in flight during each step-down must all complete, and none may be refused.
A plugin copy of the newer release must not undo the rollback (the pin), and `forward` lifts it.
Throwaway HOME, port and launchd label; the real service is never touched. Run: python3 test_rollback.py
Not while the machine is very loaded: it starts a service, two gateways per handover and 9 client threads."""
import http.client
import http.server
import json
import os
import re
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
REPO = os.path.join(HERE, "..")
LIB = os.path.join(REPO, "plugin", "shushkit", "lib")
OLD_COMMIT = os.environ.get("ROLLBACK_OLD") or "d473927"            # 0.21.2
home = tempfile.mkdtemp(prefix="shushkit-rollback-")
SK = os.path.join(home, ".shushkit")
cli = os.path.join(SK, "cli")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


PORT, UP = free_port(), free_port()
LABEL = "dev.shushkit.test-rb-" + uuid.uuid4().hex[:8]
ENV = dict(os.environ, HOME=home, SHUSHKIT_PORT=str(PORT), SHUSHKIT_SERVICE_LABEL=LABEL,
           SHUSHKIT_UPSTREAM=f"http://127.0.0.1:{UP}")
for k in ("ANTHROPIC_BASE_URL", "CLAUDE_CONFIG_DIR", "SHUSHKIT_NO_SERVICE"):
    ENV.pop(k, None)
_p = _f = 0
FRONT = bool(os.environ.get("FRONT"))                    # FRONT=1: the same with the front on (0.26.0)


def check(name, cond, detail=""):
    global _p, _f
    if cond:
        _p += 1
    else:
        _f += 1
        print(f"  ✗ {name}" + (f"  — {str(detail)[:400]}" if detail else ""))


def release(dst, version, gen, src_dir=None, commit=None):
    """A copy of the plugin's lib with its own version and generation."""
    if commit:
        os.makedirs(dst)
        tar = subprocess.run(["git", "-C", REPO, "archive", commit, "plugin/shushkit/lib"], capture_output=True, check=True).stdout
        subprocess.run(["tar", "-x", "--strip-components", "3", "-C", dst], input=tar, check=True)
    else:
        shutil.copytree(src_dir, dst)
    g = os.path.join(dst, "shushkit-gateway.py")
    s = open(g, encoding="utf-8").read()
    s = re.sub(r"^GENERATION = \d+", f"GENERATION = {gen}", s, flags=re.M)
    s = re.sub(r'^VERSION = "[^"]+"', f'VERSION = "{version}"', s, flags=re.M)
    open(g, "w", encoding="utf-8").write(s)
    return dst


A = release(os.path.join(home, "relA"), "9.1.0", 901, commit=OLD_COMMIT)
B = release(os.path.join(home, "relB"), "9.2.0", 902, src_dir=LIB)
shutil.copytree(B, cli)
os.makedirs(os.path.join(SK, "versions"))
shutil.copytree(A, os.path.join(SK, "versions", "9.1.0"))
json.dump({"version": "9.1.0", "generation": 901, "saved": int(time.time()) - 86400},
          open(os.path.join(SK, "versions", "9.1.0", "release.json"), "w"))


# a model that streams its answer slowly, so requests are in flight during every handover
class Up(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            msg = {"id": "m", "type": "message", "role": "assistant", "model": "x", "content": [], "usage": {}}
            evs = [("message_start", {"type": "message_start", "message": msg}),
                   ("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}})]
            evs += [("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": f"part {i} "}})
                    for i in range(6)]
            evs += [("content_block_stop", {"type": "content_block_stop", "index": 0}),
                    ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {}}),
                    ("message_stop", {"type": "message_stop"})]
            for name, obj in evs:
                d = f"event: {name}\ndata: {json.dumps(obj)}\n\n".encode()
                self.wfile.write(b"%x\r\n%s\r\n" % (len(d), d))
                self.wfile.flush()
                time.sleep(0.2)
            self.wfile.write(b"0\r\n\r\n")
        except OSError:
            pass

    def log_message(self, *a):
        pass


class UpServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, *a):
        pass


up = UpServer(("127.0.0.1", UP), Up)
threading.Thread(target=up.serve_forever, daemon=True).start()


def run(*a, gw=None):
    return subprocess.run([sys.executable, gw or os.path.join(cli, "shushkit-gateway.py"), *a], env=ENV,
                          capture_output=True, text=True, timeout=120)


def status():
    try:
        c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=3)
        c.request("GET", "/shushkit/status")
        return json.loads(c.getresponse().read())
    except (OSError, ValueError):
        return None


def wait(cond, secs=30):
    end = time.time() + secs
    while time.time() < end:
        v = cond()
        if v:
            return v
        time.sleep(0.05)
    return None


stats = {"started": 0, "completed": 0, "refused": 0, "failed": [], "status_refused": 0, "status_slow": []}
stop = []
BODY = json.dumps({"model": "x", "max_tokens": 20, "stream": True,
                   "messages": [{"role": "user", "content": "Ticket from Marguerite Ashdown about order 4471"}]})


def client():
    while not stop:
        stats["started"] += 1
        try:
            c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=30)
            c.request("POST", "/v1/messages", body=BODY, headers={"Content-Type": "application/json", "x-api-key": "k"})
            r = c.getresponse()
            data = r.read()
            if r.status == 200 and b"message_stop" in data:
                stats["completed"] += 1
            else:
                stats["failed"].append(f"{r.status} {len(data)}")
        except ConnectionRefusedError:
            stats["refused"] += 1
        except (OSError, http.client.HTTPException) as e:
            stats["failed"].append(type(e).__name__)


def pinger():
    while not stop:
        t = time.time()
        try:
            c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=5)
            c.request("GET", "/shushkit/status")
            c.getresponse().read()
            stats["status_slow"].append((t, time.time() - t))
        except ConnectionRefusedError:
            stats["status_refused"] += 1
        except OSError:
            stats["status_slow"].append((t, 5.0))
        time.sleep(0.02)


def supervisors():
    return subprocess.run(["pgrep", "-f", home + "/.shushkit/cli/shushkit-gateway.py supervise"],
                          capture_output=True, text=True).stdout.split()


def serving():
    return subprocess.run(["pgrep", "-f", home + "/.shushkit/cli/shushkit-gateway.py serve"],
                          capture_output=True, text=True).stdout.split()


handovers = []
if FRONT:
    with open(os.path.join(SK, "config.json"), "w") as f:
        json.dump({"front": True}, f)
    print("  (with the front on)")
try:
    o = run("on")
    st = wait(lambda: (status() or {}).get("generation") == 902 and status(), 60)
    check("the service runs the newer release", st, o.stdout + o.stderr)
    if not st:
        raise SystemExit(1)
    wait(lambda: os.path.isdir(os.path.join(SK, "versions", "9.2.0")), 20)
    o = run("rollback")
    check("rollback lists what is kept", "9.1.0" in o.stdout and "9.2.0" in o.stdout and "running" in o.stdout, o.stdout)
    o = run("rollback", "8.0.0")
    check("a release that isn't kept: refused, nothing changes", o.returncode == 1 and (status() or {}).get("generation") == 902, o.stdout)

    ths = [threading.Thread(target=client) for _ in range(8)] + [threading.Thread(target=pinger)]
    for t in ths:
        t.start()
    time.sleep(2)
    for rnd in range(3):
        before = dict(completed=stats["completed"], failed=len(stats["failed"]), refused=stats["refused"])
        t0 = time.time()
        o = run("rollback", "9.1.0")
        back = wait(lambda: (status() or {}).get("generation") == 901, 30)
        t1 = time.time()
        check(f"round {rnd + 1}: rolled back to the older release", back and o.returncode == 0, o.stdout + o.stderr)
        if rnd == 0:
            check("…pinned", json.load(open(os.path.join(SK, "pinned.json")))["version"] == "9.1.0")
            check("…the files in cli are the older release", "GENERATION = 901" in open(os.path.join(cli, "shushkit-gateway.py")).read())
            check("…it says how to go forward", "rollback forward" in o.stdout, o.stdout)
            wait(lambda: len(supervisors()) == 1, 20)
            time.sleep(2)
            # a plugin copy of the newer release starts a session: it must not undo the rollback
            root = os.path.join(home, "plugin")
            shutil.copytree(B, os.path.join(root, "lib"))
            subprocess.run([sys.executable, os.path.join(root, "lib", "shushkit-setup.py"), root], env=ENV,
                           input="{}", capture_output=True, text=True, timeout=120)
            check("…its `shushkit` command runs rollback from the plugin copy",
                  os.path.join(root, "lib", "shushkit-gateway.py") in open(os.path.join(cli, "shushkit")).read())
            check("…a newer plugin copy leaves the rollback in place",
                  "GENERATION = 901" in open(os.path.join(cli, "shushkit-gateway.py")).read()
                  and (status() or {}).get("generation") == 901)
        time.sleep(3)
        if rnd < 2:
            fwd = os.path.join(SK, "versions", "9.2.0", "shushkit-gateway.py")
            o = run("rollback", "forward", gw=fwd)             # 0.21.2 has no `rollback`: the newer copy does it
        else:                                                  # the `shushkit` command, as a user types it
            o = subprocess.run([os.path.join(cli, "shushkit"), "rollback", "forward"], env=ENV, capture_output=True,
                               text=True, timeout=120)
        fw = wait(lambda: (status() or {}).get("generation") == 902, 30)
        t2 = time.time()
        check(f"round {rnd + 1}: forward again", fw and o.returncode == 0, o.stdout + o.stderr)
        check(f"round {rnd + 1}: …unpinned", not os.path.exists(os.path.join(SK, "pinned.json")))
        time.sleep(3)
        handovers.append((t0, t1, t2, before))
    stop.append(1)
    for t in ths:
        t.join(60)
    time.sleep(1)
    check(f"no request refused ({stats['started']} started)", stats["refused"] == 0 and stats["status_refused"] == 0,
          (stats["refused"], stats["status_refused"]))
    check("every request in flight completed", not stats["failed"] and stats["completed"] == stats["started"],
          (stats["completed"], stats["started"], stats["failed"][:5]))
    check("one gateway at the end", wait(lambda: len(serving()) == 1, 20), serving())
    check("one supervisor at the end", wait(lambda: len(supervisors()) == 1, 20), supervisors())
    log = open(os.path.join(SK, "gateway.log")).read()
    check("no tracebacks in the log", "Traceback" not in log, log[-1200:])
    check("the front never answered while a gateway ran", "was answering while a gateway runs" not in log
          and "told the gateway was down" not in log.replace("0 of them told", ""))
    # how slow status got around each handover (the question from batch 2)
    for i, (t0, t1, t2, _) in enumerate(handovers):
        for name, a, b in (("rollback", t0, t1 + 5), ("forward", t1 + 3, t2 + 5)):
            lat = sorted(d for t, d in stats["status_slow"] if a <= t <= b)
            if lat:
                print(f"  round {i + 1} {name}: took {(t1 - t0 if name == 'rollback' else t2 - t1 - 3):.1f} s; status "
                      f"median {lat[len(lat) // 2] * 1000:.0f} ms, p95 {lat[int(len(lat) * .95)] * 1000:.0f} ms, "
                      f"max {lat[-1] * 1000:.0f} ms over {len(lat)} checks")
    print(f"  requests: {stats['started']} started, {stats['completed']} completed, {stats['refused']} refused, "
          f"{len(stats['failed'])} failed; status checks refused: {stats['status_refused']}")
finally:
    stop.append(1)
    subprocess.run(["launchctl", "bootout", f"gui/{os.getuid()}/{LABEL}"], capture_output=True)
    subprocess.run(["pkill", "-f", home], capture_output=True)
    up.shutdown()

if _f:
    try:
        print("--- test gateway.log tail ---\n" + open(os.path.join(SK, "gateway.log")).read()[-3000:])
    except OSError:
        pass
print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
