#!/usr/bin/env python3
"""`shushkit off` must never leave a session with only error answers (0.29.0). On a throwaway HOME and ports, with a
real `supervise` process (not a launchd service) and real gateways:
- off, then the gateway is stopped from outside (as Orca did when it closed the session that had started it): a
  session that still has the gateway's address keeps being served, with the front off and with it on;
- long unused, front on: a request that knocks starts the gateway, the client is asked to retry meanwhile, and is
  served after; if the gateway can't be served the answer says what to do in one line;
- `shushkit on` from the off state works with the front on and off, with or without a gateway running, and when
  the service doesn't start one;
- `off --here` / `on --here`: one folder goes to the AI directly while Shushkit stays on, and back.
APP=<folder> runs it against another release's app folder (0.28.0 fails the first part). Run: python3 test_offon.py"""
import http.client
import http.server
import importlib.util
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.environ.get("APP") or os.path.dirname(os.path.abspath(__file__))
GW = os.path.join(HERE, "shushkit-gateway.py")
_p = _f = 0


def check(name, cond, detail=""):
    global _p, _f
    if cond:
        _p += 1
    else:
        _f += 1
        print(f"  ✗ {name}" + (f"  — {str(detail)[:300]}" if detail else ""))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Up(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        raw = json.dumps({"id": "m", "type": "message", "role": "assistant", "model": "x", "stop_reason": "end_turn",
                          "content": [{"type": "text", "text": "ok"}], "usage": {}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *a):
        pass


UP = free_port()
up = http.server.ThreadingHTTPServer(("127.0.0.1", UP), Up)
up.daemon_threads = True
threading.Thread(target=up.serve_forever, daemon=True).start()
LOAD = os.getloadavg()[0]
SLOW = 3 if LOAD > 20 else 1


def setup():
    home = tempfile.mkdtemp(prefix="shushkit-offon-")
    port = free_port()
    env = {k: v for k, v in os.environ.items() if k not in ("ANTHROPIC_BASE_URL", "CLAUDE_CONFIG_DIR", "SHUSHKIT_SERVICE_LABEL")}
    env.update(HOME=home, SHUSHKIT_PORT=str(port), SHUSHKIT_UPSTREAM=f"http://127.0.0.1:{UP}", SHUSHKIT_NO_SERVICE="1",
               no_proxy="*")
    os.makedirs(os.path.join(home, ".shushkit"), mode=0o700)
    os.makedirs(os.path.join(home, ".claude"))
    with open(os.path.join(home, ".claude", "settings.json"), "w") as f:
        json.dump({}, f)
    return home, port, env


def cli(env, *a, cwd=None):
    return subprocess.run([sys.executable, GW, *a], env=env, capture_output=True, text=True, timeout=120,
                          cwd=cwd or env["HOME"])


def ask(port, path="/v1/messages", timeout=10):
    """(status, retry header, json) of one request as a session sends it; (None, None, error) if refused."""
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        body = json.dumps({"model": "x", "max_tokens": 5, "messages": [{"role": "user", "content": "hi"}]})
        c.request("POST", path, body=body, headers={"Content-Type": "application/json"})
        r = c.getresponse()
        raw = r.read()
        try:
            j = json.loads(raw)
        except ValueError:
            j = raw[:200]
        return r.status, r.getheader("x-should-retry"), j
    except OSError as e:
        return None, None, type(e).__name__


def session(port, secs):
    """A session with the gateway's address: it retries what it is asked to retry, for up to `secs`."""
    end = time.time() + secs
    last = None
    while time.time() < end:
        last = ask(port)
        if last[0] == 200:
            return last
        time.sleep(0.5)
    return last


def gateway_pid(home):
    try:
        with open(os.path.join(home, ".shushkit", "gateway.pid")) as f:
            pid = int(f.read())
        os.kill(pid, 0)
        return pid
    except (OSError, ValueError):
        return None


def log(home):
    try:
        with open(os.path.join(home, ".shushkit", "gateway.log")) as f:
            return f.read()
    except OSError:
        return ""


def wait(cond, secs):
    end = time.time() + secs
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.2)
    return False


def stop_all(sup, home):
    for p in [sup]:
        if p and p.poll() is None:
            p.send_signal(signal.SIGTERM)
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
    pid = gateway_pid(home)
    if pid:
        os.kill(pid, signal.SIGTERM)
        wait(lambda: gateway_pid(home) is None, 15)


t0 = time.time()
for front in (False, True):
    tag = f"front {'on' if front else 'off'}"
    home, port, env = setup()
    if front:
        with open(os.path.join(home, ".shushkit", "config.json"), "w") as f:
            json.dump({"front": True}, f)
    o = cli(env, "on")
    check(f"{tag}: on", o.returncode == 0 and "on:" in o.stdout, o.stdout + o.stderr)
    sup = subprocess.Popen([sys.executable, GW, "supervise"], env=env, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, cwd=home)
    try:
        r = session(port, 20 * SLOW)
        check(f"{tag}: a session is served", r and r[0] == 200, r)
        time.sleep(3 * SLOW)                             # the service has settled (its first look at the release)
        o = cli(env, "off")
        check(f"{tag}: off", o.returncode == 0 and "off:" in o.stdout and "keep going" in o.stdout, o.stdout + o.stderr)
        r = ask(port)
        check(f"{tag}: after off, the open session is still served", r[0] == 200, r)
        # the gateway is stopped from outside, long after off (Orca closing the session that had started it)
        pid = gateway_pid(home)
        os.kill(pid, signal.SIGTERM)
        wait(lambda: gateway_pid(home) not in (None, pid), 20 * SLOW)
        r = session(port, 30 * SLOW)
        check(f"{tag}: stopped after off, the gateway is started again and the session served", r and r[0] == 200, r)
        check(f"{tag}: ... by the service", "gateway not accepting connections: starting it" in log(home), log(home)[-300:])
        if front:
            # long unused (nothing in the timing log for over a month): a knock on the front starts it
            tm = os.path.join(home, ".shushkit", "timing.jsonl")
            old = time.time() - 40 * 86400
            if os.path.exists(tm):
                os.utime(tm, (old, old))
            # the service process remembers knocks: start a fresh one so it hasn't seen any
            sup.send_signal(signal.SIGTERM)
            sup.wait(10)
            pid = gateway_pid(home)
            os.kill(pid, signal.SIGTERM)
            wait(lambda: gateway_pid(home) is None, 15)
            sup = subprocess.Popen([sys.executable, GW, "supervise"], env=env, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, cwd=home)
            time.sleep(4 * SLOW)                         # it starts a gateway when it starts (as before): settled
            pid = gateway_pid(home)
            if pid:
                os.kill(pid, signal.SIGTERM)
            wait(lambda: gateway_pid(home) is None, 15)
            wait(lambda: "front: listening" in log(home).split("service started")[-1], 15 * SLOW)
            time.sleep(3 * SLOW)
            check(f"{tag}: unused and off, the service leaves it stopped until asked", gateway_pid(home) is None)
            first = ask(port)
            check(f"{tag}: a knock while it starts: asked to retry, not told it is down",
                  first[0] == 503 and first[1] == "true", first)
            r = session(port, 30 * SLOW)
            check(f"{tag}: ... then served", r and r[0] == 200, r)
    finally:
        stop_all(sup, home)

    # `shushkit on` from the off state: no gateway and nothing that will start one (no service)
    o = cli(env, "on")
    check(f"{tag}: on from off, no gateway running", o.returncode == 0 and "on:" in o.stdout, o.stdout + o.stderr)
    r = ask(port)
    check(f"{tag}: ... and it serves", r[0] == 200, r)
    o = cli(env, "off")
    o = cli(env, "on")
    check(f"{tag}: off then on with a gateway running", o.returncode == 0 and "on:" in o.stdout, o.stdout + o.stderr)
    stop_all(None, home)

# the one-line message
spec = importlib.util.spec_from_file_location("gwt", GW)
G = importlib.util.module_from_spec(spec)
os.environ["HOME"] = tempfile.mkdtemp(prefix="shushkit-offon-m-")
spec.loader.exec_module(G)
check("front: the down answer is one line and says what to do", "\n" not in G.FRONT_DOWN and "shushkit on" in G.FRONT_DOWN
      and len(G.FRONT_DOWN) < 160, G.FRONT_DOWN)

# no gateway, many checks at once (the front answers in threads): none may think one runs (20:44, 20:50, 21:55)
seen = []
ths = [threading.Thread(target=lambda: seen.extend(G._gateway_alive() for _ in range(200))) for _ in range(16)]
for t in ths:
    t.start()
for t in ths:
    t.join()
check(f"no gateway: {len(seen)} checks at once, none says one runs", not any(seen), sum(seen))

# `on` when the service is there but doesn't start a gateway (it did not, in the off state, before 0.29.0)
home, port, env = setup()
os.environ.update(HOME=home, SHUSHKIT_PORT=str(port), SHUSHKIT_UPSTREAM=f"http://127.0.0.1:{UP}")
for k in ("SHUSHKIT_NO_SERVICE", "CLAUDE_CONFIG_DIR", "ANTHROPIC_BASE_URL", "SHUSHKIT_SERVICE_LABEL"):
    os.environ.pop(k, None)
spec = importlib.util.spec_from_file_location("gws", GW)
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
S.service_wanted = lambda: True
S.service_running = lambda: True
S.service_refresh = lambda: None
S.service_install = lambda: None
sys.argv = [GW, "on"]
try:
    ok = S.turn_on()
except SystemExit as e:
    ok = e
check("on from off when the service starts nothing: the gateway is started anyway", ok is True and S.status(), ok)
check("... and the settings say on", S.is_on())
stop_all(None, home)

# off --here / on --here
home, port, env = setup()
proj = os.path.join(home, "proj")
os.makedirs(proj)
cli(env, "on")
o = cli(env, "off", "--here", cwd=proj)
loc = os.path.join(proj, ".claude", "settings.local.json")
d = json.load(open(loc)) if os.path.exists(loc) else {}
check("off --here: this folder goes to the AI directly", (d.get("env") or {}).get("ANTHROPIC_BASE_URL") == "https://api.anthropic.com",
      (d, o.stdout, o.stderr))
check("off --here: Shushkit stays on elsewhere", json.load(open(os.path.join(home, ".claude", "settings.json")))["env"][
      "ANTHROPIC_BASE_URL"] == f"http://127.0.0.1:{port}")
e2 = {**env, "ANTHROPIC_BASE_URL": "https://api.anthropic.com", "CLAUDE_PROJECT_DIR": proj}
st = cli(e2, "status", cwd=proj).stdout
check("off --here: status says it is off in this folder on purpose", "off in this folder" in st and "NOT" not in st, st)
check("off --here: session says so", cli(e2, "session", cwd=proj).stdout.strip() == "unprotected")
o = cli(env, "on", "--here", cwd=proj)
d = json.load(open(loc))
check("on --here: the folder is on again", (d.get("env") or {}).get("ANTHROPIC_BASE_URL") == f"http://127.0.0.1:{port}",
      (d, o.stdout, o.stderr))
stop_all(None, home)

print(f"test_offon: {_p} passed, {_f} failed ({time.time() - t0:.0f} s, load {LOAD:.0f})")
sys.exit(1 if _f else 0)
