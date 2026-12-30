#!/usr/bin/env python3
"""The front (0.26.0, off by default): when no gateway runs, a client hears so at once instead of a refused
connection and 3 minutes of retries; nothing is ever forwarded. Here, on a throwaway HOME and ports, with real
gateway processes: the front answers only when no gateway runs; while one runs, every request reaches it (the
front gets none); a killed gateway's next requests are answered by the front at once (none refused), asked to
retry during the grace for a restart and told the gateway is down after it; a gateway that starts takes over at
once; a handover is invisible; a front that started listening after a gateway steps aside; it costs next to no
CPU; and it has no code that could reach a provider. Run: python3 test_front.py"""
import http.client
import http.server
import inspect
import json
import re
import os
import resource
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

if sys.platform != "darwin":
    print("(not macOS: skipped)")
    raise SystemExit(0)

HERE = os.path.dirname(os.path.abspath(__file__))
home = tempfile.mkdtemp(prefix="shushkit-front-")
os.environ["HOME"] = home
os.environ.pop("SHUSHKIT_PORT", None)
_p = _f = 0


def check(name, cond, detail=""):
    global _p, _f
    if cond:
        _p += 1
    else:
        _f += 1
        print(f"  ✗ {name}" + (f"  — {str(detail)[:400]}" if detail else ""))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


PORT, UP = free_port(), free_port()


class Up(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    hits = 0

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        Up.hits += 1
        raw = json.dumps({"id": "m", "type": "message", "role": "assistant", "model": "x", "stop_reason": "end_turn",
                          "content": [{"type": "text", "text": "ok"}], "usage": {}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *a):
        pass


up = http.server.ThreadingHTTPServer(("127.0.0.1", UP), Up)
up.daemon_threads = True
threading.Thread(target=up.serve_forever, daemon=True).start()

import importlib.util  # noqa: E402
spec = importlib.util.spec_from_file_location("gwf", os.path.join(HERE, "shushkit-gateway.py"))
G = importlib.util.module_from_spec(spec)
sys.modules["gwf"] = G                                   # for inspect
spec.loader.exec_module(G)
G.FRONT_GRACE = 3                                        # 12 s in use; shorter here
ENV = dict(os.environ, HOME=home, SHUSHKIT_PORT=str(PORT), SHUSHKIT_UPSTREAM=f"http://127.0.0.1:{UP}",
           SHUSHKIT_NO_SERVICE="1")
for k in ("ANTHROPIC_BASE_URL", "CLAUDE_CONFIG_DIR", "SHUSHKIT_SERVICE_LABEL"):
    ENV.pop(k, None)
BODY = json.dumps({"model": "x", "max_tokens": 10, "messages": [{"role": "user", "content": "hello"}]})


def post():
    """(status, x-should-retry, message or None, seconds); status "refused" if nothing listens."""
    t = time.time()
    try:
        c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
        c.request("POST", "/v1/messages", body=BODY, headers={"Content-Type": "application/json", "x-api-key": "k"})
        r = c.getresponse()
        d = r.read()
        try:
            msg = json.loads(d).get("error", {}).get("message")
        except ValueError:
            msg = None
        return r.status, r.getheader("x-should-retry"), msg, time.time() - t
    except ConnectionRefusedError:
        return "refused", None, None, time.time() - t
    except (OSError, http.client.HTTPException) as e:
        return type(e).__name__, None, None, time.time() - t


def start_gateway(after=None):
    p = subprocess.Popen([sys.executable, os.path.join(HERE, "shushkit-gateway.py"), "serve"] +
                         (["--after", str(after)] if after else []), env=ENV, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
    end = time.time() + 30
    while time.time() < end:
        st = G.status(PORT, timeout=0.5)
        if st and st.get("pid") == p.pid:
            return p
        time.sleep(0.05)
    return p


def wait(cond, secs=10):
    end = time.time() + secs
    while time.time() < end:
        v = cond()
        if v:
            return v
        time.sleep(0.05)
    return None


front = G._Front(PORT)
stop = threading.Event()


def loop():
    while not stop.is_set():
        front.step()
        time.sleep(0.1 if front.srv is None else 0.25)


log = []                                                 # every request the client sent: (t, result)
client_on = threading.Event()


def client():
    while not stop.is_set():
        if client_on.is_set():
            t = time.time()                              # when it was sent: one sent before a gateway took over
            log.append((t, post()))                      # may still be answered by the front on a loaded Mac
        time.sleep(0.05)


procs = []
try:
    # 1. no gateway at all: the front starts listening and answers at once
    threading.Thread(target=loop, daemon=True).start()
    check("no gateway: the front listens within a second", wait(lambda: front.srv, 2))
    r = post()
    check("in the grace for a restart: 503, asked to retry", r[0] == 503 and r[1] == "true", r)
    time.sleep(G.FRONT_GRACE + 0.2)
    r = post()
    check("after the grace: 503, not to be retried, says the gateway is down", r[0] == 503 and r[1] == "false"
          and "could not be started" in (r[2] or "") and "nothing was sent" in (r[2] or "") and "shushkit on" in (r[2] or ""), r)
    check("…within a second", r[3] < 1.0, r[3])
    check("status from the front is not a gateway's", G.status(PORT) is None)
    check("…the service sees no gateway (it starts one)", G._probe(PORT, timeout=1) == "gone")
    check("nothing reached the model", Up.hits == 0)

    # 2. a gateway starts: it takes every request, the front none, and the front keeps listening behind it
    threading.Thread(target=client, daemon=True).start()
    g1 = start_gateway()
    procs.append(g1)
    check("a gateway that starts serves at once", G.status(PORT, timeout=1) and G._probe(PORT) == "ok")
    a0 = front.total
    client_on.set()
    time.sleep(3)
    got = [r for _, r in log[-40:]]
    check("while it runs every request reaches the model through it", got and all(r[0] == 200 for r in got),
          [r[:2] for r in got if r[0] != 200][:5])
    check("…the front answered none of them", front.total == a0, front.total - a0)
    check("…and still listens behind it", front.srv is not None)

    # 3. the gateway is killed: the next requests are answered by the front at once, none refused
    n0 = len(log)
    os.kill(g1.pid, signal.SIGKILL)
    g1.wait()
    t_kill = time.time()                                 # one sent as it died may be reset: that's the kill
    time.sleep(1.5)
    during = [r for t, r in log[max(0, n0 - 5):] if t >= t_kill]    # sent after the kill
    check("killed: no request refused", during and not any(r[0] == "refused" for r in during),
          [r[0] for r in during][:10])
    check("…the front asks to retry (a restart looks like a short delay)",
          during and all(r[0] == 503 and r[1] == "true" for r in during), [r[:2] for r in during][:5])
    g2 = start_gateway()
    t_up = time.time()
    procs.append(g2)
    time.sleep(1.5)
    after = [r for t, r in log[-40:] if t >= t_up]
    check("a gateway started again takes over at once", after and all(r[0] == 200 for r in after),
          [r[:2] for r in after][:5])
    check("nobody was told the gateway is down during a short outage",
          not any(r[1] == "false" for _, r in log), sum(1 for _, r in log if r[1] == "false"))

    # 4. a handover (a new release): invisible, the front answers nothing
    a0, n0 = front.total, len(log)
    g3 = start_gateway(after=g2.pid)
    procs.append(g3)
    wait(lambda: g2.poll() is not None, 20)
    time.sleep(1)
    ho = [r for _, r in log[n0:]]
    check("handover: every request reaches the model", ho and all(r[0] == 200 for r in ho),
          [r[:2] for r in ho if r[0] != 200][:5])
    check("…the front answered none", front.total == a0, front.total - a0)
    check("…the old gateway is gone, the new one serves", g2.poll() is not None and G.status(PORT)["pid"] == g3.pid)

    # 5. a front that started listening after a running gateway (a race) steps aside, telling nobody it's down
    client_on.clear()
    racer = G._Front(PORT)
    racer.srv = G._FrontServer(("127.0.0.1", PORT), type("H", (G._FrontHandler,), {"front": racer}))
    threading.Thread(target=racer.srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
    racer.since, racer.was_alive, racer.bound = time.time(), False, time.time()
    r = post()
    check("a front newer than a running gateway: its answer is a retry, not 'down'", r[0] == 503 and r[1] == "true", r)
    for _ in range(30):
        racer.step()
        if racer.srv is None:
            break
        time.sleep(0.1)
    check("…it notices and steps aside", racer.srv is None)
    check("…requests reach the gateway again", post()[0] == 200)
    check("…it told nobody the gateway was down", racer.told == 0)

    # 6. the gateway stops for good: after the grace, the front says so, fast
    client_on.clear()
    os.kill(g3.pid, signal.SIGTERM)
    wait(lambda: g3.poll() is not None, 30)
    first = post()
    check("stopped: the front answers the very next request", first[0] == 503, first)
    time.sleep(G.FRONT_GRACE + 0.3)
    r = post()
    check("…after the grace, told it is down, within a second", r[0] == 503 and r[1] == "false" and r[3] < 1, r)

    # 7. costs: the front's loop while a gateway runs
    g4 = start_gateway()
    procs.append(g4)
    u0 = resource.getrusage(resource.RUSAGE_SELF)
    t0 = time.time()
    time.sleep(10)
    u1 = resource.getrusage(resource.RUSAGE_SELF)
    cpu = (u1.ru_utime + u1.ru_stime - u0.ru_utime - u0.ru_stime) / (time.time() - t0)
    print(f"  front loop with a gateway running: {cpu * 100:.2f}% of one CPU")
    check("next to no CPU while a gateway runs (under 1% of one core)", cpu < 0.01, cpu)

    # 8. no code that could reach a provider
    src = "".join(inspect.getsource(x) for x in (G._FrontHandler, G._FrontServer, G._Front, G._front_loop, G._gateway_alive))
    bad = [w for w in (r"upstream", r"\b_connect\(", r"HTTPS?Connection", r"urlopen", r"_forward", r"UPSTREAM",
                       r"\bssl\b", r"\.request\(", r"\bsendall\(") if re.search(w, src, re.I)]
    check("the front's code has no way to send anything on", not bad, bad)
    check("…the only connections it opens are to its own port on 127.0.0.1",
          src.count("create_connection") == 1 and '("127.0.0.1", self.port)' in src)
    check("the front's status answer has no 'shushkit' key (old copies don't take it for a gateway)",
          '"shushkit"' not in inspect.getsource(G._FrontHandler))
finally:
    stop.set()
    for p in procs:
        if p.poll() is None:
            p.kill()
    front.close()
    up.shutdown()

print(f"\ntest_front: {_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
