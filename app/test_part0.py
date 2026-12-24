#!/usr/bin/env python3
"""Shushkit must not get in the way of using the AI (0.21.1):
- a status check is answered at once while the masker is still being built (it used to wait for it);
- a client that hangs up is logged with the time, the kind of request, how far it got and after how long;
- what the gateway adds to each request is recorded (counts only), and over 5 s is logged;
- trimming sent.jsonl never holds up the request that crosses the limit, and loses no line;
- a connection that times out means a busy gateway, not a missing one;
- the line under a reply doesn't claim the gateway stopped when it was only slow to answer.
Throwaway HOME and free ports; never touches the real gateway. Run: python3 test_part0.py"""
import http.client
import http.server
import importlib.util
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
home = tempfile.mkdtemp(prefix="shushkit-part0-")
os.environ["HOME"] = home
os.environ["SHUSHKIT_NO_SERVICE"] = "1"


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


PORT = free_port()
os.environ["SHUSHKIT_PORT"] = str(PORT)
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


def log():
    return open(LOG).read() if os.path.exists(LOG) else ""


# a stand-in for the model's API
DELAY = [0.0]


class Up(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        time.sleep(DELAY[0])
        raw = json.dumps({"id": "m1", "type": "message", "role": "assistant", "model": "x",
                          "content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn"}).encode()
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        except OSError:
            pass

    def log_message(self, *a):
        pass


UP = free_port()
class UpServer(http.server.ThreadingHTTPServer):
    def handle_error(self, *a):
        pass


up = UpServer(("127.0.0.1", UP), Up)
threading.Thread(target=up.serve_forever, daemon=True).start()
GW.Handler.upstream = urllib.parse.urlparse(f"http://127.0.0.1:{UP}")
GW.Handler.tls = GW._tls()
srv = GW.Server(("127.0.0.1", PORT), GW.Handler)
threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

BODY = json.dumps({"model": "x", "max_tokens": 10, "messages": [{"role": "user", "content": "hello there"}]})


def ask(timeout=30):
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=timeout)
    c.request("POST", "/v1/messages", body=BODY, headers={"Content-Type": "application/json", "x-api-key": "k"})
    r = c.getresponse()
    return r.status, r.read()


def status_time():
    t = time.time()
    st = GW.status(PORT, timeout=5)
    return time.time() - t, st


# 1) status while the masker is built
Real = GW.Masker


class SlowMasker(Real):
    def __init__(self, *a, **k):
        time.sleep(3)
        super().__init__(*a, **k)


GW.Masker = SlowMasker
GW.Handler.masker = None
res = []
th = threading.Thread(target=lambda: res.append(ask()))
th.start()
time.sleep(0.5)
took, st = status_time()
check("status answered while the masker is being built", st and took < 1.0, (took, st))
th.join(30)
check("…and the request it was built for went through", res and res[0][0] == 200, res)
GW.Masker = Real

# 2) what the gateway adds is recorded
time.sleep(0.2)
rows = [json.loads(x) for x in open(os.path.join(home, ".shushkit", "timing.jsonl"))]
check("timing recorded for a request", rows and rows[-1]["kind"] == "claude" and "mask_ms" in rows[-1], rows[-1:])
check("…counts only (no text)", all(set(r) <= {"t", "kind", "mask_ms", "reply_ms", "total_ms", "kb", "wait_ms", "texts",
                                             "new", "full", "incr", "carried", "same"} and
                                   all(isinstance(v, (int, float)) for k, v in r.items() if k != "kind") for r in rows), rows[-1:])
check("…with size, lock wait and how many texts were new", {"kb", "wait_ms", "texts", "new"} <= set(rows[-1]), rows[-1])
GW._timing("claude", 5.2, 0.1, 9.0)
check("over 5 s added: a line in gateway.log", "slow: Shushkit added 5.3 s to a claude request" in log(), log()[-300:])

# 3) a client that hangs up while the model is answering: logged with when, what and how far
DELAY[0] = 1.0
c = socket.create_connection(("127.0.0.1", PORT))
c.sendall(f"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
          f"Content-Length: {len(BODY)}\r\n\r\n{BODY}".encode())
time.sleep(0.3)
c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))   # hang up hard
c.close()
time.sleep(1.5)
DELAY[0] = 0.0
lines = [x for x in log().splitlines() if "connection closed by the client" in x]
check("a hang-up is logged with time, kind, stage and duration",
      lines and lines[-1][:4].isdigit() and "(claude, waiting for the model, after " in lines[-1], lines[-1:] or log()[-400:])

# 3b) a kept-alive connection the client closes after its request was answered is not a failure
n0 = log().count("connection")
c = socket.create_connection(("127.0.0.1", PORT))
c.sendall(f"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
          f"Content-Length: {len(BODY)}\r\n\r\n{BODY}".encode())
time.sleep(1.0)
c.recv(65536)
c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
c.close()
time.sleep(0.5)
check("an idle kept-alive connection closed by the client isn't logged", log().count("connection") == n0, log()[-300:])

# 4) trimming sent.jsonl doesn't hold up the request that crosses the limit
slow = threading.Event()
GW._summarize_apart = lambda timeout=600: (time.sleep(3), slow.set())
GW.SENT_LIMIT = 20000
worst = 0
for i in range(400):
    t = time.time()
    GW._append_sent({"t": i, "n": i, "pad": "x" * 100})
    worst = max(worst, time.time() - t)
check("appending never waits for the summary pass", worst < 0.5, worst)
slow.wait(10)
time.sleep(0.5)
data = open(GW.SENT).read().splitlines()
check("sent.jsonl trimmed after the summary pass", os.path.getsize(GW.SENT) <= 20000, os.path.getsize(GW.SENT))
check("…the newest line kept, every kept line whole",
      json.loads(data[-1])["n"] == 399 and all(json.loads(x) for x in data), data[-1:])
check("…no gap in what was kept", [json.loads(x)["n"] for x in data] == list(range(json.loads(data[0])["n"], 400)))

# 5) a connection that times out is busy, not gone
real_cc = socket.create_connection
socket.create_connection = lambda *a, **k: (_ for _ in ()).throw(TimeoutError())
real_status = GW.status
GW.status = lambda *a, **k: None
check("probe: a connect timeout means busy", GW._probe(timeout=1) == "busy", GW._probe(timeout=1))
socket.create_connection = lambda *a, **k: (_ for _ in ()).throw(ConnectionRefusedError())
check("probe: refused means gone", GW._probe(timeout=1) == "gone")
socket.create_connection, GW.status = real_cc, real_status

# 6) the line under a reply
DISPLAY = os.path.join(HERE, "hooks", "shushkit-display.py")


def footer(port, turn):
    env = dict(os.environ, HOME=home, SHUSHKIT_PORT=str(port), ANTHROPIC_BASE_URL=f"http://127.0.0.1:{port}")
    r = subprocess.run([sys.executable, DISPLAY], input=json.dumps({"delta": "done", "final": True, "session_id": "s1",
                                                                     "turn_id": turn}),
                       capture_output=True, text=True, env=env, timeout=30)
    return json.loads(r.stdout)["hookSpecificOutput"]["displayContent"] if r.stdout.strip() else ""


out = footer(PORT, "t1")
check("footer: gateway answering", "🔒 Shushkit" in out, out)
dead = free_port()
out = footer(dead, "t2")
check("footer: nothing on the port -> says it isn't answering", "isn't answering" in out, out)
check("…and never that the model couldn't be reached", "couldn't be reached" not in out, out)
mute = socket.socket()
mute.bind(("127.0.0.1", 0))
mute.listen(8)
out = footer(mute.getsockname()[1], "t3")
check("footer: a gateway too slow to answer -> no warning", "⚠" not in out, out)
mute.close()

# 7) each release is kept, so a rollback needs no network
import shutil  # noqa: E402
cli = os.path.join(home, ".shushkit", "cli")
os.makedirs(cli, exist_ok=True)
src = open(os.path.join(HERE, "shushkit-gateway.py"), encoding="utf-8").read()
for fn in ("shushkit-mask.py", "shushkit-mcp.py"):
    shutil.copy(os.path.join(HERE, fn), cli)
for i in range(6):
    open(os.path.join(cli, "shushkit-gateway.py"), "w", encoding="utf-8").write(
        src.replace(f'VERSION = "{GW.VERSION}"', f'VERSION = "9.0.{i}"').replace(
            f"GENERATION = {GW.GENERATION}", f"GENERATION = {900 + i}"))
    check(f"release 9.0.{i} saved", GW.archive_release() == f"9.0.{i}")
    time.sleep(0.02)
kept = sorted(os.listdir(GW.VERSIONS))
check("only the last four are kept", kept == ["9.0.2", "9.0.3", "9.0.4", "9.0.5"], kept)
check("saving the same release again changes nothing", GW.archive_release() == "9.0.5" and sorted(os.listdir(GW.VERSIONS)) == kept)
check("a saved release is whole", GW._release_of(os.path.join(GW.VERSIONS, "9.0.5")) == ("9.0.5", 905) and
      os.path.exists(os.path.join(GW.VERSIONS, "9.0.5", "shushkit-mask.py")))
open(os.path.join(cli, "shushkit-gateway.py"), "w").write("\n".join(x for x in src.splitlines() if not x.startswith("VERSION = ")))
check("a release from before versions were kept isn't saved", GW.archive_release() is None)
pj = json.load(open(os.path.join(HERE, "..", "plugin", "shushkit", ".claude-plugin", "plugin.json")))
check("VERSION matches plugin.json", pj["version"] == GW.VERSION, (pj["version"], GW.VERSION))

# 8) a reply never waits for another request's masking
m = GW.Handler.current_masker()
held = threading.Event()


def busy():
    with m.lock:
        held.set()
        time.sleep(2)


threading.Thread(target=busy).start()
held.wait(5)
t = time.time()
m.remember_model("text", "the model said: all done")
took = time.time() - t
check("noting what the model wrote doesn't wait for a request being masked", took < 0.2, took)
t = time.time()
r = m.restore_args("Edit", {"file_path": "/nonexistent/x.py", "old_string": "a", "new_string": "⟦PERSON-PII-00000000⟧"})
check("putting a file's values back in an edit doesn't wait either", time.time() - t < 0.2 and r["old_string"] == "a")
time.sleep(2.5)
check("…and what the model wrote is written once the masker is free",
      m._from_model("text", "the model said: all done") == "\0model")
m.remember_model("text", "queued while busy")                       # also flushed by the next request
check("…or by the next request at the latest", ask()[0] == 200 and m._from_model("text", "queued while busy") == "\0model")

srv.shutdown()
up.shutdown()
print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
