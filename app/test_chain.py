#!/usr/bin/env python3
"""The tamper-evident record: each request the gateway sends gets a line with the hash of the masked body,
chained to the line before. `shushkit verify` checks the chain and says where it breaks; trimming by age
keeps it verifiable through an anchor; checkpoints are written periodically. Throwaway HOME, fake upstream.
Run: python3 test_chain.py"""
import hashlib
import http.client
import http.server
import importlib.util
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
home = tempfile.mkdtemp(prefix="shushkit-chain-")
os.environ["HOME"] = home
SK = os.path.join(home, ".shushkit")
os.makedirs(SK)
spec = importlib.util.spec_from_file_location("gw", os.path.join(HERE, "shushkit-gateway.py"))
GW = importlib.util.module_from_spec(spec)
spec.loader.exec_module(GW)
CHAIN = os.path.join(SK, "chain.jsonl")
_p = _f = 0


def check(name, cond, detail=""):
    global _p, _f
    if cond:
        _p += 1
    else:
        _f += 1
        print(f"  ✗ {name}" + (f"  — {str(detail)[:300]}" if detail else ""))


def verify():
    return subprocess.run([sys.executable, os.path.join(HERE, "shushkit-gateway.py"), "verify"], capture_output=True,
                          text=True, env=dict(os.environ, HOME=home), timeout=120)


for i in range(30):
    GW.chain_append(f"body {i}".encode())
lines = open(CHAIN).read().splitlines()
check("one line per request", len(lines) == 30, len(lines))
rec = json.loads(lines[5])
check("a line holds the body's hash, not the body", rec["body"] == hashlib.sha256(b"body 5").hexdigest() and "body 5" not in lines[5])
check("lines are chained", json.loads(lines[6])["prev"] == rec["hash"])
o = verify()
check("verify: intact", o.returncode == 0 and "30" in o.stdout and "intact" in o.stdout.lower(), o.stdout + o.stderr)

# edit one line in the middle
bad = list(lines)
r = json.loads(bad[12])
r["body"] = hashlib.sha256(b"something else").hexdigest()
bad[12] = json.dumps(r)
open(CHAIN, "w").write("\n".join(bad) + "\n")
o = verify()
check("verify: an edited line is found, with where", o.returncode != 0 and "13" in o.stdout, o.stdout)
# delete a line
open(CHAIN, "w").write("\n".join(lines[:10] + lines[11:]) + "\n")
o = verify()
check("verify: a deleted line is found", o.returncode != 0 and "broken" in o.stdout.lower(), o.stdout)
open(CHAIN, "w").write("\n".join(lines) + "\n")

# trimming by age keeps it verifiable
old = [json.loads(l) for l in lines]
for k, x in enumerate(old):
    x["t"] = int(time.time()) - (400 - k) * 86400 if k < 20 else x["t"]
# rewrite times consistently (as if made long ago) by rebuilding the chain
os.remove(CHAIN)
for k in range(30):
    GW.chain_append(f"body {k}".encode(), t=int(time.time()) - (400 - k) * 86400 if k < 20 else None)
GW.chain_trim(days=180)
after = open(CHAIN).read().splitlines()
check("old lines trimmed", len(after) == 11 and "anchor" in after[0], after[:2])
o = verify()
check("verify after trimming: intact from the anchor", o.returncode == 0 and "intact" in o.stdout.lower(), o.stdout)

# checkpoints
cps = [json.loads(l) for l in open(os.path.join(SK, "chain-checkpoints.jsonl"))]
check("checkpoints are written", cps and all({"n", "t", "hash"} <= set(c) for c in cps), cps[:2])
o = verify()
check("verify checks the checkpoints still on file", "checkpoint" in o.stdout.lower(), o.stdout)

# through a real gateway: the hash is of the exact bytes the upstream got
seen = []


class Up(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_POST(self):
        seen.append(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
        out = b'{"type":"message","content":[]}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


up = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Up)
threading.Thread(target=up.serve_forever, daemon=True).start()
s = socket.socket()
s.bind(("127.0.0.1", 0))
PORT = s.getsockname()[1]
s.close()
env = dict(os.environ, HOME=home, SHUSHKIT_PORT=str(PORT), SHUSHKIT_UPSTREAM=f"http://127.0.0.1:{up.server_address[1]}",
           SHUSHKIT_NO_SERVICE="1")
srv = subprocess.Popen([sys.executable, os.path.join(HERE, "shushkit-gateway.py"), "serve"], env=env,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
for _ in range(100):
    try:
        http.client.HTTPConnection("127.0.0.1", PORT, timeout=1).request("GET", "/shushkit/status")
        break
    except OSError:
        time.sleep(0.05)
n0 = len(open(CHAIN).read().splitlines())
c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=30)
c.request("POST", "/v1/messages", body=json.dumps({"model": "m", "messages": [{"role": "user", "content": "hi Maria Lopez"}]}),
          headers={"x-api-key": "k", "anthropic-version": "2023-06-01", "Content-Type": "application/json"})
c.getresponse().read()
srv.terminate()
last = json.loads(open(CHAIN).read().splitlines()[-1])
check("the gateway adds a line per request", len(open(CHAIN).read().splitlines()) == n0 + 1)
check("its hash is of exactly what the upstream received", seen and last["body"] == hashlib.sha256(seen[-1]).hexdigest())
o = verify()
check("verify still intact", o.returncode == 0, o.stdout)
R = GW.report_data(days=7)
check("the report shows the verified range", R["chain"]["ok"] and R["chain"]["count"] >= 11, R["chain"])
print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
