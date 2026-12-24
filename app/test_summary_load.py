#!/usr/bin/env python3
"""The gateway keeps answering while the summary of a large log is written: the summary runs in its own
process at background priority, not inside the gateway. Throwaway HOME and port. Run: python3 test_summary_load.py"""
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
home = tempfile.mkdtemp(prefix="shushkit-sumload-")
SK = os.path.join(home, ".shushkit")
os.makedirs(SK)
_p = _f = 0


def check(name, cond, detail=""):
    global _p, _f
    if cond:
        _p += 1
    else:
        _f += 1
        print(f"  ✗ {name}" + (f"  — {str(detail)[:300]}" if detail else ""))


# a large map and log: 6000 known values, 4000 requests that mention them, in the clear and as tokens
import importlib.util
os.environ["HOME"] = home
spec = importlib.util.spec_from_file_location("ms", os.path.join(HERE, "shushkit-mask.py"))
MS = importlib.util.module_from_spec(spec)
spec.loader.exec_module(MS)
FIRST = ["Maria", "Jonas", "Akiko", "Pierre", "Sven", "Lucia", "Omar", "Priya"]
LAST = ["Lopez", "Fischer", "Tanaka", "Dubois", "Larsen", "Rossi", "Haddad", "Iyer"]
vals = [f"{FIRST[i % 8]} {LAST[(i // 8) % 8]}{i}" for i in range(3000)] + [f"cust_{i:05d}x" for i in range(3000)]
mp, rev = {}, {}
toks = [MS._tok(v, mp, rev) for v in vals]
json.dump(mp, open(os.path.join(SK, "stream-map.json"), "w"))
now = int(time.time())
with open(os.path.join(SK, "sent.jsonl"), "w") as f:
    for i in range(4000):
        f.write(json.dumps({"t": now - 4000 + i, "conv": f"c{i % 40}", "model": "m", "turn": i, "blocks": [
            {"role": "assistant (tool call)", "text": json.dumps({"command": f"cd /tmp/p{i % 7} && grep -rn foo src | head -{i % 9 + 1} && python3 -c 'print({i})'"})},
            {"role": "tool result", "text": f"src/a{i}.py:12: customer={toks[i % 6000]} also {vals[(i * 7) % 6000]} "
                                            f"status=ok " + " ".join(vals[(i * 3 + k) % 6000] for k in range(8))}]}) + "\n")
s = socket.socket()
s.bind(("127.0.0.1", 0))
PORT = s.getsockname()[1]
s.close()
env = dict(os.environ, HOME=home, SHUSHKIT_PORT=str(PORT), SHUSHKIT_NO_SERVICE="1", SHUSHKIT_SUMMARY_FIRST="1",
           SHUSHKIT_UPSTREAM="http://127.0.0.1:9")
g = subprocess.Popen([sys.executable, os.path.join(HERE, "shushkit-gateway.py"), "serve"], env=env,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(200):
        try:
            http.client.HTTPConnection("127.0.0.1", PORT, timeout=1).request("GET", "/shushkit/status")
            break
        except OSError:
            time.sleep(0.05)
    worst, t0 = 0.0, time.time()
    end = t0 + 600                                       # background priority (0.27.0): on a loaded Mac it waits
    summ = os.path.join(SK, "summary.jsonl")
    while time.time() < end:
        t = time.perf_counter()
        c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=30)
        c.request("GET", "/shushkit/status")
        c.getresponse().read()
        worst = max(worst, time.perf_counter() - t)
        if os.path.exists(summ) and len(open(summ).read().splitlines()) >= 4000:
            break
        time.sleep(0.05)
    lines = len(open(summ).read().splitlines()) if os.path.exists(summ) else 0
    check("the summary of 4000 requests was written", lines == 4000, lines)
    print(f"  summary of 4000 requests written {time.time() - t0:.0f} s after the gateway started (load "
          f"{os.getloadavg()[0]:.0f}, background priority)")
    check("the gateway answered in under 0.3 s throughout", worst < 0.3, round(worst, 3))
    src = open(os.path.join(HERE, "shushkit-gateway.py")).read()
    check("the gateway writes the summary in a separate process, at background priority",
          '_background([sys.executable, os.path.realpath(__file__), "summarize"])' in src and "_summarize_apart()" in src)
    ps = subprocess.run(["pgrep", "-f", home + ".*shushkit-gateway.py summarize"], capture_output=True, text=True).stdout.split()
    check("the summary process has finished", not ps, ps)
finally:
    g.terminate()
print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
