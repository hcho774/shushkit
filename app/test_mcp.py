#!/usr/bin/env python3
"""Tests for shushkit-mcp (the MCP masking proxy). Spawns the proxy in front of fake_mcp.py, drives a
real JSON-RPC exchange over stdio, and checks: protocol messages pass through untouched; tool-call /
resource-read results are masked by the shared engine (golden tokens, DEFAULT-DENY field policy).
Zero external deps. Run: python3 test_mcp.py"""
import hashlib
import hmac
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
_p = _f = 0


def check(name, cond, detail=""):
    global _p, _f
    if cond:
        _p += 1
    else:
        _f += 1
        print(f"  ✗ {name}" + (f"  — {detail}" if detail else ""))


KEY = bytes(range(32)).hex()             # throwaway key, so expected tokens are known
MARIA = "⟦ENTITY-PII-" + hmac.new(bytes.fromhex(KEY), "ENTITY_PII|Maria Hernandez".encode(),
                                  hashlib.sha256).hexdigest()[:8] + "⟧"


def raw_run(requests):
    home = tempfile.mkdtemp(prefix="shushkit-mcp-test-")
    return subprocess.run([sys.executable, os.path.join(HERE, "shushkit-mcp.py"), "--", sys.executable,
                           os.path.join(HERE, "fake_mcp.py"), "4"], input="".join(json.dumps(r) + "\n" for r in requests).encode(),
                          capture_output=True, env=dict(os.environ, HOME=home), timeout=30)


def run(requests, level="standard", cfg=None):
    """Pipe the JSON-RPC requests through `shushkit-mcp -- python3 fake_mcp.py`; return response dicts
    keyed by id. HOME is a throwaway dir so we don't touch the real ~/.shushkit."""
    home = tempfile.mkdtemp(prefix="shushkit-mcp-test-")
    env = dict(os.environ, HOME=home)
    conf = dict(cfg or {})
    if level != "standard":
        conf["level"] = level
    os.makedirs(os.path.join(home, ".shushkit"), exist_ok=True)
    open(os.path.join(home, ".shushkit", "key"), "w").write(KEY)
    if conf:
        json.dump(conf, open(os.path.join(home, ".shushkit", "config.json"), "w"))
    proc = subprocess.run(
        [sys.executable, os.path.join(HERE, "shushkit-mcp.py"), "--",
         sys.executable, os.path.join(HERE, "fake_mcp.py")],
        input="".join(json.dumps(r) + "\n" for r in requests).encode(),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=30)
    out = {}
    for line in proc.stdout.decode().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
            if "id" in msg:
                out[msg["id"]] = msg
        except ValueError:
            pass
    return out


REQS = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "query", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": {"uri": "file://notes.txt"}},
]
r = run(REQS)

# 1) protocol messages pass through UNTOUCHED
check("initialize untouched", r.get(1, {}).get("result", {}).get("serverInfo", {}).get("name") == "fake")
check("tools/list schema intact",
      r.get(2, {}).get("result", {}).get("tools", [{}])[0].get("name") == "query")

# 2) tools/call text result (DB rows as JSON) is masked by DEFAULT-DENY field policy
txt = r.get(3, {}).get("result", {}).get("content", [{}])[0].get("text", "")
rows = json.loads(txt)
row = rows[0]
check("customerName masked (golden)", row["customerName"] == MARIA, row.get("customerName"))
check("email masked", row["email"].startswith("⟦ENTITY-PII-"))
check("phone masked", row["phone"].startswith("⟦ENTITY-PII-"))
check("customerId masked (ids are PII)", row["customerId"].startswith("⟦ENTITY-PII-"))
check("providerName masked", row["providerName"].startswith("⟦ENTITY-PII-"))
check("appointmentDate KEPT", row["appointmentDate"] == "2026-11-24")
check("serviceName KEPT (descriptive)", row["serviceName"] == "Deep Cleaning")
check("status KEPT", row["status"] == "booked")
check("amount KEPT", row["amount"] == 120)

# 3) structuredContent masked too, consistently (same token for Maria)
sc = r.get(3, {}).get("result", {}).get("structuredContent", {})
check("structuredContent masked", sc.get("rows", [{}])[0].get("customerName") == MARIA)

# 4) resources/read free-text result masked (name + phone), prose preserved
notes = r.get(4, {}).get("result", {}).get("contents", [{}])[0].get("text", "")
check("resource name masked", MARIA in notes, notes)
check("resource phone masked", "415-555-0137" not in notes, notes)
check("resource prose kept", "reminder" in notes and "booking" in notes, notes)

# 4b) the paths that used to bypass masking: errors, embedded resources, text tables, numbers
X = [{"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": n, "arguments": {}}}
     for i, n in enumerate(("error", "resource", "table", "nested", "kvtext"), 10)]
rx = {i: json.dumps(v, ensure_ascii=False) for i, v in run(X).items()}
check("all special results came back", sorted(rx) == [10, 11, 12, 13, 14], str(sorted(rx)))
raw = raw_run(X[:1] + [{"jsonrpc": "2.0", "id": i, "method": m, "params": {"name": n}} for i, m, n in
                       ((20, "tools/call", "badbytes"), (21, "prompts/get", "p"), (22, "tools/call", "blob"), (23, "tools/call", "batch"))])
out = raw.stdout.decode()
check("bad bytes, prompts, text blobs, batches and stray output masked", not any(x in out for x in ("Maria", "Hernandez")), out)
check("the text blob is still a blob", "TWFyaWEg" not in out and '"blob"' in out)
check("the server's exit code is kept", raw.returncode == 4, raw.returncode)
for i, what in ((10, "error message"), (11, "embedded resource"), (12, "text table"),
                (13, "nested JSON"), (14, "key=value text")):
    leaks = [s for s in ("Maria", "Hernandez", "maria.h", "4155550137", "Qwv") if s in rx.get(i, "Maria")]
    check(f"{what} masked", not leaks, rx.get(i))
check("table keeps safe columns", "Deep Cleaning" in rx[12] and "2026-11-24" in rx[12], rx[12])
check("error keeps its meaning", "Duplicate entry" in rx[10], rx[10])
check("value masked, field name kept", "guest_name" in rx[14], rx[14])

# 5) level=off is a pure passthrough (no masking)
r_off = run(REQS, level="off")
off_txt = r_off.get(3, {}).get("result", {}).get("content", [{}])[0].get("text", "")
check("level=off leaves data raw", "Maria Hernandez" in off_txt, off_txt[:80])

# 6) per-field config overrides the default policy
r_cfg = run(REQS, cfg={"mask_fields": ["serviceName"], "keep_fields": ["customerId"]})
row_cfg = json.loads(r_cfg.get(3, {}).get("result", {}).get("content", [{}])[0].get("text", "{}"))[0]
check("mask_fields force-masks a normally-kept field", row_cfg["serviceName"].startswith("⟦ENTITY-PII-"),
      row_cfg.get("serviceName"))
check("keep_fields force-keeps a normally-masked field", row_cfg["customerId"] == "cus_8821",
      row_cfg.get("customerId"))
check("other fields unchanged by overrides", row_cfg["customerName"] == MARIA)

print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
