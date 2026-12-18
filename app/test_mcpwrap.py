#!/usr/bin/env python3
"""`shushkit mcp protect`: other AI apps' MCP servers are routed through the masking proxy, and a wrapped
server really returns masked results; `unprotect` puts every entry back exactly. Throwaway HOME.
Run: python3 test_mcpwrap.py"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
GW = os.path.join(HERE, "shushkit-gateway.py")
home = tempfile.mkdtemp(prefix="shushkit-wrap-")
ENV = dict(os.environ, HOME=home, SHUSHKIT_PORT=str(49100 + os.getpid() % 90))
ENV.pop("ANTHROPIC_BASE_URL", None)
_p = _f = 0


def check(name, cond, detail=""):
    global _p, _f
    if cond:
        _p += 1
    else:
        _f += 1
        print(f"  ✗ {name}" + (f"  — {str(detail)[:400]}" if detail else ""))


def cli(*a):
    return subprocess.run([sys.executable, GW, *a], capture_output=True, text=True, env=ENV, timeout=60)


cursor = os.path.join(home, ".cursor", "mcp.json")
desktop = os.path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")
vscode = os.path.join(home, "Library", "Application Support", "Code", "User", "mcp.json")
for p in (cursor, desktop, vscode):
    os.makedirs(os.path.dirname(p), exist_ok=True)
CUR = {"mcpServers": {
    "db": {"command": sys.executable, "args": [os.path.join(HERE, "fake_mcp.py")], "env": {"X": "1"}},
    "slack": {"url": "https://mcp.example.invalid/mcp", "headers": {"Authorization": "Bearer abc"}}},
    "other": {"keep": True}}
DESK = {"mcpServers": {"notes": {"command": "notes-mcp", "args": ["--ro"]}}, "theme": "dark"}
json.dump(CUR, open(cursor, "w"))
json.dump(DESK, open(desktop, "w"))
open(vscode, "w").write('// comments\n{"servers": {}}')

o = cli("mcp")
check("list: finds both apps' servers, unprotected", o.stdout.count("NOT protected") == 3, o.stdout + o.stderr)
check("list: a config with comments is read, not skipped", "can't be read" not in o.stdout, o.stdout)
check("…and with no servers, left byte for byte", open(vscode).read() == '// comments\n{"servers": {}}')
o = cli("mcp", "protect")
check("protect: all three protected", o.stdout.count(": protected") == 3, o.stdout + o.stderr)
c, d = json.load(open(cursor)), json.load(open(desktop))
db = c["mcpServers"]["db"]
check("protect: stdio server runs behind the proxy, named", db["args"][0].endswith("shushkit-mcp.py") and
      db["args"][1:4] == ["--name", "Cursor · db", "--"] and db["args"][4:] == [sys.executable, os.path.join(HERE, "fake_mcp.py")], db)
check("protect: env kept", db.get("env") == {"X": "1"})
sl = c["mcpServers"]["slack"]
check("protect: remote server through mcp-remote, headers kept", "mcp-remote" in sl.get("args", []) and
      "https://mcp.example.invalid/mcp" in sl["args"] and "Authorization:Bearer abc" in sl["args"] and "url" not in sl, sl)
check("protect: the rest of the file untouched", c["other"] == {"keep": True} and d["theme"] == "dark")
check("protect: a backup of the original", json.load(open(cursor + ".shushkit-bak")) == CUR)
check("protect: twice changes nothing", cli("mcp", "protect").stdout.count(": protected") == 3 and json.load(open(cursor)) == c)
check("protect: originals saved privately", oct(os.stat(os.path.join(home, ".shushkit", "mcp-wrapped.json")).st_mode & 0o777) == "0o600")

# the wrapped server, started exactly as Cursor would start it, returns masked rows
msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "query", "arguments": {}}}]
r = subprocess.run([db["command"], *db["args"]], input="".join(json.dumps(m) + "\n" for m in msgs),
                   capture_output=True, text=True, env=ENV, timeout=60)
check("wrapped server: results come back", '"id": 2' in r.stdout or '"id":2' in r.stdout, r.stdout[-300:] + r.stderr[-300:])
check("wrapped server: personal data masked", "-PII-" in r.stdout and "Deep Cleaning" in r.stdout, r.stdout[-400:])

SK = os.path.join(home, ".shu" + "shkit")
rec = [json.loads(x) for x in open(os.path.join(SK, "sent.jsonl"))]
check("record: each tool result, masked, under the server's name", any(e["conv"] == "mcp:Cursor · db" and "-PII-" in e["blocks"][0]["text"]
      for e in rec) and not any(e.get("turn") == "initialize" for e in rec), rec[-1:])
o = cli("mcp")
check("list: shows what a protected server has done", "Cursor · db: protected · 1 result(s)" in o.stdout and "value(s) masked" in o.stdout, o.stdout)
check("list: an unused one says so", "not used since" in o.stdout, o.stdout)
cli("show", "--html")
page = open(os.path.join(SK, "report.html"), encoding="utf-8").read()
check("show: MCP results are in the report, by server", "MCP · Cursor · db" in page)
o = cli("mcp", "unprotect")
check("unprotect: every entry back exactly", json.load(open(cursor)) == CUR and json.load(open(desktop)) == DESK,
      open(cursor).read())
check("unprotect: listed as not protected", cli("mcp").stdout.count("NOT protected") == 3)

print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
