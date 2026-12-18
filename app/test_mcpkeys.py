#!/usr/bin/env python3
"""shushkit mcp, release I: config files with comments and trailing commas (VS Code) are edited in place with
every comment kept, or refused; with --keychain, env values and inline secrets move to a macOS keychain,
the config keeps a reference, the proxy fetches them at start, and unprotect puts everything back.
Copies in a throwaway HOME, and a throwaway keychain file: the real keychain is never touched.
Run: python3 test_mcpkeys.py"""
import json
import os
import re
import subprocess
import sys
import tempfile

if sys.platform != "darwin":
    print("(not macOS: skipped)")
    raise SystemExit(0)
HERE = os.path.dirname(os.path.abspath(__file__))
home = tempfile.mkdtemp(prefix="shushkit-mcpkeys-")
KC = os.path.join(home, "test.keychain-db")
subprocess.run(["security", "create-keychain", "-p", "pw", KC], check=True, capture_output=True)
subprocess.run(["security", "unlock-keychain", "-p", "pw", KC], check=True, capture_output=True)
ENV = dict(os.environ, HOME=home, SHUSHKIT_KEYCHAIN=KC, SHUSHKIT_NO_SERVICE="1")
_p = _f = 0


def check(name, cond, detail=""):
    global _p, _f
    if cond:
        _p += 1
    else:
        _f += 1
        print(f"  ✗ {name}" + (f"  — {str(detail)[:300]}" if detail else ""))


def cli(*a):
    return subprocess.run([sys.executable, os.path.join(HERE, "shushkit-gateway.py"), "mcp", *a], capture_output=True,
                          text=True, env=ENV, timeout=120)


TOKEN = "gh" + "p_" + "Zx9QwErTy88plUvAbCdEfGh1234567890ab"       # made up, assembled at run time
DBPW = "Hunter" + "2pass"
vs = os.path.join(home, "Library", "Application Support", "Code", "User")
os.makedirs(vs)
VSPATH = os.path.join(vs, "mcp.json")
VS = f'''{{
  // MCP servers for VS Code
  "servers": {{
    /* the GitHub server */
    "github": {{
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github",],
      "env": {{ "GITHUB_PERSONAL_ACCESS_TOKEN": "{TOKEN}", "LOG_LEVEL": "info" }},
    }},
    // a database
    "db": {{ "command": "db-mcp", "args": ["--password", "{DBPW}", "--host", "localhost"] }},
  }},
  "inputs": [], // kept
}}
'''
open(VSPATH, "w").write(VS)
cur = os.path.join(home, ".cursor")
os.makedirs(cur)
CURPATH = os.path.join(cur, "mcp.json")
json.dump({"mcpServers": {"remote": {"url": "https://mcp.example.com/sse", "headers": {"Authorization": "Bearer " + TOKEN}}}},
          open(CURPATH, "w"), indent=2)

o = cli()
check("lists a config with comments instead of skipping it", "github" in o.stdout and "comments" not in o.stdout, o.stdout)

o = cli("protect")
after = open(VSPATH).read()
check("protect: done", o.returncode == 0, o.stdout + o.stderr)
for c in ("// MCP servers for VS Code", "/* the GitHub server */", "// a database", "// kept"):
    check(f"comment kept: {c}", c in after, after)
check("both servers wrapped", after.count("shushkit-mcp.py") == 2, after)
check("a backup of the original", open(VSPATH + ".shushkit-bak").read() == VS)
check("without --keychain the secret stays where it was", TOKEN in after)

cli("unprotect")
check("unprotect: the file is exactly as it was", open(VSPATH).read() == VS, open(VSPATH).read())

o = cli("protect", "--keychain")
after = open(VSPATH).read()
cfg_cur = open(CURPATH).read()
check("--keychain: no secret left in the VS Code config", TOKEN not in after and DBPW not in after, after)
check("--keychain: no secret left in the Cursor config", TOKEN not in cfg_cur, cfg_cur)
check("--keychain: references left in place", "shushkit-keychain:" in after and "shushkit-keychain:" in cfg_cur)
check("--keychain: other env values untouched", '"LOG_LEVEL": "info"' in after)
saved = open(os.path.join(home, ".shushkit", "mcp-wrapped.json")).read()
check("--keychain: Shushkit's own record holds no secret", TOKEN not in saved and DBPW not in saved, saved[:200])
items = subprocess.run(["security", "dump-keychain", KC], capture_output=True, text=True).stdout
check("--keychain: the secrets are in the keychain", items.count('"svce"<blob>="shushkit-mcp:') >= 3, items[:400])
for c in ("// MCP servers for VS Code", "/* the GitHub server */", "// a database", "// kept"):
    check(f"--keychain: comment kept: {c}", c in after)

# the proxy resolves the references before it starts the server
sys.path.insert(0, HERE)
import importlib.util  # noqa: E402
spec = importlib.util.spec_from_file_location("mcp", os.path.join(HERE, "shushkit-mcp.py"))
os.environ.update(SHUSHKIT_KEYCHAIN=KC, HOME=home)
MCP = importlib.util.module_from_spec(spec)
spec.loader.exec_module(MCP)
ref = re.search(r'"(shushkit-keychain:[^"]+)"', after).group(1)
env = MCP.resolve_env({"GITHUB_PERSONAL_ACCESS_TOKEN": ref, "LOG_LEVEL": "info"})
check("proxy: env reference resolved from the keychain", env["GITHUB_PERSONAL_ACCESS_TOKEN"] == TOKEN and env["LOG_LEVEL"] == "info")
args = json.loads(re.search(r'"args":\s*(\[[^\]]*"db-mcp"[^\]]*\])', after).group(1))
real = MCP.resolve_args(args[args.index("--") + 1:])
check("proxy: argument reference resolved", real == ["db-mcp", "--password", DBPW, "--host", "localhost"], real)

o = cli("unprotect")
check("unprotect: VS Code config exactly as before", open(VSPATH).read() == VS, open(VSPATH).read())
check("unprotect: Cursor config back", json.load(open(CURPATH))["mcpServers"]["remote"]["headers"]["Authorization"] == "Bearer " + TOKEN)
items = subprocess.run(["security", "dump-keychain", KC], capture_output=True, text=True).stdout
check("unprotect: keychain items removed", "shushkit-mcp:" not in items)

# a comment inside a server entry can't be kept when the entry is rewritten: refuse that file
open(VSPATH, "w").write('{\n  "servers": {\n    "x": {\n      // inside\n      "command": "a"\n    }\n  }\n}\n')
before = open(VSPATH).read()
o = cli("protect")
check("a comment inside an entry: refused, file untouched", open(VSPATH).read() == before and "refus" in o.stdout.lower(), o.stdout)
subprocess.run(["security", "delete-keychain", KC], capture_output=True)
print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
