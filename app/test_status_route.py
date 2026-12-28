#!/usr/bin/env python3
"""Is this session going through Shushkit? `status`, `statusline`, `session` and the footer judge this session by its
own address and the settings file it reads, not by whether some settings file has the gateway in it. Another app
may blank the address in a settings file of its own (CLAUDE_CONFIG_DIR): then the session is plainly told its
requests are NOT going through Shushkit, and why, instead of "started before it was on".
A throwaway HOME and a gateway on a test port. Run: python3 test_status_route.py"""
import json
import os
import signal
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
GW = os.path.join(HERE, "shushkit-gateway.py")
DISP = os.path.join(HERE, "hooks", "shushkit-display.py")
_p = _f = 0


def check(name, cond, detail=""):
    global _p, _f
    if cond:
        _p += 1
    else:
        _f += 1
        print(f"  ✗ {name}" + (f"  — {str(detail)[:400]}" if detail else ""))


home = tempfile.mkdtemp(prefix="shushkit-route-")
PORT = 48700 + os.getpid() % 200
URL = f"http://127.0.0.1:{PORT}"
BASE = {k: v for k, v in os.environ.items() if k not in ("ANTHROPIC_BASE_URL", "CLAUDE_CONFIG_DIR")}
BASE.update(HOME=home, SHUSHKIT_PORT=str(PORT), no_proxy="*")
os.makedirs(os.path.join(home, ".claude"))
with open(os.path.join(home, ".claude", "settings.json"), "w") as f:
    json.dump({"env": {"ANTHROPIC_BASE_URL": URL}}, f)                    # Shushkit is on for Claude Code
prof = os.path.join(home, "app-profile")
os.makedirs(prof)
with open(os.path.join(prof, "settings.json"), "w") as f:
    json.dump({"env": {"ANTHROPIC_BASE_URL": ""}}, f)                     # another app's profile, address blanked
prof2 = os.path.join(home, "app-profile-2")
os.makedirs(prof2)
with open(os.path.join(prof2, "settings.json"), "w") as f:
    json.dump({"model": "x"}, f)                                           # another profile, never set


def run(*a, **env):
    e = {**BASE, **{k: v for k, v in env.items() if v is not None}}
    return subprocess.run([sys.executable, GW, *a], env=e, capture_output=True, text=True, timeout=60, cwd=home).stdout


def footer(sid, **env):
    e = {**BASE, **{k: v for k, v in env.items() if v is not None}}
    o = subprocess.run([sys.executable, DISP], input=json.dumps({"session_id": sid, "turn_id": "A", "final": True,
                                                                 "delta": "hi"}),
                       env=e, capture_output=True, text=True, timeout=30).stdout
    return json.loads(o)["hookSpecificOutput"]["displayContent"] if o.strip() else ""


g = subprocess.Popen([sys.executable, GW, "serve"], env=BASE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=home)
g.stdout.readline()
try:
    cases = {
        "through": dict(ANTHROPIC_BASE_URL=URL),
        "blanked": dict(ANTHROPIC_BASE_URL="", CLAUDE_CONFIG_DIR=prof),
        "profile without it": dict(CLAUDE_CONFIG_DIR=prof2),
        "elsewhere": dict(ANTHROPIC_BASE_URL="https://gateway.example.invalid/v1"),
        "started before": dict(),
    }
    out = {k: (run("status", **v), run("statusline", **v), run("session", **v).strip(), footer(k, **v)) for k, v in cases.items()}

    st, line, sess, foot = out["through"]
    check("through: status says protected", "This session is protected" in st, st)
    check("through: statusline shows the lock", line.startswith("🔒"), line)
    check("through: session says protected", sess == "protected", sess)

    st, line, sess, foot = out["blanked"]
    check("blanked: status says plainly NOT going through Shushkit", "NOT going through Shushkit" in st, st)
    check("blanked: and why (empty, in which file)", "empty" in st and os.path.join(prof, "settings.json") in st, st)
    check("blanked: not blamed on the session's start", "started before" not in st, st)
    check("blanked: statusline has no lock", not line.startswith("🔒") and "NOT" in line, line)
    check("blanked: session says unprotected", sess == "unprotected", sess)
    check("blanked: the footer says so too", "NOT going through Shushkit" in foot and "empty" in foot, foot)

    st, line, sess, foot = out["profile without it"]
    check("profile without it: NOT going through, names the file it reads",
          "NOT going through Shushkit" in st and os.path.join(prof2, "settings.json") in st, st)
    check("profile without it: footer too", "NOT going through Shushkit" in foot, foot)
    check("profile without it: session unprotected", sess == "unprotected", sess)

    st, line, sess, foot = out["elsewhere"]
    check("another address: says where they go", "NOT going through Shushkit" in st and "gateway.example.invalid" in st, st)
    check("another address: footer names it", "gateway.example.invalid" in foot, foot)

    st, line, sess, foot = out["started before"]
    check("started before: still told to open a new session", "started before" in st and "new session" in st, st)
    check("started before: footer as before", "started before" in foot, foot)
finally:
    g.send_signal(signal.SIGTERM)
    try:
        g.wait(20)
    except subprocess.TimeoutExpired:
        g.kill()

print(f"test_status_route: {_p} passed, {_f} failed")
sys.exit(1 if _f else 0)
