#!/usr/bin/env python3
"""Mask, block, tell: masking levels 1-5, the terms list (level 4), tables people write, private folders,
and the line under replies. All data is made up. Run: python3 test_levels.py"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ENGINE = os.path.join(HERE, "shushkit-mask.py")
GW = os.path.join(HERE, "shushkit-gateway.py")
HOOK = os.path.join(HERE, "hooks", "shushkit-pretooluse.py")
home = tempfile.mkdtemp(prefix="shushkit-lv-")
SK = os.path.join(home, ".shushkit")
os.makedirs(SK)
ENV = dict(os.environ, HOME=home, SHUSHKIT_PORT=str(48900 + os.getpid() % 90))
ENV.pop("ANTHROPIC_BASE_URL", None)
_p = _f = 0


def check(name, cond, detail=""):
    global _p, _f
    if cond:
        _p += 1
    else:
        _f += 1
        print(f"  ✗ {name}" + (f"  — {str(detail)[:300]}" if detail else ""))


def mask(text, level):
    m = os.path.join(home, "m.json")
    if os.path.exists(m):
        os.remove(m)
    r = subprocess.run([sys.executable, ENGINE, "--map", m, "--level", str(level)], input=text.encode(),
                       capture_output=True, env=ENV, cwd=home, timeout=60)
    return r.stdout.decode()


EMAIL = "zq" + chr(64) + "quillon-mail.net"
KEY = "sk_live_" + "a1B2c3D4e5F6g7H8i9J0k1"
SAMPLE = (f'api_key="{KEY}"\nemail {EMAIL} phone 415-555-0182\n'
          'customer="Zorbek Quillon" lives at 12 Main Street\nAcmeWidgets renewal for Project Bluefin\n'
          'request 3f2b8c1e-9a7d-4e21-b6f0-1c2d3e4f5a6b done\n')
lv = {n: mask(SAMPLE, n) for n in (1, 2, 3, 4, 5)}
check("1: secrets masked", KEY not in lv[1], lv[1])
check("1: contact details left", EMAIL in lv[1] and "415-555-0182" in lv[1], lv[1])
check("1: names left", "Zorbek Quillon" in lv[1], lv[1])
check("2: emails and phones masked", EMAIL not in lv[2] and "415-555-0182" not in lv[2], lv[2])
check("2: names and addresses left", "Zorbek Quillon" in lv[2] and "12 Main Street" in lv[2], lv[2])
check("3: names and addresses masked", "Zorbek" not in lv[3] and "12 Main Street" not in lv[3], lv[3])
check("3: no terms list in use", "AcmeWidgets" in lv[3], lv[3])
check("3: UUIDs left", "3f2b8c1e-9a7d" in lv[3], lv[3])
check("4 without a terms list: like 3", "AcmeWidgets" in lv[4], lv[4])
open(os.path.join(SK, "terms.txt"), "w").write("# customers\nAcmeWidgets\nproject bluefin\n")
lv4 = mask(SAMPLE, 4)
check("4: terms masked, any case, whole words", "AcmeWidgets" not in lv4 and "Bluefin" not in lv4, lv4)
check("4: a term inside a longer word is left", "AcmeWidgetsCo" in mask("AcmeWidgetsCo ok", 4))
check("3: terms list not used below 4", "AcmeWidgets" in mask(SAMPLE, 3))
check("5: UUIDs masked", "3f2b8c1e-9a7d" not in mask(SAMPLE, 5))
check("names: standard and strict still work", "Zorbek" not in mask(SAMPLE, "standard") and
      "3f2b8c1e" not in mask(SAMPLE, "strict"))
check("0 / off: nothing", mask(SAMPLE, "off") == SAMPLE)
check("1: a password field is masked", "hunter2x" not in mask('password="hunter2x"', 1))
check("2: an email field is masked, a name field isn't", (lambda o: "zq@" not in o and "Zorbek" in o)(
    mask('{"email":"%s","customerName":"Zorbek Quillon"}' % EMAIL + '', 2)))

# a table someone wrote (markdown) is not a query result: only the columns named for personal data
md = "| level | name | what it masks |\n|---|---|---|\n| 1 | secrets | API keys and passwords |\n| 3 (default) | people | names |\n"
o = mask(md, 3)
check("markdown table: unknown columns readable", "API keys and passwords" in o and "3 (default)" in o, o)
o = mask("| id | guest | email |\n|---|---|---|\n| 3 | Xqz | " + EMAIL + " |\n", 3)
check("markdown table: personal columns masked", "Xqz" not in o and "zq@" not in o, o)
o = mask("+----+-------+------+\n| id | guest | note |\n+----+-------+------+\n| 3 | Xqz | Vip Qqq |\n", 3)
check("mysql table: unknown columns still masked", "Vip Qqq" not in o and "Xqz" not in o, o)


# ── the CLI: level, private, terms ──
def cli(*a, env=None):
    return subprocess.run([sys.executable, GW, *a], capture_output=True, text=True, env=env or ENV, timeout=60)


o = cli("level")
check("level: shows 1-5, 3 is the default", o.stdout.count("\n") >= 5 and "→ 3" in o.stdout, o.stdout + o.stderr)
o = cli("level", "4")
check("level 4: saved", json.load(open(os.path.join(SK, "config.json"))).get("level") == 4, o.stdout + o.stderr)
check("level 4: tells how many terms, not which", "2 entries" in o.stdout and "AcmeWidgets" not in o.stdout, o.stdout)
check("level: a bad value is refused", cli("level", "9x").returncode != 0)
check("status: shows the level", "level: 4" in cli("status").stdout)
cli("level", "3")
priv = os.path.join(home, "clients")
os.makedirs(priv)
open(os.path.join(priv, "a.txt"), "w").write("Zorbek Quillon, owes 400\n")
o = cli("private", "add", priv)
check("private add: saved", os.path.realpath(priv) in json.load(open(os.path.join(SK, "config.json"))).get("private", []), o.stdout + o.stderr)
check("private add: a missing folder is refused", cli("private", "add", os.path.join(home, "nope")).returncode != 0)
check("private: lists them", os.path.realpath(priv) in cli("private").stdout)


# ── the hook blocks private folders, whatever the tool ──
def hook(tool, cwd=home, **ti):
    r = subprocess.run([sys.executable, HOOK], input=json.dumps({"tool_name": tool, "tool_input": ti, "cwd": cwd,
                       "session_id": "S1"}), capture_output=True, text=True, env=ENV, timeout=30)
    try:
        return json.loads(r.stdout)["hookSpecificOutput"].get("permissionDecision")
    except (ValueError, KeyError):
        return None


check("private: Read denied", hook("Read", file_path=os.path.join(priv, "a.txt")) == "deny")
check("private: Grep denied", hook("Grep", pattern="x", path=priv) == "deny")
check("private: Edit denied", hook("Edit", file_path=os.path.join(priv, "a.txt"), old_string="a", new_string="b") == "deny")
check("private: Glob denied", hook("Glob", pattern="*", path=priv) == "deny")
check("private: cat denied", hook("Bash", command=f"cat {priv}/a.txt") == "deny")
check("private: relative, after cd", hook("Bash", command="cd clients && cat a.txt") == "deny")
check("private: grep -r on the folder name", hook("Bash", command="grep -r owes clients") == "deny")
check("private: other files are fine", hook("Read", file_path=os.path.join(home, "other.txt")) is None)
r = subprocess.run([sys.executable, HOOK], input=json.dumps({"tool_name": "Read", "tool_input": {"file_path": os.path.join(priv, "a.txt")},
                   "cwd": home, "session_id": "S1"}), capture_output=True, text=True, env=ENV)
check("private: the AI is told why", "marked this folder private" in r.stdout, r.stdout)
log = [json.loads(x) for x in open(os.path.join(SK, "blocked.jsonl"))]
check("blocked log: kind and session only, no path", log and all(set(e) == {"t", "session", "kind"} for e in log)
      and "clients" not in open(os.path.join(SK, "blocked.jsonl")).read(), log[:2])
check("blocked log: counted as private", sum(e["kind"] == "private" for e in log) >= 7, log)
hook("Read", file_path=os.path.join(home, ".env"))
check("blocked log: a secret file is its own kind", json.loads(open(os.path.join(SK, "blocked.jsonl")).readlines()[-1])["kind"] == "secret")
o = cli("private", "remove", priv)
check("private remove: unblocked", hook("Read", file_path=os.path.join(priv, "a.txt")) is None, o.stdout + o.stderr)

# ── the line under replies counts what was blocked ──
sys.path.insert(0, os.path.join(HERE, "hooks"))
import importlib.util
spec = importlib.util.spec_from_file_location("disp", os.path.join(HERE, "hooks", "shushkit-display.py"))
disp = importlib.util.module_from_spec(spec)
disp.HOME = SK
spec.loader.exec_module(disp)
disp.HOME = SK
b = disp._blocked("S1")
check("footer: blocked counts by kind", b.get("private", 0) >= 7 and b.get("secret") == 1, b)
check("footer: other sessions not counted", disp._blocked("S2") == {})

print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
