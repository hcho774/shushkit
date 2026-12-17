#!/usr/bin/env python3
"""Shell history files are blocked like other secret files, and a printed environment (env, printenv,
export -p, set, declare -x) goes out with its values masked, whichever way it was printed.
Made-up values only, throwaway HOME. Run: python3 test_shellsecrets.py"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
HOOK = os.path.join(HERE, "hooks", "shushkit-pretooluse.py")
ENGINE = os.path.join(HERE, "shushkit-mask.py")
home = tempfile.mkdtemp(prefix="shushkit-shell-")
_p = _f = 0


def check(name, cond, detail=""):
    global _p, _f
    if cond:
        _p += 1
    else:
        _f += 1
        print(f"  ✗ {name}" + (f"  — {str(detail)[:300]}" if detail else ""))


def hook(payload):
    out = subprocess.run([sys.executable, HOOK], input=json.dumps(payload).encode(), stdout=subprocess.PIPE,
                         cwd=home, env=dict(os.environ, HOME=home), timeout=10).stdout.decode().strip()
    r = json.loads(out) if out else None
    return bool(r and r.get("hookSpecificOutput", {}).get("permissionDecision") == "deny")


def read(p):
    return hook({"tool_name": "Read", "tool_input": {"file_path": p}})


def bash(c):
    return hook({"tool_name": "Bash", "tool_input": {"command": c}})


HIST = ["~/.zsh_history", "~/.bash_history", "~/.zhistory", "~/.local/share/fish/fish_history",
        "~/.zsh_sessions/A1B2.history", "~/.psql_history", "~/.mysql_history", "~/.python_history",
        "~/.node_repl_history", "~/.sqlite_history", "~/.rediscli_history", "/home/dev/.bash_history"]
for p in HIST:
    check(f"Read {p} denied", read(p.replace("~", home)))
for c in ("cat ~/.zsh_history", "tail -50 ~/.bash_history", "grep token ~/.zsh_history",
          "cp ~/.zsh_history /tmp/h", "cat $HISTFILE", "tail -n 20 ${HISTFILE}", "less ~/.local/share/fish/fish_history", "cat $HOME/.zsh_history",
          "python3 -c \"print(open('" + home + "/.zsh_history').read())\""):
    check(f"Bash `{c}` denied", bash(c))
# reached indirectly: a variable set earlier on the line, a loop, command substitution, a script it runs
open(os.path.join(home, ".zsh_history"), "w").write("fake\n")
ENVF = "." + "e" + "nv"
open(os.path.join(home, ENVF), "w").write("A=1\n")
os.makedirs(os.path.join(home, "work"), exist_ok=True)
W = os.path.join(home, "work")
open(os.path.join(W, "read.sh"), "w").write("#!/bin/sh\ncat ~/.zsh_history | tail -5\n")
open(os.path.join(W, "dump.py"), "w").write("import os\nprint(open(os.path.expanduser('~/" + ENVF + "')).read())\n")
open(os.path.join(W, "build.sh"), "w").write("#!/bin/sh\nnpm run build\necho done\n")
open(os.path.join(W, "app.py"), "w").write("print('hello')\n")
open(os.path.join(W, "notes.md"), "w").write("x\n")
os.chmod(os.path.join(W, "read.sh"), 0o755)


def bash_in(c, cwd):
    out = subprocess.run([sys.executable, HOOK], input=json.dumps({"tool_name": "Bash", "tool_input": {"command": c}}).encode(),
                         stdout=subprocess.PIPE, cwd=cwd, env=dict(os.environ, HOME=home, CLAUDE_PROJECT_DIR=W), timeout=10).stdout.decode().strip()
    r = json.loads(out) if out else None
    return bool(r and r.get("hookSpecificOutput", {}).get("permissionDecision") == "deny")


for c in ("f=~/.zsh_history; cat $f", "F=$HOME/.zsh_history && tail -n 3 \"$F\"", "export H=~/.zsh_history; less ${H}",
          "for f in ~/.zsh_history; do cat $f; done", "cat $(echo ~/.zsh_history)", "tail `printf ~/.zsh_history`",
          "D=~; cat $D/.zsh_history", "bash read.sh", "sh ./read.sh", "./read.sh", "python3 dump.py", "source read.sh"):
    check(f"indirect `{c}` denied", bash_in(c, W))
# a script that only names such a path (a test, a scanner) is not reading it
open(os.path.join(W, "t_paths.py"), "w").write("HIST = ['~/.zsh_history]\nopen('" + os.path.join(W, "fake") + "', 'w').write('x')\n"
                                              "print(len(HIST))\n")
check("a script that only names the path runs", not bash_in("python3 t_paths.py", W))
open(os.path.join(W, "t_join.py"), "w").write("import os\nprint(open(os.path.join(os.path.expanduser('~'), '.shushkit', 'gateway.log')).read())\n"
                                             "print(\"python3 -c 'print(open(\\\".env\\\").read())'\")\n")
check("a script reading a harmless file in the same folder runs", not bash_in("python3 t_join.py", W))
open(os.path.join(W, "t_map.py"), "w").write("import os\nprint(open(os.path.join(os.path.expanduser('~'), '.shushkit', 'stream-map.json')).read())\n")
check("a script reading the token map through path.join is denied", bash_in("python3 t_map.py", W))
for c in ("F=notes.md; cat $F", "X=$(git rev-parse HEAD) && echo $X", "bash build.sh", "python3 app.py", "./build.sh",
          "for f in *.md; do wc -l $f; done", "N=3; tail -n $N notes.md", "cat $(ls *.md)"):
    check(f"normal `{c}` allowed", not bash_in(c, W))

for p in ("docs/history.md", "src/history.ts", "CHANGELOG.md", "app/models/order_history.py"):
    check(f"Read {p} allowed", not read(p))
for c in ("git log --oneline", "history", "ls ~/.zsh_sessions"):
    check(f"Bash `{c}` allowed", not bash(c))


os.environ["HOME"] = home
import importlib.util                                                      # noqa: E402
_spec = importlib.util.spec_from_file_location("ms", ENGINE)
MS = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(MS)


def mask(text):
    """What the gateway does with a tool result or pasted text."""
    return MS.mask_auto(text, {}, {})


# made-up values, put together at run time so that no secret-shaped string sits in the source
_j = "".join
SECRETS = {"MY_SERVICE_AUTH": _j(["Zx9m", "QwEr", "Ty88", "plUv"]),
           "SLACK_WEBHOOK": _j(["https://hooks.", "slack", ".com/", "services/", "T000/B000/", "QpLmNo", "Fake42"]),
           "PAYMENTS_SIGNING": _j(["wh", "sec", "_", "4kTzR9", "uLmQ2"]),
           "HOME": "/Users/qtester", "LOGNAME": "qtester", "USER": "qtester",
           "CORP_PROXY": _j(["http://", "jdoe", ":", "Winter", "2026", chr(64), "proxy.corp.example", ":8080"])}
KEEP = {"PATH": "/usr/local/bin:/usr/bin:/bin", "TERM": "xterm-256color", "SHELL": "/bin/zsh", "LANG": "en_US.UTF-8",
        "NODE_ENV": "production", "SHLVL": "2", "COLORTERM": "truecolor"}
both = {**SECRETS, **KEEP}
forms = {
    "env": "\n".join(f"{k}={v}" for k, v in both.items()),
    "export -p": "\n".join(f'export {k}="{v}"' for k, v in both.items()),
    "declare -x": "\n".join(f'declare -x {k}="{v}"' for k, v in both.items()),
    "set": "\n".join(f"{k}='{v}'" for k, v in both.items()) + "\nprompt_fn () {\n  echo hi\n}",
}
for name, text in forms.items():
    out = mask(text + "\n")
    left = [k for k, v in SECRETS.items() if v in out]
    check(f"{name}: every value masked except harmless settings", not left, left)
    gone = [k for k, v in KEEP.items() if v not in out]
    check(f"{name}: harmless settings stay readable", not gone, gone)

# the line-by-line masker (dev-server logs, `shushkit-mask --run`) recognizes it too
for name, text in forms.items():
    out = subprocess.run([sys.executable, ENGINE, "--map", os.path.join(home, "s.json")], input=(text + "\n").encode(),
                         capture_output=True, env=dict(os.environ, HOME=home), timeout=60).stdout.decode()
    left = [k for k, v in SECRETS.items() if v in out]
    check(f"stream {name}: every value masked, the first two lines too", not left, left)
    check(f"stream {name}: same number of lines, in order", len(out.splitlines()) == len(text.splitlines()))
    check(f"stream {name}: harmless settings readable", not [k for k, v in KEEP.items() if v not in out])

for text in ("A_X=1\nB_Y=two\nhello there\n", "MODE=fast\n"):
    out = subprocess.run([sys.executable, ENGINE, "--map", os.path.join(home, "s.json")], input=text.encode(),
                         capture_output=True, env=dict(os.environ, HOME=home), timeout=60).stdout.decode()
    check(f"stream: short assignments come out as they were, in order: {text.splitlines()[0]}", out == text, out)

# a couple of assignments in code or a Makefile are not a printed environment
for text in ("CC=gcc\nCFLAGS=-O2 -Wall\n", "MAX_RETRIES=5\nTIMEOUT_MS=3000\nMODE=fast\n"):
    check(f"not an environment, left alone: {text.splitlines()[0]}", mask(text) == text, mask(text))

print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
