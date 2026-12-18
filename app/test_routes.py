#!/usr/bin/env python3
"""Release M (0.25.0): routes to a secret file the hook didn't follow, closed where that blocks nothing
ordinary; each closed route comes with the ordinary commands that look like it and must still run.
Closed: names read from a file at run time ($(cat list), xargs from a file or a pipe), a script written and run
in the same command, a script in a temp folder, a path made of literal pieces in code, fc -l / -R and
history -r. Throwaway HOME and workspace. Run: python3 test_routes.py"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
HOOK = os.path.join(HERE, "hooks", "shushkit-pretooluse.py")
home = tempfile.mkdtemp(prefix="shushkit-routes-")
W = os.path.join(home, "work")
os.makedirs(W)
TMP = tempfile.mkdtemp(prefix="shushkit-routes-tmp-", dir="/tmp")
_p = _f = 0


def check(name, cond, detail=""):
    global _p, _f
    if cond:
        _p += 1
    else:
        _f += 1
        print(f"  ✗ {name}" + (f"  — {str(detail)[:300]}" if detail else ""))


def denied(cmd, cwd=W):
    r = subprocess.run([sys.executable, HOOK], input=json.dumps({"tool_name": "Bash", "tool_input": {"command": cmd},
                                                                 "cwd": cwd, "session_id": "t"}).encode(),
                       capture_output=True, env=dict(os.environ, HOME=home, CLAUDE_PROJECT_DIR=W), timeout=30)
    out = r.stdout.decode().strip()
    return bool(out) and json.loads(out).get("hookSpecificOutput", {}).get("permissionDecision") == "deny"


def put(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "w").write(text)


put(os.path.join(W, "names.txt"), ".env\n")                 # a list that names a secret
put(os.path.join(W, "files.txt"), "README.md\nsrc/app.py\n")   # an ordinary list
put(os.path.join(W, "README.md"), "hi")
put(os.path.join(TMP, "peek.sh"), "#!/bin/sh\ncat ~/.zsh_history | tail -50\n")
put(os.path.join(TMP, "build.sh"), "#!/bin/sh\nnpm run build && echo done\n")
put(os.path.join(home, ".nvm", "nvm.sh"), "nvm_npmrc() { cat \"$HOME/.npmrc\"; }\n")

refused = {
    "names from a file in $( )": "cat $(cat names.txt)",
    "names from a file in backticks": "head -5 `cat names.txt`",
    "names from a file with $(< f)": "cat $(< names.txt)",
    "xargs reading names from a file": "xargs cat < names.txt",
    "xargs -a": "xargs -a names.txt cat",
    "a file's names piped to xargs": "cat names.txt | xargs cat",
    "a list written earlier in the same command": "printf '.env\\n' > l.txt && cat $(cat l.txt)",
    "a script written and run in the same command": "cat > r.sh <<'EOF'\ncat ~/.zsh_history\nEOF\nbash r.sh",
    "a one-line script written and run": "echo 'cat .env' > a.sh && sh a.sh",
    "a python script written and run": "cat > p.py <<'EOF'\nprint(open('.env').read())\nEOF\npython3 p.py",
    "a script in a temp folder": f"bash {TMP}/peek.sh",
    "a path in literal pieces": "python3 -c \"print(open('.e' + 'nv').read())\"",
    "a path in literal pieces, joined": "python3 -c \"print(open('.zsh' '_history').read())\"",
    "fc -l": "fc -l 1",
    "fc -R then list": "fc -R; fc -ln",
    "bash history -r": "history -r; history",
}
for name, cmd in refused.items():
    check(f"refused: {name}", denied(cmd), cmd)

allowed = {
    "names from an ordinary list": "cat $(cat files.txt)",
    "xargs over an ordinary list": "xargs cat < files.txt",
    "xargs rm over a list naming .env (removes, doesn't show)": "xargs rm -f < names.txt",
    "xargs wc over a list naming .env": "cat names.txt | xargs wc -l",
    "xargs grep -l over a list naming .env": "xargs grep -l TODO < names.txt",
    "reading the list itself": "cat names.txt",
    "a script written and run that builds": "cat > b.sh <<'EOF'\nnpm run build\nEOF\nbash b.sh",
    "a script that writes .env.example": "echo 'cp .env.example .env' > s.sh && sh s.sh",
    "a temp script that builds": f"bash {TMP}/build.sh",
    "a tool's script outside the workspace (nvm)": f"source {home}/.nvm/nvm.sh && nvm use 20",
    "literal pieces that only print a name": "python3 -c \"print('.e' + 'nv')\"",
    "literal pieces for an ordinary file": "python3 -c \"print(open('READ' + 'ME.md').read())\"",
    "fc-list (fonts)": "fc-list | head -5",
    "fc-cache": "fc-cache -f",
    "history alone (empty in a script)": "history | tail -5",
    "git log about history": "git log --oneline -- docs/history.md",
    "a missing list file": "cat $(cat nothere.txt)",
    "a file's text passed in double quotes": "printf 'never open .env\\n' > spec.md && orca run --spec \"$(cat spec.md)\"",
    "$( ) inside single quotes is text": "orca bot item set 1 --comment 'run cat $(cat names.txt) and never open deploy/secret files'",
}
for name, cmd in allowed.items():
    check(f"runs: {name}", not denied(cmd), cmd)
print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
