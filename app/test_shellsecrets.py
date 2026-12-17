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

# a couple of assignments in code or a Makefile are not a printed environment
for text in ("CC=gcc\nCFLAGS=-O2 -Wall\n", "MAX_RETRIES=5\nTIMEOUT_MS=3000\nMODE=fast\n"):
    check(f"not an environment, left alone: {text.splitlines()[0]}", mask(text) == text, mask(text))

print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
