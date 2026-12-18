#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 hcho774
"""Shushkit plugin SessionStart hook — make the CLI available on PATH for plugin-only users.

The PreToolUse hook masks automatically, but the user-facing commands it points at
(`shushkit-mask --unmask`, `--scrub`, and the `shushkit-mcp --` MCP wrap) need the CLI on PATH,
which only install.sh set up. This copies the bundled scripts to ~/.shushkit/cli and drops launcher
shims in a PATH dir, so a plugin install alone is enough. Idempotent and quiet (no stdout, so it
never pollutes the session context); run on every SessionStart but near-instant.
"""
import os
import sys

root = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("CLAUDE_PLUGIN_ROOT", "")
lib = os.path.join(root, "lib")
home = os.path.expanduser("~")
cli = os.path.join(home, ".shushkit", "cli")

try:
    os.makedirs(cli, exist_ok=True)
    import re

    def _release(d):
        """(generation, build time) of the gateway in a folder; an older plugin copy never overwrites a newer one,
        since sessions opened before an update keep running this hook from their old copy."""
        try:
            gw = os.path.join(d, "shushkit-gateway.py")
            m = re.search(r"^GENERATION = (\d+)", open(gw, encoding="utf-8").read(), re.M)
            return (int(m.group(1)) if m else 0, os.path.getmtime(gw))
        except OSError:
            return (-1, 0)

    def _put(src, dst):
        data = open(src, "rb").read()
        if not os.path.exists(dst) or open(dst, "rb").read() != data:
            with open(dst + ".tmp", "wb") as f:
                f.write(data)
            os.replace(dst + ".tmp", dst)                 # never a half-written file
            return True
        return False

    # copy the bundled scripts to a stable location (keeps the CLI fresh across plugin updates), unless a
    # rollback pinned the release (`shushkit rollback forward` lifts it)
    pinned = os.path.exists(os.path.join(home, ".shushkit", "pinned.json"))
    if not pinned and _release(lib)[0] >= 0 and _release(lib) >= _release(cli):
        for fn in ("shushkit-mask.py", "shushkit-mcp.py", "mask-rules.json", "names.txt"):
            if os.path.exists(os.path.join(lib, fn)):
                _put(os.path.join(lib, fn), os.path.join(cli, fn))
        if os.path.isdir(os.path.join(lib, "lang")):
            os.makedirs(os.path.join(cli, "lang"), exist_ok=True)
            for fn in os.listdir(os.path.join(lib, "lang")):
                _put(os.path.join(lib, "lang", fn), os.path.join(cli, "lang", fn))
        _put(os.path.join(lib, "shushkit-gateway.py"), os.path.join(cli, "shushkit-gateway.py"))   # last: it marks the release
    # launcher shims next to the scripts (`shushkit` is the gateway's command)
    tools = {"shushkit-mask": "shushkit-mask", "shushkit-mcp": "shushkit-mcp",
             "shushkit": "shushkit-gateway"}
    for tool, script in tools.items():
        launcher = os.path.join(cli, tool)
        want = f'#!/bin/sh\nexec python3 "{cli}/{script}.py" "$@"\n'
        if tool == "shushkit" and os.path.exists(os.path.join(lib, "shushkit-gateway.py")):
            # `rollback` always runs from this plugin copy: a release rolled back to may not know the command
            want = (f'#!/bin/sh\nif [ "$1" = rollback ] && [ -f "{lib}/shushkit-gateway.py" ]; then\n'
                    f'  exec python3 "{lib}/shushkit-gateway.py" "$@"\nfi\n' + want.split("\n", 1)[1])
        if not os.path.exists(launcher) or open(launcher).read() != want:
            open(launcher, "w").write(want)
            os.chmod(launcher, 0o755)
    # symlink the shims into a PATH dir (first writable wins); fall back to ~/.local/bin
    linked = None
    cands = ["/opt/homebrew/bin", "/usr/local/bin", os.path.join(home, ".local", "bin")]
    for d in cands:
        if os.path.isdir(d) and os.access(d, os.W_OK):
            linked = d
            break
    if linked is None:
        linked = os.path.join(home, ".local", "bin")
        os.makedirs(linked, exist_ok=True)
    for tool in tools:
        dst = os.path.join(linked, tool)
        tgt = os.path.join(cli, tool)
        if not (os.path.islink(dst) and os.readlink(dst) == tgt):
            try:
                if os.path.lexists(dst):
                    old = os.readlink(dst) if os.path.islink(dst) else None
                    # another home's working Shushkit (or a file that isn't ours): leave it alone
                    if old is None or (os.path.exists(old) and not old.startswith(home + os.sep)):
                        continue
                    os.remove(dst)
                os.symlink(tgt, dst)
            except OSError:
                pass
except OSError:
    pass   # never break session start over CLI convenience

import json
import subprocess

try:
    event = json.loads(sys.stdin.read() or "{}") if not sys.stdin.isatty() else {}
except (OSError, ValueError):
    event = {}


def gateway(*args):
    try:
        return subprocess.run([sys.executable, os.path.join(cli, "shushkit-gateway.py"), *args], stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=20).stdout.strip()
    except Exception:
        return ""


# the first time the plugin runs, turn the gateway on for new sessions (once: `shushkit off` is respected)
note = None
if gateway("auto-on") == "on":
    note = ("Shushkit turned its gateway on: from your next Claude Code session, everything sent to the model is "
            "masked, including files and pasted text. Remote Control and /feedback are unavailable while it is on; "
            "`shushkit off` undoes it. Check it any time with `shushkit test`.")

# if Claude Code is set to go through the gateway, make sure it's up before the first request
gateway("ensure")

# remember where Claude Code lists this plugin, so the gateway can turn itself off if it is removed
try:
    lists = {os.path.join(os.path.expanduser("~/.claude"), "plugins", "installed_plugins.json")}
    if os.environ.get("CLAUDE_CONFIG_DIR"):
        lists.add(os.path.join(os.environ["CLAUDE_CONFIG_DIR"], "plugins", "installed_plugins.json"))
    pj = os.path.join(home, ".shushkit", "plugin.json")
    try:
        with open(pj, encoding="utf-8") as f:
            lists |= set(json.load(f).get("installed_lists") or [])
    except (OSError, ValueError, AttributeError):
        pass
    lists = sorted(p for p in lists if os.path.exists(p))
    if lists:
        with open(pj, "w", encoding="utf-8") as f:
            json.dump({"installed_lists": lists}, f)
except Exception:
    pass

# this session was started before the gateway was on: say so now, not after the first leak
if gateway("session") == "unprotected" or (note and gateway("session") != "protected"):
    note = (note + " " if note else "") + ("This session started before that, so files the AI reads and text you "
                                           "paste are not masked in it. Open a new session to be fully protected.")

if note:                                               # to you, not to the model
    print(json.dumps({"systemMessage": note}))
