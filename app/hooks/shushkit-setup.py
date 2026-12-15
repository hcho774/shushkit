#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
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
    # copy the bundled scripts to a stable location (keeps the CLI fresh across plugin updates)
    for fn in ("shushkit-mask.py", "shushkit-mcp.py", "shushkit-gateway.py", "mask-rules.json",
               "names.txt"):
        src = os.path.join(lib, fn)
        if os.path.exists(src):
            data = open(src, "rb").read()
            dst = os.path.join(cli, fn)
            if not os.path.exists(dst) or open(dst, "rb").read() != data:
                open(dst, "wb").write(data)
    # launcher shims next to the scripts (`shushkit` is the gateway's command)
    tools = {"shushkit-mask": "shushkit-mask", "shushkit-mcp": "shushkit-mcp",
             "shushkit": "shushkit-gateway"}
    for tool, script in tools.items():
        launcher = os.path.join(cli, tool)
        want = f'#!/bin/sh\nexec python3 "{cli}/{script}.py" "$@"\n'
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
                    os.remove(dst)
                os.symlink(tgt, dst)
            except OSError:
                pass
except OSError:
    pass   # never break session start over CLI convenience

# if Claude Code is set to go through the gateway, make sure it's up before the first request
try:
    import subprocess
    subprocess.run([sys.executable, os.path.join(cli, "shushkit-gateway.py"), "ensure"], stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
except Exception:
    pass
