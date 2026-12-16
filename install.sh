#!/usr/bin/env bash
# Shushkit installer (no-plugin path) — local PII masking for AI coding agents.
#
# Claude Code users: DON'T need this — install the plugin instead (zero shell, zero PATH):
#     /plugin marketplace add hcho774/shushkit
#     /plugin install shushkit
# This script is for other agents (Cursor, etc.) or a manual Claude Code setup. It is intentionally
# light: the masker is ONE stdlib Python file — no venv, no Presidio, no model download, nothing to
# compile. Runs in seconds. Safe to re-run; backs up ~/.claude/settings.json.
#
#   ./install.sh                 # install / update
#   ./install.sh --uninstall     # remove (restores the settings backup)
set -euo pipefail

REPO="$(cd "$(dirname "$0")" && pwd)"
A="$HOME/.shushkit"
BIN="$A/bin"
SETTINGS="$HOME/.claude/settings.json"
HOOK="$BIN/shushkit-pretooluse.py"        # hook + masker live side by side so the hook finds it

say() { printf '  %s\n' "$*"; }

uninstall() {
  python3 "$BIN/shushkit-gateway.py" off --everywhere 2>/dev/null || true     # or Claude Code would call a dead gateway
  python3 "$BIN/shushkit-gateway.py" stop 2>/dev/null || true
  say "removing Shushkit hook from Claude Code settings…"
  if [ -f "$SETTINGS" ]; then
    python3 - "$SETTINGS" <<'PY'
import json, sys
p = sys.argv[1]
try:
    d = json.load(open(p))
except Exception:
    sys.exit(0)
for event, entries in list(d.get("hooks", {}).items()):
    d["hooks"][event] = [e for e in entries
                         if not any("/.shushkit/" in h.get("command", "") for h in e.get("hooks", []))]
json.dump(d, open(p, "w"), indent=2)
PY
  fi
  rm -rf "$A" 2>/dev/null || true
  for d in /opt/homebrew/bin /usr/local/bin "$HOME/.local/bin"; do
    rm -f "$d/shushkit-mask" "$d/shushkit-mcp" "$d/shushkit" 2>/dev/null || true
  done
  say "done. (left ~/.claude/settings.json.shushkit-bak if you want it)"
  exit 0
}
[ "${1:-}" = "--uninstall" ] && uninstall

echo "Shushkit — local PII masking for AI coding agents  (lightweight, no dependencies)"
command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 is required (comes with macOS)."; exit 1; }

# 1) drop the files (masker + hook + MCP proxy + field rules) — stdlib only, nothing to build
say "1/3  installing the masker, hook and MCP proxy…"
mkdir -p "$BIN"
cp "$REPO/app/shushkit-mask.py" "$BIN/shushkit-mask.py"
cp "$REPO/app/shushkit-mcp.py"        "$BIN/shushkit-mcp.py"
cp "$REPO/app/shushkit-gateway.py"    "$BIN/shushkit-gateway.py"
cp "$REPO/app/hooks/shushkit-display.py" "$BIN/shushkit-display.py"
cp "$REPO/core/mask-rules.json"      "$BIN/mask-rules.json"
cp "$REPO/core/names.txt"            "$BIN/names.txt"
cp "$REPO/app/hooks/shushkit-pretooluse.py" "$HOOK"

# 2) convenience commands on PATH: shushkit-mask (… | --unmask) and shushkit-mcp (wrap a DB MCP)
say "2/3  adding the shushkit-mask / shushkit-mcp commands to your PATH…"
for tool in shushkit-mask shushkit-mcp shushkit; do
  script="$tool"; [ "$tool" = shushkit ] && script=shushkit-gateway
  cat > "$BIN/$tool" <<EOF
#!/bin/sh
exec python3 "$BIN/$script.py" "\$@"
EOF
  chmod +x "$BIN/$tool"
done
LINKED=""
for d in /opt/homebrew/bin /usr/local/bin "$HOME/.local/bin"; do
  if [ -d "$d" ] && [ -w "$d" ]; then
    ln -sf "$BIN/shushkit-mask" "$d/shushkit-mask"
    ln -sf "$BIN/shushkit-mcp" "$d/shushkit-mcp"
    ln -sf "$BIN/shushkit" "$d/shushkit"
    LINKED="$d"; break
  fi
done
[ -z "$LINKED" ] && { mkdir -p "$HOME/.local/bin"; \
  ln -sf "$BIN/shushkit-mask" "$HOME/.local/bin/shushkit-mask"; \
  ln -sf "$BIN/shushkit-mcp" "$HOME/.local/bin/shushkit-mcp"; \
  ln -sf "$BIN/shushkit" "$HOME/.local/bin/shushkit"; LINKED="$HOME/.local/bin"; }

# default config (don't clobber an existing one)
[ -f "$A/config.json" ] || cat > "$A/config.json" <<'JSON'
{ "level": "standard", "keep": [], "mask": [], "reversible": true }
JSON

# 3) wire the Claude Code hook (merge into settings.json, with a backup)
say "3/3  wiring the Claude Code hook…"
mkdir -p "$(dirname "$SETTINGS")"
[ -f "$SETTINGS" ] || echo '{}' > "$SETTINGS"
cp "$SETTINGS" "$SETTINGS.shushkit-bak"
python3 - "$SETTINGS" "$HOOK" <<'PY'
import json, sys
p, hook = sys.argv[1], sys.argv[2]
d = json.load(open(p))
cmd = 'python3 "%s"' % hook
hooks = d.setdefault("hooks", {}).setdefault("PreToolUse", [])
mine = [e for e in hooks if isinstance(e, dict)
        and any("shushkit-pretooluse" in h.get("command", "") for h in e.get("hooks", []))]
for e in mine:
    e["matcher"] = "Bash|Monitor|Read|Grep|Glob|Write|Edit|MultiEdit|NotebookEdit"      # update older installs
if not mine:
    hooks.append({"matcher": "Bash|Monitor|Read|Grep|Glob|Write|Edit|MultiEdit|NotebookEdit", "hooks": [{"type": "command", "command": cmd}]})
# real names on screen where the AI wrote tokens; and the gateway, if on, started before the first request
for event, script, args in (("MessageDisplay", "shushkit-display.py", ""),
                            ("SessionStart", "shushkit-gateway.py", " ensure")):
    lst = d["hooks"].setdefault(event, [])
    if not any(script in h.get("command", "") for e in lst if isinstance(e, dict) for h in e.get("hooks", [])):
        lst.append({"hooks": [{"type": "command", "command": 'python3 "%s/%s"%s' % (hook.rsplit("/", 1)[0], script, args)}]})
json.dump(d, open(p, "w"), indent=2)
json.load(open(p))   # validate
PY

echo
echo "  ✓ Shushkit installed (took seconds, no dependencies)."
printf '    masker:  %s/shushkit-mask\n' "$LINKED"
printf '    config:  %s/config.json   (level: standard | strict | off)\n' "$A"
echo
echo "  From here, just develop with your AI agent as usual. When it starts a dev server"
echo "  (yarn start / nest / vite / node …), the hook silently pipes the output through the"
echo "  masker, so the agent only ever sees ⟦tokens⟧ — real names/emails/phones never reach the"
echo "  AI. You still read real values locally:   tail -f /tmp/your.log | shushkit-mask --unmask"
echo
echo "  Also mask DB / browser MCP results: prefix that server's command in your .mcp.json with"
echo '  "shushkit-mcp --", e.g.  "command":"shushkit-mcp","args":["--","npx","-y","@modelcontextprotocol/server-postgres","$URL"]'
echo
echo "  (Prose-heavy masking with NER is optional and NOT installed by default — add later if needed.)"
case ":$PATH:" in *":$LINKED:"*) : ;; *) echo "  NOTE: add $LINKED to your PATH.";; esac
echo "  Open a NEW agent session (or run /hooks) so Claude Code picks up the hook."
