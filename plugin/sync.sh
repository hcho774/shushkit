#!/usr/bin/env bash
# Keep the distributed plugin's bundled files in sync with the canonical sources.
# The masker, hook and MCP proxy live in app/ (where the tests import them) and the field rules in
# core/; the plugin ships self-contained copies under lib/. Run this after editing any source.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
LIB="$REPO/plugin/shushkit/lib"
cp "$REPO/app/shushkit-mask.py"        "$LIB/shushkit-mask.py"
cp "$REPO/app/hooks/shushkit-pretooluse.py"  "$LIB/shushkit-pretooluse.py"
cp "$REPO/app/hooks/shushkit-setup.py"       "$LIB/shushkit-setup.py"
cp "$REPO/app/shushkit-mcp.py"               "$LIB/shushkit-mcp.py"
cp "$REPO/app/shushkit-gateway.py"           "$LIB/shushkit-gateway.py"
cp "$REPO/app/hooks/shushkit-display.py"     "$LIB/shushkit-display.py"
cp "$REPO/core/mask-rules.json"             "$LIB/mask-rules.json"
cp "$REPO/core/names.txt"                   "$LIB/names.txt"
rm -rf "$LIB/lang" && mkdir -p "$LIB/lang" && cp "$REPO"/core/lang/*.json "$LIB/lang/" && rm -f "$LIB"/lang/*.test.json
echo "synced plugin/shushkit/lib/ from app/ + core/"
