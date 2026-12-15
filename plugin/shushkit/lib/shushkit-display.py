#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 hcho774
"""Claude Code MessageDisplay hook: show you real names where the AI wrote tokens.

Changes only what is drawn on your screen. The conversation Claude sees, and the saved transcript, keep
the tokens. Any problem -> print nothing, and the original text is shown."""
import json
import os
import re
import sys

try:
    delta = json.loads(sys.stdin.buffer.read().decode("utf-8")).get("delta") or ""
    if "⟦" in delta:
        with open(os.path.expanduser("~/.shushkit/stream-map.json"), encoding="utf-8") as f:
            mapping = json.load(f)
        shown = re.sub(r"⟦[A-Z]+-PII-[0-9a-f]{8}⟧", lambda m: mapping.get(m.group(), m.group()), delta)
        if shown != delta:
            print(json.dumps({"hookSpecificOutput": {"hookEventName": "MessageDisplay", "displayContent": shown}}))
except Exception:
    pass
