#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 hcho774
"""Claude Code MessageDisplay hook: show you real names where the AI wrote tokens, and one status line per
turn so you can see that Shushkit is working (or that it isn't).

Changes only what is drawn on your screen. The conversation Claude sees, and the saved transcript, keep
the tokens. Any problem -> print nothing, and the original text is shown."""
import http.client
import json
import os
import re
import sys
import time
import urllib.parse

HOME = os.path.expanduser("~/.shushkit")
STATE = os.path.join(HOME, "sessions.json")
MAP_MOST = 16 << 20                                      # about 30 times its size after a few weeks of use


def _port():
    try:
        with open(os.path.join(HOME, "config.json"), encoding="utf-8") as f:
            cfg = json.load(f)
    except (OSError, ValueError):
        cfg = {}
    return int(os.environ.get("SHUSHKIT_PORT") or (cfg.get("gateway_port") if isinstance(cfg, dict) else 0) or 47615)


def _status(port, sid):
    """The gateway's answer; "refused" if nothing listens on its port; None if it was too slow to say
    (a loaded machine): that is not a stopped gateway, and the user isn't told it is."""
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        c.request("GET", "/shushkit/status?session=" + urllib.parse.quote(sid))
        d = json.loads(c.getresponse().read())
        if d.get("front") and d.get("gateway") == "down":
            return "refused"                             # the front answers for a gateway that isn't running
        return d if d.get("shushkit") else None
    except ConnectionRefusedError:
        return "refused"
    except (OSError, ValueError, http.client.HTTPException):
        return None


def _restart():
    """The gateway stopped: start it again, so the next message goes through."""
    import subprocess
    gw = os.path.join(os.path.dirname(os.path.realpath(__file__)), "shushkit-gateway.py")
    if not os.path.exists(gw):
        gw = os.path.join(HOME, "cli", "shushkit-gateway.py")
    try:
        subprocess.Popen([sys.executable, gw, "ensure"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
    except OSError:
        pass


def _blocked(sid):
    """What the hook refused in this session, by kind (it writes no paths or content)."""
    out = {}
    try:
        with open(os.path.join(HOME, "blocked.jsonl"), encoding="utf-8") as f:
            for ln in f:
                try:
                    e = json.loads(ln)
                except ValueError:
                    continue
                if e.get("session") == sid:
                    out[e.get("kind")] = out.get(e.get("kind"), 0) + 1
    except OSError:
        pass
    return out


def _settings_on(url):
    files = [os.path.expanduser("~/.claude/settings.json")]
    if os.environ.get("CLAUDE_CONFIG_DIR"):
        files.append(os.path.join(os.environ["CLAUDE_CONFIG_DIR"], "settings.json"))
    for p in files:
        try:
            with open(p, encoding="utf-8") as f:
                if (json.load(f).get("env") or {}).get("ANTHROPIC_BASE_URL") == url:
                    return True
        except (OSError, ValueError, AttributeError):
            pass
    return False


def _not_here(url):
    """Why this session is not going through the gateway when Shushkit is on somewhere: its own address is empty or
    another one, or the settings file it reads lacks ours (another app may change a file of its own). "" if none of
    these: then it only started before Shushkit was on, or Shushkit is off."""
    here = os.environ.get("ANTHROPIC_BASE_URL")
    d = os.environ.get("CLAUDE_CONFIG_DIR")
    mine = os.path.join(d, "settings.json") if d else os.path.expanduser("~/.claude/settings.json")
    try:
        with open(mine, encoding="utf-8") as f:
            in_file = (json.load(f).get("env") or {}).get("ANTHROPIC_BASE_URL")
    except (OSError, ValueError, AttributeError):
        in_file = None
    if not _settings_on(url):
        return ""
    if here is not None and not here.strip():
        return "its ANTHROPIC_BASE_URL is empty" + (f" ({mine} sets it to an empty value)." if in_file == "" else ".")
    if here and here != url:
        folder = os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()
        try:
            with open(os.path.join(HOME, "here-off.json"), encoding="utf-8") as f:
                off_here = json.load(f).get(os.path.join(os.path.realpath(folder), ".claude", "settings.local.json"))
        except (OSError, ValueError, AttributeError):
            off_here = None
        if off_here and off_here == here.rstrip("/"):
            return "offhere"                             # off in this folder on purpose
        return f"it sends them to {urllib.parse.urlparse(here).hostname or here}."
    if not here and in_file != url:
        return f"it reads {mine}, which does not send it through Shushkit."
    return ""


def _load():
    try:
        with open(STATE, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(state):
    if len(state) > 300:
        for k in sorted(state, key=lambda k: state[k].get("t", 0))[:len(state) - 300]:
            del state[k]
    os.makedirs(HOME, mode=0o700, exist_ok=True)
    tmp = STATE + f".{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f)
    os.replace(tmp, STATE)


def footer(sid, turn):
    """One line, once per turn: masking is on and working, or this session isn't protected."""
    state = _load()
    me = state.setdefault(sid, {})
    if me.get("turn") == turn:
        return ""
    me["turn"], me["t"] = turn, int(time.time())
    port = _port()
    url = f"http://127.0.0.1:{port}"
    if os.environ.get("ANTHROPIC_BASE_URL") == url:
        st = _status(port, sid)
        if st == "refused":
            _restart()
            line = ("⚠ Shushkit: the gateway isn't answering right now; it is being started again. If your next "
                    "message fails, send it once more.")
        elif not st:
            me.pop("turn", None)                         # too slow to answer: say nothing, try next turn
            line = ""
        else:
            c = st.get("session") or {}
            lv = st.get("level")
            line = (f"🔒 Shushkit{f' level {lv}' if lv is not None else ''} · {c.get('values', 0)} value(s) masked "
                    "in this conversation")
            if c.get("images"):
                line += f" · 🖼 {c['images']} image(s) withheld (`/shushkit:images on` to allow)"
            if c.get("caught"):
                line += f" · 🛡 {c['caught']} caught by the last check"
            b = _blocked(sid)
            if b.get("private"):
                line += f" · ⛔ {b['private']} read(s) of a private folder blocked"
            if b.get("secret"):
                line += f" · 🔑 {b['secret']} secret file read(s) blocked"
            line += " · `/shushkit:show`"
    else:
        first = not me.get("warned")
        me["warned"] = True
        why = _not_here(url)
        if why == "offhere":
            line = ("Shushkit is off in this folder (`shushkit off --here`): this session talks to the AI directly. "
                    "`shushkit on --here` undoes it." if first else "")
        elif why:
            line = ("⚠ Shushkit: this session's requests are NOT going through Shushkit, so files the AI reads and "
                    f"text you paste reach it unmasked: {why}" if first else
                    "⚠ Shushkit: this session is NOT going through Shushkit.")
        elif _settings_on(url):
            line = ("⚠ Shushkit: this session started before the gateway was on, so files the AI reads and text you "
                    "paste reach it unmasked. Open a new session to be fully protected." if first else
                    "⚠ Shushkit: not fully protected in this session. Open a new one.")
        else:
            line = ("⚠ Shushkit: the gateway is off, so files the AI reads and text you paste reach it unmasked "
                    "(logs and .env files are still covered). `/shushkit:on` covers the rest." if first else
                    "⚠ Shushkit: gateway off. `/shushkit:on`")
    _save(state)
    return line


if __name__ == "__main__":
    try:
        data = json.loads(sys.stdin.buffer.read().decode("utf-8"))
        delta = data.get("delta") or ""
        shown = delta
        # The map is read whole: 3 ms at 0.5 MB, 35 ms at 5 MB, 0.35 s at 26 MB. Past MAP_MOST the tokens are
        # shown as they are rather than holding up every message.
        if "⟦" in delta and os.path.getsize(os.path.join(HOME, "stream-map.json")) <= MAP_MOST:
            with open(os.path.join(HOME, "stream-map.json"), encoding="utf-8") as f:
                mapping = json.load(f)
            shown = re.sub(r"⟦[A-Z]+-PII-[0-9a-f]{8}⟧", lambda m: mapping.get(m.group(), m.group()), delta)
        if data.get("final") and data.get("session_id"):
            try:
                note = footer(data["session_id"], data.get("turn_id") or data.get("message_id"))
            except Exception:
                note = ""
            if note:
                shown = shown.rstrip("\n") + "\n\n" + note
        if shown != delta:
            print(json.dumps({"hookSpecificOutput": {"hookEventName": "MessageDisplay", "displayContent": shown}}))
    except Exception:
        pass
