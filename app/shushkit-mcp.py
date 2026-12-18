#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 hcho774
"""shushkit-mcp — a transparent MCP masking proxy (Shushkit for coding agents, channel #2).

Put it in front of ANY stdio MCP server (postgres, playwright, filesystem, …). It relays JSON-RPC
both ways unchanged, EXCEPT it masks PII in tool-call / resource-read RESULTS before they reach the
agent — so DB rows, scraped pages and file contents arrive at the AI platform as ⟦tokens⟧, never
real names/emails/phones. The hook (channel #1) already covers terminal/log stdout; this covers the
MCP tool-result channel the hook can't see (an agent querying your prod DB via a Postgres MCP).

Tokens are the SAME content-keyed scheme as the rest of Shushkit, so "Maria Hernandez" in a DB row
masks to the exact token it gets in your logs — events correlate across channels. The token->value
map stays local (~/.shushkit/stream-map.json) so only you can unmask.

Wrap your existing MCP by prefixing its command with `shushkit-mcp --`:

  BEFORE  "postgres": {"command":"npx","args":["-y","@modelcontextprotocol/server-postgres","$URL"]}
  AFTER   "postgres": {"command":"shushkit-mcp",
                       "args":["--","npx","-y","@modelcontextprotocol/server-postgres","$URL"]}

Everything after `--` is the real downstream server; shushkit-mcp spawns it and proxies it.

Zero dependencies (stdlib only). Honors ~/.shushkit/config.json / .shushkit.json (level, keep, mask):
masks DB-style JSON by DEFAULT-DENY field policy (keep dates/amounts/counts/status/descriptive
names; mask identities, ids, emails, free text), and free-text results with regex + field detection.
"""
import base64
import importlib.util
import json
import os
import subprocess
import sys
import threading
import time

_HERE = os.path.dirname(os.path.realpath(__file__))


def _find(name, extra=()):
    for d in (_HERE, os.path.join(_HERE, ".."), os.path.join(_HERE, "..", "app"),
              os.path.join(_HERE, "..", "core")) + tuple(os.path.join(_HERE, e) for e in extra):
        p = os.path.normpath(os.path.join(d, name))
        if os.path.exists(p):
            return p
    return None


def _load_masker():
    p = _find("shushkit-mask.py")
    if not p:
        sys.stderr.write("shushkit-mcp: cannot find shushkit-mask.py (shared engine)\n")
        sys.exit(2)
    spec = importlib.util.spec_from_file_location("shushkit_mask", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


MS = _load_masker()        # the one detection engine: fields, tables, patterns, names, tokens


def _mask_strings(obj, text, raw=("uri", "name", "type", "mimeType", "role", "method", "id", "jsonrpc")):
    """Mask every string, as plain text, except protocol fields."""
    if isinstance(obj, str):
        return text(obj)
    if isinstance(obj, list):
        return [_mask_strings(v, text) for v in obj]
    if isinstance(obj, dict):
        return {k: v if k in raw else _mask_strings(v, text) for k, v in obj.items()}
    return obj


def _mask_content(b, block_text, text):
    """One content block, or a resource: JSON text by field, other strings as text, images left alone."""
    if not isinstance(b, dict):
        return _mask_strings(b, text)
    out = {}
    for k, v in b.items():
        if k == "text" and isinstance(v, str):
            out[k] = block_text(v)
        elif k in ("resource", "content") and isinstance(v, (dict, list)):
            out[k] = [_mask_content(x, block_text, text) for x in v] if isinstance(v, list) else _mask_content(v, block_text, text)
        elif k == "data":
            out[k] = v                                  # image / audio bytes
        elif k == "blob" and isinstance(v, str):
            try:                                        # a text file sent as base64
                plain = base64.b64decode(v, validate=True).decode("utf-8")
                out[k] = base64.b64encode(block_text(plain).encode("utf-8")).decode()
            except ValueError:
                out[k] = v
        else:
            out[k] = v if k in ("uri", "name", "type", "mimeType", "role") else _mask_strings(v, text)
    return out


# replies that describe the server itself; the agent needs them exactly as they are
_PROTOCOL = {"initialize", "ping", "tools/list", "logging/setLevel", "resources/templates/list", "prompts/list"}


def _mask_result(result, mapping, rev, keep_res, mask_res):
    block_text = lambda t: MS.mask_block(t, mapping, rev, mask_res, keep_res)
    text = lambda t: MS.mask_text(t, mapping, rev, mask_res, keep_res)
    if not isinstance(result, dict):
        return _mask_strings(result, text)
    out = {}
    for k, v in result.items():
        if k in ("content", "contents", "messages") and isinstance(v, list):
            out[k] = [_mask_content(b, block_text, text) for b in v]
        elif k == "structuredContent" and isinstance(v, (dict, list)):
            out[k] = MS.mask_json(v, mapping, rev, mask_res, keep_res)
        else:
            out[k] = _mask_strings(v, text)
    return out


def _decoys_check(name, text):
    """Planted decoys (`shushkit decoy new`): went out masked or in the clear? Id, kind and server only."""
    home = os.path.expanduser("~/.shushkit")
    try:
        with open(os.path.join(home, "decoys.json"), encoding="utf-8") as f:
            ppl = json.load(f).get("people") or []
    except (OSError, ValueError):
        return
    import time
    lines = []
    for p in ppl:
        for k in ("name", "email", "phone", "address", "ssn", "card"):
            v = p.get(k)
            if not v:
                continue
            forms = {v, v.replace(" ", "")} if k == "card" else {v}
            clear = any(x in text for x in forms)
            masked = not clear and any(MS._digest(x, i) in text for x in forms for i in range(3))
            if clear or masked:
                lines.append(json.dumps({"t": int(time.time()), "id": p.get("id"), "kind": k,
                                         "outcome": "missed" if clear else "masked", "path": "MCP",
                                         "tool": "mcp:" + name}) + "\n")
    if lines:
        fd = os.open(os.path.join(home, "decoy.jsonl"), os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        try:
            os.write(fd, "".join(lines).encode())
        finally:
            os.close(fd)


def _record(name, method, out, withheld=False):
    """So you can see it work (`shushkit show`, `shushkit mcp`): the masked result, never the original."""
    try:
        home = os.path.expanduser("~/.shushkit")
        os.makedirs(home, mode=0o700, exist_ok=True)
        path = os.path.join(home, "sent.jsonl")
        text = "[Shushkit withheld this result: it could not be masked]" if withheld else out[:20000]
        if not withheld:
            _decoys_check(name, out)
        line = json.dumps({"t": int(time.time()), "conv": "mcp:" + name, "model": "MCP · " + name, "turn": method,
                           "blocks": [{"role": f"{method} result", "text": text}], "withheld": withheld},
                          ensure_ascii=False) + "\n"
        fd = os.open(path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        try:
            os.write(fd, line.encode("utf-8", "surrogatepass"))
        finally:
            os.close(fd)
    except OSError:
        pass


def _pump(src, dst):
    for chunk in iter(lambda: src.readline(), b""):
        dst.write(chunk)
        dst.flush()


# ── secrets kept in the macOS keychain (shushkit mcp protect --keychain): references resolved at start ──
REF = "shushkit-keychain:"


def _keychain_get(service):
    cmd = ["security", "find-generic-password", "-s", service, "-w"]
    if os.environ.get("SHUSHKIT_KEYCHAIN"):
        cmd.append(os.environ["SHUSHKIT_KEYCHAIN"])
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout.rstrip("\n") if r.returncode == 0 else None


def _resolve(v):
    if not isinstance(v, str) or REF not in v:
        return v
    i = v.index(REF)
    got = _keychain_get(v[i + len(REF):])
    if got is None:
        sys.stderr.write(f"shushkit-mcp: {v[i:]} is not in the keychain\n")
        return v
    return v[:i] + got


def resolve_env(env):
    return {k: _resolve(v) for k, v in env.items()}


def resolve_args(args):
    return [_resolve(a) for a in args]


def main():
    args = sys.argv[1:]
    down = args[args.index("--") + 1:] if "--" in args else args
    head = args[:args.index("--")] if "--" in args else []
    name = head[head.index("--name") + 1] if "--name" in head[:-1] else os.path.basename(down[0]) if down else "mcp"
    if not down:
        sys.stderr.write("shushkit-mcp: usage: shushkit-mcp -- <downstream mcp command ...>\n")
        sys.exit(2)

    cfg = MS._load_config([])
    rec = cfg.get("record", True)
    level = cfg.get("level", "standard")
    reversible = cfg.get("reversible", True)
    mask_res, keep_res = MS.setup(cfg, level)

    proc = subprocess.Popen(resolve_args(down), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=sys.stderr,
                            env=resolve_env(dict(os.environ)))

    def _pump_close(src, dst):                   # relay then signal EOF so the child can exit
        _pump(src, dst)
        try:
            dst.close()
        except OSError:
            pass

    if MS.tier(level) == 0:                           # pure passthrough, no parsing
        threading.Thread(target=_pump_close, args=(sys.stdin.buffer, proc.stdin), daemon=True).start()
        _pump(proc.stdout, sys.stdout.buffer)
        sys.exit(proc.wait())

    mp = os.path.expanduser("~/.shushkit/stream-map.json")
    mapping, rev = MS._load_map(mp)
    pending = {}                                  # json-rpc id -> method (tools/call | resources/read)

    def upstream():                               # agent -> downstream: note which ids are tool calls
        for raw in iter(sys.stdin.buffer.readline, b""):
            try:
                msg = json.loads(raw)
                for q in msg if isinstance(msg, list) else [msg]:
                    if isinstance(q, dict) and "method" in q and "id" in q:
                        pending[str(q["id"])] = q["method"]
            except (ValueError, TypeError):
                pass
            proc.stdin.write(raw)
            proc.stdin.flush()
        try:
            proc.stdin.close()
        except OSError:
            pass

    threading.Thread(target=upstream, daemon=True).start()

    text = lambda t: MS.mask_text(t, mapping, rev, mask_res, keep_res)

    def one(msg):                                 # a single message from the server
        if not isinstance(msg, dict):
            return _mask_strings(msg, text)
        if "method" in msg:                       # a notification, or a request to the agent (sampling, elicitation)
            return {**msg, "params": _mask_strings(msg["params"], text)} if "params" in msg else msg
        asked = pending.pop(str(msg.get("id")), None)
        msg["_asked"] = asked
        if "error" in msg:                        # "duplicate entry 'maria@…' for key …"
            msg = {**msg, "error": _mask_strings(msg["error"], text)}
        if "result" in msg and asked not in _PROTOCOL:
            msg = {**msg, "result": _mask_result(msg["result"], mapping, rev, keep_res, mask_res)}
        msg.pop("_asked", None)
        if rec and asked and asked not in _PROTOCOL:
            _record(name, asked, json.dumps(msg.get("result", msg.get("error")), ensure_ascii=False))
        return msg

    for raw in iter(proc.stdout.readline, b""):   # downstream -> agent
        before, msg = len(mapping), None
        try:
            line = raw.decode("utf-8", "replace")
            try:
                msg = json.loads(line)
            except ValueError:                    # stray output, not a message
                out = text(line.rstrip("\r\n")) + "\n"
            else:
                out = json.dumps([one(m) for m in msg] if isinstance(msg, list) else one(msg), ensure_ascii=False) + "\n"
            out = out.encode("utf-8", "replace")
        except Exception as e:                    # fail closed: never forward a result we couldn't mask
            sys.stderr.write(f"shushkit-mcp: withheld a result that could not be masked ({type(e).__name__})\n")
            if rec:
                _record(name, "result", "", withheld=True)
            if not (isinstance(msg, dict) and "id" in msg):
                continue
            out = (json.dumps({"jsonrpc": "2.0", "id": msg["id"], "error": {
                "code": -32603, "message": "Shushkit withheld this result: it could not be masked."}}) + "\n").encode()
        if reversible and len(mapping) != before:
            MS._save_map(mp, mapping)
        sys.stdout.buffer.write(out)
        sys.stdout.buffer.flush()
    sys.exit(proc.wait())


if __name__ == "__main__":
    main()
