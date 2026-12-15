#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 hcho774
"""shushkit — the local gateway: one door that everything passes before it reaches the AI.

The hooks and the MCP proxy each watch one path. Prompts you paste, files you attach with @, CLAUDE.md,
output of failed commands and plain `curl` results don't pass any of them — but they all end up in the
request Claude Code sends to the model. This gateway sits on that request:

    Claude Code ──▶ 127.0.0.1 (mask text, withhold images) ──▶ api.anthropic.com
                ◀────────── reply, passed through untouched ◀──

It holds no credentials: your own login or API key is forwarded as is. It listens on this computer only.

    shushkit run [claude args…]   one Claude Code session through the gateway (try this first)
    shushkit on | off             every new Claude Code session, via ~/.claude/settings.json (backed up)
    shushkit on --here            only sessions in this project folder (.claude/settings.local.json);
                                   also `off --here`. Works in apps that run Claude Code for you.
    shushkit off --everywhere     every file `on` ever changed
    shushkit status               is it on, is it running, what has it masked (counts only)
    shushkit serve                run in the foreground

How a conversation stays consistent: Claude Code resends the whole history every turn, and the API
checks that earlier turns haven't changed. So each piece of text is masked once and the result is
remembered (keyed by an HMAC of the original; only masked text is stored), and whatever the model itself
wrote is sent back exactly as it wrote it.

If something can't be masked the request is refused, never sent raw. Zero dependencies.
"""
import base64
import hashlib
import hmac
import http.client
import http.server
import importlib.util
import json
import os
import shutil
import signal
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request

_HERE = os.path.dirname(os.path.realpath(__file__))
HOME = os.path.expanduser("~/.shushkit")
DEFAULT_PORT = 47615
UPSTREAM = "https://api.anthropic.com"


def _load_engine():
    for d in (_HERE, os.path.join(_HERE, "..", "app")):
        p = os.path.join(d, "shushkit-mask.py")
        if os.path.exists(p):
            spec = importlib.util.spec_from_file_location("shushkit_mask", p)
            m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(m)
            h = hashlib.sha256()                         # everything that decides what gets masked
            for part in (p, os.path.realpath(__file__), m._find("names.txt"), m._find("mask-rules.json")):
                if part:
                    with open(part, "rb") as f:
                        h.update(f.read())
            m.FINGERPRINT = h.hexdigest()
            return m
    sys.exit("shushkit: cannot find shushkit-mask.py (the masking engine)")


MS = _load_engine()


CONFIG = os.path.join(HOME, "config.json")


def _global_config(strict=False):
    """Only ~/.shushkit/config.json: one gateway serves every project. strict: a file we can't read is an
    error, because ignoring it would silently drop the user's own masking rules."""
    try:
        with open(CONFIG, encoding="utf-8") as f:
            cfg = json.load(f)
        if not isinstance(cfg, dict):
            raise ValueError("it must be a JSON object")
        for k in ("mask", "keep"):
            for p in MS._as_list(cfg.get(k)):
                MS.re.compile(p)
        return cfg
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, TypeError, MS.re.error) as e:
        if strict:
            raise ValueError(f"fix ~/.shushkit/config.json first ({e})") from None
        return {}


def _port(cfg=None):
    return int(os.environ.get("SHUSHKIT_PORT") or (cfg or _global_config()).get("gateway_port") or DEFAULT_PORT)


def _self_identity():
    """Your own git name and email are not a customer's: the agent needs them to write commits."""
    out = []
    for k in ("user.email", "user.name"):
        try:
            v = subprocess.run(["git", "config", "--global", k], capture_output=True, text=True, timeout=5).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            v = ""
        if len(v) > 2:
            out.append(v)
    return out


# ───────────────────────── masking a request ─────────────────────────
IMAGE_NOTE = ("[Shushkit withheld this {what}: text inside it can't be masked. Ask the user to describe it or paste "
              "the relevant text. The user can allow images with \"allow_images\": true in ~/.shushkit/config.json.]")
# so the model works with tokens instead of asking for the "missing" value
TOKEN_NOTE = ("Personal data in this conversation is replaced, before it reaches you, by tokens such as "
              "\u27e6ENTITY-PII-xxxxxxxx\u27e7. Treat a token as the value itself: the same token is always the same value, "
              "and two tokens are two different values. When you mean that person, address or number, write its token "
              "exactly as it appears, in replies and in file edits; the user sees the real value on their screen. Don't "
              "point out that it is masked, don't ask for the original and don't try to recover it.")
# never text to mask: identifiers, protocol fields, and what the API itself signed or encrypted
_RAW_KEYS = {"type", "id", "tool_use_id", "name", "tool_name", "signature", "cache_control", "media_type", "role",
             "encrypted_content", "encrypted_index", "file_id", "citations", "output_config", "caller"}
_MODEL_ONLY = {"thinking", "redacted_thinking", "server_tool_use", "web_search_tool_result",
               "web_fetch_tool_result", "code_execution_tool_result", "compaction", "fallback"}


_WRITERS = {"Edit", "Write", "MultiEdit", "NotebookEdit"}
_FILE_TOOLS = _WRITERS | {"Read", "Grep", "Glob"}


class Masker:
    def __init__(self, cfg, path=None, identity=None):
        self.cfg = cfg
        self.level = cfg.get("level", "standard")
        self.mask_res, self.keep_res = MS.setup(cfg, self.level)
        self.identity = _self_identity() if identity is None else identity
        self.keep_res = self.keep_res + [MS.re.compile(r"^" + MS.re.escape(v) + r"$", MS.re.I) for v in self.identity]
        self.allow_images = bool(cfg.get("allow_images"))
        self.map_path = os.path.join(HOME, "stream-map.json")
        self.mapping, _ = MS._load_map(self.map_path)
        self.lock = threading.RLock()
        self.masked_values = self.images = 0
        fp = MS.FINGERPRINT + json.dumps(cfg, sort_keys=True) + repr(self.identity)
        self.salt = hmac.new(MS._key(), fp.encode(), hashlib.sha256).digest()
        self.reversible = cfg.get("reversible", True)
        self.saved = len(self.mapping)
        path = path or os.path.join(HOME, "gateway.db")
        if self.reversible:
            os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
            os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
        else:
            path = ":memory:"                        # nothing on disk may outlive the map
        self.db = sqlite3.connect(path, check_same_thread=False, timeout=10)
        self.db.execute("pragma journal_mode=wal")
        self.db.execute("create table if not exists memo (k blob primary key, v text, t integer)")
        self.db.execute("delete from memo where t < ?", (int(time.time()) - 60 * 86400,))
        # values learned so far are recognised anywhere, but only those this engine version found itself:
        # a word an older version masked by mistake must not stay masked for ever
        self.db.execute("create table if not exists known (tok text, fp blob, primary key (tok, fp))")
        self.db.execute("delete from known where fp != ?", (self.salt,))
        self.rev = {self.mapping[t]: t for (t,) in self.db.execute("select tok from known") if t in self.mapping}
        self.db.commit()
        self.hot = {}

    # one piece of text -> always the same masked text
    def _k(self, kind, text):
        return hmac.new(self.salt, (kind + "\0" + text).encode("utf-8", "surrogatepass"), hashlib.sha256).digest()

    def _get(self, k):
        if k in self.hot:
            return self.hot[k]
        row = self.db.execute("select v from memo where k=?", (k,)).fetchone()
        if row:
            self.hot[k] = row[0]
            self.db.execute("update memo set t=? where k=? and t<?", (int(time.time()), k, int(time.time()) - 86400))
        return row[0] if row else None

    def _put(self, k, v):
        if len(self.hot) > 50000:
            self.hot.clear()
        self.hot[k] = v
        self.db.execute("insert or replace into memo values (?,?,?)", (k, v, int(time.time())))

    def text(self, t):
        if not t or not t.strip():
            return t
        k = self._k("t", t)
        got = self._get(k)
        if got is None:
            before, known = len(self.mapping), len(self.rev)
            got = MS.mask_auto(t, self.mapping, self.rev, self.mask_res, self.keep_res)
            self.masked_values += len(self.mapping) - before
            if len(self.rev) > known:
                self.db.executemany("insert or ignore into known values (?,?)",
                                    [(v, self.salt) for v in list(self.rev.values())[known:]])
            # unchanged text is remembered as a marker: the memo never holds raw text
            self._put(k, "\0same" if got == t else got)
        return t if got == "\0same" else got

    @staticmethod
    def _mk(kind, value):
        """Key for something the model wrote. Unlike masked text it doesn't depend on config or version."""
        return hmac.new(MS._key(), (f"m{kind}\0{value}").encode("utf-8", "surrogatepass"), hashlib.sha256).digest()

    def remember_model(self, kind, value, original="\0model"):
        """The model wrote this; send it back as is next time (`original`: what it wrote, if we changed it)."""
        with self.lock:
            self._put(self._mk(kind, value), original)
            self.db.commit()

    def _from_model(self, kind, value):
        return self._get(self._mk(kind, value))

    def restore_args(self, name, args):
        """The agent read a file masked and now edits it: put that file's own values back, so a token never
        replaces your data. Only values already in that very file are restored, and only for tools that
        write to it — real data is never copied anywhere new. A masked folder or file name is restored if
        such a path exists."""
        if name not in _FILE_TOOLS or not isinstance(args, dict) or "⟦" not in json.dumps(args, ensure_ascii=False):
            return args
        with self.lock:
            real = lambda m: self.mapping.get(m.group(), m.group())
            out = dict(args)
            for k in ("file_path", "path", "notebook_path"):
                if isinstance(out.get(k), str):
                    p = MS.TOKEN_RE.sub(real, out[k])
                    if os.path.exists(p):
                        out[k] = p
            if name in _WRITERS:
                try:
                    with open(out.get("file_path") or out.get("notebook_path") or "", encoding="utf-8", newline="") as f:
                        now = f.read()
                except (OSError, ValueError):
                    return out

                def back(m):
                    v = self.mapping.get(m.group())
                    if not v or m.group() in now:
                        return m.group()
                    u, a = json.dumps(v, ensure_ascii=False)[1:-1], json.dumps(v)[1:-1]
                    up = MS.re.sub(r"\\u[0-9a-f]{4}", lambda h: "\\u" + h.group()[2:].upper(), a)
                    # as it is written in that file: plain, or escaped the way its JSON does it
                    return next((x for x in (v, u, a, up, u.replace("/", "\\/")) if x in now), m.group())

                def walk(o):
                    if isinstance(o, str):
                        return MS.TOKEN_RE.sub(back, o)
                    if isinstance(o, list):
                        return [walk(x) for x in o]
                    return {k: walk(v) for k, v in o.items()} if isinstance(o, dict) else o
                out = {k: v if k in ("file_path", "notebook_path") else walk(v) for k, v in out.items()}
            return out

    def _any(self, o):
        if isinstance(o, str):
            return self.text(o)
        if isinstance(o, list):
            return [self._any(x) for x in o]
        if isinstance(o, dict):
            if o.get("type") in ("image", "document") and isinstance(o.get("source"), dict):
                return self.block(o, "user")             # at any depth
            return {k: v if k in _RAW_KEYS else self._any(v) for k, v in o.items()}
        return o

    def _input(self, o):
        """Tool arguments have no protocol fields: every string in them is content."""
        if isinstance(o, dict):
            return {k: self._input(v) for k, v in o.items()}
        return [self._input(v) for v in o] if isinstance(o, list) else self._any(o)

    def _binary(self, what):
        self.images += 1
        return {"type": "text", "text": IMAGE_NOTE.format(what=what)}

    def block(self, b, role):
        if not isinstance(b, dict):
            return self._any(b)
        t = b.get("type")
        src = b.get("source") if isinstance(b.get("source"), dict) else {}
        if t == "image" or (t == "document" and src.get("type") not in ("text", "content")):
            if self.allow_images:
                return b
            note = self._binary("image" if t == "image" else "PDF or document")
            if "cache_control" in b:
                note["cache_control"] = b["cache_control"]
            return note
        if role == "assistant":
            if t in _MODEL_ONLY:
                return b
            if t == "text" and self._from_model("text", b.get("text", "")):
                return b
            if t in ("tool_use", "mcp_tool_use"):
                given = b.get("input")
                wrote = self._from_model("id", b.get("id"))      # arguments we put real values into
                if wrote:
                    first = json.loads(wrote)
                    extra = {k: self._input(v) for k, v in given.items() if k not in first} if isinstance(given, dict) else {}
                    return {**b, "input": {**first, **extra}}
                if self._from_model("tool", _canon(given)):
                    return b
                return {**b, "input": self._input(b.get("input"))}
        if t == "document":
            return {k: v if k in ("type", "cache_control") else
                    {**src, **{x: self._any(src[x]) for x in ("data", "content") if x in src}} if k == "source" else self._any(v)
                    for k, v in b.items()}
        return self._any(b)

    def _schema(self, o):
        """Tool schemas are protocol, except the prose in them."""
        if isinstance(o, dict):
            return {k: self.text(v) if k == "description" and isinstance(v, str) else self._schema(v) for k, v in o.items()}
        return [self._schema(v) for v in o] if isinstance(o, list) else o

    def _content(self, c, role):
        if isinstance(c, str):
            return c if role == "assistant" and self._from_model("text", c) else self.text(c)
        if isinstance(c, list):
            return [self.block(b, role) for b in c]
        raise TypeError("content")                       # not a shape we know: refuse

    def request(self, body):
        """Mask a Messages API request body (returns a new one)."""
        with self.lock:
            try:
                out = dict(body)
                if isinstance(body.get("system"), list):  # the attribution block must arrive byte for byte
                    out["system"] = [b if isinstance(b, dict) and str(b.get("text", "")).startswith("x-anthropic-")
                                     else self.block(b, "system") for b in body["system"]]
                    if body.get("tools"):            # last, so nothing before it moves; always, so it never changes
                        out["system"].append({"type": "text", "text": TOKEN_NOTE})
                elif "system" in body:
                    out["system"] = self._content(body["system"], "system")
                if "messages" in body:
                    if not isinstance(body["messages"], list) or not all(isinstance(m, dict) for m in body["messages"]):
                        raise TypeError("messages")
                    out["messages"] = [{k: self._content(v, m.get("role")) if k == "content" else v if k in _RAW_KEYS
                                        else self._any(v) for k, v in m.items()} for m in body["messages"]]
                if isinstance(body.get("tools"), list):
                    out["tools"] = self._schema(body["tools"])
                return out
            finally:                                     # also when refused: no token may exist without its map entry
                if len(self.mapping) != self.saved and self.reversible:
                    MS._save_map(self.map_path, self.mapping)
                    self.saved = len(self.mapping)
                self.db.commit()


def _canon(o):
    return json.dumps(o, sort_keys=True, ensure_ascii=False)


class Reply:
    """The reply on its way back. Everything passes through byte for byte as it arrives; we only note what
    the model wrote, and hold back the arguments of a file edit until they're complete so the file's real
    values can be put back (see Masker.restore_args)."""

    def __init__(self, masker):
        self.m, self.buf, self.blocks, self.pinged = masker, b"", {}, 0.0

    def feed(self, chunk):
        self.buf += chunk
        out = []
        while True:
            ends = [i + len(sep) for sep in (b"\n\n", b"\r\n\r\n") for i in [self.buf.find(sep)] if i >= 0]
            if not ends:
                return b"".join(out)
            ev, self.buf = self.buf[:min(ends)], self.buf[min(ends):]
            out.append(self.event(ev))

    def end(self):
        rest, self.buf = self.buf, b""
        return rest

    def event(self, raw):
        try:
            ev = json.loads(b"".join(ln[5:] for ln in raw.splitlines() if ln.startswith(b"data:")))
            t, i = ev.get("type"), ev.get("index")
        except (ValueError, AttributeError):
            return raw
        if t == "content_block_start":
            b = ev.get("content_block") or {}
            self.blocks[i] = [b, [], [] if b.get("type") == "tool_use" and b.get("name") in _FILE_TOOLS else None]
        elif t == "content_block_delta" and i in self.blocks:
            d = ev.get("delta") or {}
            b, parts, held = self.blocks[i]
            parts.append(d.get("text") or d.get("partial_json") or "")
            if held is not None:
                held.append(raw)
                if time.time() - self.pinged < 5:
                    return b""
                self.pinged = time.time()              # a long Write: let the client know we're alive
                return b'event: ping\ndata: {"type": "ping"}\n\n'
        elif t == "content_block_stop" and i in self.blocks:
            b, parts, held = self.blocks.pop(i)
            new = self.learn(b, "".join(parts))
            if held is not None and new is None:
                return b"".join(held) + raw
            if new is not None:
                d = {"type": "content_block_delta", "index": i,
                     "delta": {"type": "input_json_delta", "partial_json": json.dumps(new, ensure_ascii=False)}}
                return b"event: content_block_delta\ndata: " + json.dumps(d).encode() + b"\n\n" + raw
        return raw

    def learn(self, b, streamed=None):
        """Note a finished block. Returns new tool arguments if they were restored, else None."""
        if b.get("type") == "text":
            self.m.remember_model("text", (b.get("text") or "") + (streamed or ""))
        elif b.get("type") in ("tool_use", "mcp_tool_use"):
            try:
                args = json.loads(streamed) if streamed else b.get("input") or {}
            except ValueError:
                return None
            new = self.m.restore_args(b.get("name"), args)
            if new != args:
                self.m.remember_model("id", b.get("id"), json.dumps(args, ensure_ascii=False))
                return new
            self.m.remember_model("tool", _canon(args))
        return None

    def whole(self, raw):
        """A reply that wasn't streamed."""
        try:
            d = json.loads(raw)
            changed = False
            for b in d.get("content") or []:
                new = self.learn(b)
                if new is not None:
                    b["input"], changed = new, True
            return json.dumps(d, ensure_ascii=False).encode() if changed else raw
        except (ValueError, AttributeError):
            return raw


# ───────────────────────── HTTP ─────────────────────────
_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding",
        "upgrade", "host", "content-length", "accept-encoding", "proxy-connection", "expect"}


def _tls():
    ctx = ssl.create_default_context()
    if not ctx.cert_store_stats().get("x509_ca"):        # python.org builds ship without certificates
        for p in ("/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt"):
            if os.path.exists(p):
                ctx.load_verify_locations(p)
                break
    extra = os.environ.get("NODE_EXTRA_CA_CERTS") or os.environ.get("SSL_CERT_FILE")
    if extra and os.path.exists(extra):
        ctx.load_verify_locations(extra)
    return ctx


def _connect(url, tls):
    host, port = url.hostname, url.port or (443 if url.scheme == "https" else 80)
    proxy = None if urllib.request.proxy_bypass(host) else urllib.request.getproxies().get(url.scheme)
    mk = (lambda h, p: http.client.HTTPSConnection(h, p, timeout=600, context=tls)) if url.scheme == "https" else \
         (lambda h, p: http.client.HTTPConnection(h, p, timeout=600))
    if proxy and url.scheme == "https":
        px = urllib.parse.urlparse(proxy)
        c = mk(px.hostname, px.port or 8080)
        auth = {}
        if px.username:
            cred = f"{urllib.parse.unquote(px.username)}:{urllib.parse.unquote(px.password or '')}"
            auth["Proxy-Authorization"] = "Basic " + base64.b64encode(cred.encode()).decode()
        c.set_tunnel(host, port, auth)
        return c
    return mk(host, port)


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    masker = upstream = tls = None
    started = time.time()
    requests = active = 0
    gate = threading.Lock()

    config_seen = None

    def log_message(self, fmt, *args):
        pass

    @classmethod
    def current_masker(cls):
        try:
            st = os.stat(CONFIG)
            now = (st.st_mtime_ns, st.st_size)
        except OSError:
            now = None
        with cls.gate:
            if cls.masker is None or now != cls.config_seen:
                cfg = _global_config(strict=True)
                if cls.masker is None or cfg != cls.masker.cfg:
                    cls.masker = Masker(cfg)
                cls.config_seen = now
            return cls.masker

    def _send(self, code, obj, headers=()):
        raw = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    def _refuse(self, code, msg):
        self.close_connection = True
        self._send(code, {"type": "error", "error": {"type": "invalid_request_error", "message": "Shushkit: " + msg}},
                   [("x-should-retry", "false"), ("Connection", "close")])

    def _handle(self):
        # a web page that points its own domain at 127.0.0.1 must not be able to talk to us
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0]
        if host not in ("127.0.0.1", "localhost", "[::1]"):
            return self._refuse(403, "unexpected Host header")
        path = urllib.parse.urlparse(self.path).path
        if path == "/shushkit/status":
            m = self.masker or Masker.__new__(Masker)
            return self._send(200, {"shushkit": True, "pid": os.getpid(), "requests": Handler.requests,
                                    "values_masked": getattr(m, "masked_values", 0), "images_withheld": getattr(m, "images", 0),
                                    "up_seconds": int(time.time() - self.started), "upstream": self.upstream.geturl(),
                                    "engine": MS.FINGERPRINT[:12]})
        body = None
        if self.command in ("POST", "PUT", "PATCH"):
            if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
                parts = []
                while True:
                    n = int(self.rfile.readline().split(b";")[0], 16)
                    parts.append(self.rfile.read(n))
                    self.rfile.readline()
                    if not n:
                        break
                raw = b"".join(parts)
            else:
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            if path.rstrip("/") not in ("/v1/messages", "/v1/messages/count_tokens"):
                return self._refuse(403, f"{path} is not an endpoint the gateway knows how to mask")
            if self.headers.get("Content-Encoding"):
                return self._refuse(415, "compressed request bodies can't be checked")
            try:
                msg = json.loads(raw)
            except ValueError:
                return self._refuse(400, "request body is not JSON")
            try:
                masker = self.current_masker()
            except (ValueError, OSError, sqlite3.Error) as e:
                return self._refuse(400, str(e))
            try:
                body = json.dumps(masker.request(msg), ensure_ascii=False).encode("utf-8", "surrogatepass")
            except Exception as e:                       # fail closed
                return self._refuse(400, f"request withheld, it could not be masked ({type(e).__name__})")
        self.used = masker if body is not None else None
        with Handler.gate:
            Handler.requests += body is not None
            Handler.active += 1
        try:
            self._forward(path, body)
        finally:
            with Handler.gate:
                Handler.active -= 1

    def _forward(self, path, body):
        hdr = {}
        for k, v in self.headers.items():
            if k.lower() not in _HOP:
                hdr[k] = v
        hdr["Accept-Encoding"] = "identity"
        url = self.upstream
        target = url.path.rstrip("/") + self.path
        conn = _connect(url, self.tls)
        started = False
        try:
            try:
                conn.request(self.command, target, body=body, headers=hdr)
                r = conn.getresponse()
            except (OSError, http.client.HTTPException) as e:
                self.close_connection = True
                return self._send(502, {"type": "error", "error": {"type": "api_error", "message":
                                  f"Shushkit: can't reach {url.hostname} ({type(e).__name__})"}}, [("Connection", "close")])
            self.send_response(r.status)
            for k, v in r.getheaders():
                if k.lower() not in _HOP:
                    self.send_header(k, v)
            no_body = self.command == "HEAD" or r.status in (204, 304)
            if not no_body:
                self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            started = True
            if no_body:
                return
            ear = Reply(self.used) if self.used and path.rstrip("/") == "/v1/messages" and r.status == 200 else None
            sse = "event-stream" in (r.getheader("Content-Type") or "")
            whole = []

            def emit(data):
                if data:
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
                    self.wfile.flush()

            while True:
                chunk = r.read1(65536)
                if not chunk:
                    break
                if ear and not sse:
                    whole.append(chunk)
                else:
                    emit(ear.feed(chunk) if ear else chunk)
            if ear:
                emit(ear.end() if sse else ear.whole(b"".join(whole)))
            self.wfile.write(b"0\r\n\r\n")
        except (OSError, http.client.HTTPException):     # either side hung up: cut the line, don't fake an ending
            self.close_connection = True
            if not started:
                raise
        finally:
            conn.close()

    do_GET = do_POST = do_HEAD = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _handle


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def handle_error(self, request, client_address):     # no tracebacks: they can quote request data
        sys.stderr.write(f"[shushkit] connection error: {sys.exc_info()[0].__name__}\n")


def serve(port=None, upstream=None):
    cfg = _global_config()
    Handler.upstream = urllib.parse.urlparse(upstream or os.environ.get("SHUSHKIT_UPSTREAM")
                                             or cfg.get("gateway_upstream") or UPSTREAM)
    Handler.tls = _tls()
    srv = Server(("127.0.0.1", port if port is not None else _port(cfg)), Handler)
    print(f"shushkit gateway on http://127.0.0.1:{srv.server_address[1]}  ->  {Handler.upstream.geturl()}", flush=True)
    # when asked to stop, free the port for the next version but let replies in progress finish
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=srv.shutdown, daemon=True).start())
    try:
        srv.serve_forever(poll_interval=0.1)
    except KeyboardInterrupt:
        return
    srv.socket.close()
    end = time.time() + 900
    while Handler.active and time.time() < end:
        time.sleep(0.2)


# ───────────────────────── on / off / run / status ─────────────────────────
def status(port=None, timeout=1.0):
    try:
        c = http.client.HTTPConnection("127.0.0.1", port or _port(), timeout=timeout)
        c.request("GET", "/shushkit/status")
        d = json.loads(c.getresponse().read())
        return d if d.get("shushkit") else None
    except (OSError, ValueError, http.client.HTTPException, AttributeError):
        return None


def ensure():
    """Start the gateway in the background unless it's running; replace it after an engine update."""
    st = status()
    if st and st.get("engine") == MS.FINGERPRINT[:12]:
        return st
    if st:
        _stop(st)
    os.makedirs(HOME, mode=0o700, exist_ok=True)
    with open(os.path.join(HOME, "gateway.log"), "a") as log:
        subprocess.Popen([sys.executable, os.path.realpath(__file__), "serve"], stdin=subprocess.DEVNULL, stdout=log,
                         stderr=log, start_new_session=True, cwd=os.path.expanduser("~"))
    for _ in range(100):
        time.sleep(0.05)
        st = status()
        if st:
            return st
    return None


def _stop(st):
    try:
        os.kill(int(st["pid"]), 15)
    except (OSError, ValueError, KeyError):
        return
    for _ in range(40):
        if not status(timeout=0.2):
            return
        time.sleep(0.05)


LOCAL = os.path.join(".claude", "settings.local.json")


def _settings_files():
    if "--here" in sys.argv:
        return [os.path.abspath(LOCAL)]
    out = [os.path.expanduser("~/.claude/settings.json")]
    d = os.environ.get("CLAUDE_CONFIG_DIR")
    if d and os.path.realpath(os.path.join(d, "settings.json")) != os.path.realpath(out[0]):
        out.append(os.path.join(d, "settings.json"))
    return out


ON_FILE = os.path.join(HOME, "on.json")                  # settings file -> the address we put in it


def _ours():
    try:
        with open(ON_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _note_ours(p, url):
    d = {**_ours(), p: url}
    if url is None:
        del d[p]
    os.makedirs(HOME, mode=0o700, exist_ok=True)
    with open(ON_FILE, "w", encoding="utf-8") as f:
        json.dump(d, f, indent=2)


def _base_url(p):
    try:
        with open(p, encoding="utf-8") as f:
            return (json.load(f).get("env") or {}).get("ANTHROPIC_BASE_URL")
    except FileNotFoundError:
        return None


def _no_other_gateway(files):
    """Someone already routes Claude Code elsewhere (a company gateway): don't send their traffic and
    credentials to Anthropic instead."""
    found = [(p, _base_url(p)) for p in files] + [("your environment", os.environ.get("ANTHROPIC_BASE_URL"))]
    for p, cur in found:
        if cur and cur != _url() and cur != _ours().get(p) and cur.rstrip("/") != UPSTREAM \
                and (_global_config().get("gateway_upstream") or "").rstrip("/") != cur.rstrip("/"):
            sys.exit(f"{p} already sends Claude Code to {cur}.\nTo go through both, put \"gateway_upstream\": \"{cur}\" in "
                     f"~/.shushkit/config.json and try again.")


def _edit_settings(fn, files=None):
    for p in files or _settings_files():
        d = {}
        if os.path.exists(p):
            with open(p, encoding="utf-8") as f:
                d = json.load(f)                         # a broken file stops us here, untouched
        elif files or p != _settings_files()[0]:
            continue
        if fn(d, p):
            os.makedirs(os.path.dirname(p), exist_ok=True)
            tmp = p + ".shushkit-tmp"
            with os.fdopen(os.open(tmp, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600), "w", encoding="utf-8") as f:
                json.dump(d, f, indent=2, ensure_ascii=False)
                f.write("\n")
            os.chmod(tmp, os.stat(p).st_mode & 0o777 if os.path.exists(p) else 0o600)
            os.replace(tmp, os.path.realpath(p))
            print("updated", p)


def _url():
    return f"http://127.0.0.1:{_port()}"


def is_on(files=None):
    for p in files or _settings_files():
        try:
            with open(p, encoding="utf-8") as f:
                if (json.load(f).get("env") or {}).get("ANTHROPIC_BASE_URL") == _url():
                    return True
        except (OSError, ValueError):
            pass
    return False


def turn_on():
    _no_other_gateway(_settings_files())
    if not ensure():
        sys.exit("the gateway did not start; see ~/.shushkit/gateway.log. Settings left unchanged.")

    def fn(d, p):
        cur = (d.get("env") or {}).get("ANTHROPIC_BASE_URL")
        if cur == _url():
            return False
        if os.path.exists(p) and cur != _ours().get(p, 0):   # keep the copy from before we touched it
            shutil.copy2(p, p + ".shushkit-bak")
        d.setdefault("env", {})["ANTHROPIC_BASE_URL"] = _url()
        _note_ours(p, _url())
        return True
    _edit_settings(fn)
    here = "--here" in sys.argv
    if here and subprocess.run(["git", "check-ignore", "-q", LOCAL], stderr=subprocess.DEVNULL).returncode == 1:
        print(f"note: {LOCAL} is not git-ignored here; don't commit it.")
    print(f"on: new Claude Code sessions {'in this folder ' if here else ''}go through Shushkit. Open sessions keep their "
          f"old connection.\nWhile it is on, Claude Code's Remote Control is unavailable. "
          f"`shushkit off{' --here' if here else ''}` undoes this.")


def turn_off():
    ours = _ours()
    files = [p for p in ours if os.path.exists(p)] if "--everywhere" in sys.argv else None

    def fn(d, p):
        env = d.get("env") or {}
        if env.get("ANTHROPIC_BASE_URL") not in (_url(), ours.get(p, 0)):
            return False
        back = _global_config().get("gateway_upstream")
        if back:
            env["ANTHROPIC_BASE_URL"] = back             # it was there before us
        else:
            del env["ANTHROPIC_BASE_URL"]
        if not env:
            d.pop("env", None)
        if p in _ours():
            _note_ours(p, None)
        return True
    if files is None or files:
        _edit_settings(fn, files)
    left = [p for p in _ours() if os.path.exists(p)]
    print("off: new Claude Code sessions talk to Anthropic directly." if not left else
          "still on for:\n  " + "\n  ".join(left) + "\n`shushkit off --everywhere` turns these off too.")


def main():
    cmd, rest = (sys.argv[1] if len(sys.argv) > 1 else "status"), sys.argv[2:]
    if cmd == "serve":
        serve()
    elif cmd == "ensure":                                # from the SessionStart hook: quiet, only if in use
        if is_on() or is_on([os.path.join(os.environ.get("CLAUDE_PROJECT_DIR") or ".", LOCAL)]) or os.environ.get("ANTHROPIC_BASE_URL") == _url():
            ensure()
    elif cmd == "run":
        _no_other_gateway(_settings_files())
        if not ensure():
            sys.exit("the gateway did not start; see ~/.shushkit/gateway.log")
        exe = shutil.which("claude") or sys.exit("claude is not on your PATH")
        os.environ["ANTHROPIC_BASE_URL"] = _url()
        os.execv(exe, ["claude", "--settings", json.dumps({"env": {"ANTHROPIC_BASE_URL": _url()}}), *rest])
    elif cmd == "on":
        turn_on()
    elif cmd == "off":
        turn_off()
    elif cmd == "stop":
        st = status()
        for p in _ours():
            print("warning: Claude Code is still set to use the gateway in", p, "(shushkit off --everywhere)")
        if st:
            _stop(st)
        print("stopped" if st else "not running")
    elif cmd == "status":
        st = status()
        print("every session:", "on" if is_on() else "off", "| this folder:", "on" if is_on([os.path.abspath(LOCAL)]) else "off")
        print("gateway:", f"running on {_url()}, {st['requests']} requests, {st['values_masked']} new values masked, "
              f"{st['images_withheld']} images withheld (history counts each time it is resent)" if st else "not running")
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
