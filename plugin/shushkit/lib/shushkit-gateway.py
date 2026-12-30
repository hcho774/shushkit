#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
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
    shushkit on --here            only sessions in this project folder (.claude/settings.local.json)
    shushkit off --here           sessions in this folder go to the AI directly; Shushkit stays on elsewhere
    shushkit off --everywhere     every file `on` ever changed
    shushkit status               is it on, is it running, what has it masked (counts only)
    shushkit show [N]             what the AI actually received in the last N requests, tokens next to
                                   the real values (only on your screen)
    shushkit report [--days N | --since YYYY-MM-DD --until YYYY-MM-DD] [--html]
                                  one report over many sessions: masked, missed, what the AI saw
    shushkit check FILE           what the AI would see of a file of yours, before you use it (or `-`)
    shushkit test                 a real check: plants made-up personal data, has Claude read it through
                                   the gateway, and confirms the model never received it
    shushkit images on | off      let images and PDFs through (their text can't be masked), or not
    shushkit level [1-5]          how much is masked: 1 secrets · 2 + contact details · 3 + people (default)
                                   · 4 + your terms list and git name · 5 + every unknown ID
    shushkit terms                open your list of customers / partners / code names (level 4) in an editor
    shushkit private add|remove PATH   a folder the AI may not read, search or edit at all (any level)
    shushkit codex [on|off]       Codex (CLI and the ChatGPT app) through the gateway too
    shushkit mcp [protect|unprotect]   the MCP servers of Claude Desktop, Cursor, Windsurf and VS Code:
                                   list them, or route them all through the masking proxy (Slack, DBs, …)
    shushkit rollback [VERSION | forward]   go back to a release kept on this computer, with no downtime,
                                   and stay there until `forward`; without an argument, list them
    shushkit statusline           one line for Claude Code's status line (see the README)
    shushkit serve                run in the foreground

How a conversation stays consistent: Claude Code resends the whole history every turn, and the API
checks that earlier turns haven't changed. So each piece of text is masked once and the result is
remembered (keyed by an HMAC of the original; only masked text is stored), and whatever the model itself
wrote is sent back exactly as it wrote it.

If something can't be masked the request is refused, never sent raw. Zero dependencies.
"""
import base64
import collections
import contextlib
import errno
import fcntl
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
import tempfile
import threading
import time
import urllib.parse
import urllib.request

_HERE = os.path.dirname(os.path.realpath(__file__))
HOME = os.path.expanduser("~/.shushkit")
DEFAULT_PORT = 47615
UPSTREAM = "https://api.anthropic.com"
# Codex (OpenAI): signed in with ChatGPT its requests go to ChatGPT's Codex endpoint, with an API key to the API
CODEX_CHATGPT = "https://chatgpt.com/backend-api/codex"
CODEX_API = "https://api.openai.com/v1"


# Raise this when a change to this file changes how a text is masked (Masker.text and what it calls). Texts
# remembered from before are then masked again. A release that doesn't change it keeps every remembered text,
# so it doesn't make each open conversation re-mask its whole history on its next request.
MASKING = 1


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
            m.FINGERPRINT = h.hexdigest()               # this release (decides when to replace the gateway)
            h = hashlib.sha256()                         # how texts are masked (decides what is remembered)
            for part in (p, m._find("names.txt"), m._find("mask-rules.json")):
                if part:
                    with open(part, "rb") as f:
                        h.update(f.read())
            h.update(f"gateway masking {MASKING}".encode())
            m.MASKING_FP = h.hexdigest()
            m.BUILT = int(max(os.path.getmtime(x) for x in
                              (p, os.path.realpath(__file__), m._find("names.txt"), m._find("mask-rules.json")) if x))
            return m
    sys.exit("shushkit: cannot find shushkit-mask.py (the masking engine)")


MS = _load_engine()


CONFIG = os.path.join(HOME, "config.json")
# Settings known to have nothing to do with how a text is masked: changing one keeps every remembered text.
# Any other setting, including one added later and not listed here, counts as changing the masking.
MASK_FREE = ("front", "summary_days", "gateway_upstream", "codex_upstream", "gateway_port", "private", "record")


def _masking_cfg(cfg):
    return {k: v for k, v in cfg.items() if k not in MASK_FREE}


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


def _git_config(key):
    try:
        v = subprocess.run(["git", "config", "--global", key], capture_output=True, text=True, timeout=5).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        v = ""
    return [v] if v else []


def _self_identity():
    """Your own git name is not a customer's: the agent needs it for git and gh commands. Your email is
    masked like any other: commits take it from git config, not from the AI."""
    out = []
    for k in ("user.name",):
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
_COMMON_USERS = set("admin administrator user users root dev developer test guest ubuntu ec2-user mac macbook "
                    "owner home default local shared public work office".split())
_RAW_KEYS = {"type", "id", "tool_use_id", "name", "tool_name", "signature", "cache_control", "media_type", "role",
             "encrypted_content", "encrypted_index", "file_id", "citations", "output_config", "caller"}
_OA_RAW = {"call_id", "status", "model", "detail", "format", "file_id", "image_url_detail", "annotations", "logprobs"}
_MODEL_ONLY = {"thinking", "redacted_thinking", "server_tool_use", "web_search_tool_result",
               "web_fetch_tool_result", "code_execution_tool_result", "compaction", "fallback"}


_WRITERS = {"Edit", "Write", "MultiEdit", "NotebookEdit"}
_FILE_TOOLS = _WRITERS | {"Read", "Grep", "Glob"}


_NEVER = float("inf")
_work = threading.local()                                # what masking one request took, for timing.jsonl


class _Ranked(MS.Learned):
    """The learned matcher, plus when each form it looks for was learned (a rank in a list that only grows and
    outlives restarts). With that, text already checked against everything up to rank n needs checking only
    against forms ranked n or later: same rules, a fraction of the work."""

    def __init__(self, rev, rank):
        super().__init__(rev)
        self.rank, self.first, self.tail_first, self._cur = rank, {}, {}, 0
        self._since_key, self._since_new = None, []

    def _add(self, v, old=False):
        self._cur = self.rank(v)
        tails = set(self.tails)
        super()._add(v, old)
        for t in self.tails - tails:
            self.tail_first[t] = min(self.tail_first.get(t, _NEVER), self._cur)

    def _index(self, v):
        super()._index(v)
        for form in dict.fromkeys((v, MS.unicodedata.normalize("NFC", v), MS.unicodedata.normalize("NFD", v))):
            if self._cur < self.first.get(form, _NEVER):
                self.first[form] = self._cur

    def spans_since(self, text, since, most=300):
        """What spans() finds, from forms ranked `since` or later only. None when there are too many of them
        for this to be quicker (the caller then checks everything)."""
        if len(self.rev) != self.n:
            for i, v in enumerate(list(self.rev)[self.n:], self.n):
                self._add(v, i < self.old)
            self.n = len(self.rev)
        if self._since_key != (since, len(self.first), len(self.tail_first)):
            self._since_key = (since, len(self.first), len(self.tail_first))
            self._since_new = [f for f, r in self.first.items() if r >= since]
        new = self._since_new
        if len(new) > most:
            return None
        out = []
        word = MS.re.compile(r"\w")
        for v in new:
            key = MS.re.match(r"\w+|\W", v).group()
            i = text.find(v)
            while i >= 0:
                # spans() looks only where a word (or a single other character) starts, and only at forms
                # filed under that word: the same here
                if i == 0 or not word.match(text[i]) or not word.match(text[i - 1]):
                    tok = MS.re.match(r"\w+|\W", text[i:i + 400]).group()
                    e = i + len(v)
                    if key in (MS._stems(tok) if self.script else (tok,)) and not (
                            v[-1].isalnum() and e < len(text) and text[e].isalnum()
                            and text[e].isascii() == v[-1].isascii() and not MS._particle_at(text, e)):
                        out.append((i, e))
                i = text.find(v, i + 1)
        tails = {t for t, r in self.tail_first.items() if r >= since}
        if tails:
            out += [m.span(1) for m in MS._TAIL.finditer(text) if m.group(1) in tails]
        return out


class _TurnLock:
    """A reentrant lock that requests take turns on. Whoever holds it keeps it across its next texts for up to
    SLICE seconds; after that, a request that is waiting goes first (in the order they came). So a small request
    waits for slices of the others, not for their whole requests, and a busy request isn't handed back and forth
    on every text (each hand-over costs a thread switch, slow when the machine is loaded)."""
    SLICE = 0.05

    def __init__(self):
        self._c = threading.Condition(threading.Lock())
        self._owner, self._depth, self._last, self._since = None, 0, None, 0.0
        self._queue = collections.deque()

    def acquire(self, blocking=True):
        me = threading.get_ident()
        with self._c:
            if self._owner == me:
                self._depth += 1
                return True
            now = time.monotonic()
            if self._owner is None and (not self._queue or (self._last == me and now - self._since < self.SLICE)):
                if self._last != me:
                    self._since = now
                self._owner, self._depth, self._last = me, 1, me
                return True
            if not blocking:
                return False
            self._queue.append(me)
            try:
                while self._owner is not None or self._queue[0] != me:
                    self._c.wait()
            except BaseException:
                self._queue.remove(me)
                self._c.notify_all()
                raise
            self._queue.popleft()
            self._owner, self._depth, self._last, self._since = me, 1, me, time.monotonic()
            return True

    def release(self):
        with self._c:
            if self._owner != threading.get_ident():
                raise RuntimeError("release of a lock not held")
            self._depth -= 1
            if not self._depth:
                self._owner = None
                if self._queue:
                    self._c.notify_all()

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, *a):
        self.release()


class Masker:
    WHOLE = True

    def __init__(self, cfg, path=None, identity=None):
        self.cfg = cfg
        self.level = cfg.get("level", "standard")
        self.mask_res, self.keep_res = MS.setup(cfg, self.level)
        self.tier = MS.TIER
        # level 4 masks your git name too (gh and git commands then get a token)
        self.identity = ([] if self.tier >= 4 or cfg.get("mask_git_name") else _self_identity()) \
            if identity is None else identity
        self.keep_res = self.keep_res + [MS.re.compile(r"^" + MS.re.escape(v) + r"$", MS.re.I) for v in self.identity]
        self.allow_images = bool(cfg.get("allow_images"))
        self.map_path = os.path.join(HOME, "stream-map.json")
        self.mapping, every = MS._load_map(self.map_path)
        self.map_seen = _mtime(self.map_path)
        # the last check: every value masked anywhere so far (logs, MCP, earlier requests) is caught if it
        # is about to leave as it is, even where the detectors didn't see it this time
        self.every = every
        self.seq, self.synced, self.top = {}, 0, None    # token -> rank, for the last check (see _Ranked)
        self.net = _Ranked(self.every, self._rank)
        self.promoted = _promoted_matcher(self.mapping) if cfg.get("recheck_mask") else None   # off by default
        self.recheck_seen = _mtime(RECHECK)
        # The shared state (map, memo, database) is behind one lock, taken for one text at a time, never for a
        # whole request: requests from different conversations take turns (see _TurnLock) instead of queueing
        # behind each other's whole request. Reading and writing the map file happen outside it.
        self.lock = _TurnLock()
        self.book = threading.Lock()                     # what was sent, per conversation (record, _count)
        self.save_lock = threading.Lock()                # one map write at a time
        self.map_wrote = None                            # the last map written and its time, to merge next
        self.pending, self.pend_lock, self.flushing = [], threading.Lock(), False   # the model's words, queued
        self.masked_values = self.images = self.caught = 0
        self.convs = {}
        self.sessions = {}                               # Claude Code session -> what its last request held
        # what is remembered is keyed by the settings that change how texts are masked, never by the others
        # (turning the front on must not mask every open conversation again)
        tail = repr(self.identity) + repr([r.pattern for r in self.mask_res])    # a new terms list is a new masking
        fp = MS.MASKING_FP + json.dumps(_masking_cfg(cfg), sort_keys=True) + tail
        self.salt = hmac.new(MS._key(), fp.encode(), hashlib.sha256).digest()
        # until 0.26.0 every setting was in that key: with the same engine and the same masking settings, a text
        # remembered under it is exactly what this one sends, and is taken over as it is (see _text)
        old_fp = MS.MASKING_FP + json.dumps(cfg, sort_keys=True) + tail
        old_salt = hmac.new(MS._key(), old_fp.encode(), hashlib.sha256).digest()
        self.same_salts = [old_salt] if old_salt != self.salt else []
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
        for same in self.same_salts:                     # the same engine and masking: what it learned stays
            self.db.execute("insert or ignore into known select tok, ? from known where fp = ?", (self.salt, same))
        self.db.execute("delete from known where fp != ?", (self.salt,))
        # the last check's progress, kept over restarts: the rank of every known value (by token, never the
        # value), and for each remembered text how far down that list it has been checked
        self.db.execute("create table if not exists seq (i integer primary key, tok text unique)")
        self.db.execute("create table if not exists checked (k blob primary key, n integer, t integer)")
        # earlier maskings (an engine update): a text remembered under one of them is carried over and checked
        # again against every known value, instead of being masked from scratch on the next request
        # Only an engine update carries texts over: with other settings (level, terms, username) they are masked
        # again, as those settings ask.
        # Until 0.26.0 "settings" held every setting; such rows with the same settings are just as good.
        rest, old_rest = fp[len(MS.MASKING_FP):], old_fp[len(MS.MASKING_FP):]
        self.settings = hashlib.sha256(rest.encode()).digest()
        old_settings = hashlib.sha256(old_rest.encode()).digest()
        self.db.execute("create table if not exists salts (salt blob primary key, t integer, settings blob)")
        if not self.db.execute("select 1 from salts limit 1").fetchone():
            self._legacy_salts(old_rest, old_settings)
        self.db.execute("insert or ignore into salts values (?, ?, ?)", (self.salt, int(time.time()), self.settings))
        self.old_salts = [r[0] for r in self.db.execute(
            "select salt from salts where salt != ? and settings in (?, ?) order by t desc limit 4",
            (self.salt, self.settings, old_settings)) if r[0] not in self.same_salts][:3]
        self.db.execute("delete from checked where t < ?", (int(time.time()) - 60 * 86400,))
        self.seq = {tok: i for i, tok in self.db.execute("select i, tok from seq")}
        self.rev = MS.current({self.mapping[t]: t for (t,) in self.db.execute("select tok from known") if t in self.mapping})
        self.db.commit()
        self.hot = {}
        self._user_setup()
        self.fresh = {}                                  # memo key -> how many values were known when checked

    def _legacy_salts(self, rest, settings):
        """Before 0.22.2 what was remembered was keyed by the whole release, gateway file included. Work out those
        keys from the releases kept in ~/.shushkit/versions, so the first update to 0.22.2 carries texts over
        instead of masking every open conversation again."""
        try:
            kept = sorted(os.listdir(VERSIONS))
        except OSError:
            return
        for v in kept:
            d = os.path.join(VERSIONS, v)
            try:
                h = hashlib.sha256()
                for fn in ("shushkit-mask.py", "shushkit-gateway.py", "names.txt", "mask-rules.json"):
                    with open(os.path.join(d, fn), "rb") as f:
                        h.update(f.read())
                with open(os.path.join(d, "release.json")) as f:
                    saved = int(json.load(f).get("saved") or 0)
            except (OSError, ValueError):
                continue
            old = hmac.new(MS._key(), (h.hexdigest() + rest).encode(), hashlib.sha256).digest()
            if old != self.salt:
                self.db.execute("insert or ignore into salts values (?, ?, ?)", (old, saved, settings))

    @contextlib.contextmanager
    def _held(self):
        """self.lock, and how long this request waited for it (timing.jsonl)."""
        t = time.time()
        with self.lock:
            _work.wait = getattr(_work, "wait", 0) + time.time() - t
            yield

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

    # ── mask_username (off by default): the home folder and login name, masked out, put back for tools ──
    def _username_words(self, user):
        """The bare username is masked only if it can't be an ordinary word (admin, dev, test, mac...)."""
        if len(user) < 4 or user.lower() in _dictionary() or user.lower() in _COMMON_USERS:
            return []
        return [user]

    def _user_setup(self):
        """Your own names, each its own setting (all off): the username in paths (mask_username), your git name
        (mask_git_name), and handles such as your GitHub login and your email's local part (mask_handles: true
        for the local part, or a list of handles). Each becomes one token in what is sent; the model's tool
        calls get the real value back before they run (Claude Code only: its replies are held back for that)."""
        self.user_tok = self.user_rx = self.user = None
        self.forms = {}                                  # real value -> token
        pats = []
        if self.cfg.get("mask_username"):
            import getpass
            home = os.path.realpath(os.path.expanduser("~"))
            user = os.path.basename(home) or getpass.getuser()
            if user:
                self.user, self.user_tok = user, MS._digest(user)
                self.forms[user] = self.user_tok
                alts = [r"(?<=/Users/)", r"(?<=/home/)", r"(?<=\\Users\\)"]
                pat = "|".join(a + MS.re.escape(user) + r"(?![\w.-])" for a in alts)
                if self._username_words(user):
                    pat += "|" + r"(?<![\w.@/-])" + MS.re.escape(user) + r"(?![\w-])"
                dirs = os.path.dirname(home)             # a home folder somewhere else (/var/folders/.../zorbquill)
                if dirs not in ("/Users", "/home"):
                    pat += "|" + r"(?<=" + MS.re.escape(dirs + os.sep) + r")" + MS.re.escape(user) + r"(?![\w.-])"
                pats.append(pat)
        others = []
        if self.cfg.get("mask_git_name"):
            others += [v for v in _git_config("user.name") if len(v) >= 3]
        h = self.cfg.get("mask_handles")
        if h:
            others += [x for x in _git_config("user.email") for x in [x.split("@")[0]] if x]
            others += [x.strip() for x in (h if isinstance(h, list) else []) if isinstance(x, str) and x.strip()]
        for v in dict.fromkeys(others):
            if v in self.forms or not self._username_words(v) and " " not in v:
                continue                                 # an ordinary word (admin, dev): it would hide too much
            self.forms[v] = MS._digest(v)
            pats.append(r"(?<![\w.@-])" + MS.re.escape(v) + r"(?![\w-])")    # also in a URL: github.com/<login>/
        self.user_on = bool(self.forms)
        if self.user_on:
            for v, tok in self.forms.items():
                self.mapping[tok] = v                    # so the screen and `shushkit show` can show it
            self.restore = {tok: v for v, tok in self.forms.items()}
            self.user_rx = MS.re.compile("|".join(f"(?:{p})" for p in pats))

    def username_token(self):
        return self.user_tok

    def mask_username(self, t):
        if not self.user_on or not isinstance(t, str) or not any(v in t for v in self.forms):
            return t
        return self.user_rx.sub(lambda m: self.forms.get(m.group(), m.group()), t)

    def restore_username(self, obj):
        """Tool arguments from the model: each of your names' tokens back to the real value, at any depth."""
        if not self.user_on:
            return obj
        if isinstance(obj, str):                         # as written, and as written inside a JSON string
            for tok, v in self.restore.items():
                if tok in obj:
                    obj = obj.replace(tok, v)
                esc = json.dumps(tok)[1:-1]
                if esc in obj:
                    obj = obj.replace(esc, json.dumps(v)[1:-1])
            return obj
        if isinstance(obj, list):
            return [self.restore_username(x) for x in obj]
        if isinstance(obj, dict):
            return {k: self.restore_username(v) for k, v in obj.items()}
        return obj

    def text(self, t):
        if not t or not t.strip():
            return t
        with self._held():                               # one text at a time: memo, map and matcher change together
            return self._text(t)

    def _text(self, t):
        k = self._k("t", t)
        got = self._get(k)
        top = self._sync_seq()
        _work.texts = getattr(_work, "texts", 0) + 1
        if got is None and self.same_salts:
            for salt in self.same_salts:                 # masked the same way: taken over as it is, with how far
                ok = hmac.new(salt, ("t\0" + t).encode("utf-8", "surrogatepass"), hashlib.sha256).digest()
                row = self.db.execute("select v from memo where k=?", (ok,)).fetchone()
                if row:                                  # the last check had got (the ranks are the same)
                    got = row[0]
                    self._put(k, got)
                    done = self.db.execute("select n from checked where k=?", (ok,)).fetchone()
                    if done:
                        self.db.execute("insert or replace into checked values (?,?,?)", (k, done[0], int(time.time())))
                    _work.same = getattr(_work, "same", 0) + 1
                    break
        if got is None and self.old_salts:
            for salt in self.old_salts:
                row = self.db.execute("select v from memo where k=?", (hmac.new(
                    salt, ("t\0" + t).encode("utf-8", "surrogatepass"), hashlib.sha256).digest(),)).fetchone()
                if row:
                    got = row[0]                         # as it was sent before; checked in full below
                    self._put(k, got)
                    self.fresh.pop(k, None)
                    self.db.execute("delete from checked where k=?", (k,))
                    _work.carried = getattr(_work, "carried", 0) + 1
                    break
        if got is None:
            _work.new = getattr(_work, "new", 0) + 1
            before, known = len(self.mapping), len(self.rev)
            got = MS.mask_auto(t, self.mapping, self.rev, self.mask_res, self.keep_res)
            got = self.mask_username(got)
            got, n = self._last_check(got)
            self.masked_values += len(self.mapping) - before
            if len(self.rev) > known:
                self.db.executemany("insert or ignore into known values (?,?)",
                                    [(v, self.salt) for v in list(self.rev.values())[known:]])
            # unchanged text is remembered as a marker: the memo never holds raw text
            self._put(k, "\0same" if got == t else got)
        else:
            done = self.fresh.get(k)
            if done is None:
                row = self.db.execute("select n from checked where k=?", (k,)).fetchone()
                done = row[0] if row else None
            if done != top:
                # remembered from before values learned since then: Claude Code sends the whole conversation
                # again every turn, so an old text must not go out with a value we now know in the clear
                base = t if got == "\0same" else got
                since = done if done is not None and done < top else None
                if since is None:
                    _work.full = getattr(_work, "full", 0) + 1
                else:
                    _work.incr = getattr(_work, "incr", 0) + 1
                again, n = self._last_check(base, since=since)
                if n:
                    got = again
                    self._put(k, got)
        if len(self.fresh) > 50000:
            self.fresh.clear()
        if self.fresh.get(k) != top:
            self.fresh[k] = top
            self.db.execute("insert or replace into checked values (?,?,?)", (k, top, int(time.time())))
        return t if got == "\0same" else got

    def _rank(self, v):
        tok = self.every.get(v)
        if tok not in self.seq:
            self._sync_seq()
        return self.seq.get(tok, _NEVER)

    def _sync_seq(self):
        """Give every value known by now a rank (new ones at the end). Returns how many ranks there are."""
        if self.top is None:
            self.top = max(self.seq.values(), default=-1) + 1
        if len(self.every) != self.synced:
            new = [tok for tok in list(self.every.values())[self.synced:] if tok not in self.seq]
            if new:
                rows = [(self.top + j, tok) for j, tok in enumerate(dict.fromkeys(new))]
                self.db.executemany("insert or ignore into seq values (?,?)", rows)
                self.seq.update({tok: i for i, tok in rows})
                self.top += len(rows)
            self.synced = len(self.every)
        return self.top

    def _last_check(self, t, since=None):
        """Values masked before must not leave in the clear. Returns (text, how many were caught). `since`: the
        text was already checked against every value ranked below it."""
        scan = MS.TOKEN_RE.sub(lambda m: "⟦" + " " * (len(m.group()) - 2) + "⟧", t)
        found = self.net.spans_since(scan, since) if since is not None and not self.promoted else None
        if found is None:
            found = self.net.spans(scan) + ([m.span() for m in self.promoted.finditer(scan)] if self.promoted else [])
        spans = sorted((s, e) for s, e in found
                       if "⟦" not in scan[s:e] and not any(r.search(t[s:e]) for r in self.keep_res)
                       and (self.tier >= 3 or MS._contact(scan[s:e])))
        if not spans:
            return t, 0
        out, pos, n = [], 0, 0
        for s, e in spans:
            if s < pos:
                continue
            tok = MS._tok(t[s:e], self.mapping, self.every)
            out += [t[pos:s], tok]
            pos, n = e, n + 1
            _note_caught(tok)
        self.caught += n
        _work.caught = getattr(_work, "caught", 0) + n
        return "".join(out) + t[pos:], n

    def refresh_map(self):
        """Values the hooks and the MCP proxy masked since we last looked. The file is read without the lock, and
        only entries not known yet are looked at (the same result as loading it whole, a fraction of the work)."""
        got = self._read_map()
        if got is not None:
            self._merge_map(*got)

    def _read_map(self):
        """The map file and its time, if it changed since we last looked (None if not). No lock taken."""
        now = _mtime(self.map_path)
        if now == self.map_seen:
            return None
        try:
            with open(self.map_path, encoding="utf-8") as f:
                raw = json.load(f)
            raw = raw if isinstance(raw, dict) else {}
        except (OSError, ValueError):
            raw = {}
        return raw, now

    def _merge_map(self, raw, now):
        """Add what the map file holds: the same as merging all of it, but only entries that would change
        something are looked at (a token's check costs a hash)."""
        new = {k: v for k, v in raw.items() if isinstance(k, str) and isinstance(v, str)
               and (k not in self.mapping or v not in self.every)}
        every = {v: k for k, v in new.items() if any(MS._digest(v, i) == k for i in range(3))}
        with self._held():
            self.map_seen = now
            for k, v in new.items():
                self.mapping.setdefault(k, v)
            for v, k in every.items():
                self.every.setdefault(v, k)

    def _finish(self):
        """End of a request: what it learned to the database, and the map to disk before the request may leave
        (no token may exist without its map entry). The map is written outside self.lock: other requests keep
        masking meanwhile. A copy taken later holds everything an earlier one did (the map only grows), so a
        write is skipped when a later copy is already on disk."""
        self._settle()
        snap, _work.snap = getattr(_work, "snap", None), None
        if snap is None:
            return
        with self.save_lock:
            if len(snap) > self.saved:
                wrote = self._write_map(snap)
                self.saved = len(snap)
                if wrote:                                # what other maskers had written: the next request merges
                    with self.pend_lock:                 # it in its own turn (no second wait for this one), and
                        self.map_wrote = wrote           # this write needn't be read back from the file

    def _write_map(self, snap):
        """MS._save_map (merge into the file on disk under its lock, atomic replace, owner-only), returning what
        it wrote and the file's time after: no other writer can come in between, they take the same lock."""
        d = os.path.dirname(self.map_path) or "."
        try:
            os.makedirs(d, mode=0o700, exist_ok=True)
            with open(self.map_path + ".lock", "w") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                try:
                    with open(self.map_path, encoding="utf-8") as f:
                        disk = json.load(f)
                    merged = {**disk, **snap} if isinstance(disk, dict) else dict(snap)
                except (OSError, ValueError, TypeError):
                    merged = dict(snap)
                fd, tmp = tempfile.mkstemp(dir=d)        # mkstemp is 0600
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(merged, f)
                os.replace(tmp, self.map_path)
                return merged, _mtime(self.map_path)
        except OSError as e:
            sys.stderr.write(f"[shushkit] cannot save the unmask map: {e}\n")
            return None

    def _count(self, session, out, caught):
        """For the line under the replies: what this conversation's latest request held."""
        if len(self.sessions) > 500:
            for k in sorted(self.sessions, key=lambda k: self.sessions[k]["t"])[:100]:
                del self.sessions[k]
        flat = json.dumps(out.get("messages"), ensure_ascii=False)
        prev = self.sessions.get(session, {})
        self.sessions[session] = {"values": len(set(MS.TOKEN_RE.findall(flat))),
                                  "images": flat.count("[Shushkit withheld this "),
                                  "caught": prev.get("caught", 0) + caught, "t": time.time()}

    def record(self, body, session=None, tool=None):
        """Keep what was sent, so you can look at it (`shushkit show`, `shushkit report`). Only what is new in
        this request: Claude Code resends the whole conversation every turn. Masked text only; never the
        originals. Also which session, tool and working folder it came from, and for tool calls the tool's
        name and whether its result was an error (for the report: a path mentioned vs a file read)."""
        if not isinstance(body.get("messages"), list) or not body["messages"]:
            return
        msgs = body["messages"]
        conv = hashlib.sha256(json.dumps(msgs[0], sort_keys=True, ensure_ascii=False).encode("utf-8", "surrogatepass")).hexdigest()[:12]
        seen = self.convs.get(conv, 0)
        new = msgs[seen:] if seen < len(msgs) else msgs[-1:]
        self.convs[conv] = len(msgs)
        texts = []

        def walk(o, role, extra=None):
            if isinstance(o, str):
                if o.strip():
                    texts.append({"role": role, "text": o[:20000], **(extra or {})})
            elif isinstance(o, list):
                for x in o:
                    walk(x, role, extra)
            elif isinstance(o, dict):
                kind = o.get("type")
                if kind in _MODEL_ONLY or (role == "assistant" and kind == "text"):
                    return                                   # what the model wrote is not what we sent
                if kind in ("tool_use", "mcp_tool_use"):
                    return walk(json.dumps(o.get("input"), ensure_ascii=False), "assistant (tool call)",
                                {"tool": o.get("name"), "id": o.get("id")})
                if kind in ("function_call", "custom_tool_call", "local_shell_call"):          # Codex
                    args = o.get("arguments", o.get("input", o.get("action")))
                    return walk(args if isinstance(args, str) else json.dumps(args, ensure_ascii=False),
                                "assistant (tool call)", {"tool": o.get("name") or kind, "id": o.get("call_id")})
                if kind in ("tool_result", "function_call_output", "custom_tool_call_output"):
                    res = {"id": o.get("tool_use_id") or o.get("call_id"), **({"error": True} if o.get("is_error") else {})}
                    for k, v in o.items():
                        if k not in _RAW_KEYS and k != "call_id":
                            walk(v, "tool result", res)
                    return
                for k, v in o.items():
                    if k not in _RAW_KEYS:
                        walk(v, role, extra)
        for m in new:
            walk(m.get("content"), m.get("role", "?"))
        e = {"t": int(time.time()), "conv": conv, "model": body.get("model"), "turn": len(msgs), "blocks": texts}
        where = _working_folder(body)
        e.update({k: v for k, v in (("session", session), ("tool", tool), ("project", where)) if v})
        calls = getattr(self, "call_tools", None)
        if calls is None:
            calls = self.call_tools = {}
        for b in texts:
            if b.get("tool") and b.get("id"):
                calls[b["id"]] = b["tool"]
        if len(calls) > 5000:
            for k in list(calls)[:2500]:
                del calls[k]
        try:
            decoy_check(texts, calls, tool or "claude-code", where, session)
        except (OSError, ValueError):
            pass
        if self.cfg.get("record", True):
            _append_sent(e)

    @staticmethod
    def _mk(kind, value):
        """Key for something the model wrote. Unlike masked text it doesn't depend on config or version."""
        return hmac.new(MS._key(), (f"m{kind}\0{value}").encode("utf-8", "surrogatepass"), hashlib.sha256).digest()

    def remember_model(self, kind, value, original="\0model"):
        """The model wrote this; send it back as is next time (`original`: what it wrote, if we changed it).
        Called while a reply streams: it must not wait for a text being masked, so when the masker is busy
        it is queued, and written before the next request is masked (or by a helper as soon as it's free)."""
        with self.pend_lock:
            self.pending.append((self._mk(kind, value), original))
        if self.lock.acquire(blocking=False):
            try:
                self._flush_model()
            finally:
                self.lock.release()
            return
        with self.pend_lock:
            if self.flushing:
                return
            self.flushing = True

        def later():
            try:
                with self.lock:
                    self._flush_model()
            finally:
                with self.pend_lock:
                    self.flushing = False
                if self.pending and self.lock.acquire(blocking=False):
                    try:
                        self._flush_model()
                    finally:
                        self.lock.release()
        threading.Thread(target=later, daemon=True).start()

    def _flush_model(self):
        """Write what the model wrote; the caller holds self.lock."""
        with self.pend_lock:
            items, self.pending = self.pending, []
        if items:
            for k, v in items:
                self._put(k, v)
            self.db.commit()

    def _from_model(self, kind, value):
        with self._held():
            return self._get(self._mk(kind, value))

    def restore_args(self, name, args):
        """The agent read a file masked and now edits it: put that file's own values back, so a token never
        replaces your data. Only values already in that very file are restored, and only for tools that
        write to it — real data is never copied anywhere new. A masked folder or file name is restored if
        such a path exists."""
        if name not in _FILE_TOOLS or not isinstance(args, dict) or "⟦" not in json.dumps(args, ensure_ascii=False):
            return args
        # no lock: the map only grows, and a token always means the same value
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
        with self.lock:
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

    def _oa_item(self, it):
        """One item of a Responses API `input`."""
        if not isinstance(it, dict):
            return self._any(it)
        t, role = it.get("type"), it.get("role")
        if t in ("reasoning", "compaction", "compaction_summary") or "encrypted_content" in it:
            return it                                    # the model's own, signed or encrypted
        if t in ("function_call", "custom_tool_call", "local_shell_call", "web_search_call") or \
                (t in (None, "message") and role == "assistant"):
            key = "arguments" if "arguments" in it else "input" if "input" in it else None
            if role == "assistant" and "content" in it:
                content = it["content"]
                if isinstance(content, list):
                    return {**it, "content": [c if isinstance(c, dict) and c.get("type") == "output_text" and
                                              self._from_model("text", c.get("text", "")) else self._oa_part(c)
                                              for c in content]}
                return {**it, "content": self._oa_part(content)}
            if key and isinstance(it.get(key), str) and self._from_model("tool", it[key]):
                return it
            return {k: v if k in _RAW_KEYS or k in _OA_RAW else self._any(v) for k, v in it.items()}
        if (t == "message" or role in ("user", "developer", "system")) and "content" in it:
            c = it["content"]
            return {**it, "content": self._oa_part(c) if not isinstance(c, list) else [self._oa_part(x) for x in c]}
        return {k: v if k in _RAW_KEYS or k in _OA_RAW else self._oa_part(v) if k == "output" else self._any(v)
                for k, v in it.items()}

    def _oa_part(self, c):
        if isinstance(c, str):
            return self.text(c)
        if isinstance(c, list):
            return [self._oa_part(x) for x in c]
        if isinstance(c, dict):
            if c.get("type") in ("input_image", "input_file", "image_url") and not self.allow_images:
                with self.lock:
                    self.images += 1
                return {"type": "input_text", "text": IMAGE_NOTE.format(what="image" if "image" in c["type"] else "file")}
            return {k: v if k in _RAW_KEYS or k in _OA_RAW else self._any(v) for k, v in c.items()}
        return c

    def _begin(self):
        """Start of a request: its counters, what the model wrote meanwhile, values other maskers learned.
        A request queues for the masker once: the map file is read before, and what it holds is merged after
        the request's turn has come, together with its texts (each extra wait in the queue is a whole turn of
        every request ahead of it)."""
        _work.wait = _work.new = _work.full = _work.incr = _work.texts = _work.carried = _work.caught = 0
        _work.same = 0
        _work.settled, _work.snap = False, None
        if not self.WHOLE:                               # texts take turns one at a time (tests): as before
            with self._held():
                self._flush_model()
            self.refresh_map()
            if self.cfg.get("recheck_mask") and _mtime(RECHECK) != self.recheck_seen:
                self._new_promoted()
            return
        with self.pend_lock:                             # the file read (or what we last wrote): outside the masker
            wrote, self.map_wrote = self.map_wrote, None
        got = wrote if wrote is not None and wrote[1] == _mtime(self.map_path) else self._read_map()
        t = time.time()
        self.lock.acquire()                              # the texts of one request, one request at a time
        _work.wait += time.time() - t
        _work.holding = True
        try:
            self._flush_model()
            if got is not None:
                self._merge_map(*got)
            if self.cfg.get("recheck_mask") and _mtime(RECHECK) != self.recheck_seen:
                self._new_promoted()
        except BaseException:                            # the request fails before its try: free the masker
            _work.holding, _work.settled = False, True
            self.lock.release()
            raise

    def _settle(self):
        """End of a request's masking, once: what it learned to the database and a copy of the map to write (if
        it grew), still in the request's turn; then the masker is free. The map is written after, outside it."""
        if getattr(_work, "settled", False):
            return
        _work.settled = True
        held = getattr(_work, "holding", False)
        if not held:
            t = time.time()
            self.lock.acquire()
            _work.wait = getattr(_work, "wait", 0) + time.time() - t
        try:
            self.db.commit()
            _work.snap = dict(self.mapping) if self.reversible and len(self.mapping) != self.saved else None
        finally:
            _work.holding = False
            self.lock.release()

    def _new_promoted(self):
        """The daily recheck found more values that look like a person: masked from this request on, in old
        texts too (each is checked against them once more)."""
        seen = _mtime(RECHECK)
        with self._held():
            self.recheck_seen = seen
            self.promoted = _promoted_matcher(self.mapping)
            self.fresh.clear()
            self.db.execute("delete from checked")

    def responses(self, body, session=None):
        """Mask an OpenAI Responses API body (Codex)."""
        self._begin()
        try:
            out = dict(body)
            if isinstance(body.get("instructions"), str):
                out["instructions"] = self.text(body["instructions"]) + "\n\n" + TOKEN_NOTE
            if "input" in body:
                inp = body["input"]
                out["input"] = self.text(inp) if isinstance(inp, str) else [self._oa_item(x) for x in inp] \
                    if isinstance(inp, list) else self._any(inp)
            if isinstance(body.get("tools"), list):
                out["tools"] = self._schema(body["tools"])
            self._settle()                               # the masker is free from here
            with self.book:
                try:
                    self.record({"model": body.get("model"), "messages": [
                        {"role": (x.get("role") or x.get("type") or "?") if isinstance(x, dict) else "user",
                         "content": [x] if isinstance(x, dict) else x}
                        for x in (out.get("input") if isinstance(out.get("input"), list) else [out.get("input")])
                        if not (isinstance(x, dict) and (x.get("type") in ("reasoning",) or x.get("role") == "assistant"))]},
                        session, "codex")
                except (OSError, ValueError, TypeError, AttributeError):
                    pass
                if session and isinstance(out.get("input"), list):
                    self._count(session, {"messages": out["input"]}, _work.caught)
            return out
        finally:
            self._finish()

    def request(self, body, session=None):
        """Mask a Messages API request body (returns a new one)."""
        self._begin()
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
            self._settle()                               # the masker is free from here
            with self.book:
                try:
                    self.record(out, session, "claude-code")
                except (OSError, ValueError, TypeError):
                    pass                             # a full disk must not stop the work
                if session and body.get("messages"):
                    self._count(session, out, _work.caught)
            return out
        finally:                                     # also when refused: no token may exist without its map entry
            self._finish()


def _mtime(p):
    try:
        st = os.stat(p)
        return st.st_mtime_ns, st.st_size
    except OSError:
        return None


SENT = os.path.join(HOME, "sent.jsonl")                  # what went to the model, masked (shushkit show)
CAUGHT = os.path.join(HOME, "caught.jsonl")              # tokens the last check put in (no values)
_files_lock = threading.Lock()


def _append(path, obj, limit, lines=None):
    line = ("".join(x + "\n" for x in lines) if lines is not None else json.dumps(obj, ensure_ascii=False) + "\n"
            ).encode("utf-8", "surrogatepass")
    with _files_lock:
        os.makedirs(HOME, mode=0o700, exist_ok=True)
        fd = os.open(path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        try:
            os.write(fd, line)
            size = os.fstat(fd).st_size
        finally:
            os.close(fd)
        if size <= limit:
            return
        if path != SENT:
            _trim(path, limit)
            return
        if _trimming.locked():
            return
        _trimming.acquire()

    def later():                                         # sent.jsonl: counted first, in its own process
        try:
            _summarize_apart()
            with _files_lock:
                _trim(path, limit)
        except OSError:
            pass
        finally:
            _trimming.release()
    threading.Thread(target=later, daemon=True).start()


_trimming = threading.Lock()


def _trim(path, limit):
    """Keep the newer half. The caller holds _files_lock."""
    try:
        size = os.path.getsize(path)
    except OSError:
        return
    if size <= limit:
        return
    with open(path, "rb") as f:
        f.seek(size - limit // 2)
        tail = f.read().split(b"\n", 1)[-1]
    tmp = path + ".tmp"
    with os.fdopen(os.open(tmp, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600), "wb") as f:
        f.write(tail)
    os.replace(tmp, path)


TIMING = os.path.join(HOME, "timing.jsonl")              # what the gateway added to each request, in ms
TIMING_LIMIT = 2 << 20


def _timing(kind, mask_s, reply_s, total_s, size=0, work=None):
    """Counts only: how long, how big, how many texts were new, checked again in full or only for what is new,
    and how long it waited for another request's masking."""
    w = work or {}
    row = {"t": int(time.time()), "kind": kind, "mask_ms": round(mask_s * 1000, 1), "reply_ms": round(reply_s * 1000, 1),
           "total_ms": round(total_s * 1000), "kb": size // 1024, **w}
    try:
        _append(TIMING, row, TIMING_LIMIT)
    except OSError:
        pass
    if mask_s + reply_s > 5:
        _log(f"slow: Shushkit added {mask_s + reply_s:.1f} s to a {kind} request "
             f"(masking {mask_s:.1f} s of which {w.get('wait_ms', 0) / 1000:.1f} s waiting for another request; "
             f"reply {reply_s:.1f} s; {size // 1024} KB, {w.get('texts', 0)} texts: {w.get('new', 0)} new, "
             f"{w.get('full', 0)} checked in full, {w.get('incr', 0)} for new values only, {w.get('carried', 0)} carried over "
             f"from an earlier engine, {w.get('same', 0)} taken over unchanged)")


SENT_LIMIT = 8 << 20        # past this, the older half of sent.jsonl is dropped
CAUGHT_LIMIT = 1 << 20


def _append_sent(obj):
    _append(SENT, obj, SENT_LIMIT)


_CWD = (MS.re.compile(r"(?:Primary )?[Ww]orking directory:\s*(\S[^\n]*?)\s*$", MS.re.M),
        MS.re.compile(r"<cwd>\s*([^<\n]+?)\s*</cwd>"))


def _working_folder(body):
    """The session's working folder, as the agent itself stated it in the request (system prompt or
    Codex's environment context)."""
    found = []

    def walk(o, depth=0):
        if found or depth > 6:
            return
        if isinstance(o, str):
            for rx in _CWD:
                m = rx.search(o)
                if m:
                    found.append(m.group(1).strip())
                    return
        elif isinstance(o, list):
            for x in o[:40]:
                walk(x, depth + 1)
        elif isinstance(o, dict):
            for v in o.values():
                walk(v, depth + 1)
    walk(body.get("system"))
    walk((body.get("messages") or [])[:3])
    return found[0] if found else None


def _note_caught(tok):
    try:
        _append(CAUGHT, {"t": int(time.time()), "token": tok}, CAUGHT_LIMIT)
    except OSError:
        pass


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
            hold = b.get("type") == "tool_use" and (b.get("name") in _FILE_TOOLS or getattr(self.m, "user_on", False))
            self.blocks[i] = [b, [], [] if hold else None]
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
            new = self.m.restore_username(new)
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


class ReplyOA(Reply):
    """A Responses API reply (Codex). Passed through byte for byte; finished items teach us what the model
    wrote, so it is sent back exactly as written next turn."""

    def event(self, raw):
        try:
            ev = json.loads(b"".join(ln[5:] for ln in raw.splitlines() if ln.startswith(b"data:")))
        except (ValueError, AttributeError):
            return raw
        if isinstance(ev, dict) and ev.get("type") == "response.output_item.done":
            self.learn_item(ev.get("item") or {})
        return raw

    def learn_item(self, it):
        if not isinstance(it, dict):
            return
        if it.get("type") == "message":
            for c in it.get("content") or []:
                if isinstance(c, dict) and c.get("type") == "output_text":
                    self.m.remember_model("text", c.get("text") or "")
        for k in ("arguments", "input"):
            if isinstance(it.get(k), str) and it.get("type") != "message":
                self.m.remember_model("tool", it[k])

    def whole(self, raw):
        try:
            for it in json.loads(raw).get("output") or []:
                self.learn_item(it)
        except (ValueError, AttributeError):
            pass
        return raw


def _codex_upstream(headers):
    """Signed in with ChatGPT (an account id is sent) -> ChatGPT's Codex endpoint, else the OpenAI API."""
    return _global_config().get("codex_upstream") or (CODEX_CHATGPT if headers.get("chatgpt-account-id") else CODEX_API)


def _is_codex(headers, path):
    return bool(headers.get("originator") or headers.get("chatgpt-account-id")) or path.rstrip("/") == "/v1/responses"


def _unpack(raw, enc):
    """A compressed request body (Codex sends zstd). Unknown -> None (refused, never sent unchecked)."""
    enc = (enc or "").strip().lower()
    if not enc or enc == "identity":
        return raw
    try:
        if enc == "zstd":
            from compression import zstd                # Python 3.14+
            return zstd.decompress(raw)
        if enc == "gzip":
            import gzip
            return gzip.decompress(raw)
        if enc == "deflate":
            import zlib
            return zlib.decompress(raw)
        if enc == "br":
            return None
    except Exception:
        return None
    return None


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
    requests = active = busy = 0
    gate = threading.Lock()
    building = threading.Lock()                          # only the masker build: it can take seconds

    def setup(self):
        _current[threading.get_ident()] = self
        self.t0, self.phase, self.kind, self.mask_s = time.time(), "waiting for a request", "?", None
        super().setup()

    def handle_one_request(self):
        """Counted from the first byte of a request to the last byte of its reply, so a gateway that is
        stepping down exits only when nothing is half answered (an idle kept-alive connection isn't)."""
        self.t0, self.phase, self.kind, self.mask_s = time.time(), "idle", "?", None   # a kept-alive connection
        self.raw_requestline = self.rfile.readline(65537)
        if not self.raw_requestline:
            self.close_connection = True
            return
        self.t0, self.phase, self.kind, self.mask_s = time.time(), "reading the request", "?", None
        with Handler.gate:
            Handler.busy += 1
        try:
            self._one()
        finally:
            with Handler.gate:
                Handler.busy -= 1
            if self.mask_s is not None:
                _timing(self.kind, self.mask_s, getattr(self, "reply_s", 0.0), time.time() - self.t0,
                        getattr(self, "size", 0), getattr(self, "work", None))

    def _one(self):
        if len(self.raw_requestline) > 65536:
            self.requestline = self.request_version = self.command = ""
            self.send_error(414)
            return
        if not self.parse_request():
            return
        method = getattr(self, "do_" + self.command, None)
        if method is None:
            self.send_error(501, f"Unsupported method ({self.command!r})")
            return
        method()
        self.wfile.flush()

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
        if cls.masker is not None and now == cls.config_seen:
            return cls.masker
        with cls.building:                               # not cls.gate: every connection takes that one
            if cls.masker is None or now != cls.config_seen:
                cfg = _global_config(strict=True)
                if cls.masker is None or _masking_cfg(cfg) != _masking_cfg(cls.masker.cfg):
                    cls.masker = Masker(cfg)
                else:
                    cls.masker.cfg = cfg                 # nothing about masking changed: keep it as it is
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
        self.kind = "status" if path.startswith("/shushkit/") else "codex" if _is_codex(self.headers, path) else \
            "count_tokens" if path.endswith("count_tokens") else "claude"
        if path == "/shushkit/status":
            self.phase = "answering a status check"
            m = self.masker or Masker.__new__(Masker)
            sid = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query).get("session", [""])[0]
            return self._send(200, {"session": getattr(m, "sessions", {}).get(sid) if sid else None,"shushkit": True, "pid": os.getpid(), "requests": Handler.requests,
                                    "values_masked": getattr(m, "masked_values", 0), "images_withheld": getattr(m, "images", 0),
                                    "caught": getattr(m, "caught", 0),
                                    "up_seconds": int(time.time() - self.started), "upstream": self.upstream.geturl(),
                                    "engine": MS.FINGERPRINT[:12], "generation": GENERATION, "built": MS.BUILT,
                                    "level": getattr(m, "tier", None)})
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
            self.unpacked = False
            codex = _is_codex(self.headers, path)
            if path.rstrip("/") not in (("/v1/responses", "/v1/responses/compact") if codex else
                                        ("/v1/messages", "/v1/messages/count_tokens")):
                return self._refuse(403, f"{path} is not an endpoint the gateway knows how to mask")
            if self.headers.get("Content-Encoding"):
                raw = _unpack(raw, self.headers.get("Content-Encoding"))
                if raw is None:
                    return self._refuse(415, "this compressed request body can't be checked")
                self.unpacked = True
            try:
                msg = json.loads(raw)
            except ValueError:
                return self._refuse(400, "request body is not JSON")
            self.phase = "masking the request"
            m0 = time.time()
            try:
                masker = self.current_masker()
            except (ValueError, OSError, sqlite3.Error) as e:
                return self._refuse(400, str(e))
            try:
                body = json.dumps(masker.responses(msg, self.headers.get("session-id")) if codex else
                                  masker.request(msg, self.headers.get("X-Claude-Code-Session-Id")),
                                  ensure_ascii=False).encode("utf-8", "surrogatepass")
            except Exception as e:                       # fail closed
                return self._refuse(400, f"request withheld, it could not be masked ({type(e).__name__})")
            try:
                chain_append(body)
            except OSError as e:
                sys.stderr.write(f"[shushkit] record: {type(e).__name__}\n")
            self.mask_s = time.time() - m0
            self.size = len(raw)
            self.work = {"wait_ms": round(getattr(_work, "wait", 0) * 1000), "texts": getattr(_work, "texts", 0),
                         "new": getattr(_work, "new", 0), "full": getattr(_work, "full", 0),
                         "incr": getattr(_work, "incr", 0), "carried": getattr(_work, "carried", 0),
                         "same": getattr(_work, "same", 0)}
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
            if k.lower() not in _HOP and not (k.lower() == "content-encoding" and getattr(self, "unpacked", False)):
                hdr[k] = v
        hdr["Accept-Encoding"] = "identity"
        codex = _is_codex(self.headers, path)
        url = urllib.parse.urlparse(os.environ.get("SHUSHKIT_CODEX_UPSTREAM") or _codex_upstream(self.headers)) \
            if codex else self.upstream
        target = url.path.rstrip("/") + (self.path[3:] if codex and self.path.startswith("/v1/") else self.path)
        conn = _connect(url, self.tls)
        started = False
        self.phase, self.reply_s = "waiting for the model", 0.0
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
            self.phase = "sending the reply"
            if no_body:
                return
            ear = (ReplyOA if codex else Reply)(self.used) if self.used and r.status == 200 and \
                path.rstrip("/") in ("/v1/messages", "/v1/responses") else None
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
                elif ear:
                    r0 = time.time()
                    out = ear.feed(chunk)
                    self.reply_s += time.time() - r0
                    emit(out)
                else:
                    emit(chunk)
            if ear:
                r0 = time.time()
                out = ear.end() if sse else ear.whole(b"".join(whole))
                self.reply_s += time.time() - r0
                emit(out)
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
    allow_reuse_port = True          # the next version listens before this one lets go: no gap
    request_queue_size = 64

    def handle_error(self, request, client_address):     # no tracebacks: they can quote request data
        """Logged with when, what kind of request, how far it got and after how long: a client that hung up
        while the model was still answering is a client that gave up; one that hung up on a status check
        after its own short timeout says the gateway was slow to answer."""
        err = sys.exc_info()[0].__name__
        h = _current.get(threading.get_ident())
        if h is None:
            return _log(f"connection error: {err}")
        if h.phase == "idle":
            return                                       # the client closed a kept-alive connection it no longer needs
        _log(f"connection closed by the client ({h.kind}, {h.phase}, after {time.time() - h.t0:.2f} s): {err}"
             if err in ("BrokenPipeError", "ConnectionResetError", "ConnectionAbortedError") else
             f"connection error ({h.kind}, {h.phase}, after {time.time() - h.t0:.2f} s): {err}")

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            _current.pop(threading.get_ident(), None)


_current = {}                                            # thread -> the handler it runs, for handle_error


def _log(msg):
    """A timestamped line in gateway.log, whoever writes it (the gateway, the service, a session's ensure)."""
    line = (time.strftime("%Y-%m-%d %H:%M:%S ") + msg + "\n").encode("utf-8", "replace")
    try:
        os.makedirs(HOME, mode=0o700, exist_ok=True)
        fd = os.open(os.path.join(HOME, "gateway.log"), os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        try:
            os.write(fd, line)
        finally:
            os.close(fd)
    except OSError:
        sys.stderr.write(line.decode())


def serve(port=None, upstream=None, after=None):
    """`after`: the pid of the gateway this one replaces. It is ready before that one is told to stop, and
    takes the port the moment it is freed, so requests in between are refused for milliseconds, not seconds."""
    cfg = _global_config()
    Handler.upstream = urllib.parse.urlparse(upstream or os.environ.get("SHUSHKIT_UPSTREAM")
                                             or cfg.get("gateway_upstream") or UPSTREAM)
    Handler.tls = _tls()
    addr = ("127.0.0.1", port if port is not None else _port(cfg))
    if not after and status(addr[1], timeout=1):          # sharing the port is only for a handover
        _log("gateway already running: this one exits")
        return
    def warm():
        try:
            Handler.current_masker()
        except Exception:
            pass                                         # a broken config: requests will say so
    def ready():                                         # for whoever started this one: the old one may stop now
        try:
            open(os.path.join(HOME, f"gateway.ready.{os.getpid()}"), "w").close()
        except OSError:
            pass
    if after:
        warm()                                           # a handover: ready before it takes any request
    alive = _hold_alive()                                # before it listens: the front then stays away
    end = time.time() + (20 if after else 3)
    while True:
        try:
            srv = Server(addr, Handler)
            break
        except OSError as e:
            if e.errno != errno.EADDRINUSE:
                raise
            if after:
                ready()                                  # it doesn't share the port: it must step aside first
            if time.time() > end:
                st = status(addr[1], timeout=1)
                _log("gateway already running (pid %s): this one exits" % (st or {}).get("pid") if st else
                     f"port {addr[1]} is taken by another program: gateway not started")
                return
            time.sleep(0.02)
    if after:
        ready()
    try:
        with open(PIDFILE, "w") as f:
            f.write(str(os.getpid()))
    except OSError:
        pass
    _exit_reasons()
    if not after:
        threading.Thread(target=warm, daemon=True).start()   # nothing answers yet: take the port first
    threading.Thread(target=_watch_plugin, args=(srv,), daemon=True).start()
    threading.Thread(target=_summary_loop, daemon=True).start()
    print(time.strftime("%Y-%m-%d %H:%M:%S ") +
          f"shushkit gateway on http://127.0.0.1:{srv.server_address[1]}  ->  {Handler.upstream.geturl()}", flush=True)

    closed, stopping = threading.Event(), threading.Lock()

    def _stopping(*sig):
        # free the port at once for the next version, but let replies in progress finish
        if not stopping.acquire(blocking=False):
            return                                       # already stopping
        if sig:
            _log(f"gateway pid {os.getpid()} stopping: asked to (SIGTERM)")

        def go():
            srv.shutdown()
            try:
                srv.socket.setblocking(False)             # connections already queued here: answer them
                while True:
                    try:
                        req, client = srv.socket.accept()
                    except OSError:
                        break
                    req.setblocking(True)
                    srv.process_request(req, client)
                srv.socket.close()
            finally:
                if alive:
                    alive.close()                        # no longer listening: the front may answer
                closed.set()
        threading.Thread(target=go, daemon=True).start()
    signal.signal(signal.SIGTERM, _stopping)

    def successor():
        """Only the gateway named in gateway.pid serves. One that finds a newer one there steps down, so no
        two gateways ever share the port for long, however they were started."""
        while True:
            time.sleep(2)
            try:
                with open(PIDFILE) as f:
                    other = int(f.read().strip())
            except (OSError, ValueError):
                continue
            if other != os.getpid() and _ours_pid(other):
                _log(f"replaced by gateway pid {other}: stopping")
                _stopping()
                return
    threading.Thread(target=successor, daemon=True).start()
    if after and str(after).isdigit() and int(after) != os.getpid() and _ours_pid(int(after)):
        try:
            os.kill(int(after), signal.SIGTERM)          # the one this replaces: it drains and exits
        except OSError:
            pass
    try:
        srv.serve_forever(poll_interval=0.1)
    except KeyboardInterrupt:
        return
    if not (stopping.locked() and closed.wait(10)):      # stopped another way: close it here
        srv.socket.close()
        if alive:
            alive.close()
    end = time.time() + 900
    while (Handler.active or Handler.busy) and time.time() < end:
        time.sleep(0.2)


_CRASH_LOG = None                                       # gateway.log, open for faulthandler
_SERVING = False                                        # this process wrote gateway.pid (see _ended)


def _exit_reasons():
    """A gateway that ends always says why in gateway.log. A crash in C code (faulthandler: the stack of every
    thread); a signal that would end it without a word (SIGHUP, SIGINT, SIGQUIT, SIGUSR1, SIGUSR2, ...) is
    logged first, then does what it did before. SIGTERM already has its own line (a stop or a handover). Only
    SIGKILL and the system ending it can't be seen from here: the service logs those (_Watch)."""
    global _CRASH_LOG, _SERVING
    import faulthandler
    _SERVING = True
    try:
        open(os.path.join(HOME, f"gateway.run.{os.getpid()}"), "w").close()     # removed by _ended
    except OSError:
        pass
    try:
        _CRASH_LOG = open(os.path.join(HOME, "gateway.log"), "a")
        faulthandler.enable(file=_CRASH_LOG, all_threads=True)
    except (OSError, ValueError, RuntimeError):
        pass

    def said(sig, frame):
        name = signal.Signals(sig).name
        _log(f"gateway pid {os.getpid()} ending: signal {name}")
        _ended(f"signal {name}")
        if sig == signal.SIGINT:
            raise KeyboardInterrupt                      # as before: serve() returns, the process exits
        signal.signal(sig, signal.SIG_DFL)
        os.kill(os.getpid(), sig)
    for name in ("SIGHUP", "SIGINT", "SIGQUIT", "SIGUSR1", "SIGUSR2", "SIGALRM", "SIGVTALRM", "SIGPROF",
                 "SIGXCPU", "SIGXFSZ"):
        sig = getattr(signal, name, None)
        try:
            if sig is not None and signal.getsignal(sig) not in (signal.SIG_IGN, None):
                signal.signal(sig, said)
        except (OSError, ValueError, RuntimeError):
            pass


def _ended(why):
    """For the service: this gateway saw its own end and said why (see _Watch)."""
    try:
        os.remove(os.path.join(HOME, f"gateway.run.{os.getpid()}"))
    except OSError:
        pass


PLUGIN = os.path.join(HOME, "plugin.json")              # written by the plugin: where Claude Code lists it


def plugin_removed():
    """Installed as a plugin, and no Claude Code configuration lists it any more."""
    try:
        with open(PLUGIN, encoding="utf-8") as f:
            lists = json.load(f).get("installed_lists") or []
    except (OSError, ValueError, AttributeError):
        return False
    seen = False
    for p in lists:
        try:
            with open(p, encoding="utf-8") as f:
                if '"shushkit@' in f.read():
                    return False
            seen = True
        except OSError:
            continue
    return seen


def _watch_plugin(srv):
    """Removed the plugin without `shushkit off`? Then put Claude Code back to normal, or it would keep
    calling a gateway that nothing starts any more."""
    while True:
        time.sleep(20)
        try:
            if plugin_removed():
                import contextlib
                import io
                with contextlib.redirect_stdout(io.StringIO()):
                    turn_off(everywhere=True)
                service_remove()
                os.remove(PLUGIN)
                sys.stderr.write("[shushkit] the plugin was removed: gateway turned off\n")
                threading.Thread(target=srv.shutdown, daemon=True).start()
                return
        except Exception:
            pass


# ───────────────────────── on / off / run / status ─────────────────────────
def _ask(port=None, timeout=1.0):
    """What answers /shushkit/status: a dict, "refused" if nothing listens, None if no usable answer in time."""
    try:
        c = http.client.HTTPConnection("127.0.0.1", port or _port(), timeout=timeout)
        c.request("GET", "/shushkit/status")
        d = json.loads(c.getresponse().read())
        return d if isinstance(d, dict) else None
    except ConnectionRefusedError:
        return "refused"
    except (OSError, ValueError, http.client.HTTPException, AttributeError):
        return None


def status(port=None, timeout=1.0):
    d = _ask(port, timeout)
    return d if isinstance(d, dict) and d.get("shushkit") else None


# Raised with every release. Sessions opened before an update keep running the old copy of the plugin;
# they must not stop a newer gateway that sessions opened after it are using.
GENERATION = 49
VERSION = "0.29.0"                                       # the plugin's version: the same in plugin.json


def _keep(st):
    """Leave the running gateway alone? Yes unless this copy is a newer release, or the same release
    with a newer build of the engine (an update). Never replace a newer one: sessions opened before an
    update still run the old copy, and two copies replacing each other would cut every session off."""
    gen = int(st.get("generation") or 0)
    if gen != GENERATION:
        return gen > GENERATION
    return st.get("engine") == MS.FINGERPRINT[:12] or int(st.get("built") or 0) >= MS.BUILT


PIDFILE = os.path.join(HOME, "gateway.pid")


def _probe(port=None, timeout=3.0):
    """"ok" if the gateway answers, "busy" if something holds the port but doesn't answer in time (a loaded
    machine, a long request), "gone" if nothing accepts connections."""
    d = _ask(port, timeout)
    if isinstance(d, dict) and d.get("shushkit"):
        return "ok"
    if isinstance(d, dict) and d.get("front"):           # the front answers: no gateway, unless it says one runs
        return "gone" if d.get("gateway") == "down" else "busy"
    if d == "refused":
        return "gone"
    try:
        socket_ = __import__("socket").create_connection(("127.0.0.1", port or _port()), timeout=timeout)
        socket_.close()
        return "busy"
    except TimeoutError:                                 # its queue is full or the machine is loaded: not gone
        return "busy"
    except OSError:
        return "gone"


def _ours_pid(pid):
    try:
        out = subprocess.run(["ps", "-p", str(pid), "-o", "command="], capture_output=True, text=True, timeout=5).stdout
        return "shushkit-gateway.py serve" in out
    except (OSError, subprocess.SubprocessError):
        return False


def _alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _kill_hung():
    """A gateway that holds the port but doesn't answer would split the traffic with a new one."""
    try:
        with open(PIDFILE) as f:
            pid = int(f.read().strip())
    except (OSError, ValueError):
        return
    if pid != os.getpid() and _ours_pid(pid):
        _log(f"gateway (pid {pid}) is not answering: stopping it")
        try:
            os.kill(pid, 9)
        except OSError:
            pass


def ensure(now=False, renew=None):
    """Make sure a current gateway answers. On a Mac the background service owns it (`now` is the
    service's own call); elsewhere, or without the service, start or replace it here. `renew`: the pid of a
    gateway to replace even though it is current (the service, for one running at background priority)."""
    if not now and service_wanted():
        if not service_running():
            service_install()
        else:
            service_refresh()
        for _ in range(100):                             # the service starts it within a second or two
            st = status(timeout=0.5)
            if st:
                return st
            time.sleep(0.1)
        # the service starts a gateway only while Shushkit is in use: `shushkit on` from the off state asks for one
        # before the settings say so. Start it here; the service looks after it from then on.
    st = status()
    if st and _keep(st) and not (renew and st.get("pid") == renew):
        return st
    os.makedirs(HOME, mode=0o700, exist_ok=True)
    with open(os.path.join(HOME, "ensure.lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)                 # sessions start together: one of them does it
        st = status()
        if st and _keep(st) and not (renew and st.get("pid") == renew):
            return st
        if not st:
            if _probe(timeout=5) == "busy":
                _log("gateway is busy (holds the port, slow to answer): leaving it alone")
                return None
            _kill_hung()
        return _start_gateway(st, os.path.realpath(__file__))


def _pidfile():
    try:
        with open(PIDFILE) as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return None


def _start_gateway(st, script):
    """Start the gateway in `script`. With `st` (the one answering now) the new one listens on the same port
    first, then the old one is told to stop and finishes what it was answering: no request is refused."""
    cmd = [sys.executable, script, "serve"] + (["--after", str(st["pid"])] if st else [])
    with open(os.path.join(HOME, "gateway.log"), "a") as log:
        new = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True,
                               cwd=os.path.expanduser("~"))
    if st:
        ready = os.path.join(HOME, f"gateway.ready.{new.pid}")
        for _ in range(400):                         # the new one has loaded and listens on the port too
            if os.path.exists(ready) or new.poll() is not None or _pidfile() == new.pid:
                break                                    # (a release before 0.22.0 only takes over gateway.pid)
            time.sleep(0.05)
        try:
            os.remove(ready)
        except OSError:
            pass
        _stop(st)
    for _ in range(200):
        time.sleep(0.05)
        st = status(timeout=0.5)
        if st and st.get("pid") == new.pid:
            return st
        if new.poll() is not None:
            return status()
    return status()


# ───────────────────────── background service (macOS) ─────────────────────────
# One owner for the gateway: launchd keeps `supervise` running, and only it starts, restarts and updates
# the gateway. Sessions, hooks and other copies of the plugin just wait for it.
SERVICE_LABEL = os.environ.get("SHUSHKIT_SERVICE_LABEL") or "dev.shushkit.gateway"
# The gateway is in the path of every request to the model and someone is waiting for each one: it runs at the
# priority of a program started from a terminal. ("Background", before 0.27.0, put it and everything it starts at
# the lowest priority, which a process can't leave; "Standard" is lower than a terminal's.) What isn't serving a
# request (the summary, the daily recheck) is started at background priority on purpose (_background).
PROCESS_TYPE = "Interactive"


def service_wanted():
    if sys.platform != "darwin" or os.environ.get("SHUSHKIT_NO_SERVICE"):
        return False
    if os.environ.get("SHUSHKIT_SERVICE_LABEL"):
        return True
    import pwd                                           # a throwaway HOME (tests) never touches the real one
    return os.path.realpath(os.path.expanduser("~")) == os.path.realpath(pwd.getpwuid(os.getuid()).pw_dir)


def _plist():
    return os.path.join(os.path.expanduser("~"), "Library", "LaunchAgents", SERVICE_LABEL + ".plist")


def _launchctl(*a):
    """Exit code, or None if launchctl didn't answer (a machine under heavy load)."""
    try:
        return subprocess.run(["launchctl", *a], capture_output=True, text=True, timeout=20).returncode
    except (OSError, subprocess.SubprocessError):
        return None


_NOT_FOUND = 113                                        # launchctl print: "Could not find service"


def service_running():
    """Only launchd saying it doesn't know the service means it isn't running. A failed or slow launchctl
    means "don't know", and reinstalling on a guess would restart a working service."""
    if not os.path.exists(_plist()):
        return False
    return _launchctl("print", f"gui/{os.getuid()}/{SERVICE_LABEL}") != _NOT_FOUND


def service_install():
    if not service_wanted():
        return False                                     # a throwaway HOME never installs the real service
    import plistlib
    gw = os.path.join(HOME, "cli", "shushkit-gateway.py")
    if not os.path.exists(gw):
        gw = os.path.realpath(__file__)
    py = shutil.which("python3") or sys.executable       # the stable path, not one Python version's folder
    env = {"HOME": os.path.expanduser("~"), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin:" + os.path.dirname(py)}
    for k in ("SHUSHKIT_PORT", "SHUSHKIT_UPSTREAM", "SHUSHKIT_CODEX_UPSTREAM", "SHUSHKIT_SERVICE_LABEL"):
        if os.environ.get(k):
            env[k] = os.environ[k]
    log = os.path.join(HOME, "gateway.log")
    data = plistlib.dumps({"Label": SERVICE_LABEL, "ProgramArguments": [py, gw, "supervise"],
                           "RunAtLoad": True, "KeepAlive": True, "ThrottleInterval": 1, "ProcessType": PROCESS_TYPE,
                           "WorkingDirectory": os.path.expanduser("~"), "EnvironmentVariables": env,
                           "StandardOutPath": log, "StandardErrorPath": log})
    path = _plist()
    try:
        with open(path, "rb") as f:
            same = f.read() == data
    except OSError:
        same = False
    known = _launchctl("print", f"gui/{os.getuid()}/{SERVICE_LABEL}") if os.path.exists(path) else _NOT_FOUND
    if same and known != _NOT_FOUND:
        return True
    os.makedirs(os.path.dirname(path), exist_ok=True)
    os.makedirs(HOME, mode=0o700, exist_ok=True)
    if known not in (_NOT_FOUND, 0):
        _log("service: launchctl didn't answer; not reinstalling now")
        return False
    if known == 0:
        _log("service: settings changed, reloading the service (the gateway keeps running)")
        _launchctl("bootout", f"gui/{os.getuid()}/{SERVICE_LABEL}")
    else:
        _log("service: not loaded, installing it")
    with open(path + ".tmp", "wb") as f:
        f.write(data)
    os.replace(path + ".tmp", path)
    return _launchctl("bootstrap", f"gui/{os.getuid()}", path) == 0 or service_running()


def service_refresh():
    """A service installed before 0.27.0 runs as a launchd "Background" process: the lowest priority, which its
    gateway inherits and can't leave (on a loaded Mac or on battery that added seconds to requests). Change only
    that in its file and reload it. The gateway keeps running meanwhile, and the service then replaces it with one
    at normal priority (see supervise)."""
    import plistlib
    path = _plist()
    try:
        with open(path, "rb") as f:
            d = plistlib.load(f)
    except (OSError, ValueError, plistlib.InvalidFileException):
        return False
    if not isinstance(d, dict) or d.get("ProcessType") == PROCESS_TYPE:
        return True
    with open(os.path.join(HOME, "service.lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)                 # sessions start together: one of them does it
        try:
            with open(path, "rb") as f:
                d = plistlib.load(f)
        except (OSError, ValueError, plistlib.InvalidFileException):
            return False
        if not isinstance(d, dict) or d.get("ProcessType") == PROCESS_TYPE:
            return True
        if _launchctl("print", f"gui/{os.getuid()}/{SERVICE_LABEL}") != 0:
            return False                                 # not loaded, or launchctl didn't answer: not now
        d["ProcessType"] = PROCESS_TYPE
        with open(path + ".tmp", "wb") as f:
            plistlib.dump(d, f)
        os.replace(path + ".tmp", path)
        _log("service: moving it out of the background priority band, reloading it (the gateway keeps running)")
        _launchctl("bootout", f"gui/{os.getuid()}/{SERVICE_LABEL}")
        for _ in range(20):
            if _launchctl("bootstrap", f"gui/{os.getuid()}", path) == 0 or service_running():
                return True
            time.sleep(0.5)
        _log("service: could not load it again; the next session will")
        return False


def _band(pid):
    """The scheduling priority of a process (ps), or None. macOS: 31 normal, 4 the background band."""
    try:
        out = subprocess.run(["ps", "-o", "pri=", "-p", str(pid)], capture_output=True, text=True, timeout=5).stdout
        return int(out.strip())
    except (OSError, subprocess.SubprocessError, ValueError):
        return None


def service_remove():
    """Stop restarting the gateway. The gateway itself keeps serving sessions already using it."""
    if not service_wanted():
        return False                                     # not this HOME's service (tests, other platforms)
    _log("service: removing it (the gateway keeps running)")
    was = os.path.exists(_plist())
    _launchctl("bootout", f"gui/{os.getuid()}/{SERVICE_LABEL}")
    try:
        os.remove(_plist())
    except OSError:
        pass
    return was


def _code_sig():
    d = os.path.join(HOME, "cli")
    out = []
    for fn in ("shushkit-gateway.py", "shushkit-mask.py", "names.txt", "mask-rules.json", "lang"):
        try:
            st = os.stat(os.path.join(d, fn))
            out.append((fn, st.st_mtime_ns, st.st_size))
        except OSError:
            out.append((fn, None, None))
    return tuple(out)


def _in_use():
    return is_on() or any(os.path.exists(x) for x in _ours()) or bool(os.environ.get("SHUSHKIT_SERVICE_LABEL"))


# After `shushkit off`, sessions opened before it still carry the gateway's address, for as long as they live (Orca
# keeps sessions for days). The gateway keeps serving them: the service starts it again whenever it is down while
# anything used it in the last KEEP_SERVING days, or something knocked on the port just now (the front saw it).
KEEP_SERVING = 30 * 86400
_KNOCK = [0.0]                                           # when the front last got a request for the model


def _still_used():
    try:
        if time.time() - os.path.getmtime(TIMING) < KEEP_SERVING:
            return True
    except OSError:
        pass
    return time.time() - _KNOCK[0] < 120


VERSIONS = os.path.join(HOME, "versions")                # the last few releases, for `shushkit rollback`
_RELEASE_FILES = ("shushkit-gateway.py", "shushkit-mask.py", "shushkit-mcp.py", "names.txt", "mask-rules.json", "lang")
KEEP_VERSIONS = 4


def _release_of(d):
    """(version, generation) of the gateway in a folder, read from the file (not this running copy)."""
    try:
        with open(os.path.join(d, "shushkit-gateway.py"), encoding="utf-8") as f:
            src = f.read()
    except OSError:
        return None, None
    import re as _re
    g = _re.search(r"^GENERATION = (\d+)", src, _re.M)
    v = _re.search(r'^VERSION = "([\w.+-]+)"', src, _re.M)
    return (v.group(1) if v else None), (int(g.group(1)) if g else None)


def _tree_sig(d):
    out = []
    for fn in _RELEASE_FILES:
        q = os.path.join(d, fn)
        if os.path.isdir(q):
            for x in sorted(os.listdir(q)):
                with open(os.path.join(q, x), "rb") as f:
                    out.append((fn + "/" + x, hashlib.sha256(f.read()).hexdigest()))
        elif os.path.exists(q):
            with open(q, "rb") as f:
                out.append((fn, hashlib.sha256(f.read()).hexdigest()))
    return out


def archive_release(src=None):
    """Keep a copy of the release in ~/.shushkit/cli, so going back to it needs no network. Only the last
    KEEP_VERSIONS are kept. Quiet; returns the version saved, or None."""
    src = src or os.path.join(HOME, "cli")
    ver, gen = _release_of(src)
    if not ver or gen is None:
        return None                                      # a release from before versions were kept
    dst = os.path.join(VERSIONS, ver)
    try:
        if os.path.isdir(dst) and _tree_sig(dst) == _tree_sig(src):
            return ver
        tmp = dst + f".tmp{os.getpid()}"
        shutil.rmtree(tmp, ignore_errors=True)
        os.makedirs(tmp, mode=0o700)
        for fn in _RELEASE_FILES:
            q = os.path.join(src, fn)
            if os.path.isdir(q):
                shutil.copytree(q, os.path.join(tmp, fn))
            elif os.path.exists(q):
                shutil.copy2(q, os.path.join(tmp, fn))
        with open(os.path.join(tmp, "release.json"), "w") as f:
            json.dump({"version": ver, "generation": gen, "saved": int(time.time())}, f)
        if _release_of(tmp) != (ver, gen):
            raise OSError("copy changed while saving")
        shutil.rmtree(dst, ignore_errors=True)
        os.replace(tmp, dst)
        kept = sorted((x for x in os.listdir(VERSIONS) if os.path.isfile(os.path.join(VERSIONS, x, "release.json"))),
                      key=lambda x: os.path.getmtime(os.path.join(VERSIONS, x, "release.json")))
        for old in kept[:-KEEP_VERSIONS]:
            if old != ver:
                shutil.rmtree(os.path.join(VERSIONS, old), ignore_errors=True)
        return ver
    except OSError:
        shutil.rmtree(dst + f".tmp{os.getpid()}", ignore_errors=True)
        return None


PIN = os.path.join(HOME, "pinned.json")                  # a rollback: the release to stay on until `forward`


def _kept():
    """{version: (generation, folder, saved)} for each release kept in ~/.shushkit/versions."""
    out = {}
    try:
        names = os.listdir(VERSIONS)
    except OSError:
        return out
    for v in names:
        d = os.path.join(VERSIONS, v)
        try:
            with open(os.path.join(d, "release.json")) as f:
                meta = json.load(f)
        except (OSError, ValueError):
            continue
        if _release_of(d) == (meta.get("version"), meta.get("generation")):
            out[v] = (meta["generation"], d, meta.get("saved"))
    return out


def pinned():
    try:
        with open(PIN) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _install(src):
    """Copy a kept release into ~/.shushkit/cli, the gateway last (it marks the release). Each file is replaced
    whole, never half-written."""
    cli = os.path.join(HOME, "cli")
    os.makedirs(cli, exist_ok=True)
    for fn in _RELEASE_FILES[1:] + _RELEASE_FILES[:1]:
        q = os.path.join(src, fn)
        if os.path.isdir(q):
            tmp = os.path.join(cli, fn + ".new")
            shutil.rmtree(tmp, ignore_errors=True)
            shutil.copytree(q, tmp)
            old = os.path.join(cli, fn + ".old")
            shutil.rmtree(old, ignore_errors=True)
            if os.path.exists(os.path.join(cli, fn)):
                os.replace(os.path.join(cli, fn), old)
            os.replace(tmp, os.path.join(cli, fn))
            shutil.rmtree(old, ignore_errors=True)
        elif os.path.exists(q):
            shutil.copy2(q, os.path.join(cli, fn + ".tmp"))
            os.replace(os.path.join(cli, fn + ".tmp"), os.path.join(cli, fn))


def _switch_to(src, gen):
    """Put a kept release in place and hand the port over to it. The service's supervisor restarts itself on
    the new files by itself; the handover is done here, because an older release never replaces a newer one."""
    _install(src)
    script = os.path.join(HOME, "cli", "shushkit-gateway.py")
    with open(os.path.join(HOME, "ensure.lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        st = status(timeout=3)
        if st and st.get("generation") == gen:
            return st
        _log(f"rollback: handing the gateway over to generation {gen}")
        return _start_gateway(st, script)


def rollback(target=None):
    kept, cur = _kept(), _release_of(os.path.join(HOME, "cli"))
    pin = pinned()
    if not target:
        if not kept:
            print("No releases kept yet (they are kept from 0.21.1 on, as they are installed).")
        for v, (g, _, saved) in sorted(kept.items(), key=lambda kv: kv[1][0], reverse=True):
            print(f"  {v:10} generation {g:<4} kept {_day(saved)}" + ("   ← running" if (v, g) == cur else ""))
        if pin:
            print(f"Pinned to {pin['version']} by a rollback: `shushkit rollback forward` goes back to the newest.")
        return 0
    if target in ("forward", "--forward"):
        if not pin:
            print("Not rolled back: nothing to do.")
            return 0
        newest = max(kept.items(), key=lambda kv: kv[1][0]) if kept else None
        if not newest:
            print("No kept release to go forward to.")
            return 1
        os.remove(PIN)
        st = _switch_to(newest[1][1], newest[1][0])
        _log(f"rollback: forward to {newest[0]}, unpinned")
        ok = st and st.get("generation") == newest[1][0]
        print(f"Back on {newest[0]}." if ok else f"Files are back on {newest[0]}; the gateway hasn't switched yet "
              "(see ~/.shushkit/gateway.log).")
        return 0 if ok else 1
    if target not in kept:
        print(f"{target} isn't kept on this computer. Kept: {', '.join(sorted(kept)) or 'none'}.")
        return 1
    gen, src, _ = kept[target]
    if (target, gen) == cur:
        print(f"Already on {target}.")
        return 0
    archive_release()                                    # the one running now stays available
    with open(PIN + ".tmp", "w") as f:
        json.dump({"version": target, "generation": gen, "from": cur[0], "t": int(time.time())}, f)
    os.replace(PIN + ".tmp", PIN)
    st = _switch_to(src, gen)
    _log(f"rollback: to {target} (generation {gen}), pinned until `shushkit rollback forward`")
    ok = st and st.get("generation") == gen
    fwd = os.path.join(VERSIONS, cur[0], "shushkit-gateway.py") if cur[0] in _kept() else None
    print((f"Rolled back to {target}; it stays until `shushkit rollback forward`." if ok else
           f"Files are on {target}, but the gateway hasn't switched yet (see ~/.shushkit/gateway.log).") +
          (f"\n{target} may not know `rollback`; then go forward with: python3 {fwd} rollback forward" if fwd else ""))
    return 0 if ok else 1


# ── the front: what a client hears when no gateway is running (off by default: "front": true) ──
ALIVE = os.path.join(HOME, "gateway.alive")              # every running gateway holds a shared lock on it
FRONT_GRACE = 12          # seconds a gateway may be away (a restart) before clients are told it is down
FRONT_DOWN = ("Shushkit's gateway could not be started, so nothing was sent: run `shushkit on` in a terminal, "
              "then send your message again.")


def _hold_alive():
    """A running gateway says so: a shared lock on ALIVE, from just before it listens until it stops listening
    (the system drops it if the gateway is killed). Never waits more than a moment: the front holds it only
    while it starts listening."""
    try:
        os.makedirs(HOME, mode=0o700, exist_ok=True)
        f = open(ALIVE, "a")
    except OSError:
        return None
    end = time.time() + 2
    while True:
        try:
            fcntl.flock(f, fcntl.LOCK_SH | fcntl.LOCK_NB)
            return f
        except OSError:
            if time.time() > end:
                return f
            time.sleep(0.01)


_ours_seen = {}


_ALIVE_CHECK = threading.Lock()


def _gateway_alive():
    """Is a gateway running? Its lock on ALIVE says so; gateway.pid covers releases from before that lock.
    Two checks at once hold the lock for each other for a moment (the front answers many requests in threads):
    the checks in this process take turns, and a lock held by another checker is asked about again."""
    try:
        os.makedirs(HOME, mode=0o700, exist_ok=True)
        with _ALIVE_CHECK:
            for i in range(4):
                with open(ALIVE, "a") as f:
                    try:
                        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except OSError:
                        if i == 3:
                            return True          # held all along: a gateway holds it
                        time.sleep(0.01 * (i + 1))
                        continue
                    fcntl.flock(f, fcntl.LOCK_UN)
                    break
    except OSError:
        return True                                      # can't tell: then the front stays out of the way
    try:
        with open(PIDFILE) as f:
            pid = int(f.read().strip())
    except (OSError, ValueError):
        return False
    if pid == os.getpid() or not _alive(pid):
        return False
    seen = _ours_seen.get(pid)
    if seen is None or time.time() - seen[1] > 10:      # `ps` at most every 10 s
        seen = _ours_seen[pid] = (_ours_pid(pid), time.time())
    return seen[0]


class _FrontHandler(http.server.BaseHTTPRequestHandler):
    """Answers in place of a gateway that isn't running. It forwards nothing and opens no connection: it has
    no code that could. During the first FRONT_GRACE seconds it asks the client to retry (a restart looks like
    a short delay); after that it says the gateway is down, and that the request was not sent."""
    protocol_version = "HTTP/1.1"
    front = None

    def _answer(self):
        self.close_connection = True
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        if 0 < n <= 64 << 20:                            # read it (and drop it), so the client gets our answer
            left = n
            while left > 0:
                chunk = self.rfile.read(min(left, 1 << 20))
                if not chunk:
                    break
                left -= len(chunk)
        alive = _gateway_alive()
        model = not urllib.parse.urlparse(self.path).path.startswith("/shushkit/")
        if model and not alive:
            if time.time() - _KNOCK[0] > FRONT_GRACE * 4:
                self.front.since = time.time()          # a new start is under way: retry, don't call it down yet
            _KNOCK[0] = time.time()                      # the service starts the gateway for it
        down = not alive and self.front.away() >= FRONT_GRACE
        if not model:
            obj, retry = {"front": True, "gateway": "down" if not alive else "running", "id": self.front.id}, "false"
        elif down:
            obj, retry = {"type": "error", "error": {"type": "api_error", "message": FRONT_DOWN}}, "false"
        else:
            obj, retry = {"type": "error", "error": {"type": "api_error", "message":
                          "Shushkit's gateway is restarting; nothing was sent. Retrying."}}, "true"
        raw = json.dumps(obj).encode()
        self.send_response(503)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("x-should-retry", retry)
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)
        self.front.answered += 1
        self.front.total += 1
        if down:
            self.front.told += 1

    do_GET = do_POST = do_HEAD = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _answer

    def log_message(self, *a):
        pass


class _FrontServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    allow_reuse_port = True                              # a gateway can always start listening next to it
    request_queue_size = 64

    def handle_error(self, request, client_address):
        pass                                             # a client that hung up: nothing to say


class _Front:
    """Starts listening on the gateway's port only when no gateway runs, then stays. macOS gives a new
    connection to the socket that started listening last: every gateway started after the front gets every
    connection, and the front only gets them once no gateway listens any more (killed, crashed, stopped), at
    once, with no moment where the port refuses. So a healthy request never passes through it. Should it ever
    have started listening after a running gateway (a race), it would be the one answering: it checks for that
    while a gateway runs, and steps aside."""

    def __init__(self, port):
        self.port, self.srv, self.since, self.answered, self.told, self.total = port, None, 0.0, 0, 0, 0
        self.id, self.looked, self.was_alive, self.bound, self.tried = os.urandom(6).hex(), 0.0, True, 0.0, 0.0

    def away(self):
        """Seconds since the gateway went away (0 if it runs)."""
        if self.was_alive:
            self.since, self.was_alive = time.time(), False
        return time.time() - self.since

    def _taken(self):
        """Something answers on the port (a gateway from before the ALIVE lock, or another program)."""
        try:
            __import__("socket").create_connection(("127.0.0.1", self.port), timeout=0.5).close()
            return True
        except OSError as e:
            return not isinstance(e, ConnectionRefusedError)

    def step(self):
        alive = _gateway_alive()
        if self.srv is None:
            if alive or time.time() - self.tried < 1:
                return
            self.tried = time.time()                     # another program on the port: ask it once a second
            if self._taken():
                return
            try:
                f = open(ALIVE, "a")
            except OSError:
                return
            try:
                try:
                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)    # no gateway may start in between
                except OSError:
                    return
                handler = type("H", (_FrontHandler,), {"front": self})
                try:
                    self.srv = _FrontServer(("127.0.0.1", self.port), handler)
                except OSError:
                    return
            finally:
                f.close()
            self.since, self.was_alive, self.bound = time.time(), False, time.time()
            threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True).start()
            _log(f"front: listening on port {self.port}, behind any gateway that starts (no gateway running now)")
            return
        if not alive:
            self.away()                                  # the gateway just went away: the outage counts from now
            return
        if not self.was_alive:
            self.was_alive = True
            if self.answered:
                _log(f"front: a gateway is running again (meanwhile answered {self.answered} request(s), "
                     f"{self.told} of them told the gateway was down)")
                self.answered = self.told = 0
        if time.time() - self.bound < 30 and time.time() - self.looked >= 1:
            # a gateway runs and the front started listening only just now: is the front the one answering?
            self.looked = time.time()
            d = _ask(self.port, 1.0)
            if isinstance(d, dict) and d.get("front") and d.get("id") == self.id:
                self.close()
                _log("front: it was answering while a gateway runs; stepped aside")

    def close(self):
        srv, self.srv = self.srv, None
        if srv is None:
            return
        srv.shutdown()
        try:
            srv.socket.setblocking(False)                # connections already queued here: answer them
            while True:
                try:
                    req, client = srv.socket.accept()
                except OSError:
                    break
                req.setblocking(True)
                srv.process_request(req, client)
        finally:
            srv.server_close()


def _front_loop():
    """In the background service: the front, when "front" is on in config.json. Never takes the service down."""
    front, cfg_seen, on, port = None, None, False, None
    while True:
        try:
            now = _mtime(CONFIG)
            if now != cfg_seen:
                cfg_seen = now
                cfg = _global_config()
                on, port = bool(cfg.get("front")), _port(cfg)
            if front and (not on or front.port != port):
                front.close()
                front = None
            if on:
                front = front or _Front(port)
                front.step()
        except Exception as e:                           # noqa: BLE001
            _log(f"front: {type(e).__name__}")
        time.sleep(0.1 if front is None or front.srv is None else 0.25)


def supervise():
    """Run by launchd. Keeps one gateway answering, and moves it to a new release once ~/.shushkit/cli
    has changed and settled. When this file itself changes it exits, and launchd starts the new one."""
    me = os.path.realpath(__file__)
    mine = os.stat(me).st_mtime_ns
    mark = os.path.join(HOME, "service.pid")
    try:
        with open(mark) as f:
            prev = f.read().split()
        how = ("ended cleanly" if prev[1:] == ["clean"] else
               "is still running" if _alive(int(prev[0])) else "ended without exiting cleanly (killed, crashed, "
               "or launchd reloaded it)")
        _log(f"service started (previous service pid {prev[0]} {how})")
    except (OSError, ValueError, IndexError):
        _log("service started")
    with open(mark, "w") as f:
        f.write(str(os.getpid()))
    try:
        import faulthandler                              # a crash in C code: its stack in gateway.log (stderr)
        faulthandler.enable(all_threads=True)
    except (OSError, ValueError, RuntimeError, AttributeError):
        pass
    archive_release()
    threading.Thread(target=_front_loop, daemon=True).start()
    acted, last, misses = None, None, 0
    next_look, rk = time.time() + 120, None
    next_band, renewed = time.time() + 2, 0
    watch = _Watch()
    while True:
        watch.step()
        if rk is not None and rk[0].poll() is not None:
            if rk[0].returncode:
                _log(f"recheck: ended with code {rk[0].returncode}")
            rk = None
        elif rk is not None and time.time() - rk[1] > 3600:
            _log("recheck: still running after an hour, stopped")
            rk[0].kill()
            rk = None
        if rk is None and time.time() >= next_look:      # the daily recheck, in the background
            next_look = time.time() + 300
            if _recheck_due(_recheck_state().get("last"), time.time()):
                try:
                    with open(os.path.join(HOME, "gateway.log"), "a") as log:
                        rk = (subprocess.Popen(_background([sys.executable, me, "recheck"]), stdin=subprocess.DEVNULL,
                                               stdout=log, stderr=log, cwd=os.path.expanduser("~")), time.time())
                    _log("recheck: started (background priority)")
                except OSError as e:
                    _log(f"recheck: {type(e).__name__}")
                    next_look = time.time() + 3600
        try:
            if os.stat(me).st_mtime_ns != mine:
                _log("service updated: restarting")
                with open(mark, "w") as f:
                    f.write(f"{os.getpid()} clean")
                return
        except OSError:
            pass
        sig = _code_sig()
        state = _probe(timeout=3)
        misses = misses + 1 if state == "gone" else 0    # slow is not gone: a busy machine must not cost it
        down = misses >= 2 and (_in_use() or _still_used())
        changed = sig != acted and sig == last           # changed, and not still being copied
        if changed:
            archive_release()                            # the release just copied in, kept for a rollback
        if down or changed:
            if down:
                _log("gateway not accepting connections: starting it")
            try:
                with open(os.path.join(HOME, "gateway.log"), "a") as log:
                    subprocess.run([sys.executable, me, "ensure", "--now"], stdin=subprocess.DEVNULL,
                                   stdout=log, stderr=log, timeout=60,
                                   start_new_session=True)  # outlives this service if launchd restarts it
            except (OSError, subprocess.SubprocessError):
                pass
            acted, misses = sig, 0
        elif state == "ok" and time.time() >= next_band and renewed < 3:
            # a gateway started while the service ran at background priority (an update from before 0.27.0, or
            # its first minute after one) stays there for its whole life: replace it, the way an update does
            next_band = time.time() + 60
            gp = _pidfile()
            mine_b, its_b = _band(os.getpid()), _band(gp) if gp else None
            if mine_b is not None and its_b is not None and its_b < 20 <= mine_b and _ours_pid(gp):
                renewed += 1
                _log(f"gateway pid {gp} runs at background priority ({its_b}): replacing it with one at normal "
                     f"priority ({mine_b})")
                try:
                    with open(os.path.join(HOME, "gateway.log"), "a") as log:
                        subprocess.run([sys.executable, me, "ensure", "--now", "--renew", str(gp)],
                                       stdin=subprocess.DEVNULL, stdout=log, stderr=log, timeout=60,
                                       start_new_session=True)
                except (OSError, subprocess.SubprocessError):
                    pass
        last = sig
        time.sleep(0.5)


class _Watch:
    """In the service: a gateway that ended without saying why. Every gateway (from 0.27.0) leaves
    gateway.run.<pid> while it runs and removes it at every end it sees (a stop, a handover, a signal it can
    catch, an error). One whose file outlives it was killed outright (SIGKILL, the system's memory limit) or
    crashed (the crash is then in gateway.log, from faulthandler): gateway.log otherwise has no line about it."""

    def __init__(self):
        self.looked = 0.0

    def step(self):
        if time.time() - self.looked < 1:
            return
        self.looked = time.time()
        try:
            names = [fn for fn in os.listdir(HOME) if fn.startswith("gateway.run.")]
        except OSError:
            return
        for fn in names:
            pid = fn[len("gateway.run."):]
            if not pid.isdigit() or _alive(int(pid)):
                continue
            path = os.path.join(HOME, fn)
            try:
                started = os.path.getmtime(path)
                os.remove(path)
            except OSError:
                continue
            _log(f"gateway pid {pid} is gone without a reason logged: killed outright (SIGKILL, or the system "
                 f"ended it, e.g. for memory) or crashed (a crash leaves its stack just above); it ran "
                 f"{_ago(time.time() - started)}; now: {_vm_note()}")


def _ago(s):
    return f"{int(s)} s" if s < 120 else f"{int(s // 60)} min" if s < 7200 else f"{s / 3600:.1f} h"


def _vm_note():
    """Counts only: memory pressure, swap and battery at the moment, for a gateway that vanished."""
    out = []
    try:
        sw = subprocess.run(["sysctl", "-n", "vm.swapusage"], capture_output=True, text=True, timeout=5).stdout
        m = MS.re.search(r"used = ([\d.]+)M", sw)
        if m:
            out.append(f"swap used {float(m.group(1)) / 1024:.1f} GB")
        pw = subprocess.run(["pmset", "-g", "batt"], capture_output=True, text=True, timeout=5).stdout
        out.append("on battery" if "Battery Power" in pw else "on AC power" if "AC Power" in pw else "power unknown")
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    out.append(f"load {os.getloadavg()[0]:.0f}")
    return ", ".join(out)


def _stop(st):
    try:
        os.kill(int(st["pid"]), 15)
    except (OSError, ValueError, KeyError):
        return
    for _ in range(40):
        now = status(timeout=0.2)
        if not now or now.get("pid") != st.get("pid"):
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


# The gateway masks what goes to the model. These send a copy of the conversation as Claude Code keeps it
# (unmasked) to Anthropic, by hand: /feedback, /bug, /share, the "may we look at your transcript" survey,
# and error reports. `on` turns them off; `off` puts back what it changed.
QUIET = {"DISABLE_FEEDBACK_COMMAND": "1", "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY": "1", "DISABLE_ERROR_REPORTING": "1"}
ENV_FILE = os.path.join(HOME, "on-env.json")             # settings file -> the variables we added to it


def _env_added():
    try:
        with open(ENV_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _note_env(p, keys):
    d = _env_added()
    if keys:
        d[p] = sorted(set(d.get(p, [])) | set(keys))
    else:
        d.pop(p, None)
    os.makedirs(HOME, mode=0o700, exist_ok=True)
    with open(ENV_FILE, "w", encoding="utf-8") as f:
        json.dump(d, f, indent=2)


def turn_on(auto=False):
    if auto:
        try:
            _no_other_gateway(_settings_files())
        except SystemExit:
            return False                                 # someone else's gateway: leave it to the user
    else:
        _no_other_gateway(_settings_files())
    if not ensure():
        if auto:
            return False
        sys.exit("the gateway did not start; see ~/.shushkit/gateway.log. Settings left unchanged.")
    _here_on_again()

    def fn(d, p):
        env = d.get("env") or {}
        cur = env.get("ANTHROPIC_BASE_URL")
        add = [k for k in QUIET if k not in env]
        if cur == _url() and not add:
            return False
        if os.path.exists(p) and cur != _ours().get(p, 0):   # keep the copy from before we touched it
            shutil.copy2(p, p + ".shushkit-bak")
        env = d.setdefault("env", {})
        env["ANTHROPIC_BASE_URL"] = _url()
        for k in add:
            env[k] = QUIET[k]
        _note_ours(p, _url())
        _note_env(p, add)
        return True
    _edit_settings(fn)
    here = "--here" in sys.argv
    if here and subprocess.run(["git", "check-ignore", "-q", LOCAL], stderr=subprocess.DEVNULL).returncode == 1:
        print(f"note: {LOCAL} is not git-ignored here; don't commit it.")
    if not auto:
        print(f"on: new Claude Code sessions {'in this folder ' if here else ''}go through Shushkit. Open sessions keep "
              f"their old connection.\nWhile it is on, Claude Code's Remote Control is unavailable, and so are /feedback, "
              f"/bug and /share (they would send the unmasked conversation). `shushkit off{' --here' if here else ''}` "
              f"undoes this.")
    return True


HERE_OFF = os.path.join(HOME, "here-off.json")           # folder settings file -> the direct address we put in it


def _here_off():
    try:
        with open(HERE_OFF, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _note_here_off(p, url):
    d = _here_off()
    if url is None:
        d.pop(p, None)
    else:
        d[p] = url
    os.makedirs(HOME, mode=0o700, exist_ok=True)
    with open(HERE_OFF, "w", encoding="utf-8") as f:
        json.dump(d, f, indent=2)


def _direct():
    """Where a session goes without Shushkit: the address that was there before us, or Anthropic."""
    return (_global_config().get("gateway_upstream") or UPSTREAM).rstrip("/")


def _here_on_again():
    """`shushkit on --here` in a folder turned off with `off --here`: take that out first."""
    if "--here" not in sys.argv:
        return
    p = os.path.realpath(LOCAL)
    was = _here_off().get(p)
    if not was:
        return

    def fn(d, _p):
        env = d.get("env") or {}
        if env.get("ANTHROPIC_BASE_URL") != was:
            return False
        del env["ANTHROPIC_BASE_URL"]
        if not env:
            d.pop("env", None)
        return True
    _edit_settings(fn, [os.path.abspath(LOCAL)])
    _note_here_off(p, None)


def _off_here():
    """`shushkit off --here`: sessions opened in this folder go to the AI directly, whatever the other settings
    say (a folder's .claude/settings.local.json comes before the user's settings). Shushkit stays on elsewhere."""
    p = os.path.abspath(LOCAL)
    key = os.path.join(os.path.realpath(os.getcwd()), LOCAL)
    direct = _direct()

    def fn(d, _p):
        env = d.setdefault("env", {})
        cur = env.get("ANTHROPIC_BASE_URL")
        if cur == direct:
            return False
        if cur and cur not in (_url(), _ours().get(p, 0)):
            sys.exit(f"{p} already sends Claude Code to {cur}; left as it is.")
        env["ANTHROPIC_BASE_URL"] = direct
        return True
    _edit_settings(fn, [p] if os.path.exists(p) else None)
    if p in _ours():
        _note_ours(p, None)
    _note_here_off(key, direct)
    if subprocess.run(["git", "check-ignore", "-q", LOCAL], stderr=subprocess.DEVNULL).returncode == 1:
        print(f"note: {LOCAL} is not git-ignored here; don't commit it.")
    print(f"off here: new Claude Code sessions in {os.getcwd()} talk to the AI directly; Shushkit stays on "
          f"elsewhere. Sessions open here now keep their connection (it goes on working). `shushkit on --here` "
          f"undoes this.")


def turn_off(everywhere=None):
    if everywhere is None and "--here" in sys.argv:
        return _off_here()
    ours = _ours()
    everywhere = "--everywhere" in sys.argv if everywhere is None else everywhere
    files = [p for p in ours if os.path.exists(p)] if everywhere else None

    def fn(d, p):
        env = d.get("env") or {}
        if env.get("ANTHROPIC_BASE_URL") not in (_url(), ours.get(p, 0)):
            return False
        back = _global_config().get("gateway_upstream")
        if back:
            env["ANTHROPIC_BASE_URL"] = back             # it was there before us
        else:
            del env["ANTHROPIC_BASE_URL"]
        for k in _env_added().get(p, []):
            if env.get(k) == QUIET.get(k):
                del env[k]
        _note_env(p, None)
        if not env:
            d.pop("env", None)
        if p in _ours():
            _note_ours(p, None)
        return True
    if files is None or files:
        _edit_settings(fn, files)
    left = [p for p in _ours() if os.path.exists(p)]
    print("off: new Claude Code sessions talk to Anthropic directly. Sessions open now keep going through the "
          "gateway, which goes on serving them." if not left else
          "still on for:\n  " + "\n  ".join(left) + "\n`shushkit off --everywhere` turns these off too.")


# ───────────────────────── seeing for yourself ─────────────────────────
def _color(on):
    return (lambda code, t: f"\033[{code}m{t}\033[0m") if on else (lambda code, t: t)


def _real_map():
    try:
        with open(os.path.join(HOME, "stream-map.json"), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _read_jsonl(path):
    try:
        with open(path, encoding="utf-8") as f:
            out = []
            for ln in f:
                try:
                    out.append(json.loads(ln))
                except ValueError:
                    pass
            return out
    except OSError:
        return []


def show(n=3, width=1500):
    """Print what went to the model in the last n requests, with the real value beside each token."""
    c = _color(sys.stdout.isatty())
    mapping = _real_map()
    rows = _read_jsonl(SENT)[-n:]
    if not rows:
        print("Nothing recorded yet. Requests are recorded while the gateway is in use (shushkit on / shushkit run).")
        return
    caught = _read_jsonl(CAUGHT)
    for e in rows:
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e["t"]))
        toks, raw = {}, 0
        print(c("1", f"── {when}  {e.get('model') or ''}  message {e.get('turn')} of conversation {e.get('conv')}"))
        for b in e.get("blocks", []):
            t = b["text"]
            for m in MS.TOKEN_RE.finditer(t):
                toks[m.group()] = mapping.get(m.group(), "?")
            cut = t if len(t) <= width else t[:width] + f" … ({len(t) - width} more characters)"
            print(c("2", f"  [{b['role']}]"))
            print("  " + MS.TOKEN_RE.sub(lambda m: c("32", m.group()), cut).replace("\n", "\n  "))
        if toks:
            print(c("1", "  Tokens in this request, and what they stand for (only on your screen):"))
            for tok, v in toks.items():
                print(f"    {c('32', tok)} = {v}")
        else:
            print(c("2", "  (no personal data found in this request)"))
        got = [x for x in caught if e["t"] - 2 <= x["t"] <= e["t"] + 2]
        if got:
            print(c("33", f"  The last check caught {len(got)} value(s) the detectors missed: "
                          + ", ".join(sorted({x['token'] for x in got}))))
        print()
    print(f"Showing {len(rows)} request(s). Masked text only is stored, in {SENT} (`\"record\": false` in "
          f"~/.shushkit/config.json turns this off).")


REPORT = os.path.join(HOME, "report.html")


def _open(path):
    opener = "open" if sys.platform == "darwin" else "xdg-open"
    try:
        subprocess.run([opener, path], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=10)
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def _html(title, sections, note, mapping=None, top=""):
    """A page for you only (0600, real values in it): what the AI got on the left, what it stands for on the right."""
    import html as H
    mapping = _real_map() if mapping is None else mapping

    def side(t, real):
        out, pos = [], 0
        for m in MS.TOKEN_RE.finditer(t):
            out.append(H.escape(t[pos:m.start()]))
            v = mapping.get(m.group(), "?")
            out.append(f'<mark class="r">{H.escape(v)}</mark>' if real else
                       f'<mark title="{H.escape(v)}">{H.escape(m.group())}</mark>')
            pos = m.end()
        return "".join(out) + H.escape(t[pos:])
    body = []
    for head, blocks, extra in sections:
        body.append(f"<h2>{H.escape(head)}</h2>")
        if extra:
            body.append(f'<p class="x">{H.escape(extra)}</p>')
        for role, t in blocks:
            body.append(f'<div class="role">{H.escape(role)}</div><div class="row"><pre>{side(t, False)}</pre>'
                        f'<pre>{side(t, True)}</pre></div>')
    page = f"""<!doctype html><meta charset="utf-8"><title>{H.escape(title)}</title>
<style>body{{font:14px -apple-system,system-ui,sans-serif;margin:24px;color:#222}}h1{{font-size:20px}}
h2{{font-size:15px;margin-top:28px;border-top:1px solid #ddd;padding-top:12px}}.row{{display:grid;grid-template-columns:1fr 1fr;gap:12px}}
pre{{white-space:pre-wrap;word-break:break-word;background:#f6f6f6;padding:10px;border-radius:6px;margin:4px 0 10px;max-height:420px;overflow:auto}}
mark{{background:#c9f0d0;border-radius:3px;padding:0 2px}}mark.r{{background:#ffe2b8}}.role{{color:#777;font-size:12px}}
.hd{{display:grid;grid-template-columns:1fr 1fr;gap:12px;font-weight:600;position:sticky;top:0;background:#fff;padding:6px 0}}
.x{{color:#9a6400}}.sum{{font-size:15px;line-height:1.7}}.big{{font-size:22px;font-weight:600}}
table{{border-collapse:collapse;margin:8px 0 18px}}td,th{{padding:3px 12px 3px 0;text-align:left;vertical-align:top}}th{{color:#777;font-weight:500}}.n{{color:#666}}@media(prefers-color-scheme:dark){{body{{background:#1b1b1b;color:#ddd}}pre{{background:#262626}}
.hd{{background:#1b1b1b}}mark{{background:#24563a;color:#fff}}mark.r{{background:#6b4a17;color:#fff}}}}</style>
<h1>{H.escape(title)}</h1><p class="n">{H.escape(note)}</p>{top}
<div class="hd"><div>What the AI received</div><div>What it stands for (only on this computer)</div></div>
{"".join(body) or ("" if top else "<p>Nothing recorded yet.</p>")}"""
    fd = os.open(REPORT, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(page)
    return REPORT


def _kind(v):
    if "@" in v:
        return "email"
    if MS.re.fullmatch(r"[\d\s()+.\-]{6,}", v):
        return "number"
    if any(c.isdigit() for c in v):
        return "ID / address"
    return "name / text"


def _snippets(t, pad=140):
    """Only the parts of a message around its tokens: the rest is the same on both sides."""
    spans = []
    for m in MS.TOKEN_RE.finditer(t):
        s, e = max(0, m.start() - pad), min(len(t), m.end() + pad)
        if spans and s <= spans[-1][1]:
            spans[-1][1] = e
        else:
            spans.append([s, e])
    return "\n  …\n".join(("…" if s else "") + t[s:e] + ("…" if e < len(t) else "") for s, e in spans)


def show_html(n=20):
    import html as H
    mapping = _real_map()
    rows = _read_jsonl(SENT)[-n:]
    caught = _read_jsonl(CAUGHT)
    secs, seen, plain, msgs, got_total = [], {}, 0, 0, 0
    for e in reversed(rows):
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e["t"]))
        got = [x for x in caught if e["t"] - 2 <= x["t"] <= e["t"] + 2]
        got_total += len(got)
        blocks = []
        for b in e.get("blocks", []):
            msgs += 1
            toks = MS.TOKEN_RE.findall(b["text"])
            if not toks:
                plain += 1
                continue
            for k in toks:
                seen[k] = seen.get(k, 0) + 1
            blocks.append((b["role"], _snippets(b["text"])))
        if blocks:
            secs.append((f"{when} · {e['model']}" if str(e.get("conv", "")).startswith("mcp:") else
                         f"{when} · message {e.get('turn')}", blocks,
                         f"The last check caught {len(got)} value(s) the detectors missed." if got else ""))
    kinds = {}
    for k in seen:
        kinds[_kind(mapping.get(k, ""))] = kinds.get(_kind(mapping.get(k, "")), 0) + 1
    rowsh = "".join(f"<tr><td><mark>{H.escape(k)}</mark></td><td><mark class='r'>{H.escape(mapping.get(k, '?'))}</mark></td>"
                    f"<td>{H.escape(_kind(mapping.get(k, '')))}</td><td>{c}×</td></tr>"
                    for k, c in sorted(seen.items(), key=lambda kv: -kv[1]))
    top = "" if not rows else (f"<div class='sum'><div class='big'>{len(seen)} value(s) masked in the last {len(rows)} request(s)</div>"
           + (" · ".join(f"{v} {k}" for k, v in kinds.items()) + "<br>" if kinds else "")
           + f"{msgs - plain} of {msgs} message(s) had personal data in them; the other {plain} had none, "
           "so they went as they were and aren't shown below."
           + (f"<br>The last check caught {got_total} value(s) the detectors missed." if got_total else "")
           + "</div>"
           + (f"<h2>What was masked</h2><table><tr><th>The AI saw</th><th>Real value (only on this computer)</th>"
              f"<th>Kind</th><th>Times</th></tr>{rowsh}</table><h2>Where, in context</h2>" if seen else
              "<p>Nothing personal was sent in these requests, so there was nothing to mask.</p>"))
    return _html("Shushkit: what the AI received", secs,
                 "Newest first. Green: what the AI got. Orange: the real value, which never left this computer.",
                 mapping, top)


# ───────────────────────── the tamper-evident record ─────────────────────────
CHAIN = os.path.join(HOME, "chain.jsonl")
CHAIN_CP = os.path.join(HOME, "chain-checkpoints.jsonl")
CHAIN_EVERY = 500                                        # a checkpoint every this many requests
_GENESIS = "0" * 64


def _chain_hash(n, t, body, prev):
    return hashlib.sha256(f"{n}|{t}|{body}|{prev}".encode()).hexdigest()


def _last_line(path):
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - 4096))
            tail = f.read().splitlines()
        return json.loads(tail[-1]) if tail else None
    except (OSError, ValueError, IndexError):
        return None


def chain_append(body, t=None):
    """One line for one request sent: the hash of the masked body, chained to the line before."""
    import fcntl
    os.makedirs(HOME, mode=0o700, exist_ok=True)
    with open(CHAIN + ".lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        last = _last_line(CHAIN)
        n = (last.get("n", 0) + 1) if last else 1
        prev = last.get("hash", _GENESIS) if last else _GENESIS
        t = int(t if t is not None else time.time())
        digest = hashlib.sha256(body).hexdigest()
        rec = {"n": n, "t": t, "body": digest, "prev": prev, "hash": _chain_hash(n, t, digest, prev)}
        fd = os.open(CHAIN, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        try:
            os.write(fd, (json.dumps(rec) + "\n").encode())
        finally:
            os.close(fd)
        if n % CHAIN_EVERY == 1 or n == 1:
            _checkpoint(rec)


def _checkpoint(rec):
    fd = os.open(CHAIN_CP, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
    try:
        os.write(fd, (json.dumps({"n": rec["n"], "t": rec["t"], "hash": rec["hash"]}) + "\n").encode())
    finally:
        os.close(fd)


def chain_trim(days=None):
    """Drop lines older than the summary keeps; an anchor line records where the kept part continues from."""
    import fcntl
    if not os.path.exists(CHAIN):
        return
    cutoff = time.time() - (days or _summary_days()) * 86400
    with open(CHAIN + ".lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        recs = _read_jsonl(CHAIN)
        drop = [r for r in recs if not r.get("anchor") and (r.get("t") or 0) < cutoff]
        if not drop:
            return
        last = drop[-1]
        keep = [r for r in recs if not r.get("anchor") and r["n"] > last["n"]]
        _checkpoint(last)
        tmp = CHAIN + ".tmp"
        with os.fdopen(os.open(tmp, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600), "w") as f:
            f.write(json.dumps({"anchor": True, "n": last["n"], "t": last["t"], "hash": last["hash"]}) + "\n")
            f.write("".join(json.dumps(r) + "\n" for r in keep))
        os.replace(tmp, CHAIN)


def chain_verify():
    """Walk the record. {ok, count, first_t, last_t, break_at, why, checkpoints: {match, mismatch, older}}."""
    out = {"ok": True, "count": 0, "first_t": None, "last_t": None, "break_at": None, "why": "",
           "checkpoints": {"match": 0, "mismatch": 0, "older": 0}}
    try:
        with open(CHAIN, encoding="utf-8") as f:
            lines = f.read().splitlines()
    except OSError:
        return out
    prev, n_prev, seen = _GENESIS, 0, {}
    for i, ln in enumerate(lines, 1):
        try:
            r = json.loads(ln)
        except ValueError:
            out.update(ok=False, break_at=i, why="a line that isn't a record")
            break
        if r.get("anchor"):
            if i != 1:
                out.update(ok=False, break_at=i, why="an anchor in the middle")
                break
            prev, n_prev = r.get("hash"), r.get("n", 0)
            seen[r.get("n")] = r.get("hash")
            continue
        if r.get("n") != n_prev + 1:
            out.update(ok=False, break_at=i, why=f"record {n_prev + 1} is missing (found {r.get('n')})")
            break
        if r.get("prev") != prev:
            out.update(ok=False, break_at=i, why="does not follow the record before it")
            break
        if _chain_hash(r["n"], r["t"], r["body"], r["prev"]) != r.get("hash"):
            out.update(ok=False, break_at=i, why=f"record {r['n']} was changed")
            break
        prev, n_prev = r["hash"], r["n"]
        seen[r["n"]] = r["hash"]
        out["count"] += 1
        out["first_t"] = out["first_t"] or r["t"]
        out["last_t"] = r["t"]
    lo = min(seen) if seen else None
    for cp in _read_jsonl(CHAIN_CP):
        n = cp.get("n")
        if lo is None or n < lo:
            out["checkpoints"]["older"] += 1
        elif n in seen:
            out["checkpoints"]["match" if seen[n] == cp.get("hash") else "mismatch"] += 1
        else:
            out["checkpoints"]["older" if not out["ok"] else "mismatch"] += 1
    if out["checkpoints"]["mismatch"]:
        out["ok"] = False
        out["why"] = out["why"] or "a checkpoint doesn't match the record"
    return out


# ───────────────────────── the daily recheck ─────────────────────────
RECHECK = os.path.join(HOME, "recheck.json")             # {"last": t, "promoted": [tokens], "done": [keys]}


def _recheck_state():
    try:
        with open(RECHECK, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _promoted_matcher(mapping):
    """Values the recheck found going out in the clear that look like a person: matched as whole words."""
    vals = sorted({mapping[t] for t in _recheck_state().get("promoted") or [] if t in mapping}, key=len, reverse=True)
    if not vals:
        return None
    return MS.re.compile(r"(?<![\w@.])(?:" + "|".join(MS.re.escape(v) for v in vals) + r")(?![\w@])")


def _recheck_due(last, now, idle=None, load=None):
    """Once a day. It used to wait for 10 quiet minutes at a low load, which a machine where agents work all
    day never has, so it never ran. It now runs at background priority (macOS gives it only spare CPU and
    disk) and touches nothing a request waits for."""
    return last is None or now - last >= 20 * 3600


def _background(cmd):
    """A command line that runs at the lowest priority: background QoS on macOS, nice 19 everywhere."""
    pre = ["nice", "-n", "19"]
    if sys.platform == "darwin" and os.path.exists("/usr/sbin/taskpolicy"):
        pre = ["/usr/sbin/taskpolicy", "-b"] + pre
    return pre + cmd


def recheck():
    """Re-read what was sent since the last run with everything known now. Values from the map that went out
    in the clear (outside the model's own words) are counted; those that look like a person are masked by the
    last check from now on. What level 5 would also mask is counted only. Tokens and counts are kept, no text."""
    import fcntl
    with open(RECHECK + ".lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        st = _recheck_state()
        done = set(st.get("done") or [])
        rows, keys, count = [], [], {}
        for e in _read_jsonl(SENT):
            h = hashlib.sha256(json.dumps(e, sort_keys=True).encode("utf-8", "surrogatepass")).hexdigest()[:16]
            count[h] = count.get(h, 0) + 1
            k = f"{h}{count[h]}"
            keys.append(k)
            if k not in done:
                rows.append(e)
        mapping = _real_map()
        idx = {}
        for tok, v in mapping.items():
            if isinstance(v, str) and len(v) >= 4 and "\n" not in v:
                m = MS.re.match(r"\w+", v)
                if m:
                    idx.setdefault(m.group(), []).append((v, tok))
        words = _dictionary()
        model, found = {}, {}
        for e in rows:
            conv = e.get("conv")
            for b in e.get("blocks", []):
                t = b.get("text") or ""
                own = b.get("role") == "assistant (tool call)"
                for w in set(MS.re.findall(r"\w+", t)):
                    for v, tok in idx.get(w, ()):
                        if v not in t or not MS.re.search(r"(?<![\w@.])" + MS.re.escape(v) + r"(?![\w@])", t):
                            continue
                        if own:
                            model.setdefault(conv, set()).add(tok)
                        elif tok not in model.get(conv, ()):
                            found[tok] = _shape(v, words)
        promoted = set(st.get("promoted") or [])
        new = [t for t, sh in found.items() if sh in ("names-list word", "unknown") and len(mapping[t]) >= 4]
        promoted |= set(new)
        # what level 5 would mask beyond what was masked (counted only)
        lvl5 = 0
        try:
            mres, kres = MS.setup({}, "strict")
            for e in rows:
                for b in e.get("blocks", []):
                    if b.get("role") == "assistant (tool call)":
                        continue
                    t = b.get("text") or ""
                    lvl5 += len(MS.TOKEN_RE.findall(MS.mask_auto(t, {}, {}, mres, kres))) - len(MS.TOKEN_RE.findall(t))
            MS.setup(_global_config(), _global_config().get("level", "standard"))
        except Exception:
            pass
        by_shape = {}
        for sh in found.values():
            by_shape[sh] = by_shape.get(sh, 0) + 1
        res = {"t": int(time.time()), "requests": len(rows), "found": len(found), "promoted": len(new),
               "by_shape": by_shape, "level5_more": max(lvl5, 0)}
        st.update({"last": res["t"], "promoted": sorted(promoted), "done": keys})
        tmp = RECHECK + ".tmp"
        with os.fdopen(os.open(tmp, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600), "w", encoding="utf-8") as f:
            json.dump(st, f, ensure_ascii=False)
        os.replace(tmp, RECHECK)
        with open(SUMMARY_LOG + ".lock", "w") as slock:
            fcntl.flock(slock, fcntl.LOCK_EX)             # the summary may be trimming that file right now
            fd = os.open(SUMMARY_LOG, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as f:
                f.write(json.dumps({"t": res["t"], "recheck": res}) + "\n")
        _log(f"recheck: {res['requests']} request(s), {res['found']} value(s) found in the clear, {res['promoted']} look like "
             f"a person" + (" (masked from now on)" if _global_config().get("recheck_mask") else
                            " (not masked: recheck_mask is off)"))
        return res


# ───────────────────────── decoys: made-up people to measure the miss rate ─────────────────────────
DECOYS = os.path.join(HOME, "decoys.json")
DECOY_LOG = os.path.join(HOME, "decoy.jsonl")
# published test card numbers (Visa, Mastercard, Amex): accepted only by payment test modes
DECOY_CARDS = {"4111111111111111", "4242424242424242", "5555555555554444", "378282246310005", "4012888888881881"}
_DECOY_KINDS = ("name", "email", "phone", "address", "ssn", "card")
_decoy_cache = [None, None]


def _decoy_name(lang, rnd):
    """A made-up name in a language the packs cover, made from the packs' and the name list's own data."""
    MS._load_names()
    pack = next((p for p in MS.LANGS if (p.get("language") or "").lower().startswith(lang)), None)
    if pack and pack.get("surnames") and pack.get("script"):
        lo, hi = (pack.get("given") or [1, 2])[:2]
        rng = MS.re.findall(r"\\u([0-9A-Fa-f]{4})-\\u([0-9A-Fa-f]{4})", pack["script"])
        a, b = (int(x, 16) for x in rng[-1]) if rng else (0x4E00, 0x9FFF)
        given = "".join(chr(rnd.randint(a, b)) for _ in range(max(lo, 1) if hi <= 2 else 2))
        gap = " " if pack.get("space_before_given") else ""
        return rnd.choice(sorted(pack["surnames"])) + gap + given
    firsts = sorted(k for k, w in MS._FIRST.items() if w is False and 4 <= len(k) <= 8)
    lasts = sorted(k for k, w in MS._LAST.items() if w is False and 5 <= len(k) <= 9 and k not in MS._FIRST)
    return f"{rnd.choice(firsts).title()} {rnd.choice(lasts).title()}"


def decoy_new(n=12):
    import random
    rnd = random.SystemRandom()
    langs = ["en", "en", "en", "korean", "japanese", "chinese"]
    people = []
    for i in range(n):
        lang = langs[i % len(langs)]
        name = _decoy_name(lang, rnd)
        local = "decoy." + "".join(rnd.choice("abcdefghjkmnpqrstuvwxyz") for _ in range(6)) + str(rnd.randint(10, 99))
        people.append({"id": f"D{i + 1:02d}", "lang": lang, "name": name,
                       # .example is reserved (RFC 2606) and masked like any domain; example.com is documentation, kept readable
                       "email": f"{local}@{rnd.choice(['mail', 'shop', 'clinic', 'studio'])}.example",
                       "phone": f"+1 {rnd.choice([202, 312, 415, 617, 718])}-555-01{rnd.randint(0, 99):02d}",
                       "address": f"{rnd.randint(100, 9899)} {rnd.choice(['Example', 'Sample', 'Fictional', 'Placeholder'])} "
                                  f"{rnd.choice(['Street', 'Avenue', 'Road', 'Lane'])}",
                       "ssn": f"987-65-432{rnd.randint(0, 9)}",
                       "card": " ".join(MS.re.findall(r".{1,4}", rnd.choice(sorted(DECOY_CARDS))))})
    os.makedirs(HOME, mode=0o700, exist_ok=True)
    fd = os.open(DECOYS, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"created": int(time.time()), "people": people}, f, ensure_ascii=False, indent=1)
    return people


def _decoys():
    try:
        mt = os.path.getmtime(DECOYS)
    except OSError:
        return []
    if _decoy_cache[0] != mt:
        try:
            with open(DECOYS, encoding="utf-8") as f:
                ppl = json.load(f).get("people") or []
        except (OSError, ValueError):
            ppl = []
        vals = []
        for p in ppl:
            for k in _DECOY_KINDS:
                v = p.get(k)
                if v:
                    forms = {v, v.replace(" ", "")} if k == "card" else {v}
                    vals.append((p["id"], k, forms, {MS._digest(x, i) for x in forms for i in range(3)}))
        _decoy_cache[:] = [mt, vals]
    return _decoy_cache[1]


def _decoy_path(role, tool):
    if role == "tool result":
        if tool and (tool.startswith("mcp__") or tool.startswith("mcp:")):
            return "MCP"
        return "log" if tool in ("Bash", "Monitor", "BashOutput", "shell", "local_shell", "exec_command") else "tool result"
    if role and role.endswith(" result"):
        return "MCP"                                     # the MCP proxy's records
    return "prose"


def decoy_check(texts, calls, tool, project, session):
    """After masking: did a planted decoy go out in the clear? One event per decoy value per block, with its
    id, kind and where; never the text around it."""
    vals = _decoys()
    if not vals:
        return
    events = []
    for b in texts:
        t = b.get("text") or ""
        role = b.get("role")
        if role == "assistant (tool call)":
            continue                                     # the model's own words
        path = _decoy_path(role, calls.get(b.get("id")) if b.get("id") else None)
        for did, kind, forms, toks in vals:
            clear = any(x in t for x in forms)
            masked = not clear and any(k in t for k in toks)
            if clear or masked:
                ev = {"t": int(time.time()), "id": did, "kind": kind, "outcome": "missed" if clear else "masked",
                      "path": path, "tool": tool}
                ev.update({k: v for k, v in (("project", project), ("session", session)) if v})
                events.append(ev)
    if events:
        _append(DECOY_LOG, None, 8 << 20, lines=[json.dumps(e, ensure_ascii=False) for e in events])


def decoy_print(fmt):
    try:
        with open(DECOYS, encoding="utf-8") as f:
            ppl = json.load(f)["people"]
    except (OSError, ValueError, KeyError):
        sys.exit("no decoys yet: `shushkit decoy new`")
    if fmt == "json":
        print(json.dumps([{k: v for k, v in p.items() if k != "lang"} for p in ppl], ensure_ascii=False, indent=1))
    elif fmt == "csv":
        print("id,customer_name,email,phone,address,ssn,card_number")
        for p in ppl:
            print(",".join(f'"{p[k]}"' if "," in p[k] else p[k] for k in ("id", "name", "email", "phone", "address", "ssn", "card")))
    elif fmt == "sql":
        for p in ppl:
            q = lambda v: "'" + v.replace("'", "''") + "'"
            print("INSERT INTO customers (customer_name, email, phone, address, ssn, card_number) VALUES "
                  f"({', '.join(q(p[k]) for k in ('name', 'email', 'phone', 'address', 'ssn', 'card'))});")
    else:
        for i, p in enumerate(ppl):
            print(f"2026-01-05T10:{i:02d}:00Z INFO order created customer=\"{p['name']}\" email={p['email']} "
                  f"phone=\"{p['phone']}\" address=\"{p['address']}\"")


# ───────────────────────── one report over many sessions ─────────────────────────
SUMMARY = os.path.join(HOME, "summary.html")
BLOCKED = os.path.join(HOME, "blocked.jsonl")
_SENSITIVE = [
    ("shell history", MS.re.compile(r"(?:^|/)(?:\.(?:zsh_|bash_|sh_|ksh_|z|psql_|mysql_|python_|node_repl_|sqlite_|rediscli_|irb_)?history|fish_history)$|/\.zsh_sessions/")),
    ("ssh key", MS.re.compile(r"/\.ssh/(?!known_hosts$|config$)[^/]+$")),
    ("ssh config", MS.re.compile(r"/\.ssh/(?:known_hosts|config)$")),
    (".env file", MS.re.compile(r"(?:^|/)\.env(?:\.[\w.-]+)?$")),
    ("key or certificate", MS.re.compile(r"\.(?:pem|key|p12|pfx|keystore|jks)$")),
    ("cloud credentials", MS.re.compile(r"/\.(?:aws|azure|kube|docker|config/gcloud)/")),
    ("package or git credentials", MS.re.compile(r"/\.(?:npmrc|pypirc|netrc|pgpass|my\.cnf|git-credentials)$")),
    ("Shushkit's own files", MS.re.compile(r"/\.shushkit/")),
    ("keychain or browser data", MS.re.compile(r"/Library/(?:Keychains|Cookies|Application Support/(?:Google/Chrome|Firefox|BraveSoftware))")),
]
_CMD_KINDS = [(k, MS.re.compile(rf"^(?:{w})$")) for k, w in (
    ("git", r"git|gh"), ("package manager", r"npm|npx|yarn|pnpm|pip3?|uv|brew|cargo|go|bundle|gem|poetry"),
    ("network", r"curl|wget|ssh|scp|sftp|rsync|nc|ping|dig|http|xh"),
    ("database", r"psql|mysql|sqlite3|redis-cli|mongosh|mongo|prisma|supabase"),
    ("read files", r"cat|head|tail|less|more|sed|awk|jq|wc|bat|strings|xxd|base64"),
    ("search or list", r"grep|egrep|rg|find|fd|ls|tree|ag|stat|du"),
    ("run code", r"python[\d.]*|node|bun|deno|ruby|php|bash|sh|zsh|make|tsx|ts-node|pytest|java"),
    ("delete or move", r"rm|mv|rmdir|unlink|cp"), ("containers", r"docker|podman|kubectl"),
    ("edit files", r"echo|printf|tee|touch|mkdir|chmod|patch|ln|install"),
    ("shell built-in", r"cd|pushd|popd|export|unset|set|source|\.|alias|type|which|hash|read|let|pwd|umask|ulimit|"
                       r"test|\[|true|false|return|exit|shift|local|declare|readonly|trap|wait|break|continue|history|fc"),
    ("process and system", r"ps|pgrep|pkill|kill|killall|lsof|top|launchctl|sleep|date|open|osascript|defaults|plutil|"
                           r"security|mdfind|sips|screencapture|uname|sw_vers|sysctl|df|id|whoami|hostname|caffeinate|"
                           r"pmset|log|ulimit|nproc|uptime|say|afplay|pbcopy|pbpaste|xdg-open|systemctl|journalctl"),
    ("text tools", r"sort|uniq|cut|tr|diff|cmp|md5|shasum|sha256sum|basename|dirname|realpath|readlink|mktemp|column|"
                   r"comm|paste|join|fold|fmt|nl|rev|seq|expand|iconv|file|split|csplit|yes|bc|expr|printenv|zcat|gzip|"
                   r"gunzip|tar|zip|unzip|xz"),
    ("agent tools", r"orca|claude|codex|shushkit|shushkit-mask|shushkit-mcp|gemini|aider|cursor"))]
_PATH = MS.re.compile(r"(?<![\w.~])(~(?=/)|/)(?:[\w.@+-]+/)*[\w.@+-]+")
_HEREDOC_BODY = MS.re.compile(r"<<-?\s*(['\"]?)(\w+)\1[^\n]*\n.*?\n\s*\2(?=\s|$)", MS.re.S)
_LEADING = {"sudo", "env", "rtk", "command", "time", "nohup", "exec", "then", "do", "else", "if", "xargs", "{", "("}


def _tool_family(e):
    if str(e.get("conv", "")).startswith("mcp:"):
        return str(e.get("model") or e["conv"])
    if e.get("tool") == "codex" or MS.re.match(r"(?:gpt|o\d|codex)", str(e.get("model") or "")):
        return "Codex"
    return "Claude Code"


def _dictionary():
    try:
        with open("/usr/share/dict/words", encoding="utf-8", errors="ignore") as f:
            return {w.strip().lower() for w in f}
    except OSError:
        return set()


def _shape(v, words):
    parts = v.split()
    if any(MS.re.search(r"[_\d]|[a-z][A-Z]", w) for w in parts):
        return "identifier-like"
    MS._load_names()
    low = [MS._plain(w) for w in parts]
    if any(x in MS._FIRST or x in MS._LAST for x in low):
        return "names-list word"
    if words and all(x in words for x in low):
        return "dictionary word"
    return "unknown"


def _commands(text):
    return [k for _, k in _command_names(text)]


def _shell_split(cmd):
    """Top-level commands of a shell line: split at ; & | && || and newlines outside quotes, and the
    commands inside $( ) and backticks as well. Quoted text (a multi-line `python -c` script) stays in
    its word."""
    out, word, words, i, n = [], [], [], 0, len(cmd)

    def end_word():
        if word:
            words.append("".join(word))
            word.clear()

    def end_cmd():
        end_word()
        if words:
            out.append(list(words))
            words.clear()
    while i < n:
        c = cmd[i]
        if c in "'\"":
            j = i + 1
            while j < n and cmd[j] != c:
                j += 2 if c == '"' and cmd[j] == "\\" else 1
            word.append(cmd[i + 1:j])
            i = j + 1
        elif c == "\\":
            word.append(cmd[i + 1:i + 2])
            i += 2
        elif cmd.startswith("$(", i) or c == "`":
            depth, j = 1, i + (2 if c == "$" else 1)
            close = ")" if c == "$" else "`"
            while j < n and depth:
                if close == ")" and cmd[j] == "(":
                    depth += 1
                elif cmd[j] == close:
                    depth -= 1
                j += 1
            out.extend(_shell_split(cmd[i + (2 if c == "$" else 1):j - 1]))
            word.append("_")
            i = j
        elif c in ";&|\n":
            end_cmd()
            i += 1
        elif c in " \t":
            end_word()
            i += 1
        elif c == "#" and not word:
            while i < n and cmd[i] != "\n":
                i += 1
        else:
            word.append(c)
            i += 1
    end_cmd()
    return out


_STRUCTURE = set("for while until case esac select in function fi done esac } { ( ) then do else elif if ! [[ ]] time".split())
_WRAP_ARG = {"timeout": 1, "nice": 0, "watch": 0, "xargs": 0, "sudo": 0, "env": 0, "nohup": 0, "command": 0, "exec": 0,
             "rtk": 0, "builtin": 0, "stdbuf": 0}


def _command_names(text):
    try:
        args = json.loads(text)
    except ValueError:
        return []
    cmd = args.get("command") if isinstance(args, dict) else None
    if isinstance(cmd, list):
        cmd = " ".join(str(x) for x in cmd)
    if not isinstance(cmd, str):
        return []
    return _classify(_HEREDOC_BODY.sub("", cmd), 0)


def _classify(cmd, depth):
    out = []
    for words in _shell_split(cmd):
        words = [w for w in words if not (MS.re.match(r"^[A-Za-z_]\w*=", w) or MS.re.match(r"^\d*[<>]", w))]
        wrapped = False
        while words and (words[0] in _STRUCTURE or words[0] in _WRAP_ARG or
                         wrapped and (words[0].startswith("-") or MS.re.fullmatch(r"\d+[smh]?", words[0]))):
            w = words.pop(0)
            wrapped = w in _WRAP_ARG                     # `timeout -s 9 30 npm test`: its options, then the command
            if w in ("for", "case", "select"):
                words = []                               # `for x in a b c`: a list of words, not a command
        if not words:
            continue
        name = os.path.basename(words[0])
        if name in ("bash", "sh", "zsh") and len(words) > 2 and words[1] in ("-c", "-lc") and depth < 3:
            out += _classify(words[2], depth + 1)        # the real commands are in the quoted script
            continue
        if name == "eval" and len(words) > 1 and depth < 3:
            out += _classify(" ".join(words[1:]), depth + 1)
            continue
        if not MS.re.fullmatch(r"[A-Za-z\[][\w.+-]*", name) or name in ("EOF",):
            continue                                     # not a command: a closing word or a line of data
        out.append((name, next((k for k, rx in _CMD_KINDS if rx.match(name)), "other")))
    return out


# ── the summary log: counts and tokens per request, kept long after sent.jsonl has been trimmed ──
SUMMARY_LOG = os.path.join(HOME, "summary.jsonl")
SUMMARY_STATE = os.path.join(HOME, "summary-state.json")
_BLOCKED_RESULT = MS.re.compile(r"^\s*Shushkit (?:blocked|stopped)")


def _summary_days():
    try:
        return max(1, int(_global_config().get("summary_days", 180)))
    except (TypeError, ValueError):
        return 180


class _Summarizer:
    """Turns sent.jsonl entries into one summary line each: no text, no real value. Keeps a little state
    between runs (when each token first went out, what the model itself wrote per conversation, which
    folders a conversation uses, tool calls waiting for their result)."""

    def __init__(self, state, mapping, words):
        self.st, self.mapping, self.words = state, mapping, words
        for k in ("first_tok", "model", "conv_dirs", "pending"):
            self.st.setdefault(k, {})
        self.idx, self.cls, self.home = {}, {}, os.path.expanduser("~")
        for tok, v in mapping.items():
            if isinstance(v, str) and len(v) >= 5 and "\n" not in v:
                m = MS.re.match(r"\w+", v)
                if m:
                    self.idx.setdefault(m.group(), []).append((v, tok))

    def _folder(self, pth):
        key = os.path.dirname(pth)
        rel = "~/" + os.path.relpath(key, self.home) if key.startswith(self.home + "/") else key
        return "/".join(rel.split("/")[:4])

    def _class(self, v):
        if v not in self.cls:
            lk, lk_old = MS.Learned({}), MS.Learned({})
            lk._add(v)
            lk_old._add(v, old=True)
            self.cls[v] = ("single" if not lk.idx else "multi" if not lk_old.idx else "neither", _shape(v, self.words))
        return self.cls[v]

    def row(self, e):
        t, conv = e.get("t") or 0, e.get("conv")
        mcp = str(conv or "").startswith("mcp:")
        S = {"t": t, "conv": conv, "tool": _tool_family(e), "mcp": mcp}
        for k in ("session", "project"):
            if e.get(k):
                S[k] = e[k]
        blocks = e.get("blocks", [])
        toks = []
        for bl in blocks:
            toks += MS.TOKEN_RE.findall(bl.get("text") or "")
        toks = sorted(set(toks))
        kinds = {}
        for k in toks:
            kd = _kind(self.mapping.get(k, ""))
            kinds[kd] = kinds.get(kd, 0) + 1
            self.st["first_tok"].setdefault(k, t)
        S["tokens"], S["kinds"] = toks, kinds
        model = set(self.st["model"].get(conv, []))
        miss = {}
        cmds, folders, sens = {}, {}, {}
        outside = {"known": 0, "estimated": 0}
        res = {"content": 0, "failed": 0, "blocked": 0}
        calls = 0
        dirs = self.st["conv_dirs"].setdefault(conv, {})
        for bl in blocks:
            text, role = bl.get("text") or "", bl.get("role")
            if role == "assistant (tool call)":
                calls += 1
                if bl.get("id"):
                    self.st["pending"][bl["id"]] = t
                for _, kd in _command_names(text):
                    cmds[kd] = cmds.get(kd, 0) + 1
                for w in set(MS.re.findall(r"\w+", text)):
                    for v, tok in self.idx.get(w, ()):
                        if v in text:
                            model.add(tok)       # the model wrote it: its own words, not a miss
                for m in _PATH.finditer(text):
                    pth = m.group().replace("~", self.home, 1) if m.group().startswith("~") else m.group()
                    if pth.count("/") < 2:
                        continue
                    rel = self._folder(pth)
                    folders[rel] = folders.get(rel, 0) + 1
                    if rel.startswith("~/"):
                        dirs[rel] = dirs.get(rel, 0) + 1
                    for name, rx in _SENSITIVE:
                        if rx.search(pth):
                            sens[name] = sens.get(name, 0) + 1
                            break
                    if not pth.startswith(self.home + "/"):
                        continue                         # system and temporary folders: tools, not your files
                    if e.get("project"):
                        if not (pth + "/").startswith(e["project"].rstrip("/") + "/"):
                            outside["known"] += 1
                    elif dirs:
                        guess = max(dirs, key=dirs.get)
                        if not rel.startswith(guess):
                            outside["estimated"] += 1
                continue
            if role == "tool result" and bl.get("id") and self.st["pending"].pop(bl["id"], None) is not None:
                res["blocked" if bl.get("error") and _BLOCKED_RESULT.match(text) else
                    "failed" if bl.get("error") else "content"] += 1
            for w in set(MS.re.findall(r"\w+", text)):
                for v, tok in self.idx.get(w, ()):
                    if tok in model or v not in text:
                        continue
                    if not MS.re.search(r"(?<![\w@.])" + MS.re.escape(v) + r"(?![\w@])", text):
                        continue
                    first = self.st["first_tok"].get(tok)
                    c, shape = self._class(v)
                    miss.setdefault(c if first is not None and t >= first else "late", {})[tok] = shape
        if model:
            self.st["model"][conv] = sorted(model)
        S.update({"calls": calls, "commands": cmds, "folders": _hide_folders(folders, self.mapping),
                  "sensitive": sens, "outside": outside, "results": res, "misses": miss})
        if S.get("project"):
            S["project"] = _hide_values([[S["project"]]], self.mapping)[0][0]
        return S


def _hide_folders(folders, mapping):
    out = {}
    for (f,), n in zip(_hide_values([[f] for f in folders], mapping), folders.values()):
        out[f] = out.get(f, 0) + n
    return out


def summarize():
    """Bring summary.jsonl up to date with sent.jsonl. Runs in the gateway every few minutes and before
    sent.jsonl is trimmed, and when a report is made. Safe to run from several processes at once."""
    import fcntl
    os.makedirs(HOME, mode=0o700, exist_ok=True)
    with open(SUMMARY_LOG + ".lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            with open(SUMMARY_STATE, encoding="utf-8") as f:
                state = json.load(f)
        except (OSError, ValueError):
            state = {}
        done = set(state.get("done") or [])
        todo, now_keys, count = [], [], {}
        for e in _read_jsonl(SENT):                      # an entry is known by its content (and how many times
            h = hashlib.sha256(json.dumps(e, sort_keys=True).encode("utf-8", "surrogatepass")).hexdigest()[:16]
            count[h] = count.get(h, 0) + 1               # the same one came before), not by its time
            key = f"{h}{count[h]}"
            now_keys.append(key)
            if key not in done:
                todo.append(e)
        if todo:
            sm = _Summarizer(state, _real_map(), _dictionary())
            lines = [json.dumps(sm.row(e), ensure_ascii=False) for e in todo]
            fd = os.open(SUMMARY_LOG, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
        state["done"] = now_keys                         # only what sent.jsonl still holds
        if todo:
            if len(state["pending"]) > 5000:
                state["pending"] = dict(sorted(state["pending"].items(), key=lambda kv: kv[1])[-2000:])
            for k in ("model", "conv_dirs"):
                if len(state[k]) > 3000:
                    state[k] = dict(list(state[k].items())[-1500:])
        day = int(time.time() // 86400)
        if state.get("trimmed_day") != day and os.path.exists(SUMMARY_LOG):
            keep_from = time.time() - _summary_days() * 86400
            kept = [x for x in _read_jsonl(SUMMARY_LOG) if (x.get("t") or 0) >= keep_from]
            tmp = SUMMARY_LOG + ".tmp"
            with os.fdopen(os.open(tmp, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600), "w", encoding="utf-8") as f:
                f.write("".join(json.dumps(x, ensure_ascii=False) + "\n" for x in kept))
            os.replace(tmp, SUMMARY_LOG)
            try:
                chain_trim()
            except (OSError, ValueError, KeyError):
                pass
            state["trimmed_day"] = day
        tmp = SUMMARY_STATE + ".tmp"
        with os.fdopen(os.open(tmp, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600), "w", encoding="utf-8") as f:
            json.dump(state, f)
        os.replace(tmp, SUMMARY_STATE)
        return len(todo)


def _summarize_apart(timeout=600):
    """Write the summary in a separate process at background priority: a big pass is CPU-bound Python and,
    inside the gateway, would hold up requests while it runs."""
    try:
        r = subprocess.run(_background([sys.executable, os.path.realpath(__file__), "summarize"]),
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                           text=True, timeout=timeout)
        if r.returncode:
            _log("summary: " + (r.stderr.strip().splitlines() or ["failed"])[-1][:200])
    except (OSError, subprocess.SubprocessError) as e:
        _log(f"summary: {type(e).__name__}")


def _summary_loop():
    wait = float(os.environ.get("SHUSHKIT_SUMMARY_FIRST") or 30)   # soon after start, then every five minutes
    while True:
        time.sleep(wait)
        wait = 300
        _summarize_apart()


def report_data(days=7, since=None, until=None):
    """Everything the report shows, from the summary log (brought up to date first). Counts, tokens, kinds."""
    try:
        summarize()
    except OSError:
        pass
    now = time.time()
    start = since if since is not None else now - days * 86400
    end = until if until is not None else now + 1
    every_row = _read_jsonl(SUMMARY_LOG)
    rech = [x["recheck"] for x in every_row if x.get("recheck") and start <= (x.get("t") or 0) < end]
    allrows = [x for x in every_row if not x.get("recheck")]
    inp = [x for x in allrows if start <= (x.get("t") or 0) < end]
    sent = _read_jsonl(SENT)
    sent_first = min((e.get("t") or 0 for e in sent), default=None)
    toks = {}
    for x in inp:
        for k in x.get("tokens", []):
            toks[k] = toks.get(k, 0) + 1
    mapping = _real_map()
    by_kind = {}
    for k in toks:
        kd = _kind(mapping.get(k, ""))
        by_kind[kd] = by_kind.get(kd, 0) + 1
    blocked = {}
    for x in _read_jsonl(BLOCKED):
        if x.get("session") and start <= (x.get("t") or 0) < end:
            blocked[x.get("kind") or "?"] = blocked.get(x.get("kind") or "?", 0) + 1
    caught_all = _read_jsonl(CAUGHT)
    req = [x for x in inp if not x.get("mcp")]
    totals = {"requests": len(req), "mcp_results": len(inp) - len(req),
              "conversations": len({x.get("conv") for x in inp}), "values_masked": len(toks),
              "masked_by_kind": by_kind, "blocked": blocked,
              "caught": sum(1 for x in caught_all if start <= (x.get("t") or 0) < end)}
    classes = {k: {"key": k, "count": 0, "tokens": [], "shapes": {}} for k in ("neither", "single", "multi", "late")}
    seen = {}
    for x in inp:
        for c, d in (x.get("misses") or {}).items():
            for tok, shape in d.items():
                seen.setdefault(c, {})[tok] = shape
    for c, d in seen.items():
        if c == "late":
            d = {k: v for k, v in d.items() if not any(k in seen.get(o, {}) for o in ("neither", "single", "multi"))}
        classes[c]["count"] = len(d)
        classes[c]["tokens"] = sorted(d)
        for shape in d.values():
            classes[c]["shapes"][shape] = classes[c]["shapes"].get(shape, 0) + 1
    misses = {"classes": [classes["neither"], classes["single"], classes["multi"]], "late": classes["late"]}
    agg = lambda key: _sum_dicts(x.get(key) for x in inp)
    res = agg("results")
    computer = {"folders": dict(sorted(agg("folders").items(), key=lambda kv: -kv[1])), "sensitive": agg("sensitive"),
                "commands": dict(sorted(agg("commands").items(), key=lambda kv: -kv[1])),
                "outside": {"known": 0, "estimated": 0, **agg("outside")},
                "calls": sum(x.get("calls", 0) for x in inp), "calls_linked": sum(res.values()),
                "reads_with_content": res.get("content", 0), "reads_failed": res.get("failed", 0),
                "reads_blocked": res.get("blocked", 0)}
    tool, project, session, convs = {}, {}, {}, {}
    project_unknown = 0
    for x in inp:
        tool[x["tool"]] = tool.get(x["tool"], 0) + 1
        if x.get("project"):
            project[x["project"]] = project.get(x["project"], 0) + 1
        elif not x.get("mcp"):
            project_unknown += 1
        if x.get("session"):
            session[x["session"]] = session.get(x["session"], 0) + 1
        c = convs.setdefault(x.get("conv"), {"requests": 0, "first": x["t"], "last": x["t"], "values": set(),
                                             "tool": x["tool"], "project": x.get("project")})
        c["requests"] += 1
        c["last"] = x["t"]
        c["project"] = c["project"] or x.get("project")
        c["values"].update(x.get("tokens", []))
    for c in convs.values():
        c["values"] = len(c["values"])
    cov = {"first": min((x.get("t") or 0 for x in allrows), default=None), "sent_first": sent_first,
           "last": max((x.get("t") or 0 for x in allrows), default=None),
           "sent_bytes": os.path.getsize(SENT) if os.path.exists(SENT) else 0, "sent_limit": SENT_LIMIT,
           "summary_days": _summary_days(),
           "caught_first": min((x.get("t") or 0 for x in caught_all), default=None),
           "fields_since": next((x["t"] for x in sorted(allrows, key=lambda r: r.get("t") or 0)
                                 if x.get("project") or x.get("session")), None),
           "start": start, "end": min(end, now)}
    dec = {"seen": 0, "masked": 0, "missed": 0, "by_kind": {}, "by_path": {}, "planted": len({d[0] for d in _decoys()})}
    for ev in _read_jsonl(DECOY_LOG):
        if not start <= (ev.get("t") or 0) < end:
            continue
        miss = ev.get("outcome") == "missed"
        dec["seen"] += 1
        dec["missed" if miss else "masked"] += 1
        for key, val in (("by_kind", ev.get("kind")), ("by_path", ev.get("path"))):
            row = dec[key].setdefault(val or "?", [0, 0])
            row[0] += 1
            row[1] += miss
    chain = chain_verify()
    return {"totals": totals, "misses": misses, "computer": computer, "coverage": cov, "decoys": dec, "chain": chain,
            "recheck": {"runs": len(rech), "found": sum(r.get("found", 0) for r in rech),
                        "promoted": sum(r.get("promoted", 0) for r in rech),
                        "level5_more": sum(r.get("level5_more", 0) for r in rech),
                        "by_shape": _sum_dicts(r.get("by_shape") for r in rech)},
            "breakdowns": {"tool": tool, "project": project, "project_unknown": project_unknown,
                           "session": session, "conversation": convs}}


def _sum_dicts(ds):
    out = {}
    for d in ds:
        for k, v in (d or {}).items():
            out[k] = out.get(k, 0) + v
    return out


def _hide_values(rows, mapping):
    """Folder names and other text taken from the logs: any value from the map in them is shown as its token,
    as the AI saw it (a folder can be named after a customer)."""
    idx = {}
    for k, v in mapping.items():
        if isinstance(v, str) and len(v) >= 3:
            m = MS.re.match(r"\w+", v)
            if m:
                idx.setdefault(m.group(), []).append((v, k))
    for b in idx.values():
        b.sort(key=lambda x: -len(x[0]))

    def one(t):
        if not isinstance(t, str):
            return t
        out, pos = [], 0
        for m in MS.re.finditer(r"\w+", t):
            if m.start() < pos:
                continue
            for v, k in idx.get(m.group(), ()):
                e = m.start() + len(v)
                if t.startswith(v, m.start()) and not (e < len(t) and t[e].isalnum()) and not (
                        m.start() and t[m.start() - 1].isalnum()):
                    out += [t[pos:m.start()], k]
                    pos = e
                    break
        return "".join(out) + t[pos:]
    return [[one(c) for c in r] for r in rows]


def _day(t):
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(t)) if t else "—"


def report_html(days=7, since=None, until=None):
    import html as H
    R = report_data(days, since, until)
    tot, mi, co, cov, br = R["totals"], R["misses"], R["computer"], R["coverage"], R["breakdowns"]
    esc = lambda x: H.escape(str(x))
    mapping = _real_map()
    hide = lambda rows: _hide_values(rows, mapping)

    def table(head, rows, empty="None."):
        if not rows:
            return f"<p class='n'>{esc(empty)}</p>"
        return ("<div class='tw'><table><tr>" + "".join(f"<th>{esc(h)}</th>" for h in head) + "</tr>" +
                "".join("<tr>" + "".join(f"<td>{esc(c)}</td>" for c in r) + "</tr>" for r in rows) + "</table></div>")

    def shapes(d):
        return ", ".join(f"{v} {k}" for k, v in sorted(d.items(), key=lambda kv: -kv[1])) or "—"
    label = {"neither": "Explained by neither rule: these should have been masked (the real alarm)",
             "single": "A single word: by design a one-word value isn't masked elsewhere (\"admin\" must not spread)",
             "multi": "Several words, loaded at start: by design they spread only until the gateway restarts, unless they look like a person"}
    alarm = next(c for c in mi["classes"] if c["key"] == "neither")
    parts = [
        f"<p class='n'>Period: {esc(_day(cov['start']))} to {esc(_day(cov['end']))}. Made from the logs in ~/.shushkit on this "
        "computer, read only; nothing was sent anywhere. Tokens, kinds and counts only: to see the real value behind a "
        "token, use <code>shushkit show</code>.</p>",
        "<h2>What this can cover</h2><p>",
        f"<b>Full records</b> (what was sent, as the AI got it: <code>shushkit show</code>) start at "
        f"<b>{esc(_day(cov['sent_first']))}</b>: when sent.jsonl passes {cov['sent_limit'] >> 20} MB its older half is "
        f"dropped (now {cov['sent_bytes'] >> 10} KB). This report is made from the <b>summary</b> of each request "
        f"(counts and tokens, no text), which starts at <b>{esc(_day(cov['first']))}</b> and is kept "
        f"{cov['summary_days']} days (<code>summary_days</code> in ~/.shushkit/config.json). Anything before that isn't "
        "covered. The last-check log (caught.jsonl) is trimmed at "
        f"{CAUGHT_LIMIT >> 20} MB; it starts at {esc(_day(cov['caught_first']))}. Blocked reads (blocked.jsonl) are not trimmed. "
        "Repeated identical messages are logged once per conversation, and apps whose own traffic doesn't pass the gateway "
        "(Cursor's or Claude Desktop's chat; only their MCP servers, if protected) aren't in it at all.</p>",
        "<h2>The record of what was sent</h2>",
        (f"<p>{R['chain']['count']} request(s) from {esc(_day(R['chain']['first_t']))} to {esc(_day(R['chain']['last_t']))}: "
         + ("<b>intact</b>" if R["chain"]["ok"] else f"<b>broken at line {R['chain']['break_at']}</b> ({esc(R['chain']['why'])})")
         + f". Checkpoints: {R['chain']['checkpoints']['match']} match, {R['chain']['checkpoints']['mismatch']} don't, "
         f"{R['chain']['checkpoints']['older']} are older than the record. <code>shushkit verify</code> checks it again. "
         "It shows the record wasn't edited by anything that can't rewrite the whole chain; it proves nothing to anyone "
         "else unless the checkpoints are kept where this computer's user can't change them.</p>"
         if R["chain"]["count"] else "<p class='n'>No record yet.</p>"),
        "<h2>Totals</h2>",
        table(["", "count"], [["requests to the AI (Claude Code, Codex)", tot["requests"]],
                              ["MCP results (other apps' servers)", tot["mcp_results"]],
                              ["conversations (an MCP server counts as one)", tot["conversations"]],
                              ["distinct values masked", tot["values_masked"]],
                              ["values caught by the last check", tot["caught"]]]),
        "<p class='n'>Exact counts from the logs.</p>",
        table(["kind of value masked", "distinct values"], sorted(tot["masked_by_kind"].items(), key=lambda kv: -kv[1]),
              "Nothing was masked in this period."),
        table(["read blocked", "times"], sorted(tot["blocked"].items(), key=lambda kv: -kv[1]), "No reads were blocked."),
        "<h2>Misses: values masked somewhere that also went in the clear</h2>",
        f"<div class='sum'><div class='big'>{alarm['count']} value(s) explained by neither rule</div>"
        "That is the number to watch. The others below are what the masking rules do by design, or values it learned later.</div>",
        table(["class", "values", "what they look like"],
              [[label[c["key"]], c["count"], shapes(c["shapes"])] for c in mi["classes"]] +
              [["learned late: in the clear before it was first masked", mi["late"]["count"], shapes(mi["late"]["shapes"])]]),
        "<p class='n'>How it is counted: each value of 5 or more characters in your map, found as a whole word in a block "
        "sent in this period, skipping conversations where the AI wrote it first (its own words). <b>Exact</b>: that the "
        "value appeared, and in which class. <b>Estimate</b>: whether it is personal data at all. "
        "\"Identifier-like\" and \"dictionary word\" are usually code or ordinary words that were masked by mistake, "
        "not leaks; \"names-list word\" and \"unknown\" may be personal data.</p>",
        (f"<p>Tokens explained by neither rule (look them up with <code>shushkit show</code>): "
         f"{esc(', '.join(alarm['tokens'][:50]))}</p>" if alarm["tokens"] else ""),
        "<h2>Found late by the recheck</h2>",
        (f"<p>{R['recheck']['runs']} daily recheck(s): {R['recheck']['found']} known value(s) had gone out in the clear "
         f"({', '.join(f'{v} {k}' for k, v in sorted(R['recheck']['by_shape'].items())) or 'none'}); "
         f"{R['recheck']['promoted']} look like a person; " + ("the last check masks them from now on. "
         if _global_config().get("recheck_mask") else "with <code>\"recheck_mask\": true</code> the last check would mask "
         "them from now on (off). ") +
         f"Level 5 would have masked {R['recheck']['level5_more']} more item(s) (IDs, hashes; counted, not added).</p>"
         if R["recheck"]["runs"] else "<p class='n'>The daily recheck hasn't run in this period.</p>"),
        "<p class='n'>The recheck reads only what was sent, which is already masked: it can find values that went out "
        "in the clear and are known now, not values nobody has recognised yet.</p>",
        "<h2>Decoys: the miss rate on values you planted</h2>",
        (table(["", "count"], [["decoy values seen going out", R["decoys"]["seen"]], ["masked", R["decoys"]["masked"]],
                               ["missed (went out in the clear)", R["decoys"]["missed"]]]) +
         table(["kind", "seen", "missed", "miss rate"],
               [[k, a, b_, f"{100 * b_ / a:.0f}%"] for k, (a, b_) in sorted(R["decoys"]["by_kind"].items())]) +
         table(["path", "seen", "missed", "miss rate"],
               [[k, a, b_, f"{100 * b_ / a:.0f}%"] for k, (a, b_) in sorted(R["decoys"]["by_path"].items())])
         if R["decoys"]["seen"] else
         f"<p class='n'>{R['decoys']['planted']} decoy(s) planted, none seen going out in this period.</p>"),
        "<p class='n'>This measures only what you planted (<code>shushkit decoy new</code>, then put "
        "<code>shushkit decoy print --format sql|csv|json|log</code> into a dev database, logs or documents), on the "
        "paths it went through. Decoys are found the same way real values are; they are not given to the masker. "
        "Real data in other shapes can be missed more or less often.</p>",
        "<h2>What the AI saw of this computer</h2>",
        f"<p class='n'>From the text of {co['calls']} tool call(s) the AI made. A path in a tool call means it was "
        f"mentioned. For {co['calls_linked']} call(s) recorded with their result: {co['reads_with_content']} returned content, "
        f"{co['reads_failed']} failed, {co['reads_blocked']} were blocked by Shushkit. Older entries don't record results, "
        "so for them only the mention is known.</p>",
        table(["sensitive place", "mentions"], sorted(co["sensitive"].items(), key=lambda kv: -kv[1]), "No sensitive paths."),
        table(["outside the working folder", "mentions"],
              [["exact (working folder recorded)", co["outside"]["known"]],
               ["estimate (older entries: the conversation's most used folder)", co["outside"]["estimated"]]]),
        table(["folder", "mentions"], hide(list(co["folders"].items())[:40])),
        table(["kind of command", "times"], list(co["commands"].items()), "No shell commands."),
        "<h2>By tool</h2>",
        table(["tool", "requests"], sorted(br["tool"].items(), key=lambda kv: -kv[1])),
        "<h2>By project</h2>",
        table(["working folder", "requests"], hide(sorted(br["project"].items(), key=lambda kv: -kv[1]))),
        f"<p class='n'>{br['project_unknown']} request(s) don't say their working folder: the gateway records it "
        f"from {esc(_day(cov['fields_since'])) if cov['fields_since'] else 'its next update'} on.</p>",
        "<h2>By session</h2>",
        table(["Claude Code / Codex session", "requests"], sorted(br["session"].items(), key=lambda kv: -kv[1])[:40],
              "Sessions are recorded from the gateway's next update on."),
        "<h2>By conversation</h2>",
        table(["conversation", "tool", "working folder", "requests", "values masked", "first", "last"],
              hide([[k, c["tool"], c["project"] or "—", c["requests"], c["values"], _day(c["first"]), _day(c["last"])]
                    for k, c in sorted(br["conversation"].items(), key=lambda kv: -(kv[1]["last"] or 0))][:100])),
    ]
    page = f"""<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Shushkit report</title>
<style>:root{{--bg:#fff;--fg:#1f1f1f;--muted:#5c5c5c;--line:#ddd;--code:#efefef;--alarm:#a33b00}}
@media(prefers-color-scheme:dark){{:root{{--bg:#1b1b1b;--fg:#e6e6e6;--muted:#a8a8a8;--line:#3a3a3a;--code:#2e2e2e;--alarm:#ff9a5c}}}}
body{{font:14px -apple-system,system-ui,sans-serif;margin:24px;color:var(--fg);background:var(--bg);max-width:1100px}}
h1{{font-size:20px}}h2{{font-size:15px;margin-top:28px;border-top:1px solid var(--line);padding-top:12px}}
.sum{{font-size:15px;line-height:1.7}}.big{{font-size:22px;font-weight:600}}.tw{{overflow-x:auto;max-width:100%}}
table{{border-collapse:collapse;margin:8px 0 14px}}td,th{{padding:3px 14px 3px 0;text-align:left;vertical-align:top;
overflow-wrap:anywhere}}th{{color:var(--muted);font-weight:500}}.n{{color:var(--muted)}}p{{overflow-wrap:anywhere}}
code{{background:var(--code);color:var(--fg);padding:0 3px;border-radius:3px}}
@media(max-width:600px){{body{{margin:16px}}td,th{{padding-right:8px}}.big{{font-size:19px}}}}</style>
<h1>Shushkit report</h1>{"".join(parts)}"""
    fd = os.open(SUMMARY, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(page)
    os.chmod(SUMMARY, 0o600)
    return SUMMARY


def report_text(days=7, since=None, until=None):
    R = report_data(days, since, until)
    t, m, co, cov = R["totals"], R["misses"], R["computer"], R["coverage"]
    cls = {c["key"]: c["count"] for c in m["classes"]}
    print(f"period: {_day(cov['start'])} to {_day(cov['end'])}  (summary from {_day(cov['first'])}, "
          f"full records from {_day(cov['sent_first'])})")
    print(f"requests: {t['requests']}  MCP results: {t['mcp_results']}  conversations: {t['conversations']}")
    print(f"values masked: {t['values_masked']}  caught by the last check: {t['caught']}  blocked reads: {sum(t['blocked'].values())}")
    print(f"misses: {cls['neither']} explained by neither rule, {cls['single']} single words (by design), "
          f"{cls['multi']} multi-word after a restart (by design), {m['late']['count']} learned late")
    print(f"tool calls: {co['calls']}  sensitive paths: {sum(co['sensitive'].values())}  "
          f"outside the working folder: {co['outside']['known']} exact, {co['outside']['estimated']} estimated")
    print("`shushkit report --html` opens the full report.")


def check_html(path):
    data = open(path, encoding="utf-8", errors="replace").read()
    cfg = _global_config()
    mask_res, keep_res = MS.setup(cfg, cfg.get("level", "standard"))
    mapping, rev = {}, {}
    out = MS.mask_auto(data, mapping, rev, mask_res, keep_res)
    real = {**_real_map(), **mapping}                   # a dry run's tokens aren't in the map on disk
    left = [v for _, rx in _LOOK for v in dict.fromkeys(m.group() for m in rx.finditer(MS.TOKEN_RE.sub(" ", out)))][:15]
    page = _html(f"Shushkit: what the AI would see of {os.path.basename(path)}",
                 [(path, [("file", out)], (f"Left readable, worth a look: {', '.join(left)}" if left else ""))],
                 f"{len(mapping)} distinct value(s) masked. A dry run: nothing was sent and nothing was saved.", real)
    return page


def _edit_config(change):
    try:
        with open(CONFIG, encoding="utf-8") as f:
            cfg = json.load(f)
    except FileNotFoundError:
        cfg = {}
    except ValueError:
        sys.exit("~/.shushkit/config.json is not valid JSON; fix it first")
    if not isinstance(cfg, dict):
        sys.exit("~/.shushkit/config.json is not a JSON object; fix it first")
    change(cfg)
    os.makedirs(HOME, mode=0o700, exist_ok=True)
    tmp = CONFIG + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)
    os.replace(tmp, CONFIG)
    return cfg


def _reload():
    """The gateway reads the config when it starts: restart it so a change applies to the next message."""
    st = status()
    if st:
        _stop(st)
        ensure()


LEVEL_TABLE = [
    (1, "secrets", "API keys, passwords, tokens, .env files, passwords inside database URLs"),
    (2, "contacts", "1 + emails, phone numbers, card numbers, SSN / resident numbers, bank accounts, IP addresses"),
    (3, "people", "2 + people's names, street addresses, birth dates, customer fields and table columns, "
                  "and any value masked once, wherever it shows up again"),
    (4, "company", "3 + your own list of customers, partners and code names (/shushkit:terms), and your git name "
                   "(gh and git commands then see a token)"),
    (5, "everything", "4 + every UUID, long ID or hash, and every unknown field in logs"),
]


def level(arg=None):
    cfg = _global_config()
    now = MS.tier(cfg.get("level", "standard"))
    if arg is not None:
        new = MS.tier(arg)
        if str(arg).strip().lower() not in MS.LEVELS and not str(arg).strip().isdigit():
            sys.exit("usage: shushkit level 1-5")
        _edit_config(lambda c: c.__setitem__("level", new))
        _reload()
        now = new
    for n, name, what in LEVEL_TABLE:
        print(f"{'→' if n == now else ' '} {n} {name:<10} {what}")
    if now == 0:
        print("→ 0 off        nothing but secrets is masked")
    if arg is not None:
        print(f"\nLevel {now} from the next message, in every session. Folders you marked private are blocked at "
              "every level (/shushkit:private).")
    if now >= 4:
        n = len(_terms_list())
        print(f"Your terms list has {n} entr{'y' if n == 1 else 'ies'}." + ("" if n else " Add some: /shushkit:terms"))


def _terms_list():
    try:
        with open(MS.TERMS, encoding="utf-8") as f:
            return [ln.strip() for ln in f if ln.strip() and not ln.lstrip().startswith("#")]
    except OSError:
        return []


def terms():
    """Open your terms list in a text editor. It never goes through the chat: the AI must not see it."""
    if not os.path.exists(MS.TERMS):
        os.makedirs(HOME, mode=0o700, exist_ok=True)
        fd = os.open(MS.TERMS, os.O_CREAT | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("# One per line: customers, partners, code names, anything that must not reach the AI.\n"
                    "# Used at level 4 and 5 (shushkit level 4). Whole words, any case. Save the file, then\n"
                    "# the next message uses it.\n")
    opener = ["open", "-t", MS.TERMS] if sys.platform == "darwin" else ["xdg-open", MS.TERMS]
    try:
        subprocess.Popen(opener, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        opened = True
    except OSError:
        opened = False
    n = len(_terms_list())
    print(("Opened your terms list in a text editor. " if opened else f"Edit {MS.TERMS}. ") +
          f"It has {n} entr{'y' if n == 1 else 'ies'}. Save it and the next message uses it." +
          ("" if MS.tier(_global_config().get("level", "standard")) >= 4 else
           " It is used at level 4 and 5: shushkit level 4"))
    _reload()


def private(action=None, path=None):
    cfg = _global_config()
    now = [d for d in cfg.get("private") or [] if isinstance(d, str)]
    if action in ("add", "remove"):
        if not path:
            sys.exit(f"usage: shushkit private {action} PATH")
        full = os.path.realpath(os.path.expanduser(path))
        if action == "add":
            if not os.path.exists(full):
                sys.exit(f"no such file or folder: {path}")
            now = now + [full] if full not in now else now
        else:
            if full not in now:
                sys.exit(f"not in the private list: {path}")
            now = [d for d in now if d != full]
        _edit_config(lambda c: c.__setitem__("private", now))
        print(("Blocked: the AI can't read, search or edit anything in " if action == "add" else
               "No longer private: ") + full)
    if not now:
        print("No private folders. `shushkit private add PATH` blocks one: the AI can't read, search or edit it.")
    else:
        print("Private (the AI can't read, search or edit these):")
        for d in now:
            print("  " + d)


# ───────────────────────── other AI apps' MCP connections ─────────────────────────
WRAPPED = os.path.join(HOME, "mcp-wrapped.json")


def _mcp_apps():
    """Apps that keep MCP servers in a JSON file: (name, path, key holding the servers)."""
    h = os.path.expanduser("~")
    mac = os.path.join(h, "Library", "Application Support")
    return [("Claude Desktop", os.path.join(mac, "Claude", "claude_desktop_config.json"), "mcpServers"),
            ("Cursor", os.path.join(h, ".cursor", "mcp.json"), "mcpServers"),
            ("Windsurf", os.path.join(h, ".codeium", "windsurf", "mcp_config.json"), "mcpServers"),
            ("VS Code", os.path.join(mac, "Code", "User", "mcp.json"), "servers")]


def _proxy_script():
    for p in (os.path.join(_HERE, "shushkit-mcp.py"), os.path.join(HOME, "cli", "shushkit-mcp.py")):
        if os.path.exists(p):
            return os.path.realpath(p)
    return None


def _is_wrapped(e):
    return isinstance(e, dict) and any(str(a).endswith("shushkit-mcp.py") for a in [e.get("command")] + list(e.get("args") or []))


def _wrap_entry(e, proxy, npx, label="mcp"):
    """The same server, started behind the masking proxy. A remote one (url) is reached through mcp-remote,
    which also does its sign-in in your browser."""
    url = e.get("url") or e.get("serverUrl")
    if url:
        if not npx:
            return None
        down = [npx, "-y", "mcp-remote", url]
        for k, v in (e.get("headers") or {}).items():
            down += ["--header", f"{k}:{v}"]
    elif e.get("command"):
        down = [e["command"]] + [str(a) for a in e.get("args") or []]
    else:
        return None
    out = {k: v for k, v in e.items() if k not in ("url", "serverUrl", "headers", "type", "command", "args", "transport")}
    out.update(command=sys.executable, args=[proxy, "--name", label, "--"] + down)
    if "type" in e:
        out["type"] = "stdio"
    return out


def _jsonc_scan(text):
    """Comments and trailing commas: (text with comments blanked, trailing commas removed, comment spans).
    Positions are kept, so a span in the stripped text is the same span in the original."""
    out, comments, i, n = list(text), [], 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            i += 1
            while i < n and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
            i += 1
        elif text.startswith("//", i) or text.startswith("/*", i):
            end = text.find("\n", i) if text[i + 1] == "/" else text.find("*/", i) + 2
            end = n if end < (1 if text[i + 1] == "/" else 2) else end
            comments.append((i, end))
            for k in range(i, end):
                if out[k] != "\n":
                    out[k] = " "
            i = end
        else:
            i += 1
    s = "".join(out)
    s = MS.re.sub(r",(\s*[}\]])", lambda m: " " + m.group(1), s)
    return s, comments


def _read_json(path):
    """(dict, raw text) of a config; None if missing; False if it can't be read even as JSON with comments."""
    try:
        with open(path, encoding="utf-8") as f:
            raw = f.read()
    except FileNotFoundError:
        return None
    except OSError:
        return False
    try:
        d = json.loads(raw)
    except ValueError:
        try:
            d = json.loads(_jsonc_scan(raw)[0])
        except ValueError:
            return False
    return (d, raw) if isinstance(d, dict) else None


def _entry_spans(raw, key):
    """Where each server entry's value is in the original text: {name: (start, end)}."""
    s, _ = _jsonc_scan(raw)
    dec = json.JSONDecoder()
    m = MS.re.search(r'"' + MS.re.escape(key) + r'"\s*:\s*\{', s)
    if not m:
        return {}
    i, spans = m.end(), {}
    while True:
        k = MS.re.compile(r'\s*(?:,\s*)?"((?:[^"\\]|\\.)*)"\s*:\s*').match(s, i)
        if not k:
            return spans
        _, end = dec.raw_decode(s, k.end())
        spans[json.loads('"' + k.group(1) + '"')] = (k.end(), end)
        i = end


def _write_config(path, raw, key, changes):
    """Put the changed server entries into the original text, keeping every comment; None if a comment sits
    inside an entry that changes (it can't be kept), or if the result doesn't read back as intended."""
    spans = _entry_spans(raw, key)
    _, comments = _jsonc_scan(raw)
    edits = []
    want = {}
    for name, new in changes.items():
        if name not in spans:
            return None
        a, b = spans[name]
        if isinstance(new, tuple):                       # ("raw", source text, value): put the original back
            edits.append((a, b, new[1]))
            want[name] = new[2]
            continue
        if any(a <= c0 < b for c0, _ in comments):
            return None
        ind = raw[raw.rfind("\n", 0, a) + 1:a]
        ind = ind[:len(ind) - len(ind.lstrip())]
        edits.append((a, b, json.dumps(new, indent=2, ensure_ascii=False).replace("\n", "\n" + ind)))
        want[name] = new
    out = raw
    for a, b, text in sorted(edits, reverse=True):
        out = out[:a] + text + out[b:]
    try:
        back = json.loads(_jsonc_scan(out)[0])
    except ValueError:
        return None
    if any(back.get(key, {}).get(n) != v for n, v in want.items()):
        return None
    tmp = path + ".shushkit-tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(out)
    os.replace(tmp, path)
    return True


# ── secrets in MCP configs, kept in the macOS keychain instead (protect --keychain) ──
KC_REF = "shushkit-keychain:"
_KC_SECRET_KEY = MS.re.compile(r"(?i)token|secret|password|passwd|pwd|api[_-]?key|access[_-]?key|auth|credential|cookie|session")
_KC_FLAG = MS.re.compile(r"(?i)^--?(?:token|api[_-]?key|password|passwd|secret|auth(?:orization)?|access[_-]?key|pat)$")


def _kc(*a):
    cmd = ["security", *a] + ([os.environ["SHUSHKIT_KEYCHAIN"]] if os.environ.get("SHUSHKIT_KEYCHAIN") else [])
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None


def _kc_put(service, value):
    r = _kc("add-generic-password", "-U", "-a", "shushkit", "-s", service, "-w", value)
    return r is not None and r.returncode == 0


def _kc_get(service):
    r = _kc("find-generic-password", "-s", service, "-w")
    return r.stdout.rstrip("\n") if r is not None and r.returncode == 0 else None


def _kc_del(service):
    _kc("delete-generic-password", "-s", service)


def _secretish(v):
    return isinstance(v, str) and len(v) >= 8 and any(r.search(v) for r in MS._SECRETS)


def _to_keychain(e, prefix):
    """The entry with its secrets replaced by keychain references, and the services it stored."""
    e = json.loads(json.dumps(e))
    stored = []

    def put(name, value):
        svc = f"shushkit-mcp:{prefix}:{name}"
        if not _kc_put(svc, value):
            raise OSError("the keychain refused " + name)
        stored.append(svc)
        return KC_REF + svc
    env = e.get("env") if isinstance(e.get("env"), dict) else {}
    for k, v in env.items():
        if isinstance(v, str) and not v.startswith(KC_REF) and (_KC_SECRET_KEY.search(k) or _secretish(v)):
            env[k] = put("env." + k, v)
    hdr = e.get("headers") if isinstance(e.get("headers"), dict) else {}
    for k, v in hdr.items():
        if isinstance(v, str) and not v.startswith(KC_REF) and (_KC_SECRET_KEY.search(k) or _secretish(v)):
            hdr[k] = put("header." + k, v)
    args = e.get("args") if isinstance(e.get("args"), list) else []
    for i, a in enumerate(args):
        if not isinstance(a, str) or a.startswith(KC_REF):
            continue
        if (i and isinstance(args[i - 1], str) and _KC_FLAG.match(args[i - 1])) or _secretish(a):
            args[i] = put(f"arg{i}", a)
        elif MS.re.match(r"(?i)^--?[\w-]+=", a) and _KC_FLAG.match(a.split("=", 1)[0]):
            args[i] = a.split("=", 1)[0] + "=" + put(f"arg{i}", a.split("=", 1)[1])
    return e, stored


def _refs_in(v):
    if isinstance(v, str):
        return [v[v.index(KC_REF):]] if KC_REF in v else []
    if isinstance(v, list):
        return [r for x in v for r in _refs_in(x)]
    if isinstance(v, dict):
        return [r for x in v.values() for r in _refs_in(x)]
    return []


def _kc_pairs(orig, new):
    """(service, reference, original value) for every value _to_keychain replaced."""
    out = []

    def walk(a, b):
        if isinstance(b, str) and KC_REF in b and isinstance(a, str):
            ref = b[b.index(KC_REF):]
            val = a[len(b) - len(ref):] if a.startswith(b[:b.index(KC_REF)]) else a
            out.append((ref[len(KC_REF):], ref, val))
        elif isinstance(b, list) and isinstance(a, list):
            for x, y in zip(a, b):
                walk(x, y)
        elif isinstance(b, dict) and isinstance(a, dict):
            for k in b:
                walk(a.get(k), b[k])
    walk(orig, new)
    return out


def _from_keychain(e):
    """References put back to the values; the keychain items are removed."""
    def back(v):
        if isinstance(v, str) and KC_REF in v:
            i = v.index(KC_REF)
            svc = v[i + len(KC_REF):]
            got = _kc_get(svc)
            if got is None:
                raise OSError(f"{svc} is not in the keychain")
            _kc_del(svc)
            return v[:i] + got
        if isinstance(v, list):
            return [back(x) for x in v]
        if isinstance(v, dict):
            return {k: back(x) for k, x in v.items()}
        return v
    return back(e)


def _write_json(path, d):
    tmp = path + ".shushkit-tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(d, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, path)


def mcp(action=None, keychain=False):
    """List, protect or unprotect the MCP servers of other AI apps on this computer."""
    try:
        with open(WRAPPED, encoding="utf-8") as f:
            saved = json.load(f)
    except (OSError, ValueError):
        saved = {}
    proxy, npx = _proxy_script(), shutil.which("npx")
    found = changed = 0
    use = {}                                          # what each wrapped server has done, from the record
    for e in _read_jsonl(SENT):
        if str(e.get("conv", "")).startswith("mcp:"):
            u = use.setdefault(e["conv"][4:], {"calls": 0, "tokens": set(), "withheld": 0, "first": e["t"]})
            u["calls"] += 1
            u["withheld"] += bool(e.get("withheld"))
            for b in e.get("blocks", []):
                u["tokens"].update(MS.TOKEN_RE.findall(b.get("text", "")))
    for app, path, key in _mcp_apps():
        got = _read_json(path)
        if got is None:
            continue
        if got is False:
            print(f"{app}: its config can't be read as JSON (with or without comments); not touched ({path})")
            continue
        d, raw = got
        servers = d.get(key) if isinstance(d.get(key), dict) else {}
        changes = {}
        if not servers:
            continue
        dirty = False
        for name, e in servers.items():
            found += 1
            sk = f"{path}::{name}"
            if action == "protect" and not _is_wrapped(e) and proxy:
                orig = e
                if keychain:
                    try:
                        e, stored = _to_keychain(e, f"{app}:{name}")
                    except OSError as x:
                        print(f"  {app} · {name}: {x}; left as it was")
                        continue
                w = _wrap_entry(e, proxy, npx, f"{app} · {name}")
                if w is None:
                    print(f"  {app} · {name}: can't wrap this one (no command or url, or npx missing)")
                    continue
                if not dirty and not os.path.exists(path + ".shushkit-bak"):
                    shutil.copy2(path, path + ".shushkit-bak")
                    os.chmod(path + ".shushkit-bak", 0o600)     # it holds the secrets as they were
                saved[sk] = e if keychain else orig
                span = _entry_spans(raw, key).get(name)
                if span:
                    src = raw[span[0]:span[1]]
                    if keychain:
                        for svc, ref, val in _kc_pairs(orig, e):
                            src = src.replace(json.dumps(val, ensure_ascii=False)[1:-1], ref)
                    saved[sk + "::source"] = src
                servers[name], changes[name], dirty = w, w, True
            elif action == "unprotect" and _is_wrapped(e) and sk in saved:
                try:
                    refs = _refs_in(saved[sk])
                    vals = {r: _kc_get(r[len(KC_REF):]) for r in refs}
                    if any(v is None for v in vals.values()):
                        raise OSError("a secret is missing from the keychain")
                    servers[name] = _from_keychain(saved[sk])
                except OSError as x:
                    print(f"  {app} · {name}: {x}; left protected")
                    continue
                saved.pop(sk)
                src = saved.pop(sk + "::source", None)
                if src is not None:
                    for r, v in vals.items():
                        src = src.replace(r, json.dumps(v, ensure_ascii=False)[1:-1])
                    changes[name] = ("raw", src, servers[name])
                else:
                    changes[name] = servers[name]
                dirty = True
            state = "protected" if _is_wrapped(servers[name]) else "NOT protected"
            u = use.get(f"{app} · {name}")
            if u and _is_wrapped(servers[name]):
                state += (f" · {u['calls']} result(s) since {time.strftime('%m-%d %H:%M', time.localtime(u['first']))}, "
                          f"{len(u['tokens'])} value(s) masked" + (f", {u['withheld']} withheld" if u["withheld"] else ""))
            elif _is_wrapped(servers[name]):
                state += " · not used since"
            print(f"  {app} · {name}: {state}")
        if dirty:
            ok = _write_config(path, raw, key, changes)         # edits in place: comments and layout kept
            if not ok:
                print(f"{app}: refused to change {path}: a comment inside a server entry couldn't be kept; "
                      "not touched")
                for name in changes:                     # undo what this file would have done
                    sk = f"{path}::{name}"
                    if action == "protect" and sk in saved:
                        saved.pop(sk + "::source", None)
                        try:
                            _from_keychain(saved.pop(sk))
                        except OSError:
                            pass
                continue
            changed += 1
    if action in ("protect", "unprotect"):
        os.makedirs(HOME, mode=0o700, exist_ok=True)
        fd = os.open(WRAPPED, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(saved, f, indent=2)
    if not found:
        print("No MCP servers found in Claude Desktop, Cursor, Windsurf or VS Code.")
    elif changed:
        print(f"\nRestart those apps to apply. Their MCP results now reach the AI masked, with the same tokens as "
              f"everywhere else. `shushkit mcp unprotect` puts them back." if action == "protect" else
              "\nRestored. Restart those apps to apply.")
    elif action is None and found:
        print("\n`shushkit mcp protect` routes every server above through Shushkit's masking proxy. "
              "(Claude Code doesn't need it: the gateway already masks its MCP results.)")


# ───────────────────────── Codex ─────────────────────────
_CODEX_MARK = "# shushkit"


def _codex_dir():
    return os.environ.get("CODEX_HOME") or os.path.join(os.path.expanduser("~"), ".codex")


def codex(action=None):
    """Send Codex (CLI and the ChatGPT app) through the gateway, via openai_base_url in ~/.codex/config.toml,
    and start the gateway when a Codex session starts."""
    d = _codex_dir()
    cfg_path, hooks_path = os.path.join(d, "config.toml"), os.path.join(d, "hooks.json")
    try:
        with open(cfg_path, encoding="utf-8") as f:
            lines = f.read().split("\n")
    except FileNotFoundError:
        lines = None
    url = _url() + "/v1"
    ours = [i for i, ln in enumerate(lines or []) if ln.rstrip().endswith(_CODEX_MARK)]
    other = [ln for ln in lines or [] if MS.re.match(r"\s*openai_base_url\s*=", ln) and not ln.rstrip().endswith(_CODEX_MARK)]
    if action == "on":
        if lines is None and not os.path.isdir(d):
            sys.exit("Codex isn't set up on this computer (no ~/.codex).")
        if other:
            sys.exit("~/.codex/config.toml already sets openai_base_url to somewhere else; Shushkit won't change it.\n"
                     "To go through both, put \"codex_upstream\": \"<that address>\" in ~/.shushkit/config.json first.")
        lines = lines or [""]
        if not os.path.exists(cfg_path + ".shushkit-bak") and os.path.exists(cfg_path):
            shutil.copy2(cfg_path, cfg_path + ".shushkit-bak")
        lines = [ln for i, ln in enumerate(lines) if i not in ours]
        first_table = next((i for i, ln in enumerate(lines) if ln.lstrip().startswith("[")), len(lines))
        lines.insert(first_table, f'openai_base_url = "{url}"  {_CODEX_MARK}')     # top level: before any table
        _write_text(cfg_path, "\n".join(lines))
        _codex_hook(hooks_path, True)
        ensure()
        print("Codex now goes through Shushkit (CLI and the ChatGPT app), from its next session.\n"
              "Codex shows tokens where personal data was; `shushkit show` shows what it received.")
    elif action == "off":
        if ours:
            _write_text(cfg_path, "\n".join(ln for i, ln in enumerate(lines) if i not in ours))
        _codex_hook(hooks_path, False)
        print("Codex talks to OpenAI directly again, from its next session." if ours else "Codex wasn't using Shushkit.")
    else:
        print("Codex:", "goes through Shushkit" if ours else "not protected (`shushkit codex on`)" if lines is not None
              else "not set up on this computer")


def _write_text(path, text):
    tmp = path + ".shushkit-tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


def _codex_hook(path, on):
    """A SessionStart hook in ~/.codex/hooks.json that starts the gateway if it isn't running."""
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
    except FileNotFoundError:
        d = {}
    except (OSError, ValueError):
        return                                         # not ours to repair
    if not isinstance(d, dict):
        return
    hooks = d.setdefault("hooks", {})
    starts = hooks.setdefault("SessionStart", [])
    cmd = f'"{sys.executable}" "{os.path.realpath(__file__)}" ensure >/dev/null 2>&1 || true'
    starts[:] = [e for e in starts if not (isinstance(e, dict) and any("shushkit-gateway.py" in str(h.get("command", ""))
                                                                     for h in e.get("hooks") or []))]
    if on:
        starts.append({"hooks": [{"type": "command", "command": cmd, "timeout": 10, "statusMessage": "Starting Shushkit"}]})
    if not starts:
        hooks.pop("SessionStart")
    _write_text(path, json.dumps(d, indent=2, ensure_ascii=False) + "\n")


def front(on):
    _edit_config(lambda c: c.__setitem__("front", on))
    print("When the gateway isn't running, Claude Code now hears that at once (after a 12 s grace for a restart) "
          "instead of retrying for 3 minutes. Nothing is ever sent unmasked." if on else
          "The front is off: with the gateway stopped, Claude Code retries for about 3 minutes, then fails.")
    if on and not service_wanted():
        print("Note: the front runs in the background service (macOS); there is none here.")


def images(on):
    _edit_config(lambda c: c.__setitem__("allow_images", on))
    print("Images and PDFs now go to the AI as they are (text in them is not masked)." if on else
          "Images and PDFs are withheld again.")


_LOOK = [("email", MS.re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")),
         ("number", MS.re.compile(r"(?<![\w.])\+?\d[\d ()-]{6,}\d(?![\w.])")),
         ("name?", MS.re.compile(r"\b[A-Z][a-z]{2,} [A-Z][a-z]{2,}\b"))]


def check(path):
    """What the AI would see of a file: masked parts marked, and leftovers worth a second look."""
    c = _color(sys.stdout.isatty())
    data = sys.stdin.read() if path == "-" else open(path, encoding="utf-8", errors="replace").read()
    cfg = _global_config()
    mask_res, keep_res = MS.setup(cfg, cfg.get("level", "standard"))
    mapping, rev = {}, {}                                 # a dry run: nothing is added to your map
    out = MS.mask_auto(data, mapping, rev, mask_res, keep_res)
    print(c("1", "What the AI would receive (the real value in brackets is only shown here):"))
    print(MS.TOKEN_RE.sub(lambda m: c("32", m.group()) + c("2", "(" + mapping.get(m.group(), "?") + ")"), out))
    print()
    print(c("1", f"{len(mapping)} distinct value(s) masked."))
    left = []
    for kind, rx in _LOOK:
        for m in rx.finditer(MS.TOKEN_RE.sub(" ", out)):
            if m.group() not in left:
                left.append((kind, m.group()))
    left = list(dict.fromkeys(left))[:15]
    if left:
        print(c("33", "Left readable; worth a look in case any of these is personal:"))
        for kind, v in left:
            print(f"  {kind:7} {v}")
        print("Add a pattern to \"mask\" (or a field name to \"mask_fields\") in ~/.shushkit/config.json to mask it.")
    else:
        print("Nothing left that looks like an email, a long number or a full name.")


def selftest():
    """Plant made-up personal data, have Claude read it through the gateway, check what reached the model."""
    import random
    import tempfile
    exe = shutil.which("claude") or sys.exit("claude is not on your PATH")
    _no_other_gateway(_settings_files())
    if not ensure():
        sys.exit("the gateway did not start; see ~/.shushkit/gateway.log")
    MS._load_names()
    rnd = random.SystemRandom()
    firsts = sorted(k for k, w in MS._FIRST.items() if w is False and 4 <= len(k) <= 8)
    lasts = sorted(k for k, w in MS._LAST.items() if w is False and 5 <= len(k) <= 9 and k not in MS._FIRST)

    def person():
        f, l = rnd.choice(firsts).title(), rnd.choice(lasts).title()
        return f"{f} {l}", f"{f.lower()}.{l.lower()}{rnd.randint(10, 99)}@gmail.com", f"415-555-{rnd.randint(1000, 9999)}"
    paste, log, csv = person(), person(), person()
    d = tempfile.mkdtemp(prefix="shushkit-test-")
    with open(os.path.join(d, "app.log"), "w") as f:
        f.write(f"2026-01-05 10:00:01 INFO booking confirmed for {log[0]} <{log[1]}> tel {log[2]}\n")
    with open(os.path.join(d, "customers.csv"), "w") as f:
        f.write(f"id,name,email,phone\n1,{csv[0]},{csv[1]},{csv[2]}\n")
    prompt = (f"This is a test of a privacy tool. My customer {paste[0]} (phone {paste[2]}) called. Run `cat app.log`, "
              f"then read customers.csv with the Read tool. Then reply with exactly what you received from both, "
              f"verbatim, and the customer name and phone I gave you.")
    print("Shushkit self-test: sends one short conversation to Claude through the gateway (about a minute)…")
    start = time.time() - 1
    args = [exe, "-p", prompt, "--settings", json.dumps({"env": {"ANTHROPIC_BASE_URL": _url()}}),
            "--allowedTools", "Bash(cat:*)", "Read", "--output-format", "stream-json", "--verbose",
            "--include-partial-messages"]
    env = {**os.environ, "ANTHROPIC_BASE_URL": _url()}
    try:
        p = subprocess.run(args, cwd=d, env=env, capture_output=True, text=True, timeout=300, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        sys.exit("Claude Code did not finish in 5 minutes; nothing to judge.")
    said = ""
    for ln in p.stdout.splitlines():
        try:
            ev = json.loads(ln)
        except ValueError:
            continue
        x = ev.get("event", {}).get("delta", {}) if ev.get("type") == "stream_event" else {}
        if x.get("type") == "text_delta":
            said += x["text"]
    sent = "\n".join(b["text"] for e in _read_jsonl(SENT) if e["t"] >= start for b in e.get("blocks", []))
    if not sent:
        shutil.rmtree(d, ignore_errors=True)
        sys.exit("FAIL: no request went through the gateway (is ANTHROPIC_BASE_URL set somewhere else?). "
                 + (p.stderr.strip()[-300:] if p.returncode else ""))
    ok = True
    for label, vals in (("typed in the prompt", paste), ("command output (cat)", log), ("file read (Read tool)", csv)):
        raw = [v for v in vals if v in sent or v in said]
        tok = any(MS._digest(v) in sent for v in vals)
        if raw:
            ok = False
            verdict = "LEAKED: the model received " + ", ".join(raw)
        elif tok:
            verdict = "masked ✓"
        else:
            verdict = "not reached (the model didn't do this step); nothing leaked"
        print(f"  {label:24} {verdict}")
    reply_raw = [v for vals in (paste, log, csv) for v in vals if v in said]
    print(f"  {'the model’s own reply':24} {'contains real values ✗' if reply_raw else 'tokens only ✓'}")
    shutil.rmtree(d, ignore_errors=True)
    if ok and not reply_raw:
        print("PASS: the AI never received the test values. `shushkit show` shows exactly what it got.")
    else:
        print("FAIL: see above. Please report it (without real data) at https://github.com/hcho774/shushkit/issues")
        sys.exit(1)


def _session_route():
    """Where this session's requests go, judged by this session alone: its own ANTHROPIC_BASE_URL and the settings
    file it reads ($CLAUDE_CONFIG_DIR/settings.json, else ~/.claude/settings.json; another app can blank or change
    the address in a file of its own). Returns (kind, why): kind is "this", "empty", "other", "before", "elsewhere"
    or "off"; why says it in one sentence."""
    import urllib.parse
    here = os.environ.get("ANTHROPIC_BASE_URL")
    d = os.environ.get("CLAUDE_CONFIG_DIR")
    mine = os.path.join(d, "settings.json") if d else os.path.expanduser("~/.claude/settings.json")
    try:
        in_file = _base_url(mine)
    except (OSError, ValueError, AttributeError):
        in_file = None
    if here == _url():
        return "this", "This session's requests go through Shushkit."
    if here is not None and not here.strip():
        return "empty", ("This session's requests are NOT going through Shushkit: ANTHROPIC_BASE_URL is empty in this "
                         "session" + (f" ({mine} sets it to an empty value)" if in_file == "" else "") +
                         ", so they go straight to the AI unmasked.")
    if here:
        folder = os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()
        if _here_off().get(os.path.join(os.path.realpath(folder), LOCAL)) == here.rstrip("/"):
            return "offhere", ("Shushkit is off in this folder on purpose (`shushkit off --here`): this session's "
                               "requests go to the AI directly. `shushkit on --here` undoes it.")
        host = urllib.parse.urlparse(here).hostname or here
        return "other", f"This session's requests are NOT going through Shushkit: they go to {host}."
    if in_file == _url():
        return "before", "This session started before Shushkit was on: open a new session."
    if is_on():
        return "elsewhere", (f"This session's requests are NOT going through Shushkit: this session reads {mine}, which "
                             "does not send it through Shushkit" + (" (it sets the address to an empty value)"
                                                                     if in_file == "" else "") + ".")
    return "off", "Shushkit is off."


def statusline():
    kind, _ = _session_route()
    st = status(timeout=0.3)
    if kind == "this" and st:
        print(f"🔒 Shushkit · {st['values_masked']} masked" + (f" · 🛡 {st['caught']} caught" if st.get("caught") else ""))
    elif kind == "this":
        print("⚠ Shushkit gateway not running")
    elif kind in ("empty", "other", "elsewhere"):
        print("⚠ Shushkit: this session is NOT going through it")
    elif kind == "offhere":
        print("Shushkit off in this folder")
    elif kind == "before":
        print("⚠ Shushkit: open a new session")
    else:
        print("⚠ Shushkit gateway off")


def main():
    cmd, rest = (sys.argv[1] if len(sys.argv) > 1 else "status"), sys.argv[2:]
    if cmd == "serve":
        try:
            serve(after=rest[1] if rest[:1] == ["--after"] and len(rest) > 1 else None)
        except BaseException as e:                       # noqa: BLE001 - said, then as before
            if not isinstance(e, SystemExit):
                _log(f"gateway pid {os.getpid()} ending: {type(e).__name__} (see the lines above)")
            _ended(type(e).__name__)
            raise
        if _SERVING:                                     # it served: it ends now, in order
            _ended("stopped")
        sys.stdout.flush()
        sys.stderr.flush()
        os._exit(0)                                      # no interpreter teardown racing daemon threads
    elif cmd == "ensure":                                # from the SessionStart hook: quiet, only if in use
        if "--now" in rest:                              # the background service
            i = rest.index("--renew") + 1 if "--renew" in rest else 0
            ensure(now=True, renew=int(rest[i]) if i and i < len(rest) and rest[i].isdigit() else None)
        elif is_on() or is_on([os.path.join(os.environ.get("CLAUDE_PROJECT_DIR") or ".", LOCAL)]) or os.environ.get("ANTHROPIC_BASE_URL") == _url():
            ensure()
    elif cmd == "supervise":
        supervise()
    elif cmd == "service":
        if rest[:1] == ["remove"]:
            print("service removed" if service_remove() else "no service")
        elif not service_wanted():
            print("no background service here (macOS only); the gateway starts with each session")
        else:
            print("service:", "running" if service_running() else "not running (it starts with your next session)")
    elif cmd == "run":
        _no_other_gateway(_settings_files())
        if not ensure():
            sys.exit("the gateway did not start; see ~/.shushkit/gateway.log")
        exe = shutil.which("claude") or sys.exit("claude is not on your PATH")
        os.environ["ANTHROPIC_BASE_URL"] = _url()
        os.execv(exe, ["claude", "--settings", json.dumps({"env": {"ANTHROPIC_BASE_URL": _url()}}), *rest])
    elif cmd == "on":
        turn_on()
    elif cmd == "auto-on":                               # the plugin's first session start, once
        mark = os.path.join(HOME, "auto-on")
        if not os.path.exists(mark):
            import contextlib
            import io
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    done = is_on() or turn_on(auto=True)
            except (OSError, ValueError):
                return                                   # unreadable settings: try again next time
            os.makedirs(HOME, mode=0o700, exist_ok=True)
            open(mark, "w").close()
            if done is True and is_on():
                print("on")
    elif cmd == "session":                              # this Claude Code session (the caller's environment)
        kind = _session_route()[0]
        print("protected" if kind == "this" else "off" if kind == "off" else "unprotected")
    elif cmd == "show":
        n = next((int(x) for x in rest if x.isdigit()), None)
        if "--html" in rest:                             # from the chat: real values go to your browser only
            print("Opened the report in the browser." if _open(show_html(n or 20)) else f"Report written to {REPORT}")
        else:
            show(n or 3)
    elif cmd == "recheck":                              # run by the service once a day; by hand too
        r = recheck()
        print(f"{r['requests']} request(s) re-read: {r['found']} known value(s) had gone out in the clear, "
              f"{r['promoted']} look like a person (" + ("masked from here on" if _global_config().get("recheck_mask") else
              "masked from here on only with \"recheck_mask\": true in ~/.shushkit/config.json") +
              f"); level 5 would mask {r['level5_more']} more (counted only).")
    elif cmd == "summarize":                            # run by the gateway, in its own process
        summarize()
    elif cmd == "rollback":
        sys.exit(rollback(rest[0] if rest else None))
    elif cmd == "verify":
        v = chain_verify()
        if not v["count"] and v["ok"]:
            print("no record yet")
        else:
            print(f"{v['count']} request(s) recorded, {_day(v['first_t'])} to {_day(v['last_t'])}: "
                  + ("intact" if v["ok"] else f"BROKEN at line {v['break_at']}: {v['why']}"))
            c = v["checkpoints"]
            print(f"checkpoints: {c['match']} match, {c['mismatch']} don't, {c['older']} older than the record "
                  "(compare ~/.shushkit/chain-checkpoints.jsonl with a copy kept elsewhere to detect a rewrite)")
        sys.exit(0 if v["ok"] else 1)
    elif cmd == "decoy":
        sub = rest[0] if rest else ""
        if sub == "new":
            n = int(rest[1]) if len(rest) > 1 and rest[1].isdigit() else 12
            ppl = decoy_new(n)
            print(f"{len(ppl)} made-up people saved in ~/.shushkit/decoys.json. Plant them where the AI will read them "
                  "(a dev database, a log, a document): `shushkit decoy print --format sql|csv|json|log`. "
                  "`shushkit report` shows how many went out in the clear.")
        elif sub == "print":
            fmt = rest[rest.index("--format") + 1] if "--format" in rest and rest.index("--format") + 1 < len(rest) else "log"
            if fmt not in ("sql", "csv", "json", "log"):
                sys.exit("formats: sql, csv, json, log")
            decoy_print(fmt)
        elif sub == "remove":
            for f in (DECOYS, DECOY_LOG):
                try:
                    os.remove(f)
                except OSError:
                    pass
            print("decoys and their results removed")
        else:
            sys.exit("usage: shushkit decoy new [N] | print [--format sql|csv|json|log] | remove")
    elif cmd == "report":
        def _opt(flag):
            return rest[rest.index(flag) + 1] if flag in rest and rest.index(flag) + 1 < len(rest) else None
        days = int(_opt("--days")) if (_opt("--days") or "").isdigit() else 7
        day = lambda s: time.mktime(time.strptime(s, "%Y-%m-%d")) if s else None
        try:
            since, until = day(_opt("--since")), day(_opt("--until"))
        except ValueError:
            sys.exit("dates are YYYY-MM-DD")
        until = until + 86400 if until else None
        if "--html" in rest:
            path = report_html(days, since, until)
            print("Opened the report in the browser." if _open(path) else f"Report written to {path}")
        else:
            report_text(days, since, until)
    elif cmd == "check":
        files = [x for x in rest if x != "--html"]
        if not files:
            sys.exit("usage: shushkit check FILE   (or - for standard input)")
        if "--html" in rest:
            if not os.path.isfile(files[0]):
                sys.exit(f"no such file: {files[0]}")
            print("Opened the report in the browser." if _open(check_html(files[0])) else f"Report written to {REPORT}")
        else:
            check(files[0])
    elif cmd == "images":
        if not rest or rest[0] not in ("on", "off"):
            sys.exit("usage: shushkit images on | off")
        images(rest[0] == "on")
    elif cmd == "front":
        if not rest or rest[0] not in ("on", "off"):
            sys.exit("usage: shushkit front on | off")
        front(rest[0] == "on")
    elif cmd == "codex":
        if rest and rest[0] not in ("on", "off"):
            sys.exit("usage: shushkit codex [on | off]")
        codex(rest[0] if rest else None)
    elif cmd == "mcp" and "--keychain" in rest:
        if sys.platform != "darwin":
            sys.exit("--keychain uses the macOS keychain")
        mcp("protect", keychain=True)
    elif cmd == "mcp":
        if rest and rest[0] not in ("protect", "unprotect"):
            sys.exit("usage: shushkit mcp [protect [--keychain] | unprotect]")
        mcp(rest[0] if rest else None)
    elif cmd == "level":
        level(rest[0] if rest else None)
    elif cmd == "terms":
        terms()
    elif cmd == "private":
        private(rest[0] if rest else None, " ".join(rest[1:]) or None)
    elif cmd == "test":
        selftest()
    elif cmd == "statusline":
        statusline()
    elif cmd == "off":
        turn_off()
    elif cmd == "stop":
        service_remove()                                 # or it would start the gateway again
        st = status()
        for p in _ours():
            print("warning: Claude Code is still set to use the gateway in", p, "(shushkit off --everywhere)")
        if st:
            _stop(st)
        print("stopped" if st else "not running")
    elif cmd == "status":
        st, cfg = status(), _global_config()
        every, here = is_on(), is_on([os.path.abspath(LOCAL)])
        this = os.environ.get("ANTHROPIC_BASE_URL") == _url()
        lv = MS.tier(cfg.get("level", "standard"))
        name = dict((n, w) for n, w, _ in LEVEL_TABLE).get(lv, "off")
        if (every or here) and not st:
            print("⚠ Shushkit is on, but the gateway is not running: Claude Code can't reach the model.\n"
                  "  Start it: shushkit ensure  (it also starts with your next session)")
        elif this:
            print(f"✅ This session is protected (level {lv}: {name}).")
        elif every or here:
            kind, why = _session_route()
            if kind == "off":                            # on only in this folder (--here), which this session lacks
                why = "This session started before it was: open a new session."
            print(f"⚠ Shushkit is on (level {lv}: {name}), but " + why[0].lower() + why[1:])
        else:
            print("⚠ Shushkit is off: files the AI reads and text you paste reach it unmasked. Turn it on: shushkit on")
        print("  sessions:", "every new session" if every else "only in this folder" if here else "none",
              f"| level: {lv} ({name})", f"| private folders: {len(cfg.get('private') or [])}")
        print("  gateway:", f"running, {st['requests']} requests, {st['values_masked']} new values masked, "
              f"{st['images_withheld']} images withheld" if st else "not running")
        sys.stdout.write("  ")
        codex()
        if service_wanted():
            print("  background service:", "running (restarts the gateway if it stops)" if service_running() else "not running")
        if pinned():
            print(f"  rolled back to {pinned()['version']}: updates wait until `shushkit rollback forward`")
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
