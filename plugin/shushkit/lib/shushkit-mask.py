#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 hcho774
"""shushkit-mask — stream PII masking for logs / command output (Shushkit for coding agents).

Pipe a backend's stdout through it so the log file — and anything that reads it (your background
grep loop, the AI agent) — only ever sees ⟦tokens⟧, never real names/emails/phones. Same value ->
same token across the stream, so events still correlate. The token->value map stays local so only
you can unmask.

  yarn start 2>&1 | shushkit-mask > /tmp/api.log     # mask at the source
  cat masked.txt | shushkit-mask --unmask            # restore real values (local only)
  shushkit-mask --scrub /tmp/old.log                 # retroactively mask an existing file/dir

ZERO dependencies: pure Python stdlib. This file is the ONE detection engine; the MCP proxy imports
it, so a fix here fixes every channel. It finds PII four ways:
  1. fields     customer="…", {"customerName":"…"}, escaped JSON, phone_number: …, and field names in
                other languages (lang/*.json: Korean, Japanese, Chinese, Spanish, French, German, …)
  2. tables     mysql / psql / CSV / TSV output, by column header (unknown text columns are masked)
  3. patterns   emails, phones, cards (Luhn), SSNs, IPs, JWTs, API keys, DB-URL passwords
  4. names      first + last name in plain text, from a bundled US Census dictionary (names.txt)

Tokens are HMAC-SHA256 with a random key created on this machine (~/.shushkit/key), so a token
cannot be turned back into a phone number by hashing every possible number.

Options:
  --unmask           swap ⟦tokens⟧ back to real values using the saved map
  --map PATH         map file (default ~/.shushkit/stream-map.json)
  --level L          1-5 (overrides config): 1 secrets, 2 + contact details and ID numbers, 3 + people
                     (default, "standard"), 4 + your terms list (~/.shushkit/terms.txt), 5 + UUIDs, long
                     hex and every unknown quoted JSON field in a log ("strict"). 0 or "off": nothing
  --config PATH      .shushkit.json (else discovered from cwd up, then ~/.shushkit/config.json)
  --ner              also run the Presidio NER engine for names in free prose (optional, slower)
  --run COMMAND…     run a program with its output masked; keeps its exit code, signals and stderr
  --scrub PATH       retroactively mask a file or directory; writes <file>.masked (--in-place to overwrite)
"""
import argparse
import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import select
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
import urllib.parse
import warnings

try:
    import fcntl
except ImportError:                              # Windows: no advisory locks
    fcntl = None

_HERE = os.path.dirname(os.path.realpath(__file__))
TOKEN_RE = re.compile(r"⟦[A-Z]+-PII-[0-9a-f]{8}⟧")


def _norm(s):
    return "".join(c for c in s.lower() if c.isalnum())


def _find(name):
    for d in (_HERE, os.path.join(_HERE, "..", "core")):
        p = os.path.normpath(os.path.join(d, name))
        if os.path.exists(p):
            return p
    return None


# ───────────────────────── tokens + local state ─────────────────────────
_KEY = None


def _key():
    """Per-machine random secret. Created once (0600); never leaves this computer."""
    global _KEY
    if _KEY is not None:
        return _KEY
    p = os.path.expanduser("~/.shushkit/key")
    try:
        os.makedirs(os.path.dirname(p), mode=0o700, exist_ok=True)
        if not os.path.exists(p):                # write aside, then link: readers never see a partial key
            fd, tmp = tempfile.mkstemp(dir=os.path.dirname(p))
            with os.fdopen(fd, "w") as f:
                f.write(os.urandom(32).hex())
            try:
                os.link(tmp, p)
            except FileExistsError:
                pass                             # another process won the race; use its key
            finally:
                os.unlink(tmp)
        with open(p) as f:
            k = bytes.fromhex(f.read().strip())
        if len(k) < 16:
            raise ValueError("key too short")
        _KEY = k
    except (OSError, ValueError) as e:
        sys.stderr.write(f"[shushkit] cannot use {p} ({e}); using a temporary key for this run\n")
        _KEY = os.urandom(32)
    return _KEY


def _digest(val, i=0):
    msg = "ENTITY_PII|" + val + (f"#{i}" if i else "")
    h = hmac.new(_key(), msg.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()[:8]
    return f"⟦ENTITY-PII-{h}⟧"


def _tok(val, mapping, rev):
    """Same value -> same token on this machine, in every channel; guaranteed unique."""
    if val in rev:
        return rev[val]
    c = _canon(val) if SLOTS else None
    if c is not None:
        d = _CANON.get(id(rev))
        if d is None or d[0] is not rev:
            _CANON.clear()
            d = _CANON[id(rev)] = [rev, 0, {}]
        if d[1] != len(rev):
            for v, ph in list(rev.items())[d[1]:]:
                k = _canon(v)
                if k is not None:
                    d[2].setdefault(k, ph)
            d[1] = len(rev)
        ph = d[2].get(c)
        if ph is not None and ph in mapping:
            rev[val] = ph
            d[1] = len(rev)
            return ph
    i = 0
    while True:
        ph = _digest(val, i)
        if ph not in mapping or mapping[ph] == val:
            mapping[ph] = val
            rev[val] = ph
            return ph
        i += 1


def _load_map(mp):
    """(mapping, rev). Tokens made before the keyed scheme stay in `mapping` so old logs still
    unmask, but are left out of `rev` so they are never issued again."""
    mapping = {}
    try:
        with open(mp, encoding="utf-8") as f:
            mapping = {k: v for k, v in json.load(f).items() if isinstance(k, str) and isinstance(v, str)}
    except (OSError, ValueError, AttributeError):
        pass
    rev = {v: k for k, v in mapping.items() if any(_digest(v, i) == k for i in range(3))}
    return mapping, rev


def _save_map(mp, mapping):
    """Merge into the map on disk under a lock: several maskers (hook, MCP proxies) share this file.
    Atomic replace, readable only by the owner — it holds every real value."""
    d = os.path.dirname(mp) or "."
    lock = None
    try:
        os.makedirs(d, mode=0o700, exist_ok=True)
        if fcntl:
            lock = open(mp + ".lock", "w")
            fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            with open(mp, encoding="utf-8") as f:
                merged = {**json.load(f), **mapping}
        except (OSError, ValueError, TypeError):
            merged = dict(mapping)
        fd, tmp = tempfile.mkstemp(dir=d)        # mkstemp is 0600
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(merged, f)
        os.replace(tmp, mp)
    except OSError as e:
        sys.stderr.write(f"[shushkit] cannot save the unmask map: {e}\n")
    finally:
        if lock:
            lock.close()


# ───────────────────────── field policy ─────────────────────────
def _load_rules():
    try:
        with open(_find("mask-rules.json") or "", encoding="utf-8") as f:
            r = json.load(f)
    except (OSError, ValueError):
        return set(), set(), set(), (), ()
    n = lambda k: {_norm(x) for x in r.get(k, [])}
    return (n("core_keep"), n("descriptive_keep"), n("keep_name_bases"),
            tuple(r.get("keep_suffix", [])), tuple(r.get("suffix_block", [])))


_CORE, _DESC, _BASES, _SUF, _BLK = _load_rules()
_MASK_FIELDS, _KEEP_FIELDS = set(), set()        # per-user field overrides (normalized), set from config
_STRICT_FIELDS = False                           # strict: unknown quoted JSON fields in logs are masked
# How much is masked, 1-5 (0 = off). 1 secrets, 2 + contact details and ID numbers, 3 + people (names,
# addresses, birth dates, personal records: the default), 4 + your own terms list and git name,
# 5 + every unknown ID and unknown log field.
TIER = 3
LEVELS = {"off": 0, "secrets": 1, "contacts": 2, "standard": 3, "people": 3, "company": 4, "strict": 5}
_KINDS = {1: {"secret", "user"}, 2: {"secret", "user", "contact", "id"}}


def tier(level):
    """"standard", "strict", 4, "2" -> 0..5."""
    if isinstance(level, int) and not isinstance(level, bool):
        return max(0, min(5, level))
    level = str(level or "standard").strip().lower()
    if level.isdigit():
        return max(0, min(5, int(level)))
    return LEVELS.get(level, 3)


def _kind_on(kind):
    return TIER >= 3 or kind in _KINDS.get(TIER, ())


def set_fields(mask_fields=(), keep_fields=()):
    _MASK_FIELDS.clear()
    _KEEP_FIELDS.clear()
    _MASK_FIELDS.update(_norm(k) for k in _as_list(mask_fields))
    _KEEP_FIELDS.update(_norm(k) for k in _as_list(keep_fields))


_w = lambda s: set(s.split())
_PERSON = _w("customer client guest patient member user username employee staff recipient sender holder "
             "contact payer payee buyer subscriber applicant tenant student cardholder beneficiary passenger")
_NAMEY = _w("firstname lastname fullname middlename surname nickname maidenname givenname familyname "
            "realname displayname username customername")
_NAME_PRE = _w("first last full middle given family maiden real display nick legal preferred")
_CONTACT = _w("email mail emailaddress phone phonenumber mobile telephone tel cell cellphone fax address "
              "street streetaddress zipcode postcode postalcode zip")
_IDNUM = _w("ssn sin passport dob birth birthday birthdate dateofbirth driverlicense taxid nationalid iban "
            "cardnumber cardno ccnumber pan cvv cvc accountnumber routingnumber")
_SECRET = _w("password passwd pwd passphrase secret token jwt apikey accesskey secretkey privatekey "
             "credential credentials authorization cookie")


def _load_langs():
    """Language packs (lang/*.json): field names, honorifics, surnames and number formats of other
    languages. Data only, so a language is added without touching the code."""
    d = _find("lang")
    packs = []
    for f in sorted(os.listdir(d)) if d and os.path.isdir(d) else []:
        if f.endswith(".json") and not f.endswith(".test.json"):
            try:
                with open(os.path.join(d, f), encoding="utf-8") as fh:
                    packs.append(json.load(fh))
            except (OSError, ValueError):
                sys.stderr.write(f"[shushkit] ignoring language pack {f}: unreadable\n")
    return packs


LANGS = _load_langs()
_SCRIPT = "".join(dict.fromkeys(p["script"] for p in LANGS if p.get("script")))     # their letters
_AS = re.compile(r"[\x00-\x7f]")


def _ascii(w):
    return all(ord(c) < 128 for c in w)


# words in field names: languages written in Latin letters join the English word lists, the others
# are matched inside the key (they don't put spaces or capitals between words)
_FIELD_SUB = {"person": [], "name": [], "contact": [], "id": [], "secret": []}
_NAME_SUF = []
for _p in LANGS:
    for _k, _ws in (_p.get("fields") or {}).items():
        for _x in _ws:
            if _ascii(_x):
                {"person": _PERSON, "name": _NAMEY, "contact": _CONTACT, "id": _IDNUM, "secret": _SECRET}[_k].add(_x)
            else:
                _FIELD_SUB[_k].append(_x)
    _NAME_SUF += [x for x in _p.get("name_suffixes") or [] if x]


def _alt(ws):
    return "|".join(re.escape(w) for w in sorted(set(ws), key=len, reverse=True)) or "(?!)"


_L_ID = re.compile(_alt(_FIELD_SUB["id"]))
_L_SECRET = re.compile(_alt(_FIELD_SUB["secret"]))
_L_CONTACT = re.compile(_alt(_FIELD_SUB["contact"]))
_L_NAME = re.compile(rf"(?:{_alt(_FIELD_SUB['person'])})(?:{_alt(_FIELD_SUB['name'] + _NAME_SUF)})?$|"
                     rf"(?:{_alt(_FIELD_SUB['name'])})$")


def _lang_kind(key):
    """A field named in a language written without spaces between words (Korean "customer name")."""
    if not _SCRIPT or _ascii(key):
        return ""
    for kind, rx in (("id", _L_ID), ("secret", _L_SECRET), ("contact", _L_CONTACT), ("name", _L_NAME)):
        if rx.search(key):
            return kind
    return ""


# a person/contact word followed by one of these describes the field, not the person
_TAIL_OK = _w("type status count total agent version at date time timestamp role level plan tier enabled "
              "required valid verified length limit size index color kind mode state timeout ms format label "
              "confirmed sent template provider service error errors field fields column columns pattern regex "
              "schema table group class config options module controller handler created updated deleted "
              "active exists is has can max min expiry expires expiration ttl usage used pool side engine "
              "request response event events queue list page model entity repository factory resolver")
# "<this> name" is the name of a thing
_THING = _w("file host path database db column function module app application project queue job container "
            "image key schema index server cluster pod namespace bucket topic task script command env "
            "environment region domain method component hook route controller model entity worker thread "
            "process logger week weekday month day quarter station display_mode test suite tool")
_SPLIT = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+|[^\W\d_a-zA-Z]+")


def _words(key):
    """customerPhone2 -> [customer, phone]; plurals count as their singular (emails -> email)."""
    key = unicodedata.normalize("NFC", "".join(c for c in unicodedata.normalize("NFD", key)
                                                 if unicodedata.category(c) != "Mn"))      # teléfono -> telefono
    ws = [w.lower() for w in _SPLIT.findall(key) if not w.isdigit()]
    ws = [w for w in ws if len(w) > 1 or not w.isascii()] or ws
    return [w[:-2] if w.endswith("sses") else w[:-1] if len(w) > 3 and w.endswith("s") and not w.endswith(("ss", "us"))
            and w[:-1] not in _SECRET else w for w in ws]


def _sensitive(key, _cache={}):
    """Is a field with this name personal or secret? Returns "" or a kind: name / contact / id /
    secret / person / user. Works on words, so phone, phone_number, contactPhone1 and __customerName
    are all recognised without listing them."""
    nk = _norm(key)
    if nk in _KEEP_FIELDS:
        return ""
    if nk in _MASK_FIELDS:
        return "user"
    if key in _cache:
        return _cache[key]
    if len(_cache) > 20000:
        _cache.clear()
    _cache[key] = r = _classify(key, _words(key))
    return r


def _classify(key, ws):
    if not ws:
        return ""
    kind = _lang_kind(key)
    if kind:
        return kind
    last, flat = ws[-1], "".join(ws)
    if flat in _IDNUM or any(w in ("ssn", "dob", "birth", "birthday", "birthdate", "passport", "iban", "cvv")
                             for w in ws) or flat.endswith(("cardnumber", "accountnumber", "routingnumber")):
        return "id"
    if last in _TAIL_OK or ws[0] in ("is", "has", "can", "should", "num", "max", "min"):
        return ""
    if last in _SECRET or flat in _SECRET or flat.endswith(("apikey", "accesskey", "secretkey", "privatekey")):
        return "secret"
    if flat in _NAMEY or last in _NAMEY:
        return "name"
    if last == "name" or (last in ("html", "kana", "en", "ko") and "name" in ws):
        pre = ws[-2] if len(ws) > 1 and last == "name" else ""
        if pre in _NAME_PRE or pre in _PERSON:
            return "name"
        return "" if (pre in _THING or pre in _BASES) else "name"
    if last in _CONTACT or flat in _CONTACT or (len(ws) > 1 and last in ("number", "no", "line") and
                                                ws[-2] in _CONTACT):
        return "contact"
    if any(w in _PERSON for w in ws):
        return "person"
    return ""


def keep_field(key, desc=True):
    """DEFAULT-DENY policy for structured rows: a field shows only if it's a known non-personal
    dimension (dates, amounts, counts, status, product/room/service names). Unknown -> masked.
    User config wins."""
    nk = _norm(str(key))
    if nk in _KEEP_FIELDS:
        return True
    if nk in _MASK_FIELDS:
        return False
    if nk in _CORE:
        return True
    if nk.endswith(_SUF) and not any(b in nk for b in _BLK):
        return True
    return bool(desc and (nk in _DESC or (nk.endswith("name") and nk[:-4] in _BASES)))


# tech/log terms that must never be masked as a field value — the agent needs them
_STOP = _w("ok created accepted nocontent notfound badrequest unauthorized forbidden conflict error warn "
           "warning info debug trace fatal true false null undefined none nan get post put patch delete head "
           "options prisma typeerror referenceerror rangeerror syntaxerror exception pm am utc gmt ssn dob "
           "phone email name address localhost string number boolean object required optional empty unknown "
           "any void bearer basic redacted yes no missing invalid str int bool date nil")

# ───────────────────────── patterns ─────────────────────────
_OCT = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"
_PII = [
    re.compile(r"(?<![\w.+-])[\w.+-]{1,128}(?:@|%40)[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}"),                      # email
    re.compile(r"(?<![\w-])\d{3}-\d{2}-\d{4}(?![\w-])"),                                    # US SSN
    re.compile(r"(?<![\w-])\d{6}-[1-8]\d{6}(?![\w-])"),                                     # KR resident no.
    re.compile(r"(?<![\w.])(?:\+?1[-.\s]?)?(?:\(\d{3}\)[-.\s]?|\d{3}[-.\s])\d{3}[-.\s]\d{4}(?!\w)"),  # US phone
    re.compile(r"(?<![\w.+-])[2-9]\d{2}[2-9]\d{6}(?![\w.-])"),                              # bare US phone
    re.compile(r"(?<![\w.-])0\d{1,2}[-. ]\d{3,4}[-. ]\d{4}(?![\w-])"),                      # KR phone
    re.compile(r"(?<![\w.-])01[016789]\d{7,8}(?![\w-])"),                                   # KR mobile, bare
    re.compile(r"(?<!\w)\+\d{1,3}(?:[ .-]?\(?\d{1,4}\)?){2,5}(?!\w)"),                      # +intl phone
    re.compile(rf"(?<![\w.])(?<![A-Za-z]/)(?!127\.|0\.0\.0\.0){_OCT}(?:\.{_OCT}){{3}}(?![\w.]*\w)"),      # IPv4
    re.compile(r"(?<![\w:])(?=[0-9A-Fa-f:]*[0-9A-Fa-f]:)(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}(?![\w:])"),
    re.compile(r"(?<![\w:])[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){1,5}::?(?:[0-9A-Fa-f]{1,4}:){0,5}"
               r"[0-9A-Fa-f]{1,4}(?![\w:])(?<=[0-9A-Fa-f])"),                               # IPv6 with ::
    re.compile(r"\b\d{1,6} (?:[NSEW]\.? )?(?:[A-Z][a-z]+ ){1,3}"
               r"(?:St|Street|Ave|Avenue|Rd|Road|Blvd|Boulevard|Dr|Drive|Ln|Lane|Ct|Court|Way|Pl|Place)\b\.?"
               r"(?:,? (?:Apt|Suite|Unit|Ste|#)\.? ?\w+)?"),                                # street address
]
# particles in Korean and Japanese attach directly to the word, so only an ASCII letter or digit is a word edge here
_PII = [re.compile(x.pattern, re.A) for x in _PII]
_NOBODY = re.compile(r"^git@|^(?:no-?reply|do-?not-?reply)@|@users\.noreply\.github\.com$|"
                     r"@(?:[\w-]+\.)*(?:example\.(?:com|org|net)|invalid|test|localhost)$", re.I)
_IPV6 = {_PII[10]}                               # needs "::" (else it's a clock time)
_INTL = _PII[7]
_CARD = re.compile(r"(?<![\w.-])[3-6]\d{3}(?:[ -]?\d{4}){2}[ -]?\d{2,4}(?![\w-])|"
                   r"(?<![\w.-])3[47]\d{2}[ -]?\d{6}[ -]?\d{5}(?![\w-])")
# secrets: masked at every level (a JWT carries an email; a key is never useful to the agent)
_SECRETS = [
    re.compile(r"\beyJ[\w-]{8,}\.[\w-]{8,}(?:\.[\w-]*)?"),                                  # JWT
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),                                           # AWS key id
    re.compile(r"\b(?:sk|pk|rk)[-_](?:[A-Za-z]+[-_])*[A-Za-z0-9_-]{16,}"),                  # sk-… / sk_live_…
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|xox[abprs]-[\w-]{10,}|AIza[\w-]{30,})"),
    re.compile(r"(?<=://)[^:/@\s\"']{1,128}:[^@\s\"']{1,256}(?=@)"),                                    # user:pass@ in URLs
    re.compile(r"(?i)(?<=\bbearer )[\w.~+/-]{12,}=*"),
]
_SECRETS = [re.compile(x.pattern, x.flags & ~re.U | re.A) for x in _SECRETS]
_CARD = re.compile(_CARD.pattern, re.A)
# `strict` also scrubs opaque identifiers
_STRICT = [
    re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"),  # uuid
    re.compile(r"\b[A-Za-z0-9_-]{18,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),                   # token
    re.compile(r"\b[0-9a-fA-F]{32,}\b"),                                                             # long hex
]


def _luhn(s):
    d = [int(c) for c in s if c.isdigit()]
    if not 14 <= len(d) <= 19:
        return False
    t = sum(d[-1::-2]) + sum(sum(divmod(2 * x, 10)) for x in d[-2::-2])
    return t % 10 == 0


# ───────────────────────── names in plain text ─────────────────────────
_FIRST, _LAST = {}, {}                           # name -> is it also an ordinary word?


def _load_names():
    if _FIRST:
        return
    _FIRST[""] = True                            # loaded marker, even if the file is missing
    try:
        with open(_find("names.txt") or "", encoding="utf-8") as f:
            for ln in f:
                kind, _, n = ln.strip().partition(" ")
                (_FIRST if kind == "F" else _LAST)[n.rstrip("*")] = n.endswith("*")
    except OSError:
        sys.stderr.write("[shushkit] names.txt not found: names in plain text will not be masked\n")


def _plain(w):
    return "".join(c for c in unicodedata.normalize("NFD", w.lower()) if c.isalpha())


_LT = rf"[^\W\d_\u3131-\u318E{_SCRIPT}]"                       # a letter, but not of a script whose particles attach
_NW = rf"{_LT}(?:{_LT}|['’](?={_LT}))*(?:-{_LT}+)?"
_WORD = re.compile(_NW)
_GAP = re.compile(r"(?: |%20|\+)")                                  # inside one written name
_INITIAL = re.compile(r"(?: |%20|\+)[A-Z]\.?(?=(?: |%20|\+))")
_SEP = re.compile(r"""\s{0,40}["'`]?\s{0,40}[,|\t;]\s{0,40}["'`]?\s{0,40}""")           # first and last in separate cells
_HON = re.compile(r"\b(?:Mr|Mrs|Ms|Miss|Dr|Prof)\.? ((?:[A-Z][\w'’-]+)(?: [A-Z][\w'’-]+)?)")


def _honorific_names():
    """Surname (+ given name) right before an honorific, per language pack."""
    out = []
    for p in LANGS:
        sc, sur, hon = p.get("script"), p.get("surnames"), p.get("honorifics")
        if not (sc and sur and hon):
            continue
        lo, hi = (p.get("given") or [1, 2])[:2]
        gap = r"\s?" if p.get("space_before_given") else ""
        given = rf"(?:{gap}[{sc}]{{{max(lo, 1)},{hi}}})" + ("?" if lo == 0 else "")
        tail = rf"(?!{p['not_after_honorific']})" if p.get("not_after_honorific") else ""
        rx = re.compile(rf"(?<![{sc}])((?:{_alt(sur)}){given})(?=\s?(?:{_alt(hon)}){tail})")
        out.append((rx, set(p.get("not_names") or [])))
    return out


_LANG_NAMES = _honorific_names()
_LANG_VALUE = [re.compile(p["name_value"]) for p in LANGS if p.get("name_value")]
_LANG_PATTERNS = [re.compile(x) for p in LANGS for x in p.get("patterns") or []]
_OLD_DATE = re.compile(r"(?<![\w-])(?:19\d\d|200\d|201[0-5])([-/.])(?:0?[1-9]|1[0-2])\1(?:0?[1-9]|[12]\d|3[01])(?![\w-])")
_PARTICLE = _w("de la del van von der da di dos el al bin mc")


def _shape(w):
    """Written like a name: Maria, MARIA, O'Brien, McDonald — not fooBar."""
    return w[0].isupper() and (w[1:].islower() or w.isupper() or "'" in w or "’" in w or "-" in w or
                               w.lower().startswith(("mc", "mac", "de", "la", "van")))


# "our customer Zorbek Quillon": two capitalised words right after a word for a person are a name, even one the
# dictionary doesn't know, unless they are words a product or a team is called
_AFTER_PERSON = None
_NOT_A_NAME = _w("service services support success team teams portal account accounts page pages data info details "
                 "center centre care experience journey record records profile profiles dashboard satisfaction "
                 "feedback base segment segments database table model class type status number id list name names "
                 "management manager managers relations relationship portal app api sdk id ids list group groups "
                 "object entity entities facing first last new old")


def _after_person():
    global _AFTER_PERSON
    if _AFTER_PERSON is None:
        nouns = sorted(w for w in _PERSON if w.isascii() and w.isalpha() and len(w) > 3 and w not in ("user", "username"))
        _AFTER_PERSON = re.compile(r"\b(?:" + "|".join(nouns) + r")s?:? +((?:[A-Z][a-z'’-]{2,})(?: [A-Z][a-z'’-]{2,}){1,2})\b")
    return _AFTER_PERSON


def _name_spans(text):
    """(start, end) of people's names. A lone first name is too ambiguous to mask; a first name
    next to a surname is not."""
    _load_names()
    ws = list(_WORD.finditer(text))
    low = [None] * len(ws)
    out, i = [], 0
    for m in _HON.finditer(text):
        out.append(m.span(1))
    for m in _after_person().finditer(text):
        ws_ = m.group(1).split(" ")
        if not any(_plain(w) in _NOT_A_NAME or _plain(w) in _TECH or not _unusual(_plain(w)) for w in ws_):
            out.append(m.span(1))
    if _SCRIPT and not text.isascii():
        for rx, never in _LANG_NAMES:
            for m in rx.finditer(text):
                if m.group(1) not in never:
                    out.append(m.span(1))
    for k, m in enumerate(ws):
        low[k] = _plain(m.group())
    while i < len(ws) - 1:
        a, f = ws[i], low[i]
        if f not in _FIRST and f not in _LAST:
            i += 1
            continue
        # skip middle names, initials and particles: Maria Elena R. de la Cruz
        j, pos = i, a.end()
        hops = 0
        while j + 1 < len(ws) and hops < 6:
            im = _INITIAL.match(text, pos)
            if im and j + 2 < len(ws) and ws[j + 1].end() - ws[j + 1].start() == 1:
                j, pos = j + 1, im.end()
                hops += 1
                continue
            g = _GAP.match(text, pos)
            if not g or g.end() != ws[j + 1].start():
                break
            nxt, nl = ws[j + 1], low[j + 1]
            if nl in _PARTICLE and j + 2 < len(ws) or (_shape(nxt.group()) and (nl in _LAST or nl in _FIRST)):
                j, pos = j + 1, nxt.end()
                hops += 1
                continue
            if j == i and _shape(nxt.group()) and len(nl) > 2 and _FIRST.get(f) is False \
                    and _unusual(nl) and _shape(a.group()):
                j, pos = j + 1, nxt.end()           # known first name + a surname we don't know
            break
        while j > i and (low[j] in _PARTICLE or len(low[j]) < 2):
            j -= 1
        if j > i and f in _FIRST and _pair_ok(a.group(), f, ws[j].group(), low[j]):
            out.append((a.start(), ws[j].end()))
            i = j + 1
            continue
        # separate cells: Maria | Hernandez   or   Hernandez, Maria
        g = _SEP.match(text, a.end())
        if g and g.end() == ws[i + 1].start():
            b, l = ws[i + 1], low[i + 1]
            if _shape(a.group()) and _shape(b.group()) and (
                    (f in _FIRST and l in _LAST) or (f in _LAST and l in _FIRST)) and _cells_ok(g.group(), f, l):
                out += [a.span(), b.span()]
                i += 2
                continue
        # lower case, both parts unmistakable: maria hernandez
        g = _GAP.match(text, a.end())
        if g and g.end() == ws[i + 1].start() and _FIRST.get(f) is False and _LAST.get(low[i + 1]) is False \
                and a.group().islower() and ws[i + 1].group().islower() and len(f) > 3 and len(low[i + 1]) > 4 \
                and low[i + 1] not in _FIRST:
            out.append((a.start(), ws[i + 1].end()))
            i += 2
            continue
        i += 1
    return out


def _cells_ok(sep, f, l):
    """Two adjacent cells look like first + last (either order). In a real row (quotes, |, tab) one
    unmistakable half is enough; after a plain comma in prose both must be."""
    sure = [(_FIRST.get(x) is False) or (_LAST.get(x) is False) for x in (f, l)]
    return f not in _TECH and l not in _TECH and (all(sure) or (any(sure) and re.search(r"""["'`|\t]""", sep)))


_TECH = _w("is was has will can the and for from with not error failed service server client request response "
           "query api app module controller token session user customer order date time name id key value type "
           "script test config data file code list map set get post put delete update create new old air street "
           "university foundation inc llc corp license group team project http https json html xml yaml css url uri "
           "uuid rest cors jwt sql csv pdf todo readme cli sdk ssh tcp dns aws gcp mcp llm")


def _unusual(w):
    """A capitalised word that can be taken for a surname after a certain first name."""
    return w not in _TECH and not w.endswith(("ing", "ed", "ion", "ment", "ity"))


def _pair_ok(a, f, b, l):
    if not (_shape(a) and _shape(b)):
        return False
    fa, la = _FIRST.get(f, True), _LAST.get(l)
    if l in _TECH:
        return False
    if a.isupper() and len(a) > 1 and (fa or la is not False):
        return False                                 # SHOUTING constants need both parts certain
    return (not fa) or la is False                   # at least one half must not be an ordinary word


# ───────────────────────── fields (key = value) ─────────────────────────
_KEYRE = re.compile(r"""(?:(\\{0,8}["'`])([A-Za-z_$""" + _SCRIPT + r"""][\w$.\- ]{0,60})\1|(?<![\w$])([A-Za-z_$""" + _SCRIPT + r"""][\w$.\-]{0,60}))"""
                    r"""\s*(=>|[:=\uff1a\uff1d])\s*""")   # full-width : and = in CJK text
_QVAL = re.compile(r"""(\\{1,8}["'])(.*?)(?=\1)|"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'|`([^`]*)`""")
_UVAL = re.compile(r"""[^\s"',;&}\])|<>`\uff0c\u3001\uff1b\u3002]+""")     # also CJK commas and full stops
_MORE_NAME = re.compile(r"""(?: (?![\w$.\-]+\s*[:=])[A-Z""" + _SCRIPT + r"""][\w'’.\-]*){1,4}""")
_MORE_ADDR = re.compile(r"""(?:,? (?![\w$.\-]+\s*[:=])[\w#.'\-]+){1,9}""")
_LABEL = re.compile(r"([A-Za-z]+(?: [A-Za-z]+)?) $")
_CODE = re.compile(r"^(?:process\.env|os\.environ|\$|<|%|new |await |async |function|this\.|self\.)|^[\w.]+\(|"
                   r"^(?:opts|options|config|cfg|env|args|props|params|req|ctx|input|state|\w)\.[A-Za-z_][\w.]*\b(?!@)|^\w+\[")
_PROSE = re.compile(r"[a-z]{2,}[,.]? [a-z`\[]+(?![\w]*\s*[:=@])")
_DECL = re.compile(r"\b(?:const|let|var|type|interface) $")
_NOT_NAME = re.compile(r"(?:Error|Exception|Service|Module|Controller|Client)$|[/\\_]|^[\w-]+\.(?:\w+)$")


def _value(text, pos, kind):
    """(start, end, quoted) of the value starting at pos, or None."""
    m = _QVAL.match(text, pos)
    if m:
        g = next(i for i in (2, 3, 4, 5) if m.group(i) is not None)
        return (*m.span(g), True)
    m = _UVAL.match(text, pos)
    if not m:
        return None
    end = m.end()
    if kind == "secret" and m.group().lower() in ("basic", "bearer", "token", "digest"):
        m2 = re.compile(r" +([^\s\"',;]{6,})").match(text, end)      # Authorization: Basic dXNlcjpw…
        if m2:
            return (*m2.span(1), False)
    if kind in ("name", "person"):                # customer=Maria Hernandez status=ok
        more = _MORE_NAME.match(text, end)
        if more and re.match(r"[^\W\d_]", m.group()):
            end = more.end()
    elif kind == "contact" and m.group()[0].isdigit():
        more = _MORE_ADDR.match(text, end)
        if more and re.search(r"[A-Za-z]{2}", more.group()):
            end = more.end()
    while end > m.start() and text[end - 1] in ".":
        end -= 1
    return (m.start(), end, False)


def _field_spans(text, state):
    out, pos, personal = [], 0, None
    if state is not None and state.pending:       # {"customerName":⏎ "Maria"  or  "phones": [⏎ "…"
        m = re.match(r"\s*", text)
        v = _QVAL.match(text, m.end())
        if v:
            s, e, _ = _value(text, m.end(), "name")
            out.append((s, e))
            pos = v.end()
        if not (state.pending == "[" and v and "]" not in text[v.end():]) and text.strip():
            state.pending = ""
    while True:
        m = _KEYRE.search(text, pos)
        if not m:
            return out
        key = m.group(2) or m.group(3)
        if m.group(3):
            key = key.rsplit(".", 1)[-1] or key    # req.user.email= -> email
        kind = _sensitive(key)
        if not kind and m.group(3) and m.group(4) in (":", "\uff1a"):
            lab = _LABEL.search(text, max(0, m.start() - 40), m.start())     # "Phone number: …"
            if lab and key.lower() in ("number", "no", "address", "birth", "name", "code"):
                kind = _sensitive(lab.group(1).split()[-1] + "_" + key)
        quoted_key = bool(m.group(2))
        if not kind and key.lower() in ("first", "last", "given", "family"):
            v = _value(text, m.end(), "name")
            if v and v[2] and (_plain(text[v[0]:v[1]]) in _FIRST or _plain(text[v[0]:v[1]]) in _LAST):
                kind = "name"
        if not kind and _STRICT_FIELDS and quoted_key and _norm(key) not in _LOG_KEEP and not keep_field(key):
            v = _value(text, m.end(), "")
            if v and v[2]:
                kind = "user"
        sk = _slot_kind(key) if SLOTS and m.group(4) != "=>" and _kind_on("name") else ""
        if sk:                                     # a name key: the whole value, and the usual rules as well
            out += _slot_field(text, m, sk, state)
        if not kind or not _kind_on(kind):
            pos = m.end()                          # look inside the value: body="{\"email\":…}"
            continue
        rest = text[m.end():]
        if not rest.strip():
            if state is not None and quoted_key:
                state.pending = ":"
            return out
        if rest[0] == "[":                         # "phones": ["…", "…"]
            stop = text.find("]", m.end())
            p, end = m.end() + 1, stop if stop >= 0 else len(text)
            while p < end:
                q = _QVAL.search(text, p, end)
                if not q:
                    break
                s, e, _ = _value(text, q.start(), kind)
                out.append((s, e))
                p = q.end()
            if stop < 0 and state is not None:
                state.pending = "["
            pos = max(end, m.end() + 1)
            continue
        v = _value(text, m.end(), kind)
        if not v:
            pos = m.end() if m.end() > pos else pos + 1
            continue
        s, e, q = v
        val = text[s:e]
        before = text[m.start() - 1] if m.start() else ""
        if before and before in "`'\"" and m.group(3) and text[m.end():m.end() + 1] == before:
            pos = m.end() + 1                      # `name:` is being talked about, it has no value here
            continue
        if not q and kind != "secret" and m.group(4) in (":", "\uff1a") and _PROSE.match(text, s):
            pos = e                                # "the address: send it with …" is a sentence
            continue
        code = not q and (_CODE.search(text[s:s + 60].split(";")[0]) or _DECL.search(text, max(0, m.start() - 12), m.start()))
        if personal is None and _norm(key) == "name":
            personal = any(_is_personal((k.group(2) or k.group(3)).rsplit(".", 1)[-1]) for k in _KEYRE.finditer(text))
        if state is not None and state.code and kind in ("name", "person") and _code_identifier(val):
            code = True                            # Button.displayName = 'PrimaryButton' in a source file
        if val and not code and not _skip_value(key, kind, val, q, bool(personal)):
            out.append((s, e))
            pos = e
        else:
            pos = m.end()


_LOG_KEEP = _w("level time msg message path url method status statuscode code stack name version env host "
               "hostname pid context module service event action duration responsetime latency reqid requestid "
               "traceid spanid query sql target timestamp logger error err")


def _skip_value(key, kind, val, quoted, personal=True):
    n = _norm(val)
    if n in _STOP or len(n) < 2 and not (len(n) == 1 and ord(n) > 0x2E80):
        return True
    if kind == "user":
        return False
    if not quoted and val[0].isupper() and n.startswith(_norm(_words(key)[-1] if _words(key) else key)):
        return True                                # a type, not data: customer: CustomerDto
    if key.lower().endswith("s") and n.isdigit() and len(n) < 7:
        return True                                # a count: customers=12
    if kind == "secret":
        return n.isdigit() and len(n) < 4
    if _norm(key) == "name":                       # name: 'PrismaClientError', "name": "lodash"
        return bool(_NOT_NAME.search(val)) or not (personal or _looks_person(val))
    return False


def _looks_person(val):
    _load_names()
    v = re.sub(r"\\+u([0-9a-fA-F]{4})", lambda x: chr(int(x.group(1), 16)), val)
    if any(r.fullmatch(v) for r in _LANG_VALUE):
        return True
    ws = [_plain(w) for w in _WORD.findall(v)]
    if len(ws) == 1 and len(ws[0]) == len(v):
        return _FIRST.get(ws[0]) is False or (_LAST.get(ws[0]) is False and v[0].isupper())
    return 1 < len(ws) <= 4 and any(w in _FIRST or w in _LAST for w in ws) and not any(w in _TECH for w in ws)


def _is_personal(key):
    """A field that says "this record is about a person" — not a bare name, not a secret."""
    return _norm(key) != "name" and _sensitive(key) not in ("", "secret")


# ───────────────────────── name slots (setting "name_slots", off by default) ─────────────────────────
# Where the structure says "a name goes here" (a customer column, a payee key, the words after ZELLE FROM), the
# whole value is masked, whatever its case or script, without asking whether it looks like a name. Nothing here
# runs while the setting is off.
SLOTS = False
_SLOT_PERSON = _w("customer client guest patient payee payer holder cardholder accountholder beneficiary recipient "
                  "sender contact attendee passenger tenant borrower applicant buyer employee remitter originator "
                  "signer policyholder guarantor")
_SLOT_NAMEY = _w("firstname lastname fullname middlename surname maidenname givenname familyname legalname forename "
                 "customername guestname payeename holdername cardholdername contactname fname lname")
_SLOT_ALONE = _w("first last given family forename")
_SLOT_NOT = _w("id ids uuid key count number no email mail phone address url uri type status code ref date time at")
_SLOT_LANG = [x for p in LANGS for k in ("person", "name") for x in (p.get("fields") or {}).get(k) or [] if not _ascii(x)]
_SLOT_LANG += [x for p in LANGS for x in p.get("slot_fields") or []]
_L_SLOT = re.compile(rf"^(?:{_alt(_SLOT_LANG)})(?:{_alt(_NAME_SUF)})?$") if _SLOT_LANG else None
_SLOT_LETTERS = rf"[^\W\d_]"
_SLOT_WORD = re.compile(rf"{_SLOT_LETTERS}+(?:['’\-]{_SLOT_LETTERS}+)*\.?")
_FUNC = _w("the a an your my our their his her its this that these those it us me you them be which who whom someone "
           "anyone everyone each every all any some no not and or of in on at by with as is are was were will")
# words that start a sentence or a phrase, never a name (An, On, In, Bo, Ma are names too: they are not here)
_DET = _w("the a your my our their his her its this that these those it we they you he she us me them is are was were "
          "be been will would should could can may must not some any every each all which who whom whose what")
_ID_LIKE = re.compile(r"^[A-Za-z]{0,6}[-_#:]?\d[\w-]*$|^[\w-]*\d[\w-]*$|^[0-9a-f-]{8,}$", re.I)


def _slot_kind(key):
    """"strong": every value of this column or key is a person's name (customer, payee, last_name, 예금주);
    "name": a bare name column, masked where its value is shaped like a person's name; "" otherwise."""
    key = str(key).strip().strip("\"'`")
    if not key or _norm(key) in _KEEP_FIELDS:
        return ""
    if not _ascii(key):
        return "strong" if _L_SLOT is not None and _L_SLOT.match(key) else ""
    ws = _words(key)
    if not ws:
        return ""
    last, flat = ws[-1], "".join(ws)
    if last in _SLOT_NOT or last in _TAIL_OK:
        return ""
    if flat in ("name", "username", "displayname", "nickname", "screenname"):
        return "name"
    if flat in _SLOT_NAMEY or flat in _SLOT_ALONE:
        return "strong"
    if last == "name" and len(ws) > 1:
        pre = ws[-2]
        if pre in ("user", "display", "nick", "screen", "account", "login"):
            return "name"                                  # a username is one word; a person's name is not
        return "strong" if pre in _NAME_PRE or pre in _SLOT_PERSON or pre in ("customer", "holder") else ""
    return "strong" if last in _SLOT_PERSON else ""


def _first_last(key):
    """"f" for a given-name column, "l" for a surname column: a row's two make one name to learn."""
    flat = "".join(_words(str(key)))
    return "f" if flat in ("firstname", "givenname", "fname", "forename", "first", "given") else \
        "l" if flat in ("lastname", "surname", "familyname", "lname", "last", "family") else ""


def _learn_pair(rev, f, l):
    """A given name and a surname from one row: learned as one person, whatever words they are."""
    f, l = f.strip().strip("\"'`"), l.strip().strip("\"'`")
    if rev is not None and _slot_ok(f) and _slot_ok(l) and all(_SLOT_WORD.fullmatch(w) for w in (f + " " + l).split()):
        _learned(rev)._add_name(f + " " + l, sure=True)


# a literal, a format, a path or a file of a program, never a person
_NOT_VALUE = re.compile(r"[%{}\\<>=();/*|$#\[\]^~]|^(?:none|nil|null|undefined|nan|true|false)$|\w\.\w{1,5}$|^\w+\.\w+", re.I)
_SURE = set()                                              # values masked because a strong slot held them


def _slot_ok(v):
    """A value in a strong slot: masked unless it is plainly not a name (a number, a date, an id, a token, empty)."""
    s = v.strip().strip("\"'`").replace("''", "'")
    if not s or "⟦" in s or _ID_LIKE.match(s) or _NOT_VALUE.search(s) or re.fullmatch(r"(?i)n/a|-+|\?+|unknown|tbd", s):
        return False                                       # a surname may be No, Na or O, a given name Ok: masked
    if not any(c.isalpha() for c in s):
        return False
    if len(_SURE) > 50000:
        _SURE.clear()
    _SURE.add(s)
    return True


def _person_shaped(v):
    """A bare name column's value that reads like a person's name: one to five words of letters (any case, any
    script), no digits or code punctuation, not words of a product or a program."""
    s = v.strip().strip("\"'`").replace("''", "'")
    if not s or "⟦" in s or len(s) > 80 or re.search(r"[\d_/\\@=<>{}()\[\]$%#|*+]", s) or _NOT_VALUE.search(s):
        return False
    if not _ascii(s) and any(r.fullmatch(s) for r in _LANG_VALUE):
        return True
    ws = [w for w in re.split(r"[\s,]+", s) if w]
    if not 1 <= len(ws) <= 5 or not all(_SLOT_WORD.fullmatch(w) for w in ws):
        return False
    _load_names()
    low = [_plain(w) for w in ws]
    if any(w in _TECH or w in _NOT_A_NAME or w in _THING for w in low):
        return False
    if len(ws) == 1:                                       # one word: a name we know, not written like a program's
        return _script_name(s) or (not s.islower() and (low[0] in _FIRST or low[0] in _LAST))
    return True


_SLOT_W = rf"{_SLOT_LETTERS}+(?:['’\-]{_SLOT_LETTERS}+)*\.?"
_SLOT_RUN = re.compile(rf"""{_SLOT_W}(?:,? {{1,2}}(?![\w$.\-]+\s*[:=]){_SLOT_W}){{0,5}}""")


def _slot_field(text, m, sk, state):
    """The value after a name key (customer=, "payee":, 예금주:) when it is a name: [(start, end)], or [] to leave it
    to the usual rules. Unquoted, the name runs over its words (customer=john o'neil smith status=ok), not into a
    sentence (customer: the order was late) or a program (name = user.name, f(name=X))."""
    p = m.end()
    if p >= len(text):
        return []
    if text[p] == "[":                                     # "guests": ["…", "…"]
        stop = text.find("]", p)
        out = []
        for q in _QVAL.finditer(text, p, stop if stop >= 0 else len(text)):
            g = next(i for i in (2, 3, 4, 5) if q.group(i) is not None)
            if _slot_ok(q.group(g)) if sk == "strong" else _person_shaped(q.group(g)):
                out.append(q.span(g))
        return out
    prog = m.group(4) == "=" and (re.search(r"\s=|=\s", m.group()) or
                                  text[max(0, m.start() - 2):m.start()].strip()[-1:] in ("(", ","))
    before = text[m.start() - 1] if m.start() else ""
    if before and before in "`'\"" and m.group(3) and text[p:p + 1] == before:
        return []                                          # `name:` is being talked about
    qv = _QVAL.match(text, p)
    if qv:
        g = next(i for i in (2, 3, 4, 5) if qv.group(i) is not None)
        s, e = qv.span(g)
        if text[p] == "'" and re.match(_SLOT_LETTERS, text[e + 1:e + 2]):     # 'Ch'ang-min O'Neil': apostrophes inside
            q2 = re.compile(r"'((?:[^'\n]|'(?=[^\W\d_]))*)'(?=[\s,;}\]]|$)").match(text, p)
            if q2:
                s, e = q2.span(1)
        if sk == "name" and prog:
            return []
    else:
        run = _SLOT_RUN.match(text, p)
        if not run or prog or (state is not None and state.code) or _CODE.search(text[p:p + 60].split(";")[0]) \
                or _DECL.search(text, max(0, m.start() - 12), m.start()):
            return []
        s, e = run.span()
        if re.match(r"[\w\-.@/:#]", text[e:e + 1]):
            return []                                      # holder=lock-3, contact=ops@: an identifier
        words = list(re.finditer(r"[^\s,]+", text[s:e]))
        for i, w in enumerate(words):                      # customer=JOHN or JANE: the name ends at "or"
            if _plain(w.group()) in _DET or (i and _plain(w.group()) in ("or", "and")):
                e = s + (words[i - 1].end() if i else 0)
                break
        if e <= s or _plain(words[0].group()) in _DET:
            return []
        if re.match(rf" {_SLOT_LETTERS}", text[e:e + 2]) and not re.match(r" [\w$.\-]+\s*[:=]", text[e:e + 64]):
            return []                                      # more words: a sentence, not a name
    val = text[s:e]
    if sk == "name" and state is not None and state.code and " " not in val.strip():
        return []
    return [(s, e)] if val and (_slot_ok(val) if sk == "strong" else _person_shaped(val)) else []


# bank and card statement lines: the words after these are the other party
_BANK_MARK = re.compile(
    r"(?i)(?<![^\W\d_])(?:"
    r"(?:zelle|venmo|cash ?app|paypal|apple ?cash|interac|swish)(?: (?:payment|pmt|transfer|xfer|e-?transfer|inst xfer|instant))? (?:from|to)"
    r"|(?:(?:online|mobile|bank|internal|external|instant|domestic|international|intl|outgoing|incoming|recurring|book)"
    r" )?(?:payment|pmt|transfer|xfer|trnsfr|wire(?: transfer)?|ach(?: (?:credit|debit|payment|pmt|transfer))?|deposit|"
    r"remittance|e-?transfer|direct deposit|bill ?pay(?:ment)?|p2p)(?: (?:sent|received))? (?:from|to)"
    r"|(?:ind|indiv|individual|recv|receiver|beneficiary|bnf|orig(?:inator)?|payee|payer|remitter|sender|recipient|b/o|"
    r"account holder|acct holder|cardholder)(?: name)? ?[:#]"
    r"|payee|beneficiary"
    r")[ \t]*")
_BANK_CHECK = re.compile(r"(?<![^\W\d_])(?:CHECK|CHEQUE|CHK|[Cc]heck|[Cc]heque|[Cc]hk)(?: ?(?:No\.?|NO\.?|#)| )? ?#?\d{2,8} +")
_BANK_STOP = _w("ref refno reference conf confirmation id trn txn trace on memo for via web ppd ccd tel transaction date "
                "at ach from to and inc srv ser seq des descr co entry eff posted pending cleared paid deposited returned "
                "void fee amount amt usd krw eur gbp jpy cad aud bal balance chk check card pos atm ending in xx xxxx last")
# the other side of a transfer between one's own accounts: not a person
_BANK_OWN = _w("savings saving checking chequing brokerage acct account accounts payroll loan mortgage ira roth credit "
               "visa mastercard amex discover heloc escrow cd money market investment retirement treasury treas irs")
_AMOUNT = re.compile(r"(?<![\w.:])[-+]?[$€£₩]?(?:\d{1,3}(?:[,.]\d{3})+|\d+)[.,]\d{2}(?![\d.:])|"
                     r"(?i:conf|ref|trn|txn)\s*#?\s*\d{3,}|\d{1,3}(?:,\d{3})+원|\d+원")
_KO_MARK = _KO_AFTER = _KO_LATIN = None
_KO_NOT = set()


def _tail_words(s, n):
    """The last n words of s, with what separates them."""
    ms = list(re.finditer(r"[^ ,]+", s))
    return s[ms[-n].start():] if n <= len(ms) else s


def _ko_rules():
    global _KO_MARK, _KO_AFTER, _KO_NOT, _KO_LATIN
    if _KO_MARK is None:
        marks = [x for p in LANGS for x in p.get("slot_markers") or []]
        after = [x for p in LANGS for x in p.get("slot_after") or []]
        _KO_NOT = {x for p in LANGS for x in p.get("slot_not_names") or []}
        sc = _SCRIPT or "가-힣"
        _KO_MARK = re.compile(rf"(?<![{sc}])(?:{_alt(marks)})[ \t]*[:：]?[ \t]*") if marks else re.compile("(?!)")
        _KO_AFTER = re.compile(rf"(?<![{sc}])([{sc}]{{2,5}})[ \t]*(?:{_alt(after)})(?![{sc}])") if after else re.compile("(?!)")
        lat = r"[A-Za-z\u00C0-\u024F]+(?:['’\-][A-Za-z\u00C0-\u024F]+)*"
        _KO_LATIN = re.compile(rf"((?:{lat},? {{1,2}}){{0,4}}{lat})[ \t]*(?:{_alt(after)})(?![{sc}])") if after else re.compile("(?!)")
    return _KO_MARK, _KO_AFTER


_SLOT_END = re.compile(r"""\s*(?:$|["'|;)\]]|,\s*["']|\s{2,}|\t|,?\s*[-+]?[$€£₩]?\d[\d,]*[.,]\d\d(?!\d))|"""
                       r"""\s+(?i:ref|refno|reference|conf|confirmation|id|trn|txn|trace|web|ppd|ccd|memo)\b|\s+#?\d{5,}(?!\d)|"""
                       r"""\s+(?i:on|at|dated)\s+\d""")


def _runs_to_end(text, pos, n=4):
    """From pos, a few more name words and then the end of the slot (so a short word before them is a name)."""
    for _ in range(n + 1):
        if _SLOT_END.match(text, pos):
            return True
        g = re.match(r",? {1,2}", text[pos:pos + 3])
        m = _SLOT_WORD.match(text, pos + g.end()) if g else None
        if not m:
            return False
        lw = m.group().rstrip(".").lower()
        if lw in _DET or (lw in _BANK_STOP or lw in _FUNC) and (len(lw) > 3 or lw in ("and", "for", "the", "ref")):
            return False
        pos = m.end()
    return False


def _slot_words(text, p, need_case):
    """The name slot starting at p: up to five words of letters (any case and script), with one 'LAST, FIRST'
    comma; stops at a number, a reference or a word that is part of the line. (start, end) or None. A short word
    that is also an English word (An, On, Bo) is part of the name when a name word follows it, or when it ends
    the slot (SEO-YEON AN  -120.00); "ON 12/03", "and", "for rent" end it."""
    words, end, comma, cut = [], p, False, p
    i = p
    while len(words) < 5:
        m = _SLOT_WORD.match(text, i)
        if not m:
            break
        w = m.group().rstrip(".")
        lw = w.lower()
        if lw in _DET or (not words and lw in _BANK_OWN):
            break
        if lw in _BANK_STOP or lw in _FUNC:
            if len(lw) > 3 or lw in ("and", "for", "the", "ref", "fee", "pos", "atm", "chk", "amt", "usd", "eur", "krw"):
                break
            if not _runs_to_end(text, m.end()):
                break
        words.append(w)
        end = m.end()
        g = re.match(r"(,)? {1,2}(?=[^\W\d_])", text[end:end + 4])
        if not g:
            break
        if g.group(1):
            if comma or len(words) > 3:
                break
            comma, cut = True, end
        i = end + g.end()
    if not words:
        return None
    if comma and end <= cut + 1:
        end = cut
    if need_case and all(w.islower() for w in words):
        return None                                        # "transfer to staging" in prose
    return p, end


_BANK_HINT = ("to ", "from ", "check", "chk", "cheque", "payee", "payer", "benef", "bnf", "holder", "ind", "recv",
              "receiver", "orig", "remitter", "sender", "recipient", "b/o")


def _bank_spans(text):
    out = []
    low = text.lower()
    for rx in (_BANK_MARK, _BANK_CHECK) if any(h in low for h in _BANK_HINT) else ():
        for m in rx.finditer(text):
            if rx is _BANK_CHECK and not (m.group()[:2].isupper() or "#" in m.group() or _AMOUNT.search(text)):
                continue                                   # "check 10 files": not a check number
            need_case = not _AMOUNT.search(text) and not m.group().strip()[:3].isupper()
            sp = _slot_words(text, m.end(), need_case)
            if sp:
                out.append(sp)
    if _SCRIPT and not text.isascii():
        mark, after = _ko_rules()
        sc = _SCRIPT
        for m in mark.finditer(text):
            n = re.match(rf"[{sc}]{{2,5}}", text[m.end():])
            if n and n.group() not in _KO_NOT:
                out.append((m.end(), m.end() + n.end()))
            elif not n:
                sp = _slot_words(text, m.end(), False)
                if sp:
                    out.append(sp)
        for m in after.finditer(text):
            w = m.group(1)                                     # 급여 입금, 예금이자 입금: not a name; 사공이자 입금: one
            if w not in _KO_NOT and not any(w.endswith(x) and (len(w) - len(x) > 2 or w[:-len(x)] in _KO_NOT)
                                            for x in _KO_NOT):
                out.append(m.span(1))
        for m in _KO_LATIN.finditer(text):                    # a name in Latin letters, then 입금
            ws = re.split(r"[ ,]+", m.group(1))
            keep = []
            for w in reversed(ws):
                lw = w.lower()
                if lw in _BANK_STOP and len(lw) > 3 or lw in _DET or lw in _BANK_OWN or lw.upper() in _KO_NOT:
                    break
                keep.append(w)
            if keep:
                out.append((m.end(1) - len(_tail_words(m.group(1), len(keep))), m.end(1)))
    return out


def _neighbour_ok(w):
    p = _plain(w)
    return len(p) >= 3 and p not in _TECH and p not in _FUNC and p not in _BANK_STOP and p not in _BANK_OWN


def _slot_extend(scan, spans):
    """A name masked in part is masked whole: the surname next to a masked first name (JOHN ⟦X⟧ / ⟦X⟧ SMITH)."""
    _load_names()
    out = []
    for s, e in spans:
        piece = scan[s:e]
        if not _SLOT_WORD.fullmatch(piece) or len(piece) < 2:
            out.append((s, e))
            continue
        m = re.match(rf" ({_SLOT_LETTERS}+(?:['’\-]{_SLOT_LETTERS}+)*)(?![\w'’\-])", scan[e:e + 40])
        if m and _neighbour_ok(m.group(1)) and \
                (_plain(m.group(1)) in _LAST or _plain(m.group(1)) in _FIRST) and (m.group(1).isupper() == piece.isupper()):
            e += m.end()
        m = re.search(rf"(?<![\w'’\-])({_SLOT_LETTERS}+)(,? )$", scan[max(0, s - 40):s])
        if m and _neighbour_ok(m.group(1)) and \
                (_plain(m.group(1)) in _FIRST or _plain(m.group(1)) in _LAST) and (m.group(1).isupper() == piece.isupper()):
            s -= len(m.group(0))
        out.append((s, e))
    return out


_CANON = {}


def _canon(val):
    """The same person written in another case, order or spacing (SMITH, JOHN / john smith) gets one token."""
    if not SLOTS or len(val) > 80 or not _person_shaped(val):
        return None
    ws = sorted(_plain(w) for w in re.split(r"[\s,]+", val) if w)
    return " ".join(ws) if len(ws) >= 2 or not _ascii(val) else None


# ───────────────────────── tables ─────────────────────────
_CELL_HEAD = re.compile(r"""^["'`]?[A-Za-z_""" + _SCRIPT + r"""][\w $.()""" + _SCRIPT + r"""-]{0,40}["'`]?$""")
_PLAIN_VAL = re.compile(r"^[\s\d.,:$%+\-/TZ]*$|^(?:null|true|false|yes|no|\\n|y|n)$", re.I)
_CSVCELL = re.compile(r'"(?:[^"]|"")*"|[^,]*')


class State:
    """What the masker remembers from one line to the next: an open table, a key waiting for its value."""
    __slots__ = ("pending", "delim", "cols", "md", "code", "envrun", "held", "sql", "slot", "pair", "rev")

    def __init__(self):
        self.pending, self.delim, self.cols, self.md, self.code, self.envrun = "", "", None, False, False, 0
        self.held, self.sql, self.slot, self.pair, self.rev = [], None, None, None, None


def _cells(text, d):
    out, p = [], 0
    if d == ",":
        while p <= len(text):
            m = _CSVCELL.match(text, p)
            out.append((m.start(), m.end()))
            if m.end() >= len(text) or text[m.end()] != ",":
                break
            p = m.end() + 1
    else:
        while True:
            q = text.find(d, p)
            if q < 0:
                out.append((p, len(text)))
                break
            out.append((p, q))
            p = q + 1
    trimmed = []
    for s, e in out:
        while s < e and text[s] in " \r\n":
            s += 1
        while e > s and text[e - 1] in " \r\n":
            e -= 1
        if e - s >= 2 and text[s] == text[e - 1] and text[s] in "\"'":
            s, e = s + 1, e - 1
        trimmed.append((s, e))
    return trimmed


def _col_kind(h):
    h = h.strip("\"'` ")
    if h.lower() in ("first", "last", "fname", "lname", "surname", "given", "family"):
        return "name"
    return _sensitive(h)


def _table_spans(text, state):
    """Mask rows by their column header. Returns (spans, in_table)."""
    if state.cols is not None:
        s = text.strip()
        if s and not s.strip("+-|=: " + ("\u2500\u2502\u250c\u2510\u2514\u2518\u251c\u2524\u252c\u2534\u253c\u2550\u2551"
                                          "\u2554\u2557\u255a\u255d\u2560\u2563\u2566\u2569\u256c" if SLOTS else "")):
            if "|" in s and "-" in s and "+" not in s:
                state.md = True                    # |---|---| : a table someone wrote, not a query result
            return [], True
        cells = _cells(text, state.delim)
        if len(cells) == len(state.cols):
            if state.delim != "," and _is_header(text, cells):
                return _open(text, cells, state.delim, state)
            out = []
            if state.pair:
                _learn_pair(state.rev, text[slice(*cells[state.pair[0]])], text[slice(*cells[state.pair[1]])])
            for i, ((a, b), (kind, keep)) in enumerate(zip(cells, state.cols)):
                v = text[a:b]
                sk = state.slot[i] if state.slot else ""
                if sk and v.strip() and (_slot_ok(v) if sk == "strong" else _person_shaped(v)):
                    out.append((a, b))             # a name column: the whole cell, whatever it looks like (No, Ok)
                    continue
                if not v.strip() or _norm(v) in _STOP:
                    continue
                if state.md:                       # written by a person: only the columns named for such data
                    if kind and _kind_on(kind):
                        out.append((a, b))
                elif kind and _kind_on(kind) or (TIER >= 3 and not kind and not keep and not _PLAIN_VAL.match(v)):
                    out.append((a, b))
            return out, True
        state.cols = None
    for d in ("|", "\t", ",") + (("\u2502", "\u2551") if SLOTS else ()):
        if text.count(d) >= (1 if d != "," else 2):
            cells = _cells(text, d)
            if _is_header(text, cells) and not (d == "," and re.search(r", ", text)):
                return _open(text, cells, d, state)
    return [], False


_SQL_INSERT = re.compile(r"(?i)\b(?:insert|replace)\s+(?:(?:ignore|or\s+\w+)\s+)?into\s+[`\"\[]?[\w.$]+[`\"\]]?\s*"
                         r"\(([^()]{1,4000})\)\s*values\s*")


def _sql_tuple(text, p):
    """The values of one (…) row of an INSERT starting at text[p] == "(": [(start, end)] (inside the quotes for
    a string) and where the row ends; (None, p) if it isn't one."""
    vals, i, n = [], p + 1, len(text)
    while i < n:
        while i < n and text[i] in " \t":
            i += 1
        if i < n and text[i] in "'\"":
            q, j = text[i], i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == q:
                    if j + 1 < n and text[j + 1] == q:   # '' inside a string
                        j += 2
                        continue
                    break
                j += 1
            if j >= n:
                return None, p
            vals.append((i + 1, j))
            i = j + 1
        else:                                            # a number, NULL, a function call
            j, depth = i, 0
            while j < n and (depth or text[j] not in ",)"):
                depth += {"(": 1, ")": -1}.get(text[j], 0)
                j += 1
            vals.append((i, i))                          # never masked by column: patterns still see it
            i = j
        while i < n and text[i] in " \t":
            i += 1
        if i < n and text[i] == ",":
            i += 1
            continue
        if i < n and text[i] == ")":
            return vals, i + 1
        return None, p
    return None, p


def _sql_hit(v, k):
    if k[0][:1] == "\0":                                   # a name column (setting name_slots), then as before
        if _slot_ok(v) if k[0][:2] == "\0s" else _person_shaped(v):
            return True
        k = k[3]
        if not k:
            return False
    return not _PLAIN_VAL.match(v) and not _skip_value(k[0], k[1], v, True, k[2])


def _sql_spans(text, state=None):
    """INSERT INTO t (name, email, …) VALUES ('…', '…'), (…): the column list names each value the way a header
    names the cells of a table. Only columns named for such data are masked (an INSERT is written by someone:
    unknown columns such as status or notes stay readable, as in a table someone wrote). Rows continued on
    the next lines keep the columns of their INSERT."""
    out, p, kinds = [], 0, None
    if state is not None and state.sql is not None:
        m = re.match(r"\s*(?=\()", text)
        if m:
            kinds, p = state.sql, m.end()
        else:
            state.sql = None
    if kinds is None:
        if "values" not in text.lower() and "VALUES" not in text:
            return out
        m = _SQL_INSERT.search(text)
        if not m:
            return out
        cols = [c.strip().strip("`\"[] ") for c in m.group(1).split(",")]
        personal = any(_is_personal(c) for c in cols)    # name next to phone or email: a person's name
        kinds = [(c, k, personal) if k and _kind_on(k) else None for c, k in ((c, _col_kind(c)) for c in cols)]
        if SLOTS:
            kinds = [("\0" + sk[:1] + c, "name", personal, k) if sk and _kind_on("name") else k
                     for k, sk, c in zip(kinds, (_slot_kind(c) for c in cols), cols)]
        p = m.end()
        if not any(kinds):
            return out
    while p < len(text) and text[p] == "(":
        vals, q = _sql_tuple(text, p)
        if vals is None:
            break
        if len(vals) == len(kinds):
            if SLOTS and state is not None and state.rev is not None:
                fl = [_first_last(k[0][2:] if k and k[0][:1] == "\0" else "") for k in kinds]
                if "f" in fl and "l" in fl:
                    _learn_pair(state.rev, text[slice(*vals[fl.index("f")])], text[slice(*vals[fl.index("l")])])
            out += [(a, b) for (a, b), k in zip(vals, kinds) if k and b > a and _sql_hit(text[a:b], k)]
        p = q
        m = re.match(r"\s*,\s*", text[p:])
        if not m:
            break
        p += m.end()
    if state is not None:
        rest = text[p:].strip()
        state.sql = kinds if not rest.endswith(";") and (p >= len(text) or not rest or text.rstrip().endswith(",")) else None
    return out


def _is_header(text, cells):
    heads = [text[a:b] for a, b in cells if b > a]
    return (len(heads) >= 2 and all(_CELL_HEAD.match(h) for h in heads) and len(set(heads)) == len(heads)
            and all(len(h.split()) <= 3 for h in heads) and any(_col_kind(h) or SLOTS and _slot_kind(h) for h in heads))


def _open(text, cells, d, state):
    state.delim, state.md = d, False
    state.cols = [(_col_kind(text[a:b]), keep_field(text[a:b].strip("\"'` ")) or b <= a) for a, b in cells]
    state.slot = [_slot_kind(text[a:b]) if b > a else "" for a, b in cells] if SLOTS else None
    if state.slot is not None and not any(state.slot):
        state.slot = None
    fl = [_first_last(text[a:b]) for a, b in cells] if state.slot else []
    state.pair = (fl.index("f"), fl.index("l")) if "f" in fl and "l" in fl else None
    return [], True


# ───────────────────────── one line ─────────────────────────
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_PCT = re.compile(r"(?:[\w.'+-]|%[0-9A-Fa-f]{2})+")
_UESC = re.compile(r"(?:[\w .'-]|\\{1,4}u[0-9a-fA-F]{4})+")
_B64 = re.compile(r"(?<![\w+/=-])[A-Za-z0-9+/_-]{16,}={0,2}(?![\w+/=-])")


def _unb64(s):
    s = s.rstrip("=").replace("-", "+").replace("_", "/")
    if len(s) > 20000 or len(s) % 4 == 1:
        return ""
    try:
        t = base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8")
    except (binascii.Error, ValueError):
        return ""
    return t if all(c.isprintable() or c in "\r\n\t" for c in t) else ""


def _plain_spans(text):
    """Patterns + names; no field or table context."""
    out = []
    has_digit = any(c.isdigit() for c in text)
    if TIER < 2:
        return [m.span() for r in _SECRETS for m in r.finditer(text)]
    for r in (_PII if TIER >= 3 else _PII[:-1]) if has_digit else _PII[:1]:
        for m in r.finditer(text):
            v = m.group()
            if r in _IPV6 and "::" not in v:
                continue
            if r is _INTL and not 8 <= sum(c.isdigit() for c in v) <= 15:
                continue
            if r is _PII[0] and _NOBODY.search(v):
                continue
            out.append(m.span())
    if has_digit:
        out += [m.span() for m in _CARD.finditer(text) if _luhn(m.group())]
        out += [m.span() for r in _LANG_PATTERNS for m in r.finditer(text)]
    for r in _SECRETS:
        out += [m.span() for m in r.finditer(text)]
    if has_digit:                                 # what a redacted display leaves: ****1111, xxx-xxx-0137
        out += [m.span(1) for m in _STARRED.finditer(text)]
    if TIER < 3:
        return out
    names = _name_spans(text)
    if names and has_digit:                       # an old date beside a person is a birth date
        out += [m.span() for m in _OLD_DATE.finditer(text)]
    return out + names


# chunks of mask characters, then the last four digits. Atomic and possessive: a long run of x or * must not
# be split in every possible way (that took minutes and hung the request it was in)
_STARRED = re.compile(r"(?<![\w*•])(?>(?:[*•]{2,}+|[xX]{3,}+)(?:[ -]?+(?:[*•]{2,}+|[xX]{2,}+))*+)[ -]?(\d{4})(?![\d\w])")


def _encoded_spans(text):
    out = []
    if "%" in text:
        for m in _PCT.finditer(text):
            d = urllib.parse.unquote_plus(m.group())
            if "%" in m.group() and _plain_spans(d):
                out.append(m.span())
    if "\\u" in text:
        for m in _UESC.finditer(text):
            if "\\" not in m.group():
                continue
            d = re.sub(r"\\+u([0-9a-fA-F]{4})", lambda x: chr(int(x.group(1), 16)), m.group())
            if _plain_spans(d):
                out.append(m.span())
    for m in _B64.finditer(text):
        d = _unb64(m.group())
        if d and (_plain_spans(d) or _field_spans(d, None)):
            out.append(m.span())
    return out


class Learned:
    """Values already masked once are masked wherever they show up again, as whole words. Looked up
    by first word, so a long history doesn't slow each line down."""

    def __init__(self, rev):
        # values already in `rev` came from earlier runs, maybe of an older version that masked a phrase
        # by mistake ("Window Cleaning"): they spread only if this version still sees a person in them
        self.rev, self.n, self.idx, self.tails = rev, 0, {}, set()
        self.script = False                       # a learned value in a script with particles
        self.old = 0 if id(rev) in _CURRENT else len(rev)
        self.slots, self.cidx = SLOTS, {}         # name slots: names in any case, order and spacing

    def _add(self, v, old=False):
        digits = "".join(c for c in v if c.isdigit())
        whole = _script_name(v)                   # a full name in a script without spaces is one word
        if self.slots and not old:
            self._add_name(v, sure=v in _SURE and all(_SLOT_WORD.fullmatch(w) for w in re.split(r"[\s,]+", v) if w))
        if not whole and (len(v) < 5 or not (" " in v or "@" in v or len(digits) >= 7)):
            return                                # "admin" learned from user=admin must not spread
        if len(v) > 200 or _PLAIN_DATE.match(v):
            return
        if old and not whole and "@" not in v and len(digits) < 7 and (0, len(v)) not in _name_spans(v):
            return
        if len(digits) >= 7:
            self.tails.add(digits[-4:])           # "ending in 0137" names the same phone or card
        self._index(v)
        # Maria Hernandez was masked: "Maria called" is about her too. Only parts that are names and
        # not ordinary words (Will, Rose, Mark stay readable).
        parts = v.split(" ")
        if 2 <= len(parts) <= 4 and all(_WORD.fullmatch(w) and _shape(w) for w in parts):
            _load_names()
            person = None
            for w in parts:
                low = _plain(w)
                if len(low) < 3:
                    continue
                if low in _FIRST or low in _LAST:
                    if (_FIRST if low in _FIRST else _LAST)[low] is False:
                        self._index(w)
                elif len(low) >= 4 and _unusual(low) and (not w.isupper() or v.isupper()):   # not HTTP, JSON     # Raghunathan: only beside a name we know
                    if person is None:
                        person = (0, len(v)) in _name_spans(v)
                    if person:
                        self._index(w)

    def _add_name(self, v, sure=False):
        """A person's name learned anywhere is found again in another case (SMITH / Smith), order (SMITH, JOHN)
        or spacing, as whole words."""
        if not (sure or _person_shaped(v)) or len(v) > 80:
            return
        ws = [w for w in re.split(r"[\s,]+", v) if w]
        if len(ws) == 1:
            if _ascii(v) or len(v) < 2:
                return                            # one Latin word alone: too likely an ordinary word
        if len(ws) > 4:
            return
        if "ß" in v:                                       # WEISSMÜLLER is Weißmüller in capitals
            self._add_name(v.replace("ß", "ss"), sure)
        if "ı" in v or "İ" in v:                           # BARIŞ is Barış in capitals (dotless i)
            self._add_name(v.replace("ı", "i").replace("İ", "I"), sure)
        for order in dict.fromkeys((tuple(ws), tuple(ws[1:] + ws[:1]), tuple(ws[-1:] + ws[:-1]))):
            pat = r"[ \t]*,?[ \t]+".join(re.escape(w) for w in order)
            after = r"(?![^\W_])" if _ascii(order[-1]) or not _PARTICLES else rf"(?:(?![^\W_])|(?={_alt(_PARTICLES)}))"
            rx = re.compile(rf"(?<![^\W_]){pat}{after}", re.I)
            first = re.match(r"\w+", order[0].lower())
            if first:
                b = self.cidx.setdefault(first.group(), [])
                if rx.pattern not in (x.pattern for x in b):
                    b.append(rx)

    def _index(self, v):
        # composed and decomposed Unicode (macOS file names are decomposed) are the same value
        for form in dict.fromkeys((v, unicodedata.normalize("NFC", v), unicodedata.normalize("NFD", v))):
            m = re.match(r"\w+|\W", form)
            bucket = self.idx.setdefault(m.group(), [])
            if form not in bucket:
                bucket.append(form)
                self.script = self.script or not m.group().isascii()

    def spans(self, text):
        if len(self.rev) != self.n:
            for i, v in enumerate(list(self.rev)[self.n:], self.n):
                self._add(v, i < self.old)
            self.n = len(self.rev)
        out = []
        if self.idx:
            for m in re.finditer(r"\w+|\W", text):
                w = m.group()
                for v in (x for key in (_stems(w) if self.script else (w,)) for x in self.idx.get(key, ())):
                    e = m.start() + len(v)
                    if text.startswith(v, m.start()) and not (
                            v[-1].isalnum() and e < len(text) and text[e].isalnum()
                            and text[e].isascii() == v[-1].isascii() and not _particle_at(text, e)):
                        out.append((m.start(), e))
        if self.cidx:
            for m in re.finditer(r"\w+", text):
                for rx in self.cidx.get(m.group().lower(), ()):
                    hit = rx.match(text, m.start())
                    if hit:
                        out.append(hit.span())
        if self.tails:
            out += [m.span(1) for m in _TAIL.finditer(text) if m.group(1) in self.tails]
        return out


def _learned(rev):
    lk = _LEARNED.get(id(rev))
    if lk is None or lk.rev is not rev or lk.slots != SLOTS:
        _LEARNED.clear()
        lk = _LEARNED[id(rev)] = Learned(rev)
    return lk


def _script_name(v):
    """A whole name in a language written without spaces between words: a surname from its language pack
    followed by a given name of the usual length."""
    for p in LANGS:
        sur, nv = p.get("surnames"), p.get("name_value")
        if not (sur and nv) or v in (p.get("not_names") or ()):
            continue
        if not re.fullmatch(nv, v):
            continue
        lo, hi = (p.get("given") or [1, 2])[:2]
        if any(v.startswith(s) and max(lo, 1) <= len(v) - len(s) <= hi for s in sur):
            return True
    return False


# grammatical particles written right after a word (language packs, "particles"), composed and decomposed
_PARTICLES = tuple(sorted({f for p in LANGS for x in p.get("particles") or []
                           for f in (unicodedata.normalize("NFC", x), unicodedata.normalize("NFD", x))},
                          key=len, reverse=True))


def _stems(word):
    """A word, and the same word without up to two particles written onto its end (name+particle)."""
    out = [word]
    if _PARTICLES and not word.isascii():
        for _ in range(2):
            nxt = [w[:-len(p)] for w in out for p in _PARTICLES if w.endswith(p) and len(w) > len(p)]
            out += [w for w in nxt if w not in out]
    return out


def _particle_at(text, i):
    return bool(_PARTICLES) and text.startswith(_PARTICLES, i)


_TAIL = re.compile(r"(?i)(?:ending(?: in| with)?|ends? (?:in|with)|last (?:4|four)(?: digits)?(?: (?:are|is|of))?" +
                   "".join("|" + x for p in LANGS for x in p.get("last_digits") or []) +
                   r")[\s:#-]*(\d{4})(?!\d)", re.A)
_CURRENT = set()                                  # ids of `rev`s whose values this very version found


def current(rev):
    """Declare that everything in `rev` was found by this version (the gateway checks that itself)."""
    _CURRENT.add(id(rev))
    return rev


_PLAIN_DATE = re.compile(r"^\d{4}-\d\d-\d\d[\d\s:.TZ+-]*$")
_LEARNED = {}


def _contact(v):
    """Below level 3 only contact details and numbers spread, not names."""
    return "@" in v or sum(c.isdigit() for c in v) >= 7


TERMS = os.path.join(os.path.expanduser("~"), ".shushkit", "terms.txt")


def _terms(cfg):
    """Level 4: your own list of what must not leave (customers, partners, code names), one per line in
    ~/.shushkit/terms.txt or "terms" in the config. Matched as whole words, any case."""
    words = list(_as_list(cfg.get("terms")))
    try:
        with open(TERMS, encoding="utf-8") as f:
            words += [ln.strip() for ln in f if ln.strip() and not ln.lstrip().startswith("#")]
    except OSError:
        pass
    words = sorted({w for w in words if len(w) >= 2}, key=len, reverse=True)
    if not words:
        return []
    return [re.compile(r"(?<!\w)(?:" + "|".join(re.escape(w) for w in words) + r")(?!\w)", re.I)]


def _ner_spans(text, _cache={}):
    """Optional: Presidio names for free prose. Imported lazily only with --ner; absent -> [] ."""
    if "f" not in _cache:
        try:
            sys.path.insert(0, _HERE)
            sys.path.insert(0, os.path.normpath(os.path.join(_HERE, "..", "spike")))
            import mask_service as MS
            _cache["f"] = lambda t: [s.text for s in MS.D.prefilter(
                t, MS.ORG_CONFIG, MS.CFG, entities=["PERSON"], include_org=False)]
        except Exception:
            _cache["f"] = lambda t: []
    return _cache["f"](text)


def _mask_line(text, mapping, rev, mask_res, keep_res, use_ner=False, state=None):
    """Mask one line. Every detector reports character spans in the original text; overlaps merge and
    each span becomes one token, so masking is always reversible."""
    if not text.strip():
        return text
    if state is not None and state.envrun is not None:   # streaming: env / printenv / export -p, line by line
        e = _ENV_LINE.match(text)
        state.envrun = state.envrun + 1 if e and e.group(2).upper() == e.group(2) else 0
        if e and (state.envrun >= 3 or text.startswith(("declare -", "typeset -"))):
            if _ENV_PLAIN.match(e.group(2)) or _ENV_HARMLESS.match(e.group(4)) or TOKEN_RE.fullmatch(e.group(4)):
                return text
            return e.group(1) + e.group(3) + _tok(e.group(4), mapping, rev) + e.group(3)
    scan = _ANSI.sub(lambda m: " " * len(m.group()), text) if "\x1b" in text else text
    scan = TOKEN_RE.sub(lambda m: "⟦" + " " * (len(m.group()) - 2) + "⟧", scan)   # already masked
    if state is not None and SLOTS:
        state.rev = rev
    spans, in_table = _table_spans(scan, state) if state is not None else ([], False)
    if not (in_table and state.cols is not None and not spans):
        spans += _field_spans(scan, state)
    spans += _sql_spans(scan, state)
    if SLOTS and _kind_on("name"):
        spans += _bank_spans(scan)
    spans += _plain_spans(scan)
    spans += _encoded_spans(scan)
    for r in mask_res:                            # user patterns + strict
        spans += [m.span() for m in r.finditer(scan)]
    if use_ner:
        for v in _ner_spans(scan):
            spans += [m.span() for m in re.finditer(re.escape(v), scan)]
    lk = _learned(rev)
    spans += lk.spans(scan) if TIER >= 3 else [(a, b) for a, b in lk.spans(scan) if _contact(scan[a:b])]
    clean = []
    for s, e in spans:
        while s < e and scan[s].isspace():
            s += 1
        while e > s and scan[e - 1].isspace():
            e -= 1
        if e > s and "⟦" not in scan[s:e] and not any(r.search(text[s:e]) for r in keep_res):
            clean.append((s, e))
    if not clean:
        return text
    if SLOTS and _kind_on("name"):
        clean = _slot_extend(scan, clean)
    clean.sort()
    out, pos = [], 0
    cs, ce = clean[0]
    for s, e in clean[1:] + [(len(text) + 1, len(text) + 1)]:
        if s < ce:
            ce = max(ce, e)
            continue
        out += [text[pos:cs], _tok(text[cs:ce], mapping, rev)]
        pos, cs, ce = ce, s, e
    return "".join(out) + text[pos:]


# source code, not a log or data: declarations, functions, statements ending in ; or opening a block
_SRC_LINE = re.compile(r"^\s*(?:\d+\t)?\s*(?:(?:import|export|const|let|var|function|class|def|return|interface|"
                       r"type|from|async|public|private|protected|static)\b|(?:if|for|while|switch)\s*\(|@\w+)"
                       r"|=>|\)\s*(?:\{|:)\s*$|;\s*$|^\s*(?:\d+\t)?\s*[\w$]+(?:\.[\w$]+)+\s*=[^=]")
_IDENT = re.compile(r"[A-Za-z_$][\w$.-]*")


def _source_like(text):
    lines = [ln for ln in text.split("\n") if ln.strip()]
    if len(lines) < 3:
        return False
    hits = sum(1 for ln in lines if _SRC_LINE.search(ln))
    return hits >= 3 and hits >= 0.3 * len(lines)


def _code_identifier(val):
    """A name a programmer made up (PrimaryButton2, cust_8f2a91, OrderListView), not a person's value: one
    word with digits, _ or inner capitals, and no part of it a first or last name."""
    if not _IDENT.fullmatch(val) or "@" in val:
        return False
    if not (re.search(r"[\d_]", val) or re.search(r"[a-z][A-Z]", val)):
        return False
    _load_names()
    parts = [p.lower() for p in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", val)]
    # a part that is only a name (not also an ordinary word: Button, Card, List) makes it a person's
    return not any(len(p) >= 3 and (_FIRST.get(p) is False or _LAST.get(p) is False) for p in parts)


def mask_text(text, mapping, rev, mask_res=(), keep_res=(), use_ner=False):
    """Mask a block of text (several lines), with table / multi-line context."""
    st = State()
    st.code = _source_like(text)
    st.envrun = None                              # the whole text is here: mask_auto decides on all of it
    return "\n".join(_mask_line(ln, mapping, rev, mask_res, keep_res, use_ner, st) for ln in text.split("\n"))


def mask_json(obj, mapping, rev, mask_res=(), keep_res=(), force=False):
    """DB-style JSON: DEFAULT-DENY by field name. Strings under a field that isn't known to be safe
    become one token; kept strings are still scanned; numbers are masked only under a field that is
    clearly personal (phone: 4155550137)."""
    rec = lambda o, f=False: mask_json(o, mapping, rev, mask_res, keep_res, f)
    if isinstance(obj, dict):
        out = {}
        cols = _columns(obj)
        for k, v in obj.items():
            k2 = mask_text(k, mapping, rev, mask_res, keep_res) if not k.isidentifier() else k
            if cols and k in ("rows", "data", "values") and isinstance(v, list):
                out[k2] = [[rec(c, _deny(h, c)) for h, c in zip(cols, r)] + [rec(c) for c in r[len(cols):]]
                           if isinstance(r, list) else rec(r) for r in v]
            elif isinstance(v, dict):
                out[k2] = rec(v)
            elif isinstance(v, list):
                out[k2] = [rec(x, not isinstance(x, (dict, list)) and (bool(_sensitive(k)) or _slot_str(k, x))) for x in v]
            else:
                out[k2] = rec(v, _deny(k, v) or _slot_str(k, v))
        return out
    if isinstance(obj, list):
        return [rec(v, force) for v in obj]
    if isinstance(obj, str) and obj.strip():
        if not force:
            return mask_text(obj, mapping, rev, mask_res, keep_res)
        if TOKEN_RE.fullmatch(obj) or any(r.search(obj) for r in keep_res):
            return obj
        return _tok(obj, mapping, rev)
    if force and isinstance(obj, (int, float)) and not isinstance(obj, bool):
        return _tok(str(obj), mapping, rev)
    return obj


def _slot_str(key, v):
    sk = _slot_kind(key) if SLOTS and isinstance(v, str) else ""
    return bool(sk) and (_slot_ok(v) if sk == "strong" else _person_shaped(v))


def _deny(key, v):
    if isinstance(v, str):
        return not keep_field(key)
    return bool(_sensitive(str(key))) and not (str(key).lower().endswith("s") and isinstance(v, int) and v < 10**6)


def _columns(obj):
    for k in ("columns", "fields"):
        c = obj.get(k)
        if isinstance(c, list) and c:
            names = [x if isinstance(x, str) else x.get("name") if isinstance(x, dict) else None for x in c]
            if all(isinstance(n, str) for n in names):
                return names
    return None


_JTOK = re.compile(r'"((?:[^"\\]|\\.)*)"|[\[\]{},:]|-?Infinity|NaN|-?\d[\d.eE+-]*|true|false|null')
_JCHAR = re.compile(r"\\u[dD][89abAB]..\\u[dD][c-fC-F]..|\\u....|\\.|.", re.S)


def _same_shape(node, obj):
    """Did our positional parse see exactly what json.loads saw? (Duplicate keys, for one, differ.)"""
    if isinstance(obj, dict):
        return node is not None and node[0] == "o" and len(node[1]) == len(obj) and all(
            k in obj and _same_shape(v, obj[k]) for k, _, v in node[1])
    if isinstance(obj, list):
        return node is not None and node[0] == "a" and len(node[1]) == len(obj) and all(map(_same_shape, node[1], obj))
    if isinstance(obj, str):
        return node is not None and node[0] == "s" and node[1] == obj
    return node is None or node[0] == "n"


def _json_tree(t):
    """Parse JSON keeping positions: ("o", [(key, (start, end), node)…]) | ("a", [node…]) |
    ("s"|"n", value, start, end) | None. `t` is already known to be valid JSON."""
    toks = _JTOK.finditer(t)

    def scalar(m):
        g = m.group()
        if g[0] == '"':
            return ("s", json.loads(g) if "\\" in g else g[1:-1], m.start(1), m.end(1))
        return ("n", g, m.start(), m.end()) if g[0] in "-0123456789" else None

    root = []
    stack, key = [("a", root)], None
    for m in toks:
        c = m.group()
        if c in ",:":
            continue
        if c in "]}":
            stack.pop()
            key = None
            continue
        kind, items = stack[-1][0], stack[-1][1]
        if kind == "o" and key is None:
            key = (json.loads(c) if "\\" in c else c[1:-1], m.span(1))
            continue
        node = ("o", []) if c == "{" else ("a", []) if c == "[" else scalar(m)
        items.append((*key, node) if kind == "o" else node)
        key = None
        if c in "[{":
            stack.append(node)
    return root[0] if root else None


def _auto_json(node, edits, t, mapping, rev, mask_res, keep_res):
    """JSON of unknown origin (a config file, an API reply). An object that describes a person gets the
    DEFAULT-DENY policy; anything else only loses what is recognisably personal. Appends (start, end,
    replacement) to `edits`."""
    todo = [node]

    def scan(v, a, b):
        new = mask_text(v, mapping, rev, mask_res, keep_res)
        if new == v:
            return
        # replace only the masked parts; every other character keeps the escaping it has in the file
        at = [a + m.start() for m in _JCHAR.finditer(t[a:b])] + [b] if v != t[a:b] else range(a, b + 1)
        pos = p = 0
        for m in TOKEN_RE.finditer(new):
            pos += m.start() - p
            p = m.end()
            if v.startswith(m.group(), pos):          # was a token already
                pos += len(m.group())
                continue
            n = len(mapping[m.group()])
            edits.append((at[pos], at[pos + n], m.group()))
            pos += n

    while todo:
        n = todo.pop()
        if n is None:
            continue
        if n[0] == "a":
            todo += n[1]
        elif n[0] == "s":
            scan(*n[1:])
        elif n[0] == "o":
            person = any(_is_personal(k) and v is not None and v[0] in "sn" and _norm(v[1]) and _norm(v[1]) not in _STOP
                         for k, _, v in n[1])
            pair = {}
            for k, span, v in n[1]:
                if not k.isidentifier():
                    scan(k, *span)
                kind = _sensitive(k)
                sk = _slot_kind(k) if SLOTS and _kind_on("name") else ""
                if sk and v is not None and v[0] == "s" and _first_last(k):
                    pair[_first_last(k)] = v[1]
                for x in v[1] if v is not None and v[0] == "a" and (kind or sk) else [v]:
                    if x is None or x[0] in "ao":
                        todo.append(x)
                        continue
                    val = x[1]
                    if sk and x[0] == "s" and "⟦" not in val and \
                            (_slot_ok(val) if sk == "strong" else _person_shaped(val)) and not any(r.search(val) for r in keep_res):
                        edits.append((x[2], x[3], _tok(val, mapping, rev)))     # a name key: the whole value
                        continue
                    if x[0] == "s":
                        hit = not keep_field(k) if person else bool(kind)
                    else:
                        hit = bool(kind) and not (k.lower().endswith("s") and len(val) < 7)
                    if hit and val.strip() and "⟦" not in val and not _skip_value(k, kind or "user", val, True, person) \
                            and not any(r.search(val) for r in keep_res):
                        edits.append((x[2], x[3], _tok(val, mapping, rev)))
                    elif x[0] == "s":
                        scan(val, x[2], x[3])
            if len(pair) == 2:
                _learn_pair(rev, pair["f"], pair["l"])


# ───────────────────────── a printed environment ─────────────────────────
# env, printenv, export -p, declare -x, set: every value is masked except settings that say nothing about
# anyone (a variable's name doesn't tell whether its value is a secret: MY_SERVICE_AUTH, a webhook URL)
_ENV_LINE = re.compile(r"^((?:declare -[\w-]+ |typeset -[\w-]+ |export )?([A-Za-z_]\w*)=)(['\"]?)(.*?)\3$")
_ENV_PLAIN = re.compile(
    r"^(?:PATH|MANPATH|INFOPATH|TERM|TERM_PROGRAM|TERM_PROGRAM_VERSION|TERM_SESSION_ID|COLORTERM|SHELL|SHLVL|LANG|"
    r"LANGUAGE|LC_\w+|TZ|EDITOR|VISUAL|PAGER|LESS|TMPDIR|NODE_ENV|RAILS_ENV|APP_ENV|RACK_ENV|FLASK_ENV|CI|DEBUG|"
    r"NO_COLOR|FORCE_COLOR|CLICOLOR|LSCOLORS|LS_COLORS|PYTHONUNBUFFERED|PYTHONDONTWRITEBYTECODE|COMMAND_MODE|"
    r"XPC_FLAGS|XPC_SERVICE_NAME|__CF_USER_TEXT_ENCODING|HOMEBREW_PREFIX|HOMEBREW_CELLAR|HOMEBREW_REPOSITORY|"
    r"SSH_AUTH_SOCK|MallocNanoZone|_)$")
_ENV_HARMLESS = re.compile(r"^(?:|\d{1,6}|true|false|yes|no|on|off|0x[0-9a-f]{1,4})$", re.I)


def _mask_env(t, mapping, rev, mask_res, keep_res):
    """A printed environment, or None if the text isn't one."""
    lines = t.split("\n")
    hits = [_ENV_LINE.match(ln) for ln in lines]
    named = [m for m in hits if m and m.group(2).upper() == m.group(2)]
    body = [ln for ln in lines if ln.strip()]
    if len(named) < 5 or len(named) < 0.6 * len(body):
        return None
    out = []
    for ln, m in zip(lines, hits):
        if not m:
            out.append(mask_text(ln, mapping, rev, mask_res, keep_res) if ln.strip() else ln)
        elif _ENV_PLAIN.match(m.group(2)) or _ENV_HARMLESS.match(m.group(4)) or TOKEN_RE.fullmatch(m.group(4)):
            out.append(ln)
        else:
            out.append(m.group(1) + m.group(3) + _tok(m.group(4), mapping, rev) + m.group(3))
    return "\n".join(out)


def mask_auto(t, mapping, rev, mask_res=(), keep_res=(), use_ner=False):
    """Text of unknown origin. Whole-document JSON is judged object by object, and only the strings that
    need it change: the agent may have to edit this very text. File listings ("12<tab>line") anywhere in
    the text are masked as the file they show."""
    if t.count("\n") >= 4 and "=" in t:
        env = _mask_env(t, mapping, rev, mask_res, keep_res)
        if env is not None:
            return env
    s = t.strip()
    if s and s[0] in "[{" and len(s) < 20_000_000:
        try:
            obj = json.loads(s)                          # valid JSON first: the positional parse assumes it
            tree = _json_tree(t)
            ok = _same_shape(tree, obj)
        except (ValueError, RecursionError, IndexError, TypeError):
            ok = False                                   # not JSON after all: masked as plain text below
        if ok:
            edits = []
            _auto_json(tree, edits, t, mapping, rev, mask_res, keep_res)
            out, pos = [], 0
            for a, b, new in sorted(edits):
                out += [t[pos:a], new]
                pos = b
            return "".join(out) + t[pos:]
    return _mask_listings(t, mapping, rev, mask_res, keep_res)


_LINE_NO = re.compile(r"^(\s*(\d+)(?:\t|→))(.*)$", re.S)


def _mask_listings(t, mapping, rev, mask_res, keep_res):
    lines = t.split("\n")
    nums = [_LINE_NO.match(ln) for ln in lines] if ("\t" in t or "→" in t) else []
    if not any(nums):
        return mask_text(t, mapping, rev, mask_res, keep_res)
    out, i, plain, table = [], 0, [], False

    def flush():
        if plain:
            out.append(mask_text("\n".join(plain), mapping, rev, mask_res, keep_res))
            plain.clear()

    while i < len(lines):
        j = i
        while j < len(lines) and nums[j] and len(nums[j].group(2)) <= 6 and int(nums[j].group(2)) == int(nums[i].group(2)) + j - i:
            j += 1
        if (j - i >= 2 or (j > i and nums[i].group(2) == "1")) and not table:
            flush()
            body = "\n".join(m.group(3) for m in nums[i:j])
            masked = mask_auto(body, mapping, rev, mask_res, keep_res) if not any(
                _LINE_NO.match(m.group(3)) for m in nums[i:j]) else mask_text(body, mapping, rev, mask_res, keep_res)
            out.append("\n".join(m.group(1) + ln for m, ln in zip(nums[i:j], masked.split("\n"))))
            i = j
        else:
            ln = lines[i]                            # an id column counts up too: 1<tab>Maria
            if "\t" not in ln:
                table = False
            elif not table:
                table = _is_header(ln, _cells(ln, "\t"))
            plain.append(ln)
            i += 1
    flush()
    return "\n".join(out)


def mask_block(t, mapping, rev, mask_res=(), keep_res=()):
    """A tool-result text is often JSON (DB rows): mask by field. Otherwise mask as text."""
    s = t.strip()
    if s and s[0] in "[{":
        try:
            return json.dumps(mask_json(json.loads(t), mapping, rev, mask_res, keep_res), ensure_ascii=False)
        except (ValueError, TypeError, RecursionError):
            pass
    return mask_text(t, mapping, rev, mask_res, keep_res)


# ───────────────────────── CLI ─────────────────────────
def _load_config(args):
    paths = []
    if "--config" in args:
        paths.append(args[args.index("--config") + 1])
    if os.environ.get("SHUSHKIT_CONFIG"):
        paths.append(os.environ["SHUSHKIT_CONFIG"])
    d = os.getcwd()
    for _ in range(5):
        paths.append(os.path.join(d, ".shushkit.json"))
        d = os.path.dirname(d)
    paths.append(os.path.expanduser("~/.shushkit/config.json"))
    for p in paths:
        try:
            if p and os.path.exists(p):
                with open(p, encoding="utf-8") as f:
                    cfg = json.load(f)
                if isinstance(cfg, dict):
                    return cfg
                raise ValueError("not a JSON object")
        except (OSError, ValueError) as e:
            sys.stderr.write(f"[shushkit] ignoring {p}: {e}\n")
    return {}


def _as_list(v):
    return [v] if isinstance(v, str) else list(v or [])


def _compile(pats):
    out = []
    for p in _as_list(pats):
        try:
            out.append(re.compile(p))
        except re.error as e:
            sys.stderr.write(f"[shushkit] ignoring bad regex {p!r}: {e}\n")
    return out


def setup(cfg, level):
    """Apply config to the engine. Returns (mask_res, keep_res)."""
    global _STRICT_FIELDS, TIER, SLOTS
    set_fields(cfg.get("mask_fields", []), cfg.get("keep_fields", []))
    TIER = tier(level)
    _STRICT_FIELDS = TIER >= 5
    SLOTS = bool(cfg.get("name_slots"))
    return (_compile(cfg.get("mask", [])) + (_terms(cfg) if TIER >= 4 else []) + (_STRICT if TIER >= 5 else []),
            _compile(cfg.get("keep", [])))


def _lines():
    """readline() (not `for line in stdin`) so the masked log streams in real time."""
    while True:
        line = sys.stdin.readline()
        if not line:
            return
        yield line


def _scrub(path, mapping, rev, mask_res, keep_res, use_ner, in_place, mp, reversible):
    """Retroactively mask an existing file or a directory of files (logs written before Shushkit, or
    by a non-hook launch). Writes <file>.masked next to each (or overwrites with --in-place); skips
    binary/undecodable files; same tokens + shared map as the stream, so results are consistent and
    reversible (shushkit-mask --unmask)."""
    targets = []
    if os.path.isdir(path):
        for root, _dirs, files in os.walk(path):
            targets += [os.path.join(root, fn) for fn in files if not fn.endswith(".masked")]
    else:
        targets = [path]
    files_done, before_total = 0, len(rev)
    for fp in targets:
        try:
            with open(fp, "rb") as f:
                raw = f.read()
        except OSError:
            continue
        if b"\x00" in raw[:8192]:                       # binary -> skip
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        before = len(rev)
        masked = mask_text(text, mapping, rev, mask_res, keep_res, use_ner)
        if masked == text:
            continue                                    # nothing to mask
        if reversible:
            _save_map(mp, mapping)                      # before overwriting, so it can always be undone
        out = fp if in_place else fp + ".masked"
        try:
            with open(out, "w", encoding="utf-8", newline="") as f:
                f.write(masked)
        except OSError as e:
            sys.stderr.write(f"[shushkit] cannot write {out}: {e}\n")
            continue
        files_done += 1
        sys.stderr.write(f"[shushkit] scrubbed {fp} -> {out} (+{len(rev) - before} new values)\n")
    sys.stderr.write(f"[shushkit] scrub done: {files_done} file(s), {len(rev) - before_total} unique "
                     f"values masked (map: {mp}).\n")


_PROMPT = re.compile(rb"[:?>\])] ?$")


def _stream(line, st, mask):
    """Lines to write for one line of a stream. Up to two NAME=value lines are held back until it is clear
    whether a printed environment follows (then they are masked as one) or not (then as usual)."""
    e = _ENV_LINE.match(line)
    env = bool(e and e.group(2).upper() == e.group(2)) and not line.startswith(("declare -", "typeset -"))
    if env and st.envrun is not None and st.envrun < 2:
        st.held.append(line)
        st.envrun += 1
        return []
    out = []
    if st.held:
        held, st.held = st.held, []
        st.envrun = 3 if env else -100            # held lines: part of the environment, or ordinary lines
        out += [mask(h, st) for h in held]
        st.envrun = 2 if env else 0
    return out + [mask(line, st)]


def _flush(st, mask):
    """The stream paused or ended: held lines go out as ordinary lines."""
    if not st.held:
        return []
    held, st.held = st.held, []
    st.envrun = -100
    out = [mask(h, st) for h in held]
    st.envrun = 0
    return out


def _pump(src, out, mask, done, left):
    """Mask one output stream of a running program, line by line. A prompt waiting for an answer is shown
    although its line isn't finished. Ends at end of file, or when the program has exited and the stream
    has gone quiet (a child it left behind still holds it); then `left` gets what is needed to go on."""
    fd, buf, st = src.fileno(), left.get(src, (b"", State()))[0], left.pop(src, (b"", State()))[1]

    def write(lines, nl=True):
        for i, text in enumerate(lines):
            last = i == len(lines) - 1
            out.write(text.encode("utf-8", "surrogateescape") + (b"\n" if nl or not last else b""))
        out.flush()

    def emit(raw):
        nl = raw.endswith(b"\n")
        text = (raw[:-1] if nl else raw).decode("utf-8", "surrogateescape")
        if nl:
            write(_stream(text, st, mask))
        else:                                     # an unfinished line (a prompt, the end): nothing held back
            write(_flush(st, mask) + [mask(text, st)], nl=False)

    try:
        while True:
            if not select.select([fd], [], [], 0.3)[0]:
                if st.held:
                    write(_flush(st, mask))          # quiet for a moment: let held lines out
                if done.is_set():
                    left[src] = (buf, st)
                    return
                if buf and len(buf) < 300 and _PROMPT.search(buf) and st.cols is None:
                    emit(buf)
                    buf = b""
                continue
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            *lines, buf = (buf + chunk).split(b"\n")
            for ln in lines:
                emit(ln + b"\n")
        if buf:
            emit(buf)
        write(_flush(st, mask))
    except (BrokenPipeError, ValueError):
        src.close()                                   # our reader left (… | head): the program finds out, as it would directly


def _run(cmd, mask, before_exit, lock):
    """Run a program with its output masked; everything else behaves as if it ran directly: arguments,
    input, order of stdout and stderr, signals, exit code. (kill -9 can't be passed on.)"""
    a, b = os.fstat(1), os.fstat(2)
    merged = (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)     # 2>&1: one pipe keeps the order
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT if merged else subprocess.PIPE)
    except OSError as e:
        sys.stderr.write(f"{cmd[0]}: {e.strerror}\n")
        return 127 if isinstance(e, FileNotFoundError) else 126
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, lambda n, _f: p.poll() is None and p.send_signal(n))
    done, left = threading.Event(), {}
    outs = {p.stdout: sys.stdout.buffer, **({} if merged else {p.stderr: sys.stderr.buffer})}

    def pump(srcs):
        ts = [threading.Thread(target=_pump, args=(x, outs[x], mask, done, left)) for x in srcs]
        for t in ts:
            t.start()
        return ts

    ts = pump(outs)
    code = p.wait()
    done.set()
    for t in ts:
        t.join()
    before_exit()
    if not left:
        return 128 - code if code < 0 else code
    with lock, warnings.catch_warnings():             # the autosave thread isn't holding anything while we fork
        warnings.simplefilter("ignore", DeprecationWarning)
        pid = os.fork()
    if pid == 0:                                      # something it started is still writing: keep masking that
        os.setsid()
        done.clear()
        for t in pump(list(left)):
            t.join()
        before_exit()
        os._exit(0)
    return 128 - code if code < 0 else code


def _args(argv):
    a = argparse.ArgumentParser(prog="shushkit-mask", description="Mask personal data in a log stream "
                                "(stdin to stdout), in a file, or in the output of a program.")
    a.add_argument("--unmask", action="store_true", help="swap tokens back to real values")
    a.add_argument("--map", default=os.path.expanduser("~/.shushkit/stream-map.json"), metavar="PATH")
    a.add_argument("--level", help="1-5, or off | secrets | contacts | standard | company | strict")
    a.add_argument("--config", metavar="PATH")
    a.add_argument("--ner", action="store_true", help="also use Presidio for names in prose, if installed")
    a.add_argument("--scrub", metavar="PATH", help="mask an existing file or folder; writes <file>.masked")
    a.add_argument("--in-place", action="store_true", help="with --scrub: overwrite the files")
    a.add_argument("--run", nargs=argparse.REMAINDER, metavar="COMMAND", help="run COMMAND with its output masked")
    o = a.parse_args(argv)
    if o.in_place and not o.scrub:
        a.error("--in-place needs --scrub PATH")
    if o.scrub and not os.path.exists(o.scrub):
        a.error(f"no such file or folder: {o.scrub}")
    if o.run is not None and not o.run:
        a.error("--run needs a command")
    return o


def main():
    args = _args(sys.argv[1:])
    for s in (sys.stdin, sys.stdout):              # a stray non-UTF-8 byte must not kill the server's pipe
        s.reconfigure(encoding="utf-8", errors="surrogateescape", newline="\n")
    mp = args.map
    mapping, rev = _load_map(mp)

    if args.unmask:
        for line in _lines():
            sys.stdout.write(TOKEN_RE.sub(lambda m: mapping.get(m.group(), m.group()), line))
            sys.stdout.flush()
        return

    cfg = _load_config(["--config", args.config] if args.config else [])
    level = args.level or cfg.get("level", "standard")
    reversible = cfg.get("reversible", True)
    use_ner = args.ner
    mask_res, keep_res = setup(cfg, level)

    if args.scrub:                                         # retroactively mask a file / directory
        _scrub(args.scrub, mapping, rev, mask_res, keep_res, use_ner, args.in_place, mp, reversible)
        return

    saved, lock = len(mapping), threading.Lock()

    def save():
        nonlocal saved
        with lock:
            if reversible and len(mapping) != saved:
                _save_map(mp, mapping)
                saved = len(mapping)

    def autosave():
        while True:
            time.sleep(1)
            save()

    def mask(line, st):
        if tier(level) == 0:
            return line
        with lock:
            try:
                return _mask_line(line, mapping, rev, mask_res, keep_res, use_ner, st)
            except Exception as e:                # fail closed, and keep the server's pipe alive
                st.__init__()
                return f"[shushkit: line withheld, could not be masked: {type(e).__name__}]"

    if args.run:
        _key()                                    # make it now, not in two threads at once
        threading.Thread(target=autosave, daemon=True).start()
        code = _run(args.run, mask, save, lock)
        sys.stdout.flush()
        os._exit(code)

    threading.Thread(target=autosave, daemon=True).start()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))  # save the map when the server is stopped
    st = State()
    try:
        for line in _lines():
            had_nl = line.endswith("\n")
            if had_nl:
                for o in _stream(line[:-1], st, mask):
                    sys.stdout.write(o + "\n")
            else:
                for o in _flush(st, mask):
                    sys.stdout.write(o + "\n")
                sys.stdout.write(mask(line, st))
            sys.stdout.flush()
        for o in _flush(st, mask):
            sys.stdout.write(o + "\n")
        sys.stdout.flush()
    except (KeyboardInterrupt, BrokenPipeError):
        pass
    finally:
        save()


if __name__ == "__main__":
    main()
