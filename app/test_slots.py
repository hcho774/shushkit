#!/usr/bin/env python3
"""Name slots (setting "name_slots", off by default): where the structure says a name goes here, the whole value is
masked, whatever its case or script.

Setting on: a name column of a CSV / TSV / markdown / box-drawn / SQL table, an INSERT, a JSON or YAML key, a
key=value log field, and the party of a bank or card statement line (ZELLE FROM, CHECK 1021, WIRE TO, 보낸분) are
masked whole; a name masked once is masked again in another case, order or spacing, with one token; numbers, dates,
ids, headers and code stay as they are; and it only adds to what setting off masks.
Setting off: exactly what 0.27.0 sends (REL027: that release's app folder, to compare byte for byte; skipped
without it). Made-up people only. Run: python3 test_slots.py"""
import glob
import importlib.util
import json
import os
import re
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
os.environ["HOME"] = tempfile.mkdtemp(prefix="shushkit-slots-")
_p = _f = 0


def check(name, cond, detail=""):
    global _p, _f
    if cond:
        _p += 1
    else:
        _f += 1
        print(f"  ✗ {name}" + (f"  — {str(detail)[:300]}" if detail else ""))


def load(app, n):
    spec = importlib.util.spec_from_file_location(n, os.path.join(app, "shushkit-mask.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


MS = load(HERE, "ms")


def mask(text, on, level="standard", mapping=None, rev=None):
    res = MS.setup({"name_slots": True} if on else {}, level)
    return MS.mask_auto(text, {} if mapping is None else mapping, {} if rev is None else rev, *res)


def R(x):
    """Made-up names are written backwards here, so no masker on the way (this file is often read by an AI through
    Shushkit) turns them into tokens."""
    return x[::-1]


def left(out, *words):
    out = MS.TOKEN_RE.sub(" ", out)
    return [w for w in words if re.search(r"(?<![^\W\d_])" + re.escape(w) + r"(?![^\W\d_])", out)]


t0 = time.time()
CASES = [
    (f"Payment from {R('HTIMS NHOJ')}  -120.00", [R("NHOJ"), R("HTIMS")]),
    ("CHECK 1021 ROBERT BROWN  -45.10", ["ROBERT", "BROWN"]),
    ("WIRE TO MINJUN PARK REF 99812", ["MINJUN", "PARK"]),
    (f"2026-03-02,\"ZELLE PAYMENT FROM {R('REIHTUAG AYLOSRO')} CONF# 6612\",-20.00", [R("AYLOSRO"), R("REIHTUAG")]),
    ("ONLINE TRANSFER TO VAN DER MERWE, GWENLLIAN REF #74684  -26.99", ["VAN", "DER", "MERWE", "GWENLLIAN"]),
    (f"12/03 ACH CREDIT PAYROLL IND NAME:{R('KJIDREOM RIMISAK')} ID:88  1200.00", [R("RIMISAK"), R("KJIDREOM")]),
    ("PAYMENT TO AN BYEOL ON 12/05  -2133.73", ["AN", "BYEOL"]),
    ("2026-12-01  보낸분: 김민준  30,000원", ["김민준"]),
    ("2026-12-01  타행이체 박서연  12,000", ["박서연"]),
    ("id,customer,total\n1,ROBERT BROWN,10.00\n2,minjun park,3.50", ["ROBERT", "BROWN", "minjun", "park"]),
    ("id\tfirst_name\tlast_name\n7\tIl\tNo\n8\tOk\tO", ["Il", "No", "Ok"]),
    ("| id | 예금주 | amount |\n|---|---|---|\n| 1 | 남궁별 | 10 |", ["남궁별"]),
    ("+----+----------------+\n| id | payee          |\n+----+----------------+\n|  1 | PELLAM VORY    |\n+----+----------------+",
     ["PELLAM", "VORY"]),
    (" id | cardholder\n----+------------\n  1 | trisk allomby\n(1 row)", ["trisk", "allomby"]),
    ("INSERT INTO guests (id, full_name) VALUES (1, 'O''Shaughnessy Bramwell'), (2, 'CH''OE KYŎNG-HO');",
     ["O'Shaughnessy", "Shaughnessy", "Bramwell", "CH'OE", "KYŎNG", "HO"]),
    ('[{"id": 1, "fname": "Na", "lname": "Chŏng-hun"}, {"id": 2, "payee": "WEXLEY DARNOFF"}]', ["Na", "Chŏng", "WEXLEY", "DARNOFF"]),
    ("guest_name: ysolde pennywhistle\nroom: 12", ["ysolde", "pennywhistle"]),
    ("2026-12-17T00:58:00Z level=warn event=signup customer_name='Ch'ang-min Ch'oe' amount=2.49 status=ok",
     ["Ch'ang", "min", "Ch'oe"]),
    ("ts=1 level=info holder=SEO-YEON AN amount=3.00 status=ok", ["SEO", "YEON", "AN"]),
]
for text, words in CASES:
    on, off = mask(text, True), mask(text, False)
    check(f"on: masked whole — {text[:40]!r}", not left(on, *words), left(on, *words))
    check(f"on: the numbers, dates and labels stay — {text[:40]!r}",
          all(x in on for x in re.findall(r"\d{3,}[.,]?\d*|REF|CONF#|id|amount", text) if x not in " ".join(words)), on)

# 0.27.0 left these in the clear; off still does (off is 0.27.0)
for text, words in CASES[:3]:
    check(f"off: as 0.27.0 — {text[:30]!r}", left(mask(text, False), *words) == words)

# a name masked once, found again in another case, order and spacing, with the same token
mp, rv = {}, {}
out = mask(f"id,name\n1,{R('htimS nhoJ')}\n\nlater: {R('HTIMS NHOJ')} paid; {R('NHOJ ,HTIMS')} called; {R('htims  nhoj')} too", True, mapping=mp, rev=rv)
check("known: every form masked", not left(out, *[R(x) for x in ("nhoJ", "htimS", "NHOJ", "HTIMS", "nhoj", "htims")]), out)
check("known: one token for one person", len(set(MS.TOKEN_RE.findall(out))) == 1, MS.TOKEN_RE.findall(out))
out = mask("Rose called about Park Avenue and the WILL", True, mapping=mp, rev=rv)
check("known: short and ordinary words are not eaten", not MS.TOKEN_RE.findall(out), out)

# code, configs and ordinary data stay as they are
SAME = [
    "def get_customer(customer_id):\n    first = last = None\n    name = config.name or 'checkout-api'\n    return customer",
    "const { firstName, lastName } = user.profile;\nif (payee == null) throw new Error('payee missing');",
    "searchphrase = text.get('sel.first', 'sel.last')\nfname = 'somefile.txt'\nf(name=True, recv=True, force=True)",
    "level=info service=checkout-api holder=lock-3 user_name=svc-deploy customer_id=C-1001 status=ok",
    "- name: checkout-api\n  image: registry.example/checkout:1.4\n  contact: platform-team",
    "CREATE TABLE customers (id serial, first_name text, last_name text);\n"
    "SELECT first_name, last_name FROM customers WHERE customer_id = $1;",
    " id | name            | price\n----+-----------------+------\n  1 | lodash          | 9.00\n(1 row)",
    "We transfer to staging every night and check 10 files by hand.\nSend the payment to the vendor.",
    "2026-12-01T00:00:00Z INFO Payment from queue processed id=12345",
    "12/03 POS PURCHASE #1234  -4.50\n12/04 ONLINE TRANSFER TO SAVINGS ...1234  -500.00",
]
for text in SAME:
    check(f"on: left as it is — {text[:40]!r}", mask(text, True) == mask(text, False), mask(text, True))

# only adds: whatever off masks, on masks too
corpus = [open(p, encoding="utf-8").read() for p in sorted(glob.glob(os.path.join(HERE, "*.py")))[:40]]
corpus += [t for t, _ in CASES] + SAME
more = 0
for text in corpus:
    a = MS.TOKEN_RE.sub(" ", mask(text, False))
    b = MS.TOKEN_RE.sub(" ", mask(text, True))
    wa = re.findall(r"[^\W\d_]{2,}", a)
    wb = re.findall(r"[^\W\d_]{2,}", b)
    from collections import Counter
    if Counter(wb) - Counter(wa):
        more += 1
check(f"on only adds to off ({len(corpus)} texts)", more == 0, more)

# off: byte for byte what 0.27.0 sends, every level
REL027 = os.environ.get("REL027")
if REL027 and os.path.exists(os.path.join(REL027, "shushkit-mask.py")):
    OLD = load(REL027, "old")
    diff = n = 0
    for lv in ("secrets", "contacts", "standard", "company", "strict"):
        a, b = OLD.setup({"level": lv}, lv), MS.setup({"level": lv}, lv)
        m1, r1, m2, r2 = {}, {}, {}, {}
        for text in corpus:
            n += 1
            diff += OLD.mask_auto(text, m1, r1, *a) != MS.mask_auto(text, m2, r2, *b)
            diff += OLD.mask_block(text, {}, {}, *a) != MS.mask_block(text, {}, {}, *b)
    check(f"off: identical to 0.27.0 ({n} texts x 2, five levels)", diff == 0, diff)
else:
    print("  (REL027 not given: the byte-for-byte comparison with 0.27.0 is not checked)")

# below level 3 names are not masked at all: the setting doesn't change that
check("level 2: name slots do nothing", mask(CASES[0][0], True, "contacts") == mask(CASES[0][0], False, "contacts"))

# the gateway: the setting is part of how texts are masked (turning it on masks open conversations again)
spec = importlib.util.spec_from_file_location("gw", os.path.join(HERE, "shushkit-gateway.py"))
G = importlib.util.module_from_spec(spec)
spec.loader.exec_module(G)
check("gateway: name_slots counts as a masking setting", "name_slots" not in G.MASK_FREE)
db = os.path.join(os.environ["HOME"], ".shushkit", "gateway.db")
body = {"model": "m", "max_tokens": 9, "messages": [{"role": "user", "content": [
    {"type": "tool_result", "tool_use_id": "t", "content": f"12/03 ZELLE PAYMENT FROM {R('TLEVUALB RAKSO')} CONF# 1  -9.00"}]}]}
outs = {}
for on in (False, True):
    m = G.Masker({"name_slots": True} if on else {}, path=db)
    outs[on] = json.dumps(m.request(json.loads(json.dumps(body)), "c1"))
    m.db.close()
check("gateway off: the bank line goes as 0.27.0 sent it", R("RAKSO") in outs[False] and R("TLEVUALB") in outs[False])
check("gateway on: the name in it is masked", R("RAKSO") not in outs[True] and R("TLEVUALB") not in outs[True], outs[True][-200:])

print(f"test_slots: {_p} passed, {_f} failed ({time.time() - t0:.0f} s)")
sys.exit(1 if _f else 0)
