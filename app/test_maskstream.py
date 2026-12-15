#!/usr/bin/env python3
"""Tests for the zero-dependency log masker (shushkit-mask). Pure stdlib — fast, no engine.
Run: python3 test_maskstream.py"""
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("maskstream", os.path.join(HERE, "shushkit-mask.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

_p = _f = 0


def check(name, cond, detail=""):
    global _p, _f
    if cond:
        _p += 1
    else:
        _f += 1
        print(f"  ✗ {name}" + (f"  — {detail}" if detail else ""))


def mask(s, **kw):
    return m.mask_text(s, {}, {}, **kw)


# use a throwaway key: never touch the real ~/.shushkit
m._KEY = bytes(range(32))

# field-aware key=value (reliable for logs)
check("customer quoted", "Maria" not in mask('customer="Maria Hernandez"'))
check("whole value is one token", mask('customer="Zyx Qwv"') == f'customer="{m._tok("Zyx Qwv", {}, {})}"')
check("phone unquoted", "0137" not in mask("phone=415-555-0137"))
check("contact1Email", "maria.h" not in mask("contact1Email=maria.h@gmail.com"))
check("non-identity key ignored", mask("appt=4821") == "appt=4821")
check("status not identity", mask("status=rescheduled") == "status=rescheduled")

# built-in patterns
check("email detected", "a.b@" not in mask("a.b@x.com"))
check("phone detected", "0137" not in mask("415-555-0137"))
check("ssn detected", "8831" not in mask("402-19-8831"))
check("prose not PII", mask("just some words here") == "just some words here")

# tokens: keyed, consistent, format unchanged
mapping, rev = {}, {}
tk = m._tok("Maria Hernandez", mapping, rev)
check("token format", m.TOKEN_RE.fullmatch(tk), tk)
check("consistent same value", m._tok("Maria Hernandez", mapping, rev) == tk)
check("distinct values distinct tokens", m._tok("John Pruitt", mapping, rev) != tk)
check("not a plain hash of the value",
      tk != "⟦ENTITY-PII-" + hashlib.sha256(b"ENTITY_PII|Maria Hernandez").hexdigest()[:8] + "⟧")
m._KEY = bytes(32)
check("another machine's key gives another token", m._tok("Maria Hernandez", {}, {}) != tk)
m._KEY = bytes(range(32))

# log stopwords never masked
check("'ok' is a stopword", m._norm("OK") in m._STOP)
check("'prisma' is a stopword", m._norm("Prisma") in m._STOP)
check("a name is not a stopword", m._norm("Maria") not in m._STOP)

# reversibility: mask -> unmask must reproduce the original even with overlapping values
# (a value that is a substring of another, repeated identifiers) — single-pass sub guarantees it
for line in ['user Maria, Maria Hernandez <maria@maria.com> id=Maria Hernandez role=admin',
             'a@b.com a@b.com.uk 415-555-0137 415-555-01370 customer="Jo" Jon Jones']:
    mp, rv = {}, {}
    masked = m._mask_line(line, mp, rv, [], [])
    un = masked
    for ph, orig in mp.items():
        un = un.replace(ph, orig)
    check(f"mask->unmask lossless: {line[:24]!r}", un == line, f"got {un!r}")
    check(f"no raw email left: {line[:24]!r}", "@" not in masked or "⟦" in masked)

# --scrub retroactively masks a file (and is reversible)
d = tempfile.mkdtemp()
ENV = dict(os.environ, HOME=d)
f = os.path.join(d, "old.log")
open(f, "w").write('customer="Maria Hernandez" email=maria.h@gmail.com (142ms) 200 OK\n')
subprocess.run([sys.executable, os.path.join(HERE, "shushkit-mask.py"),
                "--scrub", f, "--map", os.path.join(d, "m.json")],
               capture_output=True, timeout=20, env=ENV)
scrubbed = open(f + ".masked").read()
check("scrub removed the name", "Maria Hernandez" not in scrubbed)
check("scrub tokenized", "⟦ENTITY-PII-" in scrubbed)
check("scrub kept status/timing", "200 OK" in scrubbed and "142ms" in scrubbed)
un = subprocess.run([sys.executable, os.path.join(HERE, "shushkit-mask.py"),
                     "--unmask", "--map", os.path.join(d, "m.json")],
                    input=scrubbed.encode(), capture_output=True, timeout=20, env=ENV).stdout.decode()
check("scrub is reversible", "Maria Hernandez" in un and "maria.h@gmail.com" in un)

# per-field config: keep_fields force-keeps, mask_fields force-masks (and adds non-identity keys)
m.set_fields(mask_fields=["memo"], keep_fields=["username"])
out = m._mask_line('username=admin memo="call Bob" customer="Jane Doe"', {}, {}, [], [])
check("keep_fields keeps 'username' value", "admin" in out, out)
check("mask_fields masks 'memo' value", "call Bob" not in out and "⟦" in out, out)
check("default policy still masks customer", "Jane Doe" not in out, out)
m.set_fields()   # reset for isolation

# local state: private files, old tokens still unmask but are never issued again, no lost updates
check("key file is private", oct(os.stat(os.path.join(d, ".shushkit", "key")).st_mode & 0o777) == "0o600")
check("map file is private", oct(os.stat(os.path.join(d, "m.json")).st_mode & 0o777) == "0o600")
old = "⟦ENTITY-PII-" + hashlib.sha256(b"ENTITY_PII|Maria Hernandez").hexdigest()[:8] + "⟧"
json.dump({old: "Maria Hernandez"}, open(os.path.join(d, "old.json"), "w"))


def cli(text, *args):
    return subprocess.run([sys.executable, os.path.join(HERE, "shushkit-mask.py"), *args],
                          input=text if isinstance(text, bytes) else text.encode(), capture_output=True,
                          timeout=60, env=ENV, cwd=d).stdout


om = ["--map", os.path.join(d, "old.json")]
new = cli('customer="Maria Hernandez"\n', *om).decode()
check("old weak token not reissued", old not in new and "⟦" in new, new)
check("old logs still unmask", cli(old + "\n", *om, "--unmask").decode() == "Maria Hernandez\n")
seed = os.path.join(d, "seed.sql")
open(seed, "w").write("maria.h@gmail.com")
open(os.path.join(d, "o.log"), "w").write("maria.h@gmail.com")
cli("", "--scrub", "--in-place", os.path.join(d, "o.log"))
check("--scrub without a path changes nothing", open(seed).read() == "maria.h@gmail.com")
cli("", "--in-place", "--scrub", os.path.join(d, "o.log"))
check("--in-place --scrub FILE changes that file only", "⟦" in open(os.path.join(d, "o.log")).read()
      and open(seed).read() == "maria.h@gmail.com")
procs = [subprocess.Popen([sys.executable, os.path.join(HERE, "shushkit-mask.py"), "--map",
                           os.path.join(d, "race.json")], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          env=ENV, cwd=d) for _ in range(6)]
outs = [p.communicate(f"email=user{i}@gmail.com\n".encode(), timeout=60)[0] for i, p in enumerate(procs)]
check("parallel maskers don't lose map entries", len(json.load(open(os.path.join(d, "race.json")))) == 6)
p = subprocess.Popen([sys.executable, os.path.join(HERE, "shushkit-mask.py"), "--map", os.path.join(d, "t.json")],
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=ENV, cwd=d)
p.stdin.write(b"email=zz@gmail.com\n")
p.stdin.flush()
__import__("time").sleep(2.2)
check("the map is saved while the stream is idle", os.path.exists(os.path.join(d, "t.json")))
p.communicate(timeout=20)
check("bad bytes pass through unharmed", cli(b"caf\xe9 ok\r\n") == b"caf\xe9 ok\r\n")

print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
