#!/usr/bin/env python3
"""A value masked once stays masked wherever it shows up again:
- in the gateway, a text sent before the value was learned and sent again after it (the memo of masked
  texts must not replay the old result);
- in another language's script, before a grammatical particle and in decomposed Unicode form (cases in
  core/lang/*.test.json; this file checks that ordinary words sharing a learned name's letters stay
  readable: the "spread_keep" lists there).
Throwaway HOME. Run: python3 test_known.py"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
home = tempfile.mkdtemp(prefix="shushkit-known-")
os.environ["HOME"] = home
spec = importlib.util.spec_from_file_location("gw", os.path.join(HERE, "shushkit-gateway.py"))
GW = importlib.util.module_from_spec(spec)
spec.loader.exec_module(GW)
_p = _f = 0


def check(name, cond, detail=""):
    global _p, _f
    if cond:
        _p += 1
    else:
        _f += 1
        print(f"  ✗ {name}" + (f"  — {str(detail)[:300]}" if detail else ""))


NAME = "Vexmoor Tallith"
note = f"Notes: met {NAME} at the depot about the late parcel"
m = GW.Masker({}, identity=[])
first = m.text(note)
check("a name it can't recognise yet goes as it is (precondition)", NAME in first, first)
m.text(f'customer="{NAME}"')                              # now it is learned
GW.MS._save_map(m.map_path, m.mapping)
time.sleep(0.01)
os.utime(m.map_path)
m.refresh_map()
again = m.text(note)
check("the same text sent again after the value was learned is masked", NAME not in again, again)
check("…with the same token as the field", m.text(f'customer="{NAME}"').split('"')[1] in again, again)
other = m.text(f"{NAME} called back")
check("a new text with the learned value is masked", NAME not in other, other)

# a restarted gateway (new Masker, memo on disk) doesn't replay a stale result either
m.db.commit()                                             # end of a request
m2 = GW.Masker({}, identity=[])
check("after a restart the stale memo isn't replayed", NAME not in m2.text(note))

# ordinary words that share a learned name's first letters stay readable (data in core/lang/*.test.json)
ENGINE = os.path.join(HERE, "shushkit-mask.py")
lang = os.path.join(HERE, "..", "core", "lang")
for fn in sorted(os.listdir(lang)):
    if not fn.endswith(".test.json"):
        continue
    for text, kept in json.load(open(os.path.join(lang, fn), encoding="utf-8")).get("spread_keep", []):
        mp = os.path.join(home, "keep.json")
        if os.path.exists(mp):
            os.remove(mp)
        out = subprocess.run([sys.executable, ENGINE, "--map", mp], input=(text + "\n").encode(), capture_output=True,
                             env=dict(os.environ, HOME=home), timeout=60).stdout.decode()
        check(f"{fn}: ordinary words stay readable next to a learned name", kept in out, out)

print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
