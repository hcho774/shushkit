#!/usr/bin/env python3
"""No input makes the masker slow: long runs of any one character (x, *, •, -, ., digits, letters, spaces,
quotes, @, =, |, tabs) and mixtures, alone and next to fields, emails and digits, are each masked in well under
a second. A regex that backtracks exponentially would hang every request that contains such a line.
Run: python3 test_speed.py"""
import importlib.util
import os
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
os.environ["HOME"] = tempfile.mkdtemp(prefix="shushkit-speed-")
spec = importlib.util.spec_from_file_location("ms", os.path.join(HERE, "shushkit-mask.py"))
MS = importlib.util.module_from_spec(spec)
spec.loader.exec_module(MS)
MS.setup({}, "standard")
_p = _f = 0


def check(name, cond, detail=""):
    global _p, _f
    if cond:
        _p += 1
    else:
        _f += 1
        print(f"  ✗ {name}" + (f"  — {str(detail)[:300]}" if detail else ""))


RUNS = ["x", "X", "*", "•", "-", ".", "0", "9", "a", "Z", " ", "\t", "_", "@", "=", "|", ",", "'", '"', "/", ":",
        "x-", "x ", "* ", "*-", "•-", "ab", "a.", "1-", "1 ", "a@", "a=", "一", "가", "é"]
CONTEXT = ['line 0: customer="Maria Lopez" email=maria0@quillmail.net ', "card ending 4242 ", "a0 ", "", "name: ",
           "phone=", '{"note": "']
worst = (0.0, "")
for ctx in CONTEXT:
    for r in RUNS:
        for n in (60, 400):
            text = ctx + r * (n // len(r)) + " 1234"
            t = time.perf_counter()
            MS.mask_auto(text, {}, {})
            el = time.perf_counter() - t
            if el > worst[0]:
                worst = (el, f"{ctx!r} + {r!r}*{n}")
            check(f"fast: {ctx[:12]!r} + {r!r} x{n}", el < 1.0, round(el, 3))
print(f"slowest: {worst[0]:.3f}s for {worst[1]}")

# what the starred pattern is for still works
for text, digits in (("card ****1234 ok", "1234"), ("acct xxx-xxx-5678", "5678"), ("XXXX XXXX XXXX 4242 charged", "4242"),
                     ("•••• 9876 on file", "9876"), ("ssn ***-**-4321", "4321")):
    out = MS.mask_auto(text, {}, {})
    check(f"redacted display still masked: {text}", digits not in out, out)
for text in ("box 1234", "xx 1234", "taxx1234"):
    check(f"not a redacted display: {text}", MS.mask_auto(text, {}, {}) == text, MS.mask_auto(text, {}, {}))
print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
