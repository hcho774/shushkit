#!/usr/bin/env python3
"""Code identifiers in name-like fields of source code stay readable (a React displayName, a mock's id);
personal values in the same fields are still masked in logs, JSON, tables and in code.
Made-up values, throwaway HOME. Run: python3 test_overmask.py"""
import importlib.util
import os
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
os.environ["HOME"] = tempfile.mkdtemp(prefix="shushkit-overmask-")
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


def mask(text):
    return MS.mask_auto(text, {}, {})


KEEP = {   # source code: these identifiers are not personal data
    "React displayName": ("import React from 'react';\nconst Button = (props) => {\n  return <button {...props} />;\n};\n"
                          "Button.displayName = 'PrimaryButton2';\nexport default Button;\n", "PrimaryButton2"),
    "mock customerId": ("export const mockOrder = {\n  id: 'ord_1001',\n  customerId: 'cust_8f2a91',\n  status: 'paid',\n};\n"
                        "export function total(o) {\n  return o.items.length;\n}\n", "cust_8f2a91"),
    "python display_name": ("from django.db import models\n\nclass OrderList(models.Model):\n    display_name = 'OrderListView'\n"
                            "    def __str__(self):\n        return self.display_name\n", "OrderListView"),
    "read tool output with line numbers": ("     1\timport { render } from 'react';\n     2\tconst Card = () => null;\n"
                                           "     3\tCard.displayName = 'ProfileCard_v2';\n     4\texport default Card;\n", "ProfileCard_v2"),
}
for name, (text, value) in KEEP.items():
    out = mask(text)
    check(f"code stays readable: {name}", value in out, out)

MASK = {   # still personal: logs, data, tables, and real names even in code
    "log line": ("2026-01-05 10:00:01 INFO order paid customerId=cust_8f2a91 displayName=Vexmoor42 status=ok\n",
                 ["cust_8f2a91", "Vexmoor42"]),
    "JSON data": ('{"displayName": "Maria Lopez", "customerId": "cust_8f2a91", "status": "paid"}', ["Maria Lopez", "cust_8f2a91"]),
    "CSV": ("display_name,customer_id,email\nMaria Lopez,cust_8f2a91,maria" + chr(64) + "quillmail.net\n",
            ["Maria Lopez", "cust_8f2a91"]),
    "a real name in code": ("export const seed = {\n  customerName: 'Maria Lopez',\n  displayName: 'Maria Lopez',\n};\n"
                            "export function go() {\n  return seed;\n}\n", ["Maria Lopez"]),
    "a username in code": ("const user = {\n  username: 'maria.lopez84',\n};\nexport default user;\n", ["maria.lopez84"]),
    "an identifier made of a name, in code": ("const p = {\n  displayName: 'MariaLopez',\n};\nexport default p;\n", ["MariaLopez"]),
    "an email in code": ("const c = {\n  customerEmail: 'zorb" + chr(64) + "quillmail.net',\n};\nexport default c;\n",
                         ["zorb" + chr(64) + "quillmail.net"]),
}
for name, (text, values) in MASK.items():
    out = mask(text)
    left = [v for v in values if v in out]
    check(f"still masked: {name}", not left, out)

print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
