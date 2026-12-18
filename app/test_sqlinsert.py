#!/usr/bin/env python3
"""Rows of an SQL INSERT are masked by their column list (0.23.0): a name in any script under a column named for
it (decoys found CJK names in VALUES rows going out), on one line, several rows, or rows on the next lines.
Columns not named for such data, numbers and NULLs stay readable, and so does SQL that only looks alike.
Run: python3 test_sqlinsert.py"""
import importlib.util
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
os.environ["HOME"] = tempfile.mkdtemp(prefix="shushkit-sql-")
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


def mask(t):
    return MS.mask_auto(t, {}, {})


names = ["김서윤", "佐藤美咲", "王建华", "Nguyễn Thị Lan", "Margarethe Achterberg"]
for n in names:
    out = mask(f"INSERT INTO customers (customer_name, email, status) VALUES ('{n}', 'x1@mail.example', 'active');")
    check(f"one row: {n} masked", n not in out, out)
    check(f"one row: the status column stays readable ({n})", "'active'" in out, out)
out = mask("INSERT INTO users (id, full_name, note, created_at) VALUES (1, '김민준', 'called back', NOW()), "
           "(2, '이서연', NULL, '2026-01-02');")
check("several rows on one line", "김민준" not in out and "이서연" not in out, out)
check("…ids, NULL, dates and NOW() untouched", all(x in out for x in ("(1, ", "(2, ", "NULL", "'2026-01-02'", "NOW()")), out)
check("…an unknown column (note) stays readable", "'called back'" in out, out)
out = mask("INSERT INTO `members` (`name`, `phone`) VALUES\n  ('鈴木花子', '090-1234-5678'),\n  ('박지호', '010-2345-6789');\nSELECT 1;")
check("rows on the next lines keep their columns", "鈴木花子" not in out and "박지호" not in out, out)
check("…and the statement after it is left alone", out.endswith("SELECT 1;"), out)
out = mask("INSERT INTO t (customer_name) VALUES ('O''Brien-Kowalczyk');")
check("a quote doubled inside a value", "O''Brien" not in out and "Kowalczyk" not in out, out)
out = mask("INSERT INTO 고객 (이름, 전화번호) VALUES ('최유진', '010-9876-5432');")
check("column names in Korean", "최유진" not in out, out)
for sql in ("INSERT INTO settings (key, value) VALUES ('theme', 'dark');",
            "INSERT INTO jobs (status, queue) VALUES ('pending', 'default');",
            "INSERT INTO users (name) VALUES ('admin');",
            "INSERT INTO products (title, price) VALUES ('Blue Mug', 12.5);",
            "cursor.execute(\"INSERT INTO logs (level, message) VALUES (%s, %s)\", (lvl, msg))"):
    check(f"left readable: {sql[:50]}", mask(sql) == sql, mask(sql))
out = mask("INSERT INTO customers VALUES ('김서윤', 'x');")
check("without a column list nothing is known about the values (left to the other checks)", "'x'" in out, out)
print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
