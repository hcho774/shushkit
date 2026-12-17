#!/usr/bin/env python3
"""Decoys: made-up people the owner plants to measure the miss rate. They are created and printed locally,
never put in the map or any detector list, and the gateway records only whether each one went out masked or
in the clear (id, kind, where; no surrounding text). Throwaway HOME. Run: python3 test_decoy.py"""
import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
home = tempfile.mkdtemp(prefix="shushkit-decoy-")
os.environ["HOME"] = home
SK = os.path.join(home, ".shushkit")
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


def cli(*a):
    return subprocess.run([sys.executable, os.path.join(HERE, "shushkit-gateway.py"), *a], capture_output=True, text=True,
                          env=dict(os.environ, HOME=home), timeout=120)


o = cli("decoy", "new", "12")
check("decoy new", o.returncode == 0, o.stdout + o.stderr)
path = os.path.join(SK, "decoys.json")
D = json.load(open(path))
check("decoys stored privately (0600)", stat.S_IMODE(os.stat(path).st_mode) == 0o600)
people = D["people"]
check("12 people", len(people) == 12, len(people))
kinds = {k for p in people for k in p if k not in ("id", "lang")}
check("names, emails, phones, addresses, ids, cards", {"name", "email", "phone", "address", "ssn", "card"} <= kinds, kinds)
check("names in several languages", len({p["lang"] for p in people}) >= 3, {p["lang"] for p in people})
check("emails on the reserved .example domain", all(re.search(r"@\w+\.example$", p["email"]) for p in people))
check("phones in the 555-0100..0199 fiction range", all(re.search(r"555-01\d\d$", p["phone"]) for p in people))
check("SSN-like ids in the advertising range 987-65-432x", all(re.fullmatch(r"987-65-432\d", p["ssn"]) for p in people))
check("card numbers are published test numbers", all(p["card"].replace(" ", "") in GW.DECOY_CARDS for p in people))
mp = os.path.join(SK, "stream-map.json")
check("decoys are not put in the map", not os.path.exists(mp) or not any(p["email"] in open(mp).read() for p in people))

for fmt in ("sql", "csv", "json", "log"):
    o = cli("decoy", "print", "--format", fmt)
    check(f"print as {fmt}", o.returncode == 0 and all(p["email"] in o.stdout for p in people), o.stdout[:200] + o.stderr)
check("sql looks like inserts", "INSERT INTO" in cli("decoy", "print", "--format", "sql").stdout)

# the gateway: what went out masked or in the clear, by kind and path
m = GW.Masker({}, identity=[])
p0, p1 = people[0], people[1]
csv = cli("decoy", "print", "--format", "csv").stdout
body = {"model": "claude-x", "messages": [
    {"role": "user", "content": f"Please look at the order for {p1['name'].split()[0]} tomorrow."},
    {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "tail app.log"}},
                                      {"type": "tool_use", "id": "t2", "name": "mcp__db__query", "input": {"sql": "select 1"}}]},
    {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1",
                                  "content": f"2026-01-05 INFO booking customer=\"{p0['name']}\" email={p0['email']} tel {p0['phone']}"},
                                 {"type": "tool_result", "tool_use_id": "t2", "content": csv}]}]}
out = m.request(body, "sess-1")
events = [json.loads(l) for l in open(os.path.join(SK, "decoy.jsonl"))]
check("events recorded", events, events)
check("no surrounding text in the events", all(set(e) <= {"t", "id", "kind", "outcome", "path", "tool", "project", "session"} for e in events), events[:2])
masked = [e for e in events if e["outcome"] == "masked"]
check("decoys masked in a log line are counted as masked, path log", any(e["path"] == "log" and e["id"] == p0["id"] and e["kind"] == "email" for e in masked))
check("decoys in an MCP result are counted under MCP", any(e["path"] == "MCP" for e in events))
sent = json.dumps(out)
missed = [e for e in events if e["outcome"] == "missed"]
check("a miss is a decoy value that went out in clear", all(next(p for p in people if p["id"] == e["id"])[e["kind"]] in sent or e["kind"] == "name" for e in missed))
before = len(events)
m.request(body, "sess-1")
check("the same text again counts again (each request is an outcome)", len(open(os.path.join(SK, "decoy.jsonl")).read().splitlines()) > before)
GW.summarize()
R = GW.report_data(days=7)
d = R["decoys"]
check("report: seen, masked, missed", d["seen"] == d["masked"] + d["missed"] and d["seen"] > 0, d)
check("report: rate by kind and by path", d["by_kind"] and d["by_path"], d)
html = open(GW.report_html(days=7), encoding="utf-8").read()
check("report page has the decoy section and its caveat", "decoy" in html.lower() and "only what you planted" in html.lower())
check("no decoy value on the page", not any(p[k] in html for p in people for k in ("name", "email", "phone")))

spec2 = importlib.util.spec_from_file_location("mcp", os.path.join(HERE, "shushkit-mcp.py"))
MCP = importlib.util.module_from_spec(spec2)
spec2.loader.exec_module(MCP)
n0 = len(open(os.path.join(SK, "decoy.jsonl")).read().splitlines())
MCP._record("Cursor · db", "tools/call", "rows: " + people[2]["email"] + " " + GW.MS._digest(people[3]["email"]))
ev = [json.loads(l) for l in open(os.path.join(SK, "decoy.jsonl")).read().splitlines()[n0:]]
check("MCP proxy: missed and masked decoys recorded under MCP",
      {(e["id"], e["outcome"], e["path"]) for e in ev} == {(people[2]["id"], "missed", "MCP"), (people[3]["id"], "masked", "MCP")}, ev)
o = cli("decoy", "remove")
check("decoy remove deletes them", o.returncode == 0 and not os.path.exists(path))
print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
