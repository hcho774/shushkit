#!/usr/bin/env python3
"""The daily recheck: it re-reads what was sent since the last run with everything known now, finds values that
went out in the clear, and from then on the last check masks the ones that look like a person; it records counts
only. The service runs it once a day when the gateway is idle. Throwaway HOME. Run: python3 test_recheck.py"""
import importlib.util
import json
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
home = tempfile.mkdtemp(prefix="shushkit-recheck-")
os.environ["HOME"] = home
SK = os.path.join(home, ".shushkit")
os.makedirs(SK)
spec = importlib.util.spec_from_file_location("gw", os.path.join(HERE, "shushkit-gateway.py"))
GW = importlib.util.module_from_spec(spec)
spec.loader.exec_module(GW)
MS = GW.MS
_p = _f = 0


def check(name, cond, detail=""):
    global _p, _f
    if cond:
        _p += 1
    else:
        _f += 1
        print(f"  ✗ {name}" + (f"  — {str(detail)[:300]}" if detail else ""))


mp, rev = {}, {}
PERSON, IDENT, WORD = "Vexmoorian", "orderListV2", "Harbor"
toks = {v: MS._tok(v, mp, rev) for v in (PERSON, IDENT, WORD)}
json.dump(mp, open(os.path.join(SK, "stream-map.json"), "w"))
now = int(time.time())
rows = [
    {"t": now - 3000, "conv": "c1", "model": "m", "turn": 1, "blocks": [
        {"role": "tool result", "text": f"note: {PERSON} called about {IDENT}; the {WORD} office"}]},
    {"t": now - 2000, "conv": "c1", "model": "m", "turn": 2, "blocks": [
        {"role": "tool result", "text": f"customer={toks[PERSON]} ref={toks[IDENT]} site={toks[WORD]} "
                                        "id 3f2a9c1e-7b4d-4e2a-9f11-0c5d8e7a6b21"}]},
    {"t": now - 1000, "conv": "c2", "model": "m", "turn": 1, "blocks": [
        {"role": "assistant (tool call)", "text": json.dumps({"command": f"grep {PERSON} log"})},
        {"role": "tool result", "text": f"{PERSON} again"}]},
]
with open(os.path.join(SK, "sent.jsonl"), "w") as f:
    f.write("".join(json.dumps(r) + "\n" for r in rows))

r = GW.recheck()
check("found the values that went out in the clear", r["found"] == 3, r)
check("a person-like value is masked from now on", r["promoted"] == 1, r)
check("identifiers and ordinary words are not", r["by_shape"].get("identifier-like") == 1 and r["by_shape"].get("dictionary word") == 1, r)
check("what level 5 would also mask is counted, not added", r["level5_more"] >= 1, r)
rk = open(os.path.join(SK, "recheck.json")).read()
check("only tokens are kept (no values)", PERSON not in rk and toks[PERSON] in rk, rk[:200])
m0 = GW.Masker({}, identity=[])
check("off by default: the last check doesn't use it", PERSON in m0.text(f"Mail from {PERSON} now"))
m0.db.commit()
m0.db.close()
m = GW.Masker({"recheck_mask": True}, identity=[])
out = m.text(f"Ticket from {PERSON} today")
check("the last check masks it from now on, a single word", PERSON not in out, out)
check("…an identifier isn't spread", IDENT in m.text(f"see {IDENT} in the code"))
GW.summarize()
summ = [json.loads(l) for l in open(os.path.join(SK, "summary.jsonl"))]
check("counts in the summary log", any(x.get("recheck") for x in summ), summ[-1])
R = GW.report_data(days=7)
check("the report shows them", R["recheck"]["found"] == 3 and R["recheck"]["promoted"] == 1, R.get("recheck"))
html = open(GW.report_html(days=7), encoding="utf-8").read()
check("the report page says: found late by the recheck", "found late by the recheck" in html.lower() and PERSON not in html)
r2 = GW.recheck()
check("a second run looks only at what is new", r2["requests"] == 0, r2)

# when the service runs it
due = GW._recheck_due
D = 86400
check("due: a day since the last run", due(now - D - 60, now))
check("not due: ran today", not due(now - 3600, now))
check("due on a machine that is never idle (it runs in the background)", due(now - D - 60, now, idle=0, load=120))
check("due when it never ran", due(None, now))
bg = GW._background(["python3", "x", "recheck"])
check("runs at the lowest priority", bg[-3:] == ["python3", "x", "recheck"] and "19" in bg and
      ("/usr/sbin/taskpolicy" in bg) == (sys.platform == "darwin" and os.path.exists("/usr/sbin/taskpolicy")), bg)
# 0.26.0: a recheck while the gateway runs: what it promotes is masked from the next request on, in old texts too
LATE = "Quorvathian"
MS._tok(LATE, mp, rev)
merged = {**json.load(open(m.map_path)), **mp}
json.dump(merged, open(m.map_path, "w"))
body = {"model": "m", "max_tokens": 5, "messages": [{"role": "user", "content": f"Earlier: {LATE} phoned twice"}]}
out1 = json.dumps(m.request(json.loads(json.dumps(body))))
check("(before the recheck: still sent as it is)", LATE in out1, out1)
with open(os.path.join(SK, "sent.jsonl"), "a") as f:
    f.write(json.dumps({"t": now - 10, "conv": "c3", "model": "m", "turn": 1,
                        "blocks": [{"role": "tool result", "text": f"caller {LATE} again"}]}) + "\n")
time.sleep(0.01)
r3 = GW.recheck()
check("(the recheck promotes it)", r3["promoted"] == 1, r3)
out2 = json.dumps(m.request(json.loads(json.dumps(body))))
check("recheck_mask on: the running gateway masks it from the next request, in an old text too", LATE not in out2, out2)
print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
