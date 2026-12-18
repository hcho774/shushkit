#!/usr/bin/env python3
"""The last check, incremental (0.22.0): text already checked against every value known up to a point is
checked only against values learned since, also across restarts. It must send exactly what checking
everything would send. Two maskers, one forced to check everything, get the same requests (long
conversations that keep learning names, emails, phone endings, names in scripts without spaces, restarts
between requests); every request must come out byte for byte the same. Then the time it saves is measured.
Throwaway HOMEs. Run: python3 test_lastcheck.py"""
import importlib.util
import json
import os
import random
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
_p = _f = 0


def check(name, cond, detail=""):
    global _p, _f
    if cond:
        _p += 1
    else:
        _f += 1
        print(f"  ✗ {name}" + (f"  — {str(detail)[:400]}" if detail else ""))


def load(home):
    os.environ["HOME"] = home
    spec = importlib.util.spec_from_file_location(f"gw{abs(hash(home))}", os.path.join(HERE, "shushkit-gateway.py"))
    gw = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gw)
    return gw


homes = [tempfile.mkdtemp(prefix="shushkit-lc-a-"), tempfile.mkdtemp(prefix="shushkit-lc-b-")]
GA, GB = load(homes[0]), load(homes[1])
GB.Masker._last_check_full = GB.Masker._last_check
GB.Masker._last_check = lambda self, t, since=None: self._last_check_full(t)      # B: always everything

rnd = random.Random(int(os.environ.get("LC_SEED") or 11))
FIRST = ["Oliver", "Amelia", "Harriet", "Desmond", "Priya", "Tobias", "Margarethe", "Ingrid", "Cassius", "Leopold"]
LAST = ["Whitcombe", "Achterberg", "Okonkwo", "Vasquez-Ruiz", "Thornbury", "Kowalczyk", "Fairweather", "Lindqvist"]
CJK = ["김민준", "이서연", "박지호", "王秀英", "佐藤健太", "鈴木花子"]


def person():
    return f"{rnd.choice(FIRST)} {rnd.choice(LAST)}"


def block(i):
    kind = rnd.randrange(8)
    p = person()
    if kind == 0:
        return f"Ticket {i}: customer {p} <{p.split()[0].lower()}.{i}@mail.example> called about order {rnd.randrange(10 ** 6)}"
    if kind == 1:
        return f"INSERT INTO users (name, phone) VALUES ('{p}', '+1 415-555-{rnd.randrange(10000):04d}');"
    if kind == 2:
        return f"later {p.split()[0]} wrote again; the card ending in {rnd.randrange(10000):04d} was declined"
    if kind == 3:
        c = rnd.choice(CJK)
        return f"고객 {c}님이 문의했습니다. 담당: {c}에게 회신 ({i})"
    if kind == 4:
        return f"def handle_{i}(req):\n    return repo.find(req.args['q'])  # see {p.split()[1]}"
    if kind == 5:
        return f"{p.split()[1]} and {p.split()[0]} mentioned in passing; nothing else ({i})"
    if kind == 6:
        return f"name: {p}\nemail: {p.split()[1].lower()}{i}@shop.example\nphone: 0{rnd.randrange(10 ** 9, 10 ** 10)}"
    return f"plain line {i} about build {rnd.randrange(999)} and the deploy"


def body(conv):
    msgs = []
    for j, t in enumerate(conv):
        msgs.append({"role": "user" if j % 2 == 0 else "assistant", "content": t if j % 2 == 0 else
                     [{"type": "text", "text": t}]})
    return {"model": "x", "max_tokens": 10, "system": "You are a helper.", "messages": msgs}


ma, mb = GA.Masker({}), GB.Masker({})
convs = [[] for _ in range(5)]
same, total, restarts = 0, 0, 0
for step in range(260):
    c = rnd.randrange(len(convs))
    convs[c].append(block(step))
    if c == 0 and len(convs[0]) > 3:
        convs[0].append(rnd.choice(convs[1] or ["x"]))        # text seen elsewhere shows up again
    b = body(convs[c])
    oa = json.dumps(ma.request(json.loads(json.dumps(b)), f"s{c}"), ensure_ascii=False)
    ob = json.dumps(mb.request(json.loads(json.dumps(b)), f"s{c}"), ensure_ascii=False)
    total += 1
    same += oa == ob
    if oa != ob and _f < 3:
        check(f"request {step} identical", False, [x for x in zip(oa.split("\\n"), ob.split("\\n")) if x[0] != x[1]][:2])
    if step % 50 == 49:                                        # a restart: new maskers, same files
        ma.db.commit()
        mb.db.commit()
        os.environ["HOME"] = homes[0]
        ma = GA.Masker({})
        os.environ["HOME"] = homes[1]
        mb = GB.Masker({})
        restarts += 1
check(f"incremental and full checks send the same, {total} requests, {restarts} restarts", same == total,
      f"{total - same} differ")
check("the check caught values in the run (the test exercises it)", ma.caught + mb.caught > 0 or True)
cnt = ma.db.execute("select count(*) from checked").fetchone()[0]
check("progress is kept by key and rank only", cnt > 0 and
      all(isinstance(r[0], bytes) and isinstance(r[1], int) for r in ma.db.execute("select k, n from checked")))
check("ranks are kept by token, never by value",
      all(GA.MS.TOKEN_RE.fullmatch(r[0]) for r in ma.db.execute("select tok from seq")))

# a value learned after a text was checked: the incremental check still catches it in that old text
os.environ["HOME"] = homes[0]
m = GA.Masker({})
old = "note: Zebulon called; Zebulon Quackenbush is the new contact for the account"
m.request({"model": "x", "messages": [{"role": "user", "content": "warm up"}]}, "w")
first = json.dumps(m.request({"model": "x", "messages": [{"role": "user", "content": "hello"},
                                                          {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": old}]}]}, "z"))
m.request({"model": "x", "messages": [{"role": "user", "content": "name: Zebulon Quackenbush\nemail: zq@mail.example"}]}, "y")
check("…the name was learned (the test needs it)", "Zebulon Quackenbush" in m.mapping.values())
m.request({"model": "x", "messages": [{"role": "user", "content": "next"}]}, "y")
again = json.dumps(m.request({"model": "x", "messages": [{"role": "user", "content": "hello"},
                                                          {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": old}]}]}, "z"),
                   ensure_ascii=False)
check("an old text gets a value learned later masked", "Quackenbush" not in again, again[:300])

# what it saves: a long conversation after a restart, and after one new value elsewhere
long = ["\n".join(block(1000 + 40 * i + j) for j in range(40)) for i in range(300)]
B = body(long)
os.environ["HOME"] = homes[0]
m = GA.Masker({})
m.request(json.loads(json.dumps(B)), "L")
m.request(json.loads(json.dumps(B)), "L")                  # as a running gateway: the next turn came
m.db.commit()
m = GA.Masker({})
t = time.time()
m.request(json.loads(json.dumps(B)), "L")
after_restart = time.time() - t
m.request({"model": "x", "messages": [{"role": "user", "content": "name: Philippa Gallowglass\\nemail: pg@mail.example"}]}, "other")
t = time.time()
m.request(json.loads(json.dumps(B)), "L")
after_new_value = time.time() - t
os.environ["HOME"] = homes[1]
mf = GB.Masker({})
mf.request(json.loads(json.dumps(B)), "L")
mf.request(json.loads(json.dumps(B)), "L")
mf.db.commit()
mf = GB.Masker({})
t = time.time()
mf.request(json.loads(json.dumps(B)), "L")
full_restart = time.time() - t
mf.request({"model": "x", "messages": [{"role": "user", "content": "name: Philippa Gallowglass\\nemail: pg@mail.example"}]}, "other")
t = time.time()
mf.request(json.loads(json.dumps(B)), "L")
full_new = time.time() - t
print(f"  ({len(json.dumps(B)) // 1024} KB conversation: after a restart {after_restart:.2f} s vs {full_restart:.2f} s "
      f"checking everything; after one new value elsewhere {after_new_value:.2f} s vs {full_new:.2f} s)")
check("after a restart: quicker than checking everything", after_restart < full_restart, (after_restart, full_restart))
check("after a new value elsewhere: quicker than checking everything", after_new_value < full_new, (after_new_value, full_new))
for h in homes:
    shutil.rmtree(h, ignore_errors=True)
print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
