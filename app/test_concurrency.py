#!/usr/bin/env python3
"""Masking under concurrency (0.26.0, 0.27.0): what a request does besides masking its texts (reading and writing the
map file, keeping the record) no longer holds the masker; requests take turns on it in the order they came
(_TurnLock). That must not change what is sent. Some seeds go further and hand the masker over between
requests on every text, the hardest case for the shared map, memo and database.

Proof, for several seeds: many conversations send requests at once from their own threads, with gateway
restarts between rounds. Every text the masker handled is recorded in the order it really handled them. A
second masker (the engine given in REF_APP, e.g. the previous release with its single lock, or else this one)
then gets the same texts one by one in that order, with the same restarts; every text must come out byte for
byte the same, and the map, the memo, the learned values and the last check's progress must end up the same.
Also checked on the concurrent run itself: one token per value everywhere, every token a request carries was on
disk in the map before the request returned, no lost writes from the model's words written while requests
are masked, a sound database. Then the lock itself. Throwaway HOMEs. Run: python3 test_concurrency.py"""
import importlib.util
import json
import os
import random
import re
import shutil
import sqlite3
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REF = os.environ.get("REF_APP") or HERE
SEEDS = [int(x) for x in (os.environ.get("CC_SEEDS") or "3,17,41").split(",")]
_p = _f = 0
TOKEN = re.compile(r"⟦[A-Z]+(?:-[A-Z]+)*-[0-9a-f]{8}⟧")


def check(name, cond, detail=""):
    global _p, _f
    if cond:
        _p += 1
    else:
        _f += 1
        print(f"  ✗ {name}" + (f"  — {str(detail)[:400]}" if detail else ""))


def load(home, app):
    os.environ["HOME"] = home
    os.makedirs(os.path.join(home, ".shushkit"), mode=0o700, exist_ok=True)
    with open(os.path.join(home, ".shushkit", "key"), "w") as f:
        f.write("5a" * 32)                               # the same key in both homes: the same tokens
    spec = importlib.util.spec_from_file_location(f"gw{abs(hash((home, app)))}", os.path.join(app, "shushkit-gateway.py"))
    gw = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gw)
    return gw


FIRST = ["Orsolya", "Bertrand", "Ysolde", "Kasimir", "Philippa", "Anselm", "Rosalind", "Evander", "Thessaly", "Corwin"]
LAST = ["Gauthier-Brun", "Moerdijk", "Halvorsen", "Pennywhistle", "Szczepanik", "Abernathy", "Okafor", "Wexley"]
CJK = ["최유나", "한도윤", "陳美玲", "山田太郎", "윤서아"]


def make(rnd):
    people = [f"{rnd.choice(FIRST)} {rnd.choice(LAST)}" for _ in range(14)]

    def block(i):
        p = rnd.choice(people)
        a, b = p.split(" ", 1)
        mail = f"{a.lower()}.{b.lower()}{rnd.randrange(9)}@post.example"
        kind = rnd.randrange(9)
        if kind == 0:
            return f"Ticket {i}: customer {p} <{mail}> wrote about order {rnd.randrange(10 ** 6)}"
        if kind == 1:
            return f"INSERT INTO people (full_name, phone) VALUES ('{p}', '+1 415 555 {rnd.randrange(10 ** 4):04d}');"
        if kind == 2:
            return "\n".join(f"{i:05d} INFO login ok user={rnd.choice([mail, 'svc-batch'])} took {rnd.randrange(900)}ms"
                             for _ in range(rnd.randrange(3, 30)))
        if kind == 3:
            return f"Please ask {p} whether the migration can run tonight."
        if kind == 4:
            return json.dumps({"id": i, "name": p, "email": mail, "plan": rnd.choice(["pro", "team"])}, indent=1)
        if kind == 5:
            return f"담당자: {rnd.choice(CJK)} 님, 연락처 010-{rnd.randrange(10 ** 4):04d}-{rnd.randrange(10 ** 4):04d}"
        if kind == 6:
            return f"def step_{i}(x):\n    return x * {rnd.randrange(99)}  # nothing personal here"
        if kind == 7:
            return f"cc {a} {b}"                         # a name on its own: known only once learned elsewhere
        return f"{a}'s notes, line {i}: " + " ".join(rnd.choice(["ok", "retry", "done", b]) for _ in range(12))
    return block


class Conv:
    def __init__(self, name, block, rnd):
        self.name, self.block, self.rnd = name, block, rnd
        self.msgs = [{"role": "user", "content": f"Conversation {name}: help me with these records."}]

    def turn(self):
        i = len(self.msgs)
        self.msgs.append({"role": "assistant", "content": [{"type": "tool_use", "id": f"{self.name}-{i}", "name": "Bash",
                                                            "input": {"command": f"cat records/{i}.txt"}}]})
        self.msgs.append({"role": "user", "content": [{"type": "tool_result", "tool_use_id": f"{self.name}-{i}",
                                                       "content": "\n\n".join(self.block(i * 10 + j) for j in range(self.rnd.randrange(1, 4)))}]})

    def body(self):
        return {"model": "m", "max_tokens": 10, "messages": json.loads(json.dumps(self.msgs)),
                "system": [{"type": "text", "text": "You are a coding assistant."}],
                "tools": [{"name": "Bash", "description": "Run a shell command.", "input_schema": {"type": "object"}}]}


def tables(home):
    db = sqlite3.connect(os.path.join(home, "gw.db"))
    out = {t: set(db.execute(q)) for t, q in (("memo", "select k, v from memo"), ("known", "select tok, fp from known"),
                                               ("seq", "select i, tok from seq"), ("checked", "select k, n from checked"))}
    out["integrity"] = db.execute("pragma integrity_check").fetchone()[0]
    db.close()
    return out


def read_map(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def run_seed(seed, convs_n=8, rounds=3, turns=3, slice_s=None):
    rnd = random.Random(seed)
    block = make(rnd)
    home_c, home_r = tempfile.mkdtemp(prefix="shushkit-cc-"), tempfile.mkdtemp(prefix="shushkit-cc-ref-")
    GC = load(home_c, HERE)
    if slice_s is not None:                              # the hardest case for the shared state: requests not
        GC._TurnLock.SLICE = slice_s                     # one at a time, but handed over on every text
        GC.Masker.WHOLE = False
    where = threading.local()
    convs = [Conv(f"c{seed}-{i}", block, random.Random(seed * 100 + i)) for i in range(convs_n)]
    # what each conversation will send, decided before any thread starts (threads must not share the generator)
    plan = []
    for r in range(rounds):
        bodies = {}
        for c in convs:
            bodies[c.name] = []
            for _ in range(turns):
                c.turn()
                bodies[c.name].append(c.body())
        plan.append(bodies)

    log, outs, missing, errors = [], [], [], []

    class Rec(GC.Masker):
        def _text(self, t):
            got = super()._text(t)
            log[-1].append(("text", t, got, getattr(where, "req", None)))     # under the lock: the real order
            return got

        def _merge_map(self, raw, now):                  # what a request found in the map file, and when
            with self.lock:
                super()._merge_map(raw, now)
                log[-1].append(("map", raw, None, getattr(where, "req", None)))

    for r in range(rounds):
        log.append([])
        m = Rec({}, path=os.path.join(home_c, "gw.db"))
        go = threading.Barrier(convs_n)

        def one(name):
            go.wait()
            for k, body in enumerate(plan[r][name]):
                where.req = (name, k)
                try:
                    out = m.request(body, name)
                except Exception as e:                   # noqa: BLE001 - reported, the test fails
                    errors.append(repr(e))
                    return
                outs.append(out)
                toks = set(TOKEN.findall(json.dumps(out, ensure_ascii=False)))
                on_disk = read_map(m.map_path) if toks else {}
                missing.extend(t for t in toks if t not in on_disk)
        ths = [threading.Thread(target=one, args=(c.name,)) for c in convs]
        for th in ths:
            th.start()
        for th in ths:
            th.join()
        m.db.close()                                     # a restart
    check(f"seed {seed}: no request failed", not errors, errors[:3])
    check(f"seed {seed}: every token a request carried was in the map on disk when it returned", not missing,
          f"{len(missing)} missing")
    cut = 0                                              # requests whose texts others' texts came between
    for lg in log:
        last = {}
        for i, x in enumerate(lg):
            if x[3] in last and last[x[3]] != i - 1:
                cut += 1
            last[x[3]] = i
    if slice_s == 0:                                     # handed over on every text: they must have interleaved
        check(f"seed {seed}: requests really interleaved ({cut} times)", cut > 0)

    # the reference: the same texts, one at a time, in the order the concurrent masker handled them
    GR = load(home_r, REF)
    diffs, n, map_c, map_r = [], 0, m.map_path, None
    for r in range(rounds):
        ref = GR.Masker({}, path=os.path.join(home_r, "gw.db"))
        map_r = ref.map_path
        for kind, t, got, _ in log[r]:
            if kind == "map":                            # the same file contents, read at the same point
                with open(ref.map_path, "w", encoding="utf-8") as f:
                    json.dump(t, f)
                ref.map_seen = None
                ref.refresh_map()
                continue
            n += 1
            want = ref.text(t)
            if want != got:
                diffs.append((r, len(t)))
        ref.db.commit()
        if len(ref.mapping) != ref.saved:
            GR.MS._save_map(ref.map_path, ref.mapping)
        ref.db.close()
    check(f"seed {seed}: {n} texts masked concurrently, each byte for byte what the reference engine sends", not diffs,
          f"{len(diffs)} differ, first {diffs[:3]}")
    a, b = tables(home_c), tables(home_r)
    check(f"seed {seed}: database sound", a["integrity"] == "ok", a["integrity"])
    for t in ("memo", "known", "seq", "checked"):
        check(f"seed {seed}: the same {t} rows as the reference", a[t] == b[t], f"{len(a[t] ^ b[t])} differ")
    mc, mr = read_map(map_c), read_map(map_r)
    check(f"seed {seed}: the same map as the reference ({len(mc)} values)", mc == mr, f"{len(set(mc.items()) ^ set(mr.items()))} differ")
    by_value = {}
    for tok, v in mc.items():
        by_value.setdefault(v, set()).add(tok)
    used = set(TOKEN.findall(json.dumps(outs, ensure_ascii=False)))
    two = [v for v, ts in by_value.items() if len(ts & used) > 1]
    check(f"seed {seed}: one token per value in everything sent", not two, f"{len(two)} values with two tokens")
    check(f"seed {seed}: every token sent is in the map", used <= set(mc), f"{len(used - set(mc))} not")

    # settled: the next turn resends every conversation; both send exactly the same
    m = GC.Masker({}, path=os.path.join(home_c, "gw.db"))
    ref = GR.Masker({}, path=os.path.join(home_r, "gw.db"))
    same = all(json.dumps(m.request(c.body(), c.name)) == json.dumps(ref.request(c.body(), c.name)) for c in convs)
    check(f"seed {seed}: the next turn of every conversation is the same with both", same)
    m.db.close()
    ref.db.close()
    shutil.rmtree(home_c, ignore_errors=True)
    shutil.rmtree(home_r, ignore_errors=True)


def model_words():
    """The model's words (remember_model, from replies streaming back) written while requests are masked:
    none may be lost."""
    home = tempfile.mkdtemp(prefix="shushkit-cc-mw-")
    G = load(home, HERE)
    m = G.Masker({}, path=os.path.join(home, "gw.db"))
    rnd = random.Random(5)
    block = make(rnd)
    convs = [Conv(f"mw{i}", block, random.Random(i)) for i in range(4)]
    for c in convs:
        for _ in range(4):
            c.turn()
    stop = threading.Event()

    def masking(c):
        while not stop.is_set():
            m.request(c.body(), c.name)

    def writing(k):
        for i in range(300):
            m.remember_model("text", f"reply {k}-{i}: done with step {i}")
    ms = [threading.Thread(target=masking, args=(c,)) for c in convs]
    ws = [threading.Thread(target=writing, args=(k,)) for k in range(4)]
    for th in ms + ws:
        th.start()
    for th in ws:
        th.join()
    stop.set()
    for th in ms:
        th.join()
    deadline = time.time() + 10
    while (m.pending or m.flushing) and time.time() < deadline:
        time.sleep(0.05)
    m.request(convs[0].body(), "mw0")                    # flushes anything still queued
    lost = sum(1 for k in range(4) for i in range(300) if not m._from_model("text", f"reply {k}-{i}: done with step {i}"))
    check("the model's words written while 4 conversations are masked: none lost (1200)", lost == 0, f"{lost} lost")
    m.db.close()
    m2 = G.Masker({}, path=os.path.join(home, "gw.db"))
    lost = sum(1 for k in range(4) for i in range(300) if not m2._from_model("text", f"reply {k}-{i}: done with step {i}"))
    check("... and all still there after a restart", lost == 0, f"{lost} lost")
    m2.db.close()
    shutil.rmtree(home, ignore_errors=True)


def queues_once(app=HERE):
    """0.27.0: a request takes its turn on the masker once. Every other time it queues is a whole turn of each
    request ahead of it again (0.26.0 queued up to three times: the model's words, its texts, the commit)."""
    home = tempfile.mkdtemp(prefix="shushkit-cc-q1-")
    G = load(home, app)
    per = {}

    class Counting(G._TurnLock):
        def acquire(self, blocking=True):
            if self._owner != threading.get_ident():     # a new turn, not a nested one
                per[threading.get_ident()] = per.get(threading.get_ident(), 0) + 1
            return super().acquire(blocking)
    m = G.Masker({}, path=os.path.join(home, "gw.db"))
    m.lock = Counting()
    rnd = random.Random(9)
    block = make(rnd)
    convs = [Conv(f"q{i}", block, random.Random(90 + i)) for i in range(4)]
    counts = []

    def one(c):
        for _ in range(3):
            c.turn()
            per.pop(threading.get_ident(), None)
            m.request(c.body(), c.name)
            counts.append(per.get(threading.get_ident(), 0))
    m.remember_model("text", "a word the model wrote")    # something to write first, as after a reply
    with open(m.map_path, "w", encoding="utf-8") as f:   # and a map file another masker changed
        json.dump({}, f)
    m.map_seen = None
    ths = [threading.Thread(target=one, args=(c,)) for c in convs]
    for th in ths:
        th.start()
    for th in ths:
        th.join()
    m.db.close()
    shutil.rmtree(home, ignore_errors=True)
    return counts


def the_lock():
    home = tempfile.mkdtemp(prefix="shushkit-cc-lk-")
    G = load(home, HERE)
    L = G._TurnLock()
    with L:
        with L:
            check("reentrant", L._depth == 2)
    check("released fully", L._owner is None and L._depth == 0)
    try:
        L.release()
        check("releasing a lock not held raises", False)
    except RuntimeError:
        check("releasing a lock not held raises", True)
    # a request masking many texts in a row; a small one arriving meanwhile gets a turn after about one slice
    got, hold = {}, threading.Event()

    def busy():
        t0 = time.time()
        while time.time() - t0 < 1.0:
            with L:
                x = time.time()
                while time.time() - x < 0.002:          # one text: 2 ms of work
                    pass
            hold.set()

    def small():
        hold.wait()
        t = time.time()
        with L:
            got["wait"] = time.time() - t
    a, b = threading.Thread(target=busy), threading.Thread(target=small)
    a.start(), b.start()
    a.join(), b.join()
    check("a small request waits about one slice, not for the whole busy one (1 s)", got.get("wait", 9) < 0.4, got)
    # the one holding it keeps it within its slice: no hand-over on every text when nobody waits
    t = time.time()
    for _ in range(20000):
        with L:
            pass
    check("uncontended: cheap (20,000 turns under 0.5 s)", time.time() - t < 0.5, time.time() - t)
    # non-blocking: only when free
    ev, done = threading.Event(), threading.Event()

    def holder():
        with L:
            ev.set()
            done.wait()
    th = threading.Thread(target=holder)
    th.start()
    ev.wait()
    check("acquire(blocking=False) while another holds it: no", L.acquire(blocking=False) is False)
    done.set()
    th.join()
    check("acquire(blocking=False) when free: yes", L.acquire(blocking=False) is True)
    L.release()
    # many threads, a counter only changed under the lock: nothing torn
    box = {"n": 0}

    def inc():
        for _ in range(2000):
            with L:
                v = box["n"]
                if _ % 97 == 0:
                    time.sleep(0)
                box["n"] = v + 1
    ths = [threading.Thread(target=inc) for _ in range(8)]
    for th in ths:
        th.start()
    for th in ths:
        th.join()
    check("8 threads x 2000 increments under it: 16000", box["n"] == 16000, box["n"])
    shutil.rmtree(home, ignore_errors=True)


t0 = time.time()
print(f"reference engine: {'this one' if REF == HERE else REF}")
for i, s in enumerate(SEEDS):                            # CC_WHOLE=1: every seed one request at a time
    run_seed(s, slice_s=None if i == 0 or os.environ.get("CC_WHOLE") else 0)
q = queues_once()
check(f"each request queued for the masker once ({len(q)} requests, 4 at a time)", q and set(q) == {1}, q)
model_words()
the_lock()
print(f"test_concurrency: {_p} passed, {_f} failed ({time.time() - t0:.0f} s)")
sys.exit(1 if _f else 0)
