#!/usr/bin/env python3
"""What is remembered (0.27.0): masked texts are keyed by the settings that change how a text is masked, never by
the others. Turning the front on, or any setting known to have nothing to do with masking, must not mask every
open conversation again; any other setting, including one this release doesn't know, must.

Each setting both ways: a conversation is masked, the setting changes (and changes again), the same conversation
is sent again; count the texts masked from scratch. Settings unrelated to masking: none, and the same bytes out.
Masking settings: every text again. Then the step from 0.26.0 (REL026: its app folder; skipped without it),
whose key held every setting: a database it wrote with the front on is taken over by this release without
masking anything again, with the same output, the same learned values and the last check's progress. And the
gateway keeps its masker when only such a setting changes. Throwaway HOMEs. Run: python3 test_memo_settings.py"""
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
        print(f"  ✗ {name}" + (f"  — {str(detail)[:300]}" if detail else ""))


def load(home, app=HERE):
    os.environ["HOME"] = home
    os.makedirs(os.path.join(home, ".shushkit"), mode=0o700, exist_ok=True)
    with open(os.path.join(home, ".shushkit", "key"), "w") as f:
        f.write("3c" * 32)
    spec = importlib.util.spec_from_file_location(f"gw{abs(hash((home, app)))}", os.path.join(app, "shushkit-gateway.py"))
    gw = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gw)
    return gw


FIRST = ["Orsolya", "Bertrand", "Ysolde", "Kasimir", "Philippa", "Anselm"]
LAST = ["Gauthier-Brun", "Moerdijk", "Halvorsen", "Pennywhistle", "Szczepanik"]


def conversation(seed=4, turns=12):
    rnd = random.Random(seed)
    msgs = [{"role": "user", "content": "Help me with these records."}]
    for i in range(turns):
        p = f"{rnd.choice(FIRST)} {rnd.choice(LAST)}"
        a, b = p.split(" ", 1)
        text = rnd.choice([f"Ticket {i}: customer {p} <{a.lower()}.{b.lower()}@post.example> wrote about order {i * 7919}",
                           f"Please ask {p} whether the migration can run tonight.",
                           f"def step_{i}(x):\n    return x * {i}  # nothing personal here",
                           json.dumps({"id": i, "name": p, "note": f"called {a}"})])
        msgs.append({"role": "assistant", "content": [{"type": "tool_use", "id": f"t{i}", "name": "Bash",
                                                       "input": {"command": f"cat r/{i}.txt"}}]})
        msgs.append({"role": "user", "content": [{"type": "tool_result", "tool_use_id": f"t{i}", "content": text}]})
    return {"model": "m", "max_tokens": 9, "system": [{"type": "text", "text": "You are a coding assistant."}],
            "messages": msgs}


def send(G, m, body):
    G._work.__dict__.clear()
    out = m.request(json.loads(json.dumps(body)), "conv-1")
    w = {k: getattr(G._work, k, 0) for k in ("texts", "new", "same", "carried", "full")}
    return json.dumps(out, sort_keys=True), w


UNRELATED = [("front", True, False), ("summary_days", 30, 400), ("gateway_upstream", "https://example.invalid", "https://other.invalid"),
             ("codex_upstream", "https://example.invalid", "https://other.invalid"), ("gateway_port", 47999, 48001),
             ("private", ["/tmp/x"], ["/tmp/y"]), ("record", False, True)]
MASKING = [("level", 4, 2), ("terms", ["Moerdijk Ltd"], ["Halvorsen AB"]), ("mask_username", True, False),
           ("mask_git_name", True, False), ("mask_handles", True, ["someone"]), ("mask_fields", ["note"], ["id"]),
           ("keep_fields", ["note"], ["id"]), ("mask", ["order \\d+"], ["Ticket \\d+"]), ("keep", ["Orsolya"], ["Anselm"]),
           ("allow_images", True, False), ("recheck_mask", True, False), ("reversible", False, True), ("name_slots", True, False),
           ("a_setting_added_later", 1, 2)]

t0 = time.time()
body = conversation()
for key, v1, v2 in UNRELATED + MASKING:
    home = tempfile.mkdtemp(prefix="shushkit-ms-")
    G = load(home)
    db = os.path.join(home, ".shushkit", "gateway.db")
    base, w0 = send(G, G.Masker({}, path=db), body)
    news, outs = [], []
    for cfg in ({key: v1}, {key: v2}, {}):              # the setting on, changed, gone again
        out, w = send(G, G.Masker(cfg, path=db), body)
        news.append(w["new"])
        outs.append(out)
    if (key, v1, v2) in UNRELATED:
        check(f"{key}: changing it masks nothing again ({w0['texts']} texts; new {news})", news == [0, 0, 0], news)
        check(f"{key}: the same bytes are sent", all(o == base for o in outs))
    else:
        check(f"{key}: changing it masks every text again (new {news[:2]} of {w0['texts']})",
              news[0] == w0["new"] and news[1] == w0["new"], (news, w0))
    shutil.rmtree(home, ignore_errors=True)

# the step from 0.26.0: its key held every setting; with the front on, every remembered text was under it
REL026 = os.environ.get("REL026")
if REL026 and os.path.exists(os.path.join(REL026, "shushkit-gateway.py")):
    home = tempfile.mkdtemp(prefix="shushkit-ms-026-")
    db = os.path.join(home, ".shushkit", "gateway.db")
    O = load(home, REL026)
    m = O.Masker({"front": True}, path=db)
    old_out = json.dumps(m.request(json.loads(json.dumps(body)), "conv-1"), sort_keys=True)
    learned = m.db.execute("select count(*) from known").fetchone()[0]
    checked = m.db.execute("select count(*) from checked").fetchone()[0]
    m.db.close()
    G = load(home)
    m = G.Masker({"front": True}, path=db)
    same_engine = O.MS.MASKING_FP == G.MS.MASKING_FP     # 0.27.0 kept 0.26.0's engine; 0.28.0 changed it
    if same_engine:
        check(f"from 0.26.0: what it had learned is kept ({learned} values)", len(m.rev) == learned and learned > 0,
              (len(m.rev), learned))
    out, w = send(G, m, body)
    if same_engine:
        check(f"from 0.26.0 with the front on: nothing masked again ({w['texts']} texts, {w['same']} taken over, "
              f"{w['full']} checked in full)", w["new"] == 0 and w["same"] > 0 and w["full"] == 0, w)
    else:                                              # an engine update: carried over and checked, not masked again
        check(f"from 0.26.0 (another engine) with the front on: carried over, nothing masked again ({w['texts']} "
              f"texts, {w['carried']} carried)", w["new"] == 0 and w["carried"] > 0, w)
    check("... the same bytes as 0.26.0 sent", out == old_out)
    out2, w2 = send(G, m, body)
    check("... and the next turn needs nothing either", w2["new"] == 0 and w2["full"] == 0 and out2 == old_out, w2)
    m.db.close()
    m = G.Masker({}, path=db)
    out3, w3 = send(G, m, body)
    check("... then the front off: still nothing again", w3["new"] == 0 and out3 == old_out, w3)
    m.db.close()
    # and with a masking setting next to the front, 0.26.0's texts are still taken over (same masking)
    shutil.rmtree(home, ignore_errors=True)
    home = tempfile.mkdtemp(prefix="shushkit-ms-026b-")
    db = os.path.join(home, ".shushkit", "gateway.db")
    O = load(home, REL026)
    m = O.Masker({"front": True, "level": 4}, path=db)
    old_out = json.dumps(m.request(json.loads(json.dumps(body)), "conv-1"), sort_keys=True)
    m.db.close()
    G = load(home)
    out, w = send(G, G.Masker({"front": True, "level": 4}, path=db), body)
    check(f"from 0.26.0, front and level 4: nothing again, same bytes ({w['same']} taken over)",
          w["new"] == 0 and out == old_out, w)
    out, w = send(G, G.Masker({"level": 4}, path=db), body)
    check("... then the front off: nothing again", w["new"] == 0 and out == old_out, w)
    out, w = send(G, G.Masker({"front": True, "level": 2}, path=db), body)
    check(f"... and level 2 with the front on: every text again ({w['new']} new)", w["new"] == w["texts"] - w["same"] and
          w["new"] > 0 and w["same"] == 0, w)
    shutil.rmtree(home, ignore_errors=True)
else:
    print("  (REL026 not given: the step from 0.26.0 is not checked)")

# the gateway keeps its masker (and what it holds in memory) when only such a setting changes
home = tempfile.mkdtemp(prefix="shushkit-ms-cm-")
G = load(home)
cfgp = os.path.join(home, ".shushkit", "config.json")
G.Handler.masker = None
first = G.Handler.current_masker()
for cfg in ({"front": True}, {"front": True, "summary_days": 30}, {}):
    with open(cfgp, "w") as f:
        json.dump(cfg, f)
    os.utime(cfgp, (time.time() + 1, time.time() + 1))
    m = G.Handler.current_masker()
    check(f"config {sorted(cfg)}: the same masker, its new settings read", m is first and m.cfg == cfg, (m is first, m.cfg))
with open(cfgp, "w") as f:
    json.dump({"level": 4}, f)
os.utime(cfgp, (time.time() + 2, time.time() + 2))
check("a masking setting: a new masker", G.Handler.current_masker() is not first)
shutil.rmtree(home, ignore_errors=True)

print(f"test_memo_settings: {_p} passed, {_f} failed ({time.time() - t0:.0f} s)")
sys.exit(1 if _f else 0)
