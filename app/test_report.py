#!/usr/bin/env python3
"""`shushkit report`: one page over many sessions, from the local logs only. Synthetic logs, made-up values,
throwaway HOME. Checks the totals for a period, the honest split of misses, what the AI saw of the
computer, the breakdowns, the coverage note, that no real value is on the page, and that the gateway
records the fields the breakdowns need. Run: python3 test_report.py"""
import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
home = tempfile.mkdtemp(prefix="shushkit-report-")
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


def tok(v):
    return MS._tok(v, MAP, REV)


MAP, REV = {}, {}
AT = "@"
V = {                                           # made-up values, each with what the report should make of it
    "single": "Quorvex",                        # one word: by design it doesn't spread
    "ident": "customerTwin42",                  # identifier-like, one word
    "multi": "Blue Harbor Logistics",           # several words, no person: spreads only until a restart
    "person": "Maria Lopez",                    # a person: should always spread -> the real alarm
    "late": "Tallith Vexmoor",                  # in clear before it was ever masked
    "email": "zorb.q" + AT + "quillon-mail.net",
    "phone": "+1 415 555 0134",
    "masked_only": "Ondrej Fiala",              # masked, never in clear
}
T = {k: tok(v) for k, v in V.items()}
json.dump(MAP, open(os.path.join(SK, "stream-map.json"), "w"))
now = int(time.time())
D = 86400


def entry(t, conv, blocks, model="claude-x", **kw):
    return {"t": t, "conv": conv, "model": model, "turn": 1, "blocks": blocks, **kw}


def b(role, text, **kw):
    return {"role": role, "text": text, **kw}


rows = [
    # 20 days ago: outside the default 7-day period
    entry(now - 20 * D, "c-old", [b("user", f"old {T['masked_only']}")]),
    # learned late: clear first, masked afterwards
    entry(now - 6 * D, "c1", [b("tool result", f"note: met {V['late']} today")]),
    entry(now - 5 * D, "c1", [b("tool result", f'customer="{T["late"]}" {T["single"]} {T["ident"]} {T["multi"]} '
                                               f'{T["person"]} {T["email"]} {T["phone"]} {T["masked_only"]}')]),
    # later, in clear (after their tokens existed)
    entry(now - 4 * D, "c2", [b("tool result", f"rows: {V['single']}, {V['ident']}"),
                              b("user", f"ask {V['multi']} and {V['person']}")]),
    # the model wrote it first in this conversation: its own words, not a miss
    entry(now - 3 * D, "c3", [b("assistant (tool call)", json.dumps({"command": f"echo {V['single']}"})),
                              b("tool result", f"{V['single']}")]),
    # what the AI touched (old format: no tool name)
    entry(now - 2 * D, "c4", [b("assistant (tool call)", json.dumps({"file_path": home + "/proj/a/src/app.ts"})),
                              b("assistant (tool call)", json.dumps({"command": "git status && curl -s https://x.example && psql -c 'select 1'"})),
                              b("assistant (tool call)", json.dumps({"command": "cat " + home + "/.zsh_history"}))]),
    # new format: tool name, result id, error flag, session, project, tool
    entry(now - D, "c5", [b("assistant (tool call)", json.dumps({"file_path": home + "/.ssh/id_ed25519"}), tool="Read", id="u1"),
                          b("tool result", "permission denied", id="u1", error=True),
                          b("assistant (tool call)", json.dumps({"file_path": home + "/proj/b/README.md"}), tool="Read", id="u2"),
                          b("tool result", "# readme", id="u2")],
          session="s-abc", project=home + "/proj/b", tool="claude-code"),
    entry(now - D, "cx", [b("user", "hello codex")], model="gpt-x", tool="codex", project=home + "/proj/c"),
    entry(now - D, "mcp:Cursor · db", [b("query result", f"{T['email']}")], model="MCP · Cursor · db", turn="tools/call"),
]
with open(os.path.join(SK, "sent.jsonl"), "w") as f:
    for r in rows:
        f.write(json.dumps(r) + "\n")
with open(os.path.join(SK, "caught.jsonl"), "w") as f:
    f.write(json.dumps({"t": now - 2 * D, "token": T["email"]}) + "\n")
    f.write(json.dumps({"t": now - 25 * D, "token": T["phone"]}) + "\n")
with open(os.path.join(SK, "blocked.jsonl"), "w") as f:
    for k in ("secret", "secret", "private", "own"):
        f.write(json.dumps({"t": now - D, "session": "s-abc", "kind": k}) + "\n")

R = GW.report_data(days=7)
tot = R["totals"]
check("period: entries older than 7 days are left out", tot["requests"] == 7, tot)
check("MCP results counted apart", tot["mcp_results"] == 1, tot)
check("conversations", tot["conversations"] == 7, tot)
check("values masked by kind", tot["masked_by_kind"].get("email") == 1 and tot["masked_by_kind"].get("number") == 1, tot["masked_by_kind"])
check("blocked reads by kind", tot["blocked"] == {"secret": 2, "private": 1, "own": 1}, tot["blocked"])
check("caught by the last check, in the period only", tot["caught"] == 1, tot)
R30 = GW.report_data(days=30)
check("--days 30 includes the old entry", R30["totals"]["requests"] == 8 and R30["totals"]["caught"] == 2, R30["totals"])

m = R["misses"]
cls = {c["key"]: c for c in m["classes"]}
check("single words, by design", cls["single"]["count"] == 2, cls["single"])
check("multi-word loaded at start", cls["multi"]["count"] == 1, cls["multi"])
check("explained by neither: the alarm", cls["neither"]["count"] == 1 and T["person"] in cls["neither"]["tokens"], cls["neither"])
check("learned late", m["late"]["count"] == 1, m["late"])
check("the model's own words are not misses", cls["single"]["count"] == 2)
check("shape: identifier-like separate", cls["single"]["shapes"].get("identifier-like") == 1, cls["single"]["shapes"])
check("shape: names-list word", cls["neither"]["shapes"].get("names-list word") == 1, cls["neither"]["shapes"])

check("a heredoc's lines are not commands", GW._commands(json.dumps({"command": "python3 - <<'EOF'\nimport os\nx = 1\nprint(x)\nEOF\nls"})) == ["run code", "search or list"],
      GW._commands(json.dumps({"command": "python3 - <<'EOF'\nimport os\nx = 1\nprint(x)\nEOF\nls"})))
C = lambda cmd: GW._commands(json.dumps({"command": cmd}))
for cmd, want in [
    ("python3 -c \"import os\nprint(os.getcwd())\nfor x in range(3):\n    print(x)\"", ["run code"]),
    ("bash -c 'cd /tmp && ls -la | sort'", ["shell built-in", "search or list", "text tools"]),
    ("for f in *.py; do wc -l \"$f\"; done", ["read files"]),
    ("X=$(git rev-parse HEAD) && echo $X", ["git", "edit files"]),
    ("timeout 30 npm test 2>&1 | tail -5", ["package manager", "read files"]),
    ("if [ -f a ]; then cat a; else echo none; fi", ["shell built-in", "read files", "edit files"]),
    ("ps aux | grep node | awk '{print $2}' | xargs kill", ["process and system", "search or list", "read files", "process and system"]),
    ("cd app && export A=1 && sleep 2; pgrep -fl x", ["shell built-in", "shell built-in", "process and system", "process and system"]),
    ("orca terminal list --json", ["agent tools"]),
]:
    check(f"command kinds: {cmd[:40]}", C(cmd) == want, C(cmd))
c = R["computer"]
check("folders by count", any(k.endswith("proj/a/src") or "proj/a" in k for k in c["folders"]), c["folders"])
check("sensitive paths touched", c["sensitive"].get("shell history") == 1 and c["sensitive"].get("ssh key") == 1, c["sensitive"])
check("a read that returned content vs a path mentioned", c["reads_with_content"] == 1 and c["reads_failed"] == 1, c)
check("outside the working folder (where it is known)", c["outside"].get("known", 0) >= 1, c["outside"])
check("command kinds", c["commands"].get("git") == 1 and c["commands"].get("network") == 1 and c["commands"].get("database") == 1, c["commands"])

br = R["breakdowns"]
check("by tool", br["tool"].get("Claude Code") and br["tool"].get("Codex") == 1 and br["tool"].get("MCP · Cursor · db") == 1, br["tool"])
check("by project, from the new field only", br["project"].get(home + "/proj/b") == 1 and br["project_unknown"] >= 1, br)
check("by session where recorded", br["session"].get("s-abc") == 1, br["session"])
check("by conversation", len(br["conversation"]) == 7, br["conversation"])

cov = R["coverage"]
check("coverage: first entry in the log", cov["first"] == now - 20 * D, cov)

# a folder named after a value from the map is shown with its token
GW._append_sent(entry(now - D, "c6", [b("assistant (tool call)", json.dumps({"file_path": home + "/clients/" + V["multi"].replace(" ", "-") + "/notes.md"}))]))
MAP[tok(V["multi"].replace(" ", "-"))] = V["multi"].replace(" ", "-")
json.dump(MAP, open(os.path.join(SK, "stream-map.json"), "w"))
page = GW.report_html(days=7)
html = open(page, encoding="utf-8").read()
check("the page is written for the owner only (0600)", stat.S_IMODE(os.stat(page).st_mode) == 0o600)
leaked = [k for k, v in {**V, "folder": V["multi"].replace(" ", "-")}.items() if v in html]
check("no real value anywhere on the page", not leaked, leaked)
for word in ("exact", "estimate", "trimmed", "Claude Code", "Codex", "MCP", "learned late", "by design"):
    check(f"the page says: {word}", word.lower() in html.lower())

out = subprocess.run([sys.executable, os.path.join(HERE, "shushkit-gateway.py"), "report"], capture_output=True, text=True,
                     env=dict(os.environ, HOME=home), timeout=120)
check("text summary from the CLI", out.returncode == 0 and "requests" in out.stdout, out.stdout + out.stderr)
check("text summary says where the summary and the full records start", "summary from" in out.stdout and "full records from" in out.stdout)
check("…with no real value", not [k for k, v in V.items() if v in out.stdout])

# the summary log keeps counts after sent.jsonl is trimmed
SUMLOG = os.path.join(SK, "summary.jsonl")
summ = open(SUMLOG).read()
check("summary log written, one line per request", len(summ.splitlines()) == len(rows) + 1, len(summ.splitlines()))
check("summary log holds no real value", not [k for k, v in V.items() if v in summ])
check("summary log holds no message text", "permission denied" not in summ and "hello codex" not in summ and "readme" not in summ)
check("summary log is private (0600)", stat.S_IMODE(os.stat(SUMLOG).st_mode) == 0o600)
before = GW.report_data(days=30)
with open(os.path.join(SK, "sent.jsonl"), "w") as f:         # as if trimmed: only the newest entry is left
    f.write(json.dumps(rows[-1]) + "\n")
after = GW.report_data(days=30)
check("after a trim the totals come from the summary", after["totals"] == before["totals"], (before["totals"], after["totals"]))
check("after a trim the misses come from the summary", after["misses"] == before["misses"])
check("coverage: full records start later than the summary", after["coverage"]["sent_first"] > after["coverage"]["first"])
html2 = open(GW.report_html(days=30), encoding="utf-8").read()
check("the page says which period is full records and which is the summary", "summary" in html2 and "full record" in html2.lower())
check("results: read with content, failed, blocked apart", before["computer"]["reads_with_content"] == 1 and
      before["computer"]["reads_failed"] == 1, before["computer"])
SECRET_FILE = home + "/." + "e" + "nv"
GW._append_sent(entry(now - 100, "c7", [b("assistant (tool call)", json.dumps({"file_path": SECRET_FILE}), tool="Read", id="z1"),
                                         b("tool result", "Shushkit blocked reading it", id="z1", error=True)]))
check("a call the hook blocked counts as blocked", GW.report_data(days=30)["computer"]["reads_blocked"] == 1)
# kept by age, per the setting
json.dump({"summary_days": 10}, open(os.path.join(SK, "config.json"), "w"))
st = json.load(open(os.path.join(SK, "summary-state.json")))
st.pop("trimmed_day", None)
json.dump(st, open(os.path.join(SK, "summary-state.json"), "w"))
GW.summarize()
ts = [json.loads(l)["t"] for l in open(SUMLOG)]
check("summary trimmed by age (summary_days)", min(ts) >= now - 10 * D - 5 and len(ts) >= 5, (len(ts), (now - min(ts)) // D))
os.remove(os.path.join(SK, "config.json"))
# two processes summarizing at once: no line twice
GW._append_sent(entry(now - 50, "c8", [b("user", "x")]))
GW._append_sent(entry(now - 40, "c8", [b("user", "y")]))
n0 = len(open(SUMLOG).read().splitlines())
ps = [subprocess.Popen([sys.executable, "-c", "import importlib.util,sys;s=importlib.util.spec_from_file_location('g',sys.argv[1]);g=importlib.util.module_from_spec(s);s.loader.exec_module(g);g.summarize()",
                        os.path.join(HERE, "shushkit-gateway.py")], env=dict(os.environ, HOME=home)) for _ in range(4)]
for x in ps:
    x.wait(timeout=60)
check("concurrent summaries: each request once", len(open(SUMLOG).read().splitlines()) == n0 + 2,
      len(open(SUMLOG).read().splitlines()) - n0)
# trimming sent.jsonl summarizes what is about to go
lim = GW.SENT_LIMIT
GW.SENT_LIMIT = 3000
for i in range(40):
    GW._append_sent(entry(now - 30 + i % 20, "c9", [b("user", f"{i} " + "z" * 200)]))
for _ in range(300):                                   # the trim runs in the background, after the summary pass
    if not GW._trimming.locked():
        break
    time.sleep(0.1)
GW.SENT_LIMIT = lim
check("…the trim really happened", len(open(os.path.join(SK, "sent.jsonl")).read().splitlines()) < 40)
GW.summarize()
check("a trim of sent.jsonl keeps every request in the summary",
      sum(1 for l in open(SUMLOG) if json.loads(l).get("conv") == "c9") == 40)

# the gateway records what the breakdowns need, from now on
open(os.path.join(SK, "sent.jsonl"), "w").close()
mk = GW.Masker({}, identity=[])
mk.record({"model": "claude-x", "system": [{"type": "text", "text": "Primary working directory: /work/shop\nIs a git repository: true"}],
           "messages": [{"role": "user", "content": "hi"},
                        {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "Read", "input": {"file_path": "/work/shop/a.py"}}]},
                        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "is_error": True, "content": "no such file"}]}]},
          session="sess-1", tool="claude-code")
e = json.loads(open(os.path.join(SK, "sent.jsonl")).read().splitlines()[-1])
check("records the session", e.get("session") == "sess-1", e)
check("records the tool", e.get("tool") == "claude-code", e)
check("records the working folder", e.get("project") == "/work/shop", e)
call = next((x for x in e["blocks"] if x["role"] == "assistant (tool call)"), {})
res = next((x for x in e["blocks"] if x["role"] == "tool result"), {})
check("records the tool name and call id", call.get("tool") == "Read" and call.get("id") == "t1", call)
check("records a failed result", res.get("id") == "t1" and res.get("error") is True, res)
mk.responses({"model": "gpt-x", "instructions": "x", "input": [
    {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "<environment_context><cwd>/work/cx</cwd></environment_context>"}]},
    {"type": "function_call", "name": "shell", "call_id": "k1", "arguments": json.dumps({"command": ["ls", "/work/cx"]})},
    {"type": "function_call_output", "call_id": "k1", "output": "a.py"}]}, "cx-session")
e = json.loads(open(os.path.join(SK, "sent.jsonl")).read().splitlines()[-1])
check("Codex: tool, session and folder recorded", e.get("tool") == "codex" and e.get("session") == "cx-session" and e.get("project") == "/work/cx", e)
check("Codex: its tool calls are recorded too", any(x.get("tool") == "shell" for x in e["blocks"]), e["blocks"])

print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
