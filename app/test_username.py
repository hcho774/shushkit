#!/usr/bin/env python3
"""mask_username (off by default): the home path and the bare username become a token in what Claude Code
sends; the model's tool calls get the real name back before they run; what the model wrote is resent as it
wrote it. End to end through a gateway with a fake upstream, in a throwaway HOME with a made-up username.
Run: python3 test_username.py"""
import http.client
import http.server
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
USER = "zorbquill"
base = tempfile.mkdtemp(prefix="shushkit-user-")
home = os.path.join(base, "Users", USER)
os.makedirs(os.path.join(home, ".shushkit"))
HOMEP = home
_p = _f = 0


def check(name, cond, detail=""):
    global _p, _f
    if cond:
        _p += 1
    else:
        _f += 1
        print(f"  ✗ {name}" + (f"  — {str(detail)[:300]}" if detail else ""))


seen, replies = [], []


class Up(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_POST(self):
        seen.append(json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0))))
        tok = replies[0]
        args = {"command": tok.get("command") or f"ls {tok['path']}/projects && cat {tok['path']}/notes.txt"}
        evs = [{"type": "message_start", "message": {"id": "m1", "type": "message", "role": "assistant", "content": [],
                                                      "model": "m", "usage": {"input_tokens": 1, "output_tokens": 1}}},
               {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
               {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": f"I'll look in {tok['path']}."}},
               {"type": "content_block_stop", "index": 0},
               {"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use", "id": "tu1", "name": "Bash", "input": {}}},
               {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": json.dumps(args)[:20]}},
               {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": json.dumps(args)[20:]}},
               {"type": "content_block_stop", "index": 1},
               {"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 5}},
               {"type": "message_stop"}]
        out = b"".join(b"event: " + e["type"].encode() + b"\ndata: " + json.dumps(e).encode() + b"\n\n" for e in evs)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


up = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Up)
threading.Thread(target=up.serve_forever, daemon=True).start()
s = socket.socket()
s.bind(("127.0.0.1", 0))
PORT = s.getsockname()[1]
s.close()
ENV = dict(os.environ, HOME=home, USER=USER, LOGNAME=USER, SHUSHKIT_PORT=str(PORT), SHUSHKIT_NO_SERVICE="1",
           SHUSHKIT_UPSTREAM=f"http://127.0.0.1:{up.server_address[1]}")
GWPY = os.path.join(HERE, "shushkit-gateway.py")


def start():
    p = subprocess.Popen([sys.executable, GWPY, "serve"], env=ENV, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            http.client.HTTPConnection("127.0.0.1", PORT, timeout=1).request("GET", "/shushkit/status")
            return p
        except OSError:
            time.sleep(0.05)
    return p


def send(messages, system=None):
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=30)
    body = {"model": "m", "stream": True, "max_tokens": 100, "messages": messages,
            "system": system or [{"type": "text", "text": f"Primary working directory: {HOMEP}/projects/app"}],
            "tools": [{"name": "Bash", "description": "run", "input_schema": {"type": "object"}}]}
    c.request("POST", "/v1/messages", body=json.dumps(body),
              headers={"x-api-key": "k", "anthropic-version": "2023-06-01", "Content-Type": "application/json"})
    r = c.getresponse()
    return r.read().decode()


def tool_args(sse):
    parts = []
    for blk in sse.split("\n\n"):
        for ln in blk.splitlines():
            if ln.startswith("data:"):
                d = json.loads(ln[5:])
                if d.get("type") == "content_block_delta" and d.get("index") == 1:
                    parts.append(d["delta"].get("partial_json", ""))
    return json.loads("".join(parts)) if parts else None


msgs = [{"role": "user", "content": f"My files are in {HOMEP}/projects; I'm {USER}."}]

# off by default: nothing changes
replies[:] = [{"path": HOMEP}]
g = start()
send(msgs)
g.terminate()
g.wait()
check("off by default: the username goes as it is", USER in json.dumps(seen[-1]))

# on
json.dump({"mask_username": True}, open(os.path.join(home, ".shushkit", "config.json"), "w"))
replies[:] = [{"path": "?"}]
g = start()
send(msgs)
sent = json.dumps(seen[-1], ensure_ascii=False)
check("on: no username in the request", USER not in sent, sent[:300])
import re
tok = re.search(r"/Users/(⟦[A-Z]+-[A-Z]+-[0-9a-f]{8}⟧)", sent)
check("on: the home path becomes /Users/<token>", tok, sent[:300])
tpath = "/".join(HOMEP.split("/")[:-1]) + "/" + (tok.group(1) if tok else "")
check("on: system prompt masked the same way", tok and tok.group(1) in json.dumps(seen[-1]["system"], ensure_ascii=False))
# the model answers with the token in a tool call: the client gets the real path back
replies[:] = [{"path": tpath}]
sse = send(msgs)
args = tool_args(sse)
check("tool call arguments get the real path before they run", args and args["command"] ==
      f"ls {HOMEP}/projects && cat {HOMEP}/notes.txt", args)
check("the model's text keeps the token (the screen hook shows the real one)", tok and json.dumps(tok.group(1))[1:-1] in sse)
# next turn: the client resends the restored call; the model must get its own words back
msgs2 = msgs + [{"role": "assistant", "content": [{"type": "text", "text": f"I'll look in {tpath}."},
                                                  {"type": "tool_use", "id": "tu1", "name": "Bash", "input": args}]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "tu1",
                                              "content": f"{HOMEP}/projects/app\n{HOMEP}/notes.txt: hello"}]}]
send(msgs2)
sent2 = seen[-1]
resent = sent2["messages"][1]["content"][1]["input"]
check("next turn: the model's tool call is resent exactly as it wrote it", resent["command"] ==
      f"ls {tpath}/projects && cat {tpath}/notes.txt", resent)
check("next turn: the tool result is masked", USER not in json.dumps(sent2["messages"][2]))
check("prompt caching: the system prompt is the same every turn", seen[-1]["system"] == seen[-2]["system"])
# a JSON argument with the path nested, and a Write whose content holds the path
def nested(a):
    return a
g.terminate()
g.wait()

# your git name and handles (0.24.0): each its own setting, off by default, restored the same way
NAME, HANDLE, LOCAL, OTHER = "Quillon Varga-Tesh", "qvtesh-dev", "zq.vargatesh", "someone@other.example"
open(os.path.join(home, ".gitconfig"), "w").write(f"[user]\n\tname = {NAME}\n\temail = {LOCAL}@mail.example\n")
note = f"Commits by {NAME}; the repo is github.com/{HANDLE}/app; on the forum I'm {LOCAL}; write to {OTHER}."
msgs3 = [{"role": "user", "content": note}]
replies[:] = [{"path": "?"}]
g = start()
send(msgs3)
sent = json.dumps(seen[-1], ensure_ascii=False)
check("mask_username alone: the git name and handles go as they are", NAME in sent and HANDLE in sent and LOCAL in sent)
g.terminate()
g.wait()
json.dump({"mask_git_name": True, "mask_handles": [HANDLE]}, open(os.path.join(home, ".shushkit", "config.json"), "w"))
g = start()
send(msgs3)
sent = json.dumps(seen[-1], ensure_ascii=False)
check("git name, handle and email local part masked", NAME not in sent and HANDLE not in sent and LOCAL not in sent, sent[:400])
txt = seen[-1]["messages"][0]["content"]
toks = re.findall(r"⟦[A-Z]+-[A-Z]+-[0-9a-f]{8}⟧", txt)
check("…each its own token", len(toks) == 4 and len(set(toks)) == 4, (toks, txt))
if len(toks) == 4:
    t_name, t_handle, t_local, t_other = toks
    replies[:] = [{"path": "?", "command": f'git log --author="{t_name}" && gh repo view {t_handle}/app && echo {t_local} {t_other}'}]
    args = tool_args(send(msgs3))
    check("tool call: git name, handle and local part back to the real ones", args and args["command"] ==
          f'git log --author="{NAME}" && gh repo view {HANDLE}/app && echo {LOCAL} {t_other}', args)
    check("…another person's email stays a token", args and t_other in args["command"])
    msgs4 = msgs3 + [{"role": "assistant", "content": [{"type": "tool_use", "id": "tu1", "name": "Bash", "input": args}]},
                     {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "tu1", "content": f"commit 1 by {NAME}"}]}]
    send(msgs4)
    resent = seen[-1]["messages"][1]["content"][0]["input"]["command"]
    check("next turn: the call is resent as the model wrote it", resent ==
          f'git log --author="{t_name}" && gh repo view {t_handle}/app && echo {t_local} {t_other}', resent)
    check("next turn: the git name in the tool result is masked", NAME not in json.dumps(seen[-1]["messages"][2], ensure_ascii=False))
g.terminate()
g.wait()
spec = __import__("importlib.util").util.spec_from_file_location("gw", GWPY)
os.environ.update(HOME=home, USER=USER, LOGNAME=USER)
GW = __import__("importlib.util").util.module_from_spec(spec)
spec.loader.exec_module(GW)
m = GW.Masker({"mask_username": True}, identity=[])
t = m.username_token()
r = m.restore_username({"file_path": f"{tpath}/a.json", "content": json.dumps({"root": f"{tpath}/x", "list": [tpath]}),
                        "deep": {"p": [tpath + "/y"]}})
check("nested and JSON-in-string arguments restored", USER in r["file_path"] and USER in r["content"] and
      USER in r["deep"]["p"][0] and t not in json.dumps(r), r)
check("a handle that is an ordinary word isn't masked", "admin" not in GW.Masker({"mask_handles": ["admin"]}, identity=[]).forms)
check("a username that is an ordinary word is masked only inside paths",
      GW.Masker({"mask_username": True}, identity=[])._username_words("admin") == [])
print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
