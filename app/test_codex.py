#!/usr/bin/env python3
"""The gateway in front of Codex (OpenAI Responses API): personal data in the request is masked, compressed
bodies are read, the ChatGPT sign-in is routed to its own endpoint, what the model wrote goes back exactly
as written, and the Claude path is unchanged. Fake upstream, throwaway HOME. Run: python3 test_codex.py"""
import http.client
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
GW = os.path.join(HERE, "shushkit-gateway.py")
seen = []
NAME = "Zorbek Quillon"
EMAIL = "zq" + chr(64) + "quillon-mail.net"
SAID = "Done. I emailed the customer."


def sse():
    evs = [{"type": "response.created", "response": {"id": "r1"}},
           {"type": "response.output_text.delta", "delta": SAID},
           {"type": "response.output_item.done", "item": {"type": "message", "role": "assistant",
                                                           "content": [{"type": "output_text", "text": SAID}]}},
           {"type": "response.output_item.done", "item": {"type": "function_call", "name": "shell", "call_id": "c1",
                                                           "arguments": '{"command":["ls"]}'}},
           {"type": "response.completed", "response": {"id": "r1"}}]
    return b"".join(b"event: " + e["type"].encode() + b"\ndata: " + json.dumps(e).encode() + b"\n\n" for e in evs)


class Up(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _any(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        seen.append((self.command, self.path, dict(self.headers), raw))
        out = sse() if self.command == "POST" else b'{"models":[]}'
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream" if self.command == "POST" else "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_GET = do_POST = _any


up = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Up)
threading.Thread(target=up.serve_forever, daemon=True).start()
home = tempfile.mkdtemp(prefix="shushkit-codex-")
import socket
_s = socket.socket()
_s.bind(("127.0.0.1", 0))
PORT = _s.getsockname()[1]           # a free port: other apps listen in every fixed range
_s.close()
UP = f"http://127.0.0.1:{up.server_address[1]}"
ENV = dict(os.environ, HOME=home, SHUSHKIT_PORT=str(PORT), SHUSHKIT_UPSTREAM=UP + "/anthropic",
           SHUSHKIT_CODEX_UPSTREAM=UP + "/backend-api/codex", no_proxy="*")
ENV.pop("ANTHROPIC_BASE_URL", None)
srv = subprocess.Popen([sys.executable, GW, "serve"], env=ENV, stdout=subprocess.DEVNULL, stderr=open(os.environ.get("CODEX_TEST_LOG", os.devnull), "w"))
for _ in range(100):
    try:
        http.client.HTTPConnection("127.0.0.1", PORT, timeout=1).request("GET", "/shushkit/status")
        break
    except OSError:
        time.sleep(0.05)
_p = _f = 0


def check(name, cond, detail=""):
    global _p, _f
    if cond:
        _p += 1
    else:
        _f += 1
        print(f"  ✗ {name}" + (f"  — {str(detail)[:400]}" if detail else ""))


CODEX = {"originator": "codex_exec", "chatgpt-account-id": "acct-1", "Authorization": "Bearer tok", "session-id": "cx1"}


def send(body, path="/v1/responses", headers=None, raw=None, method="POST"):
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=30)
    c.request(method, path, body=raw if raw is not None else json.dumps(body).encode(),
              headers={**CODEX, "Content-Type": "application/json", **(headers or {})})
    r = c.getresponse()
    return r, r.read()


def req(*items, **kw):
    return {"model": "gpt-x", "instructions": "You are a coding agent.", "input": list(items), "stream": True,
            "store": False, "tools": [{"type": "function", "name": "shell", "description": "run a command",
                                       "parameters": {"type": "object"}}], **kw}


user = lambda t: {"type": "message", "role": "user", "content": [{"type": "input_text", "text": t}]}
r, body = send(req(user(f'customer="{NAME}" email {EMAIL}'),
                   {"type": "function_call_output", "call_id": "c0", "output": f"row: {NAME}, {EMAIL}"}))
check("forwarded", r.status == 200 and seen, (r.status, body[:200]))
m, path, hdr, raw = seen[-1]
s = raw.decode()
check("ChatGPT sign-in goes to the Codex endpoint, /v1 dropped", path == "/backend-api/codex/responses", path)
check("user text masked", NAME not in s and EMAIL not in s and "-PII-" in s, s[:300])
check("tool output masked", "row: " in s and NAME not in s)
check("sign-in passed along, not kept", hdr.get("Authorization") == "Bearer tok" and hdr.get("chatgpt-account-id") == "acct-1")
d = json.loads(raw)
check("instructions tell the model about tokens", "ENTITY-PII-xxxxxxxx" in d["instructions"])
check("protocol fields untouched", d["input"][1]["call_id"] == "c0" and d["store"] is False and d["model"] == "gpt-x")
check("reply passed through as is", body == sse())

# next turn: what the model wrote goes back exactly
r, _ = send(req(user("hi"), {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": SAID}]},
                {"type": "function_call", "name": "shell", "call_id": "c1", "arguments": '{"command":["ls"]}'},
                {"type": "reasoning", "encrypted_content": "gAAAA" + "x" * 40, "summary": []}))
d = json.loads(seen[-1][3])
check("model's own text resent exactly", d["input"][1]["content"][0]["text"] == SAID)
check("model's own tool call resent exactly", d["input"][2]["arguments"] == '{"command":["ls"]}')
check("encrypted reasoning untouched", d["input"][3]["encrypted_content"].startswith("gAAAA"))

# items without content (other item types) get no content added
r, _ = send(req({"type": "message", "role": "developer"}, {"type": "item_reference", "id": "x1"}))
d = json.loads(seen[-1][3])
check("no field is added to an item", d["input"][0] == {"type": "message", "role": "developer"} and d["input"][1] == {"type": "item_reference", "id": "x1"}, d["input"])

# compressed bodies
try:
    from compression import zstd
    r, _ = send(None, raw=zstd.compress(json.dumps(req(user(f"call {NAME}"))).encode()), headers={"Content-Encoding": "zstd"})
    s = seen[-1][3].decode()
    check("zstd body: read, masked, sent plain", r.status == 200 and NAME not in s and "Content-Encoding" not in seen[-1][2]
          and "content-encoding" not in {k.lower() for k in seen[-1][2]}, (r.status, s[:200]))
except ImportError:
    print("  (no zstd in this Python: skipped)")
r, _ = send(None, raw=b"\x00garbage", headers={"Content-Encoding": "br"})
check("unknown compression refused, not sent", r.status == 415)

# images withheld
r, _ = send(req({"type": "message", "role": "user", "content": [{"type": "input_image", "image_url": "data:image/png;base64,PIXELS"}]}))
check("images withheld", "PIXELS" not in seen[-1][3].decode() and "withheld" in seen[-1][3].decode())

# models list and an API-key session
n = len(seen)
r, _ = send(None, path="/v1/models?client_version=1", method="GET")
check("models list reaches the Codex endpoint", seen[-1][1] == "/backend-api/codex/models?client_version=1", seen[-1][1])
r, _ = send(None, path="/v1/unknown", raw=b"{}")
check("an unknown endpoint is refused", r.status == 403 and len(seen) == n + 1)

# Claude's path is unchanged
c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=30)
c.request("POST", "/v1/messages", body=json.dumps({"model": "m", "messages": [{"role": "user", "content": f"hi {NAME}"}]}),
          headers={"x-api-key": "k", "anthropic-version": "2023-06-01"})
r = c.getresponse()
r.read()
check("Claude requests still go to Anthropic", seen[-1][1] == "/anthropic/v1/messages" and NAME not in seen[-1][3].decode(), seen[-1][1])

# shushkit codex on / off: the config line and the start hook, nothing else touched
cx = os.path.join(home, ".codex")
os.makedirs(cx)
TOML = 'notify = ["x"]\n\n[mcp_servers.repl]\ncommand = "node"\n'
open(os.path.join(cx, "config.toml"), "w").write(TOML)
json.dump({"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "other"}]}]}}, open(os.path.join(cx, "hooks.json"), "w"))
cli = lambda *a: subprocess.run([sys.executable, GW, *a], capture_output=True, text=True, env=ENV, timeout=60)
o = cli("codex", "on")
t = open(os.path.join(cx, "config.toml")).read()
check("codex on: base url at the top level, before any table", t.index("openai_base_url") < t.index("[mcp_servers") and
      f"http://127.0.0.1:{PORT}/v1" in t, t + o.stderr)
h = json.load(open(os.path.join(cx, "hooks.json")))
check("codex on: a start hook, other hooks kept", "Stop" in h["hooks"] and "shushkit-gateway.py" in json.dumps(h["hooks"]["SessionStart"]), h)
check("codex on: twice changes nothing", (cli("codex", "on"), open(os.path.join(cx, "config.toml")).read())[1] == t)
check("codex status", "goes through Shushkit" in cli("codex").stdout)
cli("codex", "off")
check("codex off: config as it was", open(os.path.join(cx, "config.toml")).read() == TOML, open(os.path.join(cx, "config.toml")).read())
check("codex off: hook gone, others kept", json.load(open(os.path.join(cx, "hooks.json"))) ==
      {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "other"}]}]}})
open(os.path.join(cx, "config.toml"), "w").write('openai_base_url = "https://proxy.example"\n' + TOML)
check("codex on: someone else's base url is left alone", cli("codex", "on").returncode != 0 and
      "proxy.example" in open(os.path.join(cx, "config.toml")).read())

srv.terminate()
print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
