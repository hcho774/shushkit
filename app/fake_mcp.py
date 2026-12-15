#!/usr/bin/env python3
"""A minimal stdio MCP server used only by test_mcp.py — returns PII-laden DB rows so we can prove
the proxy masks tool results while leaving the protocol (initialize / tools/list) untouched."""
import base64
import json
import sys

ROWS = [{
    "customerName": "Maria Hernandez", "email": "maria.h@gmail.com", "phone": "415-555-0137",
    "appointmentDate": "2026-11-24", "serviceName": "Deep Cleaning", "status": "booked",
    "amount": 120, "customerId": "cus_8821", "providerName": "John Pruitt",
}]

SPECIAL = {
    "error": {"_error": {"code": -1, "message": "Duplicate entry 'maria.h@gmail.com' for key 'customer.email'"}},
    "resource": {"content": [{"type": "resource", "resource": {"uri": "x://1", "text": "call Maria Hernandez"}}]},
    "table": {"content": [{"type": "text", "text":
              "id\tfirst_name\tlast_name\tservice_name\tdate\n7\tMaria\tQwv\tDeep Cleaning\t2026-11-24"}]},
    "nested": {"structuredContent": {"columns": ["id", "nick", "phone"], "rows": [[1, "Qwv", 4155550137]],
                                     "guests": ["Qwv"], "by_email": {"maria.h@gmail.com": 1}}},
    "kvtext": {"content": [{"type": "text", "text": "Found 1 row: guest_name=Qwv phone=4155550137"}]},
}

def special(name, i):
    """Replies in shapes a tidy server wouldn't send."""
    w = sys.stdout.buffer.write
    body = {"jsonrpc": "2.0", "id": i, "result": {"content": [{"type": "text", "text": "Maria Hernandez"}]}}
    if name == "badbytes":
        w(json.dumps(body).encode().replace(b"Hernandez", b"Hernandez caf\xe9") + b"\n")
    elif name == "batch":
        w(json.dumps([body]).encode() + b"\nserver log: Maria Hernandez\n")
    elif name == "blob":
        w(json.dumps({**body, "result": {"contents": [{"uri": "x://1", "blob": base64.b64encode(b"Maria Hernandez").decode()}]}}).encode() + b"\n")
    else:
        w(json.dumps({**body, "result": {"messages": [{"role": "user", "content": {"type": "text", "text": "Maria Hernandez"}}]}}).encode() + b"\n")
    sys.stdout.buffer.flush()


for raw in sys.stdin.buffer:
    try:
        msg = json.loads(raw)
    except ValueError:
        continue
    m, i = msg.get("method"), msg.get("id")
    if m == "prompts/get" or (msg.get("params") or {}).get("name") in ("badbytes", "batch", "blob"):
        special(msg["params"]["name"], i)
        continue
    if m == "initialize":
        r = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
             "serverInfo": {"name": "fake", "version": "1"}}
    elif m == "tools/list":
        r = {"tools": [{"name": "query", "description": "run sql",
                        "inputSchema": {"type": "object", "properties": {"sql": {"type": "string"}}}}]}
    elif m == "tools/call" and msg.get("params", {}).get("name") in SPECIAL:
        r = SPECIAL[msg["params"]["name"]]
    elif m == "tools/call":
        r = {"content": [{"type": "text", "text": json.dumps(ROWS)}],
             "structuredContent": {"rows": ROWS}}
    elif m == "resources/read":
        r = {"contents": [{"uri": "file://notes.txt", "mimeType": "text/plain",
                           "text": "reminder: call Maria Hernandez at 415-555-0137 re booking"}]}
    else:
        r = {}
    if i is not None:
        body = {"error": r["_error"]} if "_error" in r else {"result": r}
        sys.stdout.buffer.write((json.dumps({"jsonrpc": "2.0", "id": i, **body}) + "\n").encode())
        sys.stdout.buffer.flush()

sys.exit(int(sys.argv[1]) if len(sys.argv) > 1 else 0)
