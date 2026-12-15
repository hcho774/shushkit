# Shushkit — local PII masking for AI coding agents

When you develop *with* an AI coding agent, your customers' data leaks to the AI platform without you
typing a thing: the agent tails your dev-server logs, queries your database, reads your files. Names,
emails, phone numbers and the contents of `.env` all go to the cloud.

**Shushkit masks that data on your machine, before it reaches the AI.** The agent sees stable tokens;
you still see the real values. No dependencies, no telemetry: a few standard-library Python files you can
read end to end.

```
log:      customer="Maria Hernandez" phone=415-555-0137 (142ms) 200 OK
                     │  Shushkit (local)
AI sees:  customer="⟦ENTITY-PII-7d1e02b4⟧" phone=⟦ENTITY-PII-51c9a0fe⟧ (142ms) 200 OK
```

## What it covers

| Path | How |
|---|---|
| **Dev-server logs** | a hook pipes the server's output through the masker, so the log file itself is clean |
| **Secret files** — `.env` files and folders, keys, credentials | a hook **blocks** the read |
| **MCP results** — DB rows, scraped pages | `shushkit-mcp`, a masking proxy in front of any stdio MCP server |
| **Everything else** — prompts, `@` files, `CLAUDE.md`, file reads, `curl`, failed commands, images | the **gateway**, which masks the request Claude Code sends to the model |

The same value gets the same token on every path, so a name in a log line and in a DB row still correlate.

## Install

**Claude Code:**
```
/plugin marketplace add hcho774/shushkit
/plugin install shushkit
```
Open a new session. The hooks are active; the gateway is off until you turn it on:

```
shushkit run            # try one terminal session through the gateway
shushkit on             # every new Claude Code session
shushkit on --here      # only this project folder; also covers apps that run Claude Code for you
shushkit off            # undo
shushkit status
```

It works with your existing login, subscription or API key. While it is on, Claude Code's
[Remote Control](https://code.claude.com/docs/en/remote-control) is unavailable.

**Without the plugin system:**
```
git clone https://github.com/hcho774/shushkit && cd shushkit && ./install.sh
```
`./install.sh --uninstall` removes it. For other agents, pipe logs through `shushkit-mask` and wrap
MCP servers with `shushkit-mcp`; the hooks and the gateway are for Claude Code.

Tested on macOS with Python 3.15. Linux should work but is untested; Windows is not supported yet.

## Use

```bash
# see real values (the map is private to your machine; the agent is blocked from it)
tail -f /tmp/api.log | shushkit-mask --unmask

# clean a log written before you had Shushkit
shushkit-mask --scrub /tmp/old.log

# mask an MCP server: prefix its command in .mcp.json
# "db": { "command": "shushkit-mcp",
#         "args": ["--","npx","-y","@modelcontextprotocol/server-postgres","$DATABASE_URL"] }
```

Settings go in `~/.shushkit/config.json`; the hooks, log masker and MCP proxy also read a project's
`.shushkit.json`:

```json
{ "level": "standard", "keep": ["TICKET-\\d+"], "mask_fields": ["notes"], "keep_fields": ["employeeCode"] }
```

See the [plugin README](plugin/shushkit/README.md) for every option.

## How it decides

- **Fields**, by the words in their name, in any format: `customer="…"`, JSON, YAML, `고객명: …`.
- **Tables** (mysql, psql, CSV, TSV), by column header. Text columns it doesn't know are masked.
- **Patterns**: emails, phones, cards (checksum-verified), SSNs, IPs, street addresses, API keys, JWTs.
- **Names in plain text**: a first name next to a surname, from a bundled dictionary. No ML model.

Tokens are HMAC-SHA256 under a random key created on your machine, so they can't be reversed by hashing
every possible phone number.

On made-up data in our tests, values in labelled fields and tables with a header are masked 99.9–100% of
the time, US names in plain sentences 95–98%, and names in rows without a header 88–90%. Measure it on your
own logs before you rely on it.

## Why you can trust it

Everything runs locally and the source is short enough to audit. Only one file opens a network connection,
[`app/shushkit-gateway.py`](app/shushkit-gateway.py), and only to the model API you already use
(`api.anthropic.com` unless you configure another). It passes your login along without storing it, listens
on `127.0.0.1` only, and refuses a request it can't mask instead of sending it.

## What it does not do

- **It is not a guarantee.** It misses a first name on its own ("Maria called"), names its dictionary
  doesn't know outside a labelled field, and fragments such as the last four digits of a phone number.
- **It doesn't hide your source code.** The agent has to read code to edit it.
- **It doesn't cover tools that route requests through their own servers**, such as Cursor, beyond the logs
  and MCP servers you wrap yourself.
- **It is not a sandbox.** A program that builds a secret file's path at run time can still open it.

## Develop

```bash
for t in leaks maskstream mcp hook gateway; do python3 app/test_$t.py; done
bash plugin/sync.sh      # re-sync the plugin's copies after editing app/ or core/
```

## License

Copyright (C) 2026 hcho774. [AGPL-3.0-or-later](LICENSE). Bundled name data: see [NOTICE](NOTICE).

Claude and Claude Code are trademarks of Anthropic. Shushkit is an independent project, not affiliated
with or endorsed by Anthropic.
