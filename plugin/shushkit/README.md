# Shushkit — PII masking for AI coding agents

When you develop *with* an AI agent, the agent reads your logs, terminal output, and dev-server
console — and real customer data flows straight to the AI platform. If you connect a production
backup locally and ask the agent to "watch the logs," every name, email, phone, and SSN leaks.

Shushkit sits in between. When the agent starts a dev server or follows a log, a Claude Code hook runs
that program through a local masker (`shushkit-mask --run yarn dev`), so the agent sees consistent
tokens instead. Redirects, pipes, `&`, exit codes and signals work as before, and the command still goes
through your usual permission settings. Covered: Node, Python, Ruby and PHP dev servers, `docker logs`,
`docker compose up`, `kubectl logs` and `tail`.

```
customer="Maria Hernandez" phone=415-555-0137 (142ms) 200 OK
        ↓
customer="⟦ENTITY-PII-7d1e02b4⟧" phone=⟦ENTITY-PII-2819e45f⟧ (142ms) 200 OK
```

Same value → same token across the whole stream, so events still correlate and the agent can still
debug. Tokens are keyed with a random secret created on your machine (`~/.shushkit/key`), so nobody can
recover a phone number by hashing every possible one. The token→value map stays local, and the agent is
blocked from reading it or running `--unmask` — only you can:

```
tail -f /tmp/your.log | shushkit-mask --unmask
```

## Quick start

```
/plugin marketplace add hcho774/shushkit
/plugin install shushkit
```
Open a new session, then **one more**: the first turns protection on for the sessions after it.
Check it with `/shushkit:test`. Turn it off with `/shushkit:off`.

| In Claude Code | What it does |
|---|---|
| `/shushkit:test` | made-up personal data goes to Claude; PASS if it never arrives |
| `/shushkit:show` | what the AI received, beside the real values (opens in your browser) |
| `/shushkit:report` | one page over many sessions: what was masked, what may have been missed, what the AI saw of this computer (`--days N`) |
| `/shushkit:check <file>` | what the AI would see of a file, before you use it |
| `/shushkit:status` | is it on, is this session protected |
| `/shushkit:images on` / `off` | let screenshots and PDFs through (their text isn't masked), or not |
| `/shushkit:level [1-5]` | how much is masked: 1 secrets · 2 + contact details · 3 + people (default) · 4 + your terms list and git name · 5 + every unknown ID |
| `/shushkit:terms` | opens your list of customers, partners and code names (used at level 4) in your own editor — never through the chat |
| `/shushkit:private add PATH` | blocks a folder completely, at any level: the AI can't read, search or edit it |
| `/shushkit:mcp` / `/shushkit:mcp protect` | other AI apps (Claude Desktop, Cursor, Windsurf, VS Code): list their MCP servers, or route them all through the masking proxy — remote ones like Slack too |
| `/shushkit:codex on` | Codex (the CLI and the ChatGPT app) goes through the same gateway: its requests are masked too |
| `/shushkit:on` / `/shushkit:off` | turn the gateway on or off (from the next session) |

Under each reply: `🔒 Shushkit · 12 value(s) masked in this conversation`, or a warning when the
session isn't protected.

## Install

```
/plugin marketplace add hcho774/shushkit
/plugin install shushkit
```

That's it — no shell script, no PATH setup, no dependencies. The hooks are wired automatically, and
the first session turns the gateway (below) on for every session after it. You'll see a note when it
does; `shushkit off` turns it off for good. Then check it for yourself:

```
shushkit test           # plants made-up personal data, has Claude read it, confirms the model never got it
```

If you remove the plugin, the gateway turns itself off within a minute (or run `shushkit off`).

## See for yourself

You shouldn't have to take this on trust.

```
shushkit test           # a real round trip: made-up data in a prompt, a file and a command → PASS or FAIL
shushkit show [N]       # exactly what the AI received in the last N requests, each token beside its real value
shushkit check FILE     # what the AI would see of one of your files, plus anything left readable worth a look
shushkit status         # on? running? how many values masked, how many caught by the last check?
```

- **A line under the replies.** Once per turn: `🔒 Shushkit · 12 value(s) masked in this
  conversation`. If a session runs without the gateway you get a warning instead, on every turn. In a terminal you can
  also put `shushkit statusline` in Claude Code's `statusLine` setting.
- **A last check before anything leaves.** Every value masked anywhere — a log, an MCP result, an
  earlier request — is masked again if it is about to go out as it is, even where the detectors missed it
  this time. That also covers a first name on its own after the full name was seen ("Maria called"),
  and the last four digits of a known phone or card ("ending in 0137"). What it catches is counted and
  shown under the replies.
- **The record is masked text.** `shushkit show` reads `~/.shushkit/sent.jsonl` (yours only, 0600), which
  holds what was sent, i.e. tokens; the real values come from your local map when you look.
  `"record": false` in `~/.shushkit/config.json` turns it off.

## The gateway: one door for everything

The hook watches commands. But personal data also reaches the AI through prompts you paste, files you
attach with `@`, `CLAUDE.md`, `curl` and `psql` output, ordinary files and failed commands. All of that ends
up in one place: the request Claude Code sends to the model. The gateway is a small local server that
masks that request, whatever it came from.

```
shushkit run            # one session through the gateway — try this first
shushkit on             # every new Claude Code session (backs up ~/.claude/settings.json)
shushkit on --here      # only this project folder; also covers apps that run Claude Code for you
shushkit off            # undo (or: shushkit off --here)
shushkit status         # on? running? how many values masked?
```

- **Your login works as before**, subscription or API key. The gateway stores no credentials and listens
  on this computer only.
- **You see real names; the AI doesn't.** Replies are unmasked on your screen only.
- **Edits are safe.** When the AI edits a file it saw masked, the file's own values are put back on disk.
  Real data is never written to a file that didn't already have it, and never put into shell commands.
- **Images and PDFs are withheld**, because text inside them can't be masked. `"allow_images": true` in
  `~/.shushkit/config.json` turns that off.
- **If something can't be masked, it isn't sent.**
- While it's on, Claude Code's Remote Control is unavailable. So are `/feedback`, `/bug` and `/share`,
  the transcript survey and error reports: they would send Claude Code's own, unmasked copy of the
  conversation. `shushkit off` puts back what `on` changed.

It speaks the Anthropic Messages API, so it covers Claude Code. Cursor and other tools that route
requests through their own servers can't be covered this way.

## Also: mask DB / browser MCP results

The hook covers terminal/log stdout. The other big leak is **MCP tool results** — when the agent
queries your database through a Postgres/Supabase MCP, or scrapes a page through a browser MCP, the
rows and page text flow straight to the AI. Shushkit ships a transparent MCP proxy (`shushkit-mcp`)
that wraps any stdio MCP server and masks its tool results on the way back. Prefix the server's
command in your `.mcp.json`:

```jsonc
// before
"postgres": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-postgres", "$DATABASE_URL"] }
// after — same server, now masked
"postgres": { "command": "shushkit-mcp",
              "args": ["--", "npx", "-y", "@modelcontextprotocol/server-postgres", "$DATABASE_URL"] }
```

DB rows are masked by the same DEFAULT-DENY field policy as Shushkit's data tool (keep
dates/amounts/counts/status and product/room/service names; mask names, emails, ids, free text) —
and with the **same tokens** as your logs, so `Maria Hernandez` is the same token
everywhere on your machine. (`shushkit-mcp` is put on your PATH by `install.sh`; it's also bundled at
`${CLAUDE_PLUGIN_ROOT}/lib/shushkit-mcp.py`.)

## Also: block secret files

A "don't read `.env`" instruction isn't enforced — the agent can still open it and leak your DB
password and API keys to the AI. So Shushkit **denies the call**, on `Read`, `Grep`, `Bash` and
`Monitor`. A shell command that names a secret file is denied unless it's known not to show the
contents (`ls`, `rm`, `dotenv -e FILE -- cmd`, `docker run --env-file FILE`, …); quotes, globs, `$( )`,
symlinks, copies and `python -c` one-liners are covered. Blocked by default: `.env` files **and `.env/`
folders** (not `.env.example`), `*.pem` / `*.key` / keystores, `id_rsa` & `~/.ssh/*`, `credentials` /
`secrets.*`, `.npmrc` / `.netrc` / `.pgpass`, `~/.aws/credentials`.

Relax or extend it in `~/.shushkit/config.json` (or a project `.shushkit.json`):

```json
{ "block_files": ["\\.vault$"], "allow_files": ["\\.env\\.ci$"] }
```

## What it masks

- **Fields** in any format: `customer="…"`, JSON, escaped JSON, `phone_number: …`, and field names in other languages (Korean, Japanese, Chinese, Spanish, French, German, Portuguese, Italian: `core/lang/*.json`, one file per language). Names of
  fields are understood by word, so `contactPhone1` works without being listed.
- **Tables**: mysql / psql / CSV / TSV output, by column header. Unknown text columns are masked.
- **Patterns**: emails, US / Korean / international phones, cards (checksum-verified), SSNs, IPs.
- **Names in plain text**: first + last name, from a bundled dictionary. No ML model.
- **Secrets**: passwords, JWTs, API keys, DB-URL credentials. `strict` adds UUIDs and long hex.
- Preserves everything the agent needs to work: status codes, timings, HTTP verbs, error types,
  request IDs, ticket numbers.

## Configure

Drop `.shushkit.json` in your project root (or `~/.shushkit/config.json`):

```json
{
  "level": "standard",
  "keep": ["TICKET-\\d+"],
  "mask": [],
  "mask_fields": ["memo", "notes"],
  "keep_fields": ["employeeCode"],
  "reversible": true
}
```

- `level`: `off` | `standard` | `strict` (strict also masks UUIDs, long hex, and every quoted JSON log
  field that isn't known to be safe)
- `keep` / `mask`: regexes for **values** to never / always mask (your ticket IDs, etc.)
- `mask_fields` / `keep_fields`: **field names** to always mask / always keep, overriding the default
  policy — applies to DB/JSON (MCP proxy) and `key=value` logs. e.g. force-mask a free-text `notes`
  column, or keep an internal `employeeCode` that would otherwise be masked.
- `reversible`: keep the local unmask map

## What it does not catch

Shushkit lowers the risk; it is not a guarantee.

- A first name on its own ("Maria called") before the full name has been seen anywhere, and names its
  dictionary doesn't know, outside a labelled field.
- `kill -9` on a wrapped server ends the wrapper, not the server. A normal `kill` reaches it.
- Fragments the AI computes locally, such as `cut`-ing the last four digits of a phone number.
- Without the gateway: pasted text, `@` files, images, and commands the hook doesn't cover.
- Data a cloud connector (Jira, Gmail) already sent through someone else's servers.
- Programs that build a secret file's path at run time, or print it as part of a recursive search. The
  hook is a guard rail, not a sandbox.
