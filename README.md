# Shushkit

Shushkit masks names, emails, phone numbers, ID numbers and secrets on your machine, before they are
sent to an AI coding agent's model. The model gets stable tokens in their place; you still see the real
values. It works with Claude Code, Codex, and the MCP servers of Claude Desktop, Cursor, Windsurf and
VS Code. No dependencies, no telemetry, Apache-2.0.

```
log:      customer="Maria Hernandez" phone=415-555-0137 (142ms) 200 OK
                     │  Shushkit (local)
AI sees:  customer="⟦ENTITY-PII-7d1e02b4⟧" phone=⟦ENTITY-PII-51c9a0fe⟧ (142ms) 200 OK
```

## Install

In Claude Code:
```
/plugin marketplace add hcho774/shushkit
/plugin install shushkit
```
Open a new session, then one more: the first turns protection on for the sessions after it. Then:
```
/shushkit:test
```
PASS means the made-up personal data in a test request was masked before it was sent.
`/shushkit:off` turns it off.

On macOS, Shushkit adds a background service (`~/Library/LaunchAgents/dev.shushkit.gateway.plist`) that
keeps the gateway running, restarts it if it stops, and moves it to a new version without dropping
requests. `shushkit stop` removes the service. The gateway runs at the priority of a program started from a
terminal, since a request waits on it; what it does for itself (the summary for the report, the daily
recheck) runs at background priority. Changing a setting that has nothing to do with masking (the front, the
report's days, the upstream address or port, private folders, keeping the record) doesn't mask open
conversations again; any other setting does. A gateway that ends always leaves a line in
`~/.shushkit/gateway.log` saying why, or, if it was killed outright, the service's line that it is gone.

You can also protect Codex with `/shushkit:codex on`, and your other AI apps' MCP servers (Slack, databases,
drives) with `/shushkit:mcp protect`.

## Why

A coding agent reads dev-server logs, database rows and files, and sends what it reads to the model.
Filtering on the provider's side happens after the data has arrived; Shushkit masks it before it leaves.

It finds values by pattern, by field and column names, and by a list of common names, so it can miss
things, for example a name it doesn't know in plain prose. `/shushkit:show` shows exactly what was sent.

## Commands

| In Claude Code | What it does |
|---|---|
| `/shushkit:test` | sends made-up personal data; PASS if it was masked |
| `/shushkit:show` | what the AI received, beside the real values (opens in your browser) |
| `/shushkit:report` | one page over many sessions: what was masked, what may have been missed, what the AI saw of this computer (`--days N`) |
| `/shushkit:check <file>` | what the AI would see of a file, before you use it |
| `/shushkit:status` | is it on, is this session protected |
| `/shushkit:images on` / `off` | let screenshots and PDFs through (their text isn't masked), or not |
| `/shushkit:on` / `/shushkit:off` | turn the gateway on or off (from the next session) |
| `/shushkit:level [1-5]` | how much is masked (below) |
| `/shushkit:terms` | your list of customers, partners and code names, opened in your own editor |
| `/shushkit:private add <folder>` | the AI can't read, search or edit that folder at all |
| `/shushkit:mcp protect` | other AI apps (Claude Desktop, Cursor, Windsurf, VS Code): their MCP servers — Slack, databases, drives — go through the masking proxy |
| `/shushkit:codex on` | Codex (the CLI and the ChatGPT app) goes through the same gateway: its requests are masked too |
| `/shushkit:rollback [version]` | back to a release kept on this computer, without stopping the gateway; `forward` returns |
| `/shushkit:front on` / `off` | when the gateway isn't running, Claude Code is told so in about a second instead of retrying for 3 minutes (off by default) |

Under each reply: `🔒 Shushkit level 3 · 12 value(s) masked in this conversation · ⛔ 2 read(s) of a
private folder blocked`, or a warning when the session isn't protected.

## Mask, block, tell

**Mask** values, at the level you choose (`/shushkit:level`):

| Level | Masks |
|---|---|
| 1 | secrets: API keys, passwords, tokens, `.env` files |
| 2 | 1 + emails, phone numbers, card and ID numbers, bank accounts, IP addresses |
| **3** (default) | 2 + people's names, street addresses, birth dates, customer fields and columns |
| 4 | 3 + your own terms list (`/shushkit:terms`) and your git name |
| 5 | 4 + every UUID, long ID or hash, and every unknown field in logs |

Your terms list stays in `~/.shushkit/terms.txt` and is opened in your editor, never typed into the chat.

**Block** what can't be masked: a strategy document is secret in what it says, not in a few names. `/shushkit:private add <folder>` keeps the AI out of a folder entirely, at any level.

**Tell**: the line under each reply shows the level, what was masked and what was blocked. `/shushkit:show` shows exactly what the AI received.

## What it covers

| Path | How |
|---|---|
| **Dev-server logs** | a hook pipes the server's output through the masker, so the log file itself is clean |
| **Secret files** — `.env` files and folders, keys, credentials | a hook **blocks** the read |
| **MCP results** — DB rows, scraped pages | `shushkit-mcp`, a masking proxy in front of any stdio MCP server |
| **Everything else** — prompts, `@` files, `CLAUDE.md`, file reads, `curl`, failed commands, images | the **gateway**, which masks the request Claude Code sends to the model |
| **Codex** (CLI and the ChatGPT app) | the same gateway, after `/shushkit:codex on` |
| **Other AI apps' MCP servers** — Claude Desktop, Cursor, Windsurf, VS Code | `/shushkit:mcp protect` puts the masking proxy in front of each |

The same value gets the same token on every path, so a name in a log line and in a DB row still correlate.

## Install

**Claude Code:**
```
/plugin marketplace add hcho774/shushkit
/plugin install shushkit
```
Open a new session. The hooks are active, and that first session turns the gateway on for every
session after it (you'll see a note). Then check it:

```
shushkit test           # made-up personal data in a prompt, a file and a command → PASS or FAIL
shushkit off            # new sessions go to the AI directly (open ones keep being served)
shushkit on --here      # or: only this project folder; also covers apps that run Claude Code for you
shushkit off --here     # off for this folder only; on everywhere else (`on --here` undoes it)
```

It works with your existing login, subscription or API key. While it is on, Claude Code's
[Remote Control](https://code.claude.com/docs/en/remote-control) is unavailable, and so are `/feedback`,
`/bug`, `/share` and error reports, which would send Claude Code's own unmasked copy of the conversation.
If you remove the plugin, the gateway turns itself off within a minute.

## See for yourself

```
shushkit show [N]       # exactly what the AI received in the last N requests, each token beside its real value
shushkit check FILE     # what the AI would see of one of your files, and what's left readable
shushkit status         # how many values masked, how many caught by the last check
```

A line under the replies shows it is working (`🔒 Shushkit · 12 value(s) masked in this
conversation`), or warns you when a session runs without the gateway. Before anything leaves, a last check
masks every value already masked anywhere (a log, an MCP result, an earlier request) even where the
detectors missed it this time, including a first name on its own after the full name was seen and the
last four digits of a known phone or card.

**Without the plugin system:**
```
git clone https://github.com/hcho774/shushkit && cd shushkit && ./install.sh
```
`./install.sh --uninstall` removes it. For other agents, pipe logs through `shushkit-mask` and wrap
MCP servers with `shushkit-mcp`; the hooks and the gateway are for Claude Code.

Tested on macOS with Python 3.15. Linux should work but is untested; Windows is not supported yet.

## One report over many sessions

`/shushkit:report` (or `shushkit report --html`, with `--days N` or `--since`/`--until`) opens a page made from
the logs on this computer: how many requests went out and what was masked, values that were masked somewhere
but also went out in the clear (split into the cases the rules allow by design, values learned too late, and
the ones neither explains), what the AI's tool calls touched on this computer, and the same by tool, project,
session and conversation. It shows tokens and counts; `shushkit show` shows the real values.

It keeps a summary of each request (counts and tokens, no text) for 180 days (`summary_days` in
`~/.shushkit/config.json`); the full record of what was sent is trimmed much sooner. What it can't see:
traffic of apps that doesn't pass the gateway (only their MCP servers, if protected), anything before the
summary started, whether a masked or missed value is really personal data (that is an estimate), and whether
a path the AI mentioned was read, for calls recorded before results were logged.

## Measure the miss rate with decoys

`shushkit decoy new` makes a set of made-up people (names in English, Korean, Japanese and Chinese,
emails on the reserved `.example` domain, phones in the 555-0100 to 0199 fiction range, SSN-like numbers in
the 987-65-432x advertising range, published test card numbers). `shushkit decoy print --format
sql|csv|json|log` prints them for you to plant in a dev database, a log or a document. They are not given to
the masker: it has to find them the way it finds real values. The gateway (and the MCP proxy) only notes,
after masking, whether each one went out masked or in the clear, with its id, kind and path, and
`shushkit report` shows the miss rate by kind and path. It measures only what you planted, in the shapes you
planted it; the names are made up but could match a real person's. `shushkit decoy remove` deletes them.

## A record that shows if it was edited

Each request the gateway sends adds a line to `~/.shushkit/chain.jsonl`: the hash of the masked body, chained
to the line before. Every 500 requests a checkpoint goes to `chain-checkpoints.jsonl`. `shushkit verify`
walks the chain and says where it breaks; the report shows the range it verified. Old lines are dropped with
the summary (180 days), and an anchor line keeps the rest verifiable.

What it proves: the local record wasn't edited, cut or reordered afterwards by anything that can't also
rewrite the whole chain. What it doesn't: anything to someone else. Whoever controls this computer can
rewrite the whole file. To make it evidence, copy the checkpoints now and then to a place this computer's
user can't change: email them to someone else, append them to a repository you push to a server that
refuses force-pushes, or to write-once storage. Then a rewrite shows up as a checkpoint that doesn't match.
Shushkit doesn't do this for you.

## Your own names (off by default)

Three settings in `~/.shushkit/config.json`, each off until you turn it on:
- `"mask_username": true`: your login name in your home folder's path (`/Users/<token>/...`), and the bare name
  too unless it is an ordinary word (admin, dev, test...).
- `"mask_git_name": true`: your git name (`git config --global user.name`), which is otherwise kept readable so
  the agent can use git and gh.
- `"mask_handles": true`: your email's local part (from git config); or a list, such as your GitHub logins:
  `"mask_handles": ["octo-you"]` (the local part is added). Also inside URLs (`github.com/<token>/repo`).
  Handles that are ordinary words are left alone.

Each becomes its own token in what Claude Code sends. When the model calls a tool, the gateway puts the real
values back into the arguments before Claude Code runs it, and next turn resends the call as the model wrote
it, so the model only ever sees tokens. What it doesn't do or can break:
- **Codex**: not covered; its requests keep these names. Putting them back would mean rewriting the tool calls
  in Codex's reply stream, and that hasn't been tested against Codex, so it isn't done.
- Text the model writes for you to copy (a command in its answer) shows the token; Claude Code's screen hook
  shows the real value, a copy from elsewhere may not.
- A file the agent writes gets the real values (a tool's arguments are restored whole, file contents included).
- Your full email address is masked by the usual rules whatever these say, and stays a token in tool calls.
- Turning one on or off changes the system prompt once, so the next request isn't served from the prompt cache.
- A file or MCP server that receives the real path gets the real path; only the model doesn't.

## Turning it off never cuts a session off

`shushkit off` changes what new sessions use. Sessions already open keep the gateway's address for as long as
they live, so the gateway keeps serving them: the background service starts it again whenever it stops while it
was used in the last 30 days, or as soon as a request arrives for it. `shushkit off --here` turns it off for one
folder (and the chats that run there) while it stays on everywhere else; `shushkit on --here` undoes that.

## Names in data, by where they sit (off by default)

`"name_slots": true` in `~/.shushkit/config.json` masks a person's name wherever the structure already says a name
goes there, whole, whatever its case or script, without asking whether each value looks like a name:
- a name column of a CSV, TSV, markdown, box-drawn or SQL result table, of an `INSERT`, and a JSON or YAML key or
  a `key=value` log field: name, first/last/full name, customer, guest, payee, holder, cardholder, contact and the
  like, and their Korean equivalents (이름, 성명, 예금주, 받는분...). A bare `name` column is masked where its value reads like a
  person's name, so product and package names stay readable;
- the other party of a bank or card statement line: the words after `ZELLE FROM`, `WIRE TO`, `PAYMENT FROM`,
  `CHECK 1021`, `IND NAME:`, `보낸분`, `입금`... A merchant after `PAYMENT TO` is masked too;
- a name masked once, again wherever it shows up in another case, order or spacing (`SMITH, JOHN`, `john smith`),
  with the same token, so the model can still tell the people in the rows apart.

Numbers, dates, amounts, ids, headers and code stay readable. Measured on made-up people the rules had never
seen: 3 names in the clear out of 80,000 (Latin, Hangul, romanised Korean and mixed; title, lower and capital
case; eight formats). Code, logs and configs with no person in them: no extra masking, except merchant names in
statement lines. It only adds to what is masked without it. Turning it on masks every open conversation again
once (its texts are remembered under the masking settings): do it when no session is busy.

## The daily recheck

Once a day the background service re-reads what was sent since the last run, at the lowest priority the
system offers (background QoS on macOS: only spare CPU and disk, and nothing a request waits for), with everything Shushkit knows by then (`shushkit recheck`
runs it by hand). It counts values that are known now but went out in the clear, and how many more items
level 5 would have masked; the report shows them under "found late by the recheck". With
`"recheck_mask": true` the ones that look like a person are also masked by the last check from then on (off by
default, since it changes what is sent). It reads only what was sent, which is already masked, so it can find
values that went out in the clear and are known now, never values nobody has recognised yet; seeing more would
mean keeping unmasked text, which Shushkit doesn't do. It uses no model and no network.

## Going back to an earlier release

Each release Shushkit installs is kept in `~/.shushkit/versions` (the last four, from 0.21.1 on), so going back
needs no network. `shushkit rollback` lists them; `shushkit rollback 0.21.2` puts that release in place and hands
the port over to it the same way an update does: the new gateway listens before the old one stops, and the old
one finishes what it was answering, so no request is refused or cut. The release stays pinned (plugin updates
and new sessions don't replace it) until `shushkit rollback forward`, which returns to the newest kept release.
The `rollback` command always runs from the installed plugin, so it works even when the release you went back
to is older than the command.

## When the gateway isn't running (off by default)

Shushkit fails closed: with the gateway stopped, nothing goes to the model. Without help, Claude Code then
retries a refused connection for about 3 minutes before it shows an error. `shushkit front on` adds a small
listener to the background service (macOS) that answers on the gateway's port only when no gateway is running:
for the first 12 seconds of an outage it asks the client to retry, so a restart looks like a short delay; after
that it answers with "Shushkit's gateway is not running, so nothing was sent to the AI", which Claude Code shows
in under a second. It never forwards anything (it has no code that could). It starts listening only when no
gateway runs and stays behind every gateway started after it: macOS hands a new connection to the socket that
started listening last, so while a gateway runs, requests go straight to it. A killed gateway's next requests
are answered at once, none refused. It costs a fraction of a percent of one CPU.

## MCP config files and the secrets in them

`shushkit mcp` reads config files with comments and trailing commas (VS Code's) and edits only the server
entries it wraps, so every comment and the rest of the layout stay as they were; if a comment sits inside an
entry it has to rewrite, it refuses and leaves the file alone. `shushkit mcp unprotect` puts each entry back
exactly as it was.

`shushkit mcp protect --keychain` also moves the secrets in those entries (env values and headers named like a
token, key, password or auth; values after `--token`, `--api-key`, `--password` and similar; anything shaped like
a known key) into the macOS login keychain, and leaves a `shushkit-keychain:` reference in the config; the proxy
fetches them when the server starts. `unprotect` puts them back and removes the keychain items. Before the first
change to each file a copy is kept as `<file>.shushkit-bak` (readable only by you): it still holds the secrets
as they were, so delete it once you're happy. Not covered: secrets in a URL, in other files the server reads,
or under names and shapes it doesn't recognise; apps that copy the config elsewhere keep their copy.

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

- **Fields**, by the words in their name, in any format: `customer="…"`, JSON, YAML, and field names in other languages (Korean, Japanese, Chinese, Spanish, French, German, Portuguese, Italian: `core/lang/*.json`, one file per language).
- **Tables** (mysql, psql, CSV, TSV), by column header. Text columns it doesn't know are masked.
- **SQL `INSERT … (columns) VALUES (…)`**, by the column list, on one line or with rows on the lines after it. Only columns named for personal data are masked; a bare `name` column only when the row is about a person.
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

- **It is not a guarantee.** It misses a first name on its own ("Maria called") until the full name has
  been seen, and names its dictionary doesn't know outside a labelled field.
- **It doesn't hide the code the agent works on.** It has to read code to edit it. Keep what it must not
  see in a private folder.
- **It doesn't cover tools that route requests through their own servers**, such as Cursor, beyond the logs
  and MCP servers you wrap yourself.
- **It is not a sandbox.** The hook reads a command before it runs. It follows variables set earlier on the
  same line, `$( )` that prints a path, names read from a small file (`cat $(cat list.txt)`, `xargs cat <
  list.txt`, `cat list.txt | xargs cat`), files and scripts the same command writes before using them, scripts
  in your workspace or a temp folder that the command runs, and paths written as literal pieces in code
  (`'.e' + 'nv'`). In code run inline (`python3 - <<EOF`, `node -e`) it counts only what the code reads or
  runs, the same rule as for a script file, so code that only mentions `.env` or `key` isn't stopped; `grep -c`,
  `-l` and `-q` print no contents and are allowed on any file. Shell and console history files (`.zsh_history`,
  `.bash_history`, psql, python and others) are blocked like `.env` files, and so are `fc -l`, `fc -R` and
  `history -r`; a printed environment (`env`, `export -p`) has its values masked. It can't follow a script
  outside your workspace and temp folders (tools such as nvm name these files for good reasons), a path a
  program computes (`chr(46) + 'env'`, a decoded string, a loop), or a list file written by an earlier command
  and changed since. What such a command prints still goes through the masking of everything sent to the AI,
  which hides secret-shaped values (keys, tokens, passwords in URLs, `NAME=value` lines of an env file) but not
  a plain word that happens to be a password, nor commands and hostnames in a shell history.

## Develop

```bash
for t in leaks maskstream mcp hook gateway levels mcpwrap codex; do python3 app/test_$t.py; done
bash plugin/sync.sh      # re-sync the plugin's copies after editing app/ or core/
```

## License

Copyright (C) 2026 hcho774. [Apache-2.0](LICENSE). Bundled name data: see [NOTICE](NOTICE).

Claude and Claude Code are trademarks of Anthropic. Shushkit is an independent project, not affiliated
with or endorsed by Anthropic.
