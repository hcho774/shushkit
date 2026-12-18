#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 hcho774
"""Claude Code PreToolUse hook — Shushkit for coding agents. Two jobs:

1) MASK program output. A command that starts a dev server or follows a log is run through the masker:
   `yarn dev > /tmp/api.log &` becomes `shushkit-mask --run yarn dev > /tmp/api.log &`. Only the
   program itself is wrapped, so redirects, pipes, `&`, exit codes and signals work as written. The
   rewritten command still goes through Claude Code's usual permission check.

2) BLOCK access to secret files (.env files and folders, keys, credentials) and to Shushkit's own
   unmask map and key. A plain "don't read .env" instruction isn't enforced, so we DENY the call on
   Read, Grep, Bash and Monitor. A Write that would replace a file's real data with tokens is denied
   too. For shell commands the rule is: a command that names a secret file is
   denied unless the command is known not to reveal contents (ls, rm, `dotenv -e FILE -- cmd`, …).

This stops an agent from reading secrets by accident or habit. It is not a sandbox: a program that
builds the path at run time can still open the file.

Matcher: {"matcher":"Bash|Monitor|Read|Grep|Write", ...}. Config (~/.shushkit/config.json or a project
.shushkit.json) may extend/relax the secret list: {"block_files":[...regex], "allow_files":[...]}.
"""
import fnmatch
import glob
import json
import os
import re
import shlex
import sys


def _masker_cmd():
    """How to invoke the masker in rewritten commands. Prefer a bundled sibling script (plugin /
    install layout: shushkit-mask.py next to this hook, or ../shushkit-mask.py) via
    `python3 /abs/path` so no PATH setup is needed; else fall back to the `shushkit-mask`
    command if the user put it on PATH."""
    here = os.path.dirname(os.path.realpath(__file__))
    for cand in (os.path.join(here, "shushkit-mask.py"),
                 os.path.join(here, "..", "shushkit-mask.py")):
        cand = os.path.normpath(cand)
        if os.path.exists(cand):
            return f'python3 "{cand}"'
    return "shushkit-mask"


MASKER = _masker_cmd()
_MARK = "shushkit-mask"        # identifies a command we've already rewritten (idempotency)

# programs whose output is worth masking at the source, matched where a command begins
_CMD = r"(?:^|[;&|(\n{]|\s--(?=\s)|\b(?:do|then|else)(?=\s))[ \t]*(?:\w+=[^\s;&|]*\s+)*(?:(?:sudo|time|nohup|exec|env|rtk)\s+(?:\w+=[^\s;&|]*\s+)*)*"
_WORD_END = r"(?=[\s;&|<>()]|$)"
_START = re.compile(
    _CMD + r"(?P<prog>(?:yarn|npm|pnpm|npx|bunx?)\s(?:[^|&;<>\n]*\s)?(?:start|dev|serve)(?:[:.-][\w:.-]+)?" + _WORD_END +
    r"|(?:(?:npx|pnpm|yarn|bunx)\s+)?(?:nest|nodemon|ts-node|tsx|next|vite|uvicorn|gunicorn|hypercorn|air)" + _WORD_END +
    r"|node\s+(?:-\S+\s+)*[^\s;&|<>]+\.(?:js|ts|mjs|cjs)" + _WORD_END +
    r"|python[\d.]*\s+(?:-\S+\s+)*(?:\S*manage\.py\s+runserver|-m\s+(?:uvicorn|flask|http\.server))" + _WORD_END +
    r"|flask\s+(?:[^|&;<>\n]*\s)?run" + _WORD_END + r"|(?:bin/)?rails\s+s(?:erver)?" + _WORD_END + r"|php\s+artisan\s+serve" + _WORD_END +
    r"|docker(?:-compose|\s+compose)?\s+(?:[^|&;<>\n]*\s)?(?:logs|up)" + _WORD_END + r"|kubectl\s+(?:[^|&;<>\n]*\s)?logs" + _WORD_END +
    r"|tail(?=\s[^|;&<>\n]*-\w*[fF]\b|\s[^|;&<>()\n]*(?:[;&\n]|$)))")    # a log being followed or shown, not data passed on
_QUOTED_OR_COMMENT = re.compile(r"\\.|'[^']*'|\"(?:[^\"\\]|\\.)*\"|(?:(?<=\s)|^)#[^\n]*", re.S | re.M)


def _blank(cmd):
    """The command with strings, comments and heredoc bodies blanked out, every position unchanged."""
    cmd = _HEREDOC.sub(lambda m: m.group()[:m.start(4) - m.start()] + re.sub(r"[^\n]", "_", m.group()[m.start(4) - m.start():]), cmd)
    return _QUOTED_OR_COMMENT.sub(lambda m: "_" * len(m.group()) if m.group()[0] != "#" else " " * len(m.group()), cmd)


def _wrap_programs(cmd):
    """Put the masker in front of each program worth masking; None if there is none."""
    out, pos = [], 0
    for m in _START.finditer(_blank(cmd)):
        a = m.start("prog")
        out += [cmd[pos:a], f"{MASKER} --run "]
        pos = a
    return "".join(out) + cmd[pos:] if out else None


_TEMPLATE = r"(?:[\w-]+\.)*(?:example|sample|template|dist|md|d\.ts)"
# secret files whose CONTENTS must never reach the AI (values, not just names)
_SECRET = re.compile(
    rf"(?:^|/)\.env(?:rc)?(?:\.(?!{_TEMPLATE}$)[\w.-]+)?$"                 # .env, .env.local, not .env.example
    rf"|(?:^|/)\.env(?:\.[\w-]+)?/(?!(?:.*/)?(?:README|{_TEMPLATE}$|[\w.-]*\.{_TEMPLATE}$))."  # files in .env/
    r"|(?:^|/)\.?(?:secrets?|credentials?)(?:\.(?:json|ya?ml|toml|ini|env|txt|properties|conf|cfg|xml|csv|db))?$"
    r"|\.(?:pem|key|p12|pfx|keystore|jks)$"            # private keys / keystores
    r"|(?:^|/)id_(?:rsa|ed25519|ecdsa|dsa)(?:\.pub)?$"
    r"|(?:^|/)\.(?:npmrc|pypirc|netrc|pgpass|my\.cnf)$"
    r"|(?:^|/)\.aws/credentials$"
    # shell and console history: every command ever typed, passwords and tokens included
    r"|(?:^|/)\.(?:zsh_|bash_|sh_|ksh_|z|psql_|mysql_|python_|node_repl_|sqlite_|rediscli_|irb_|mongosh_|dbshell_)?history$"
    r"|(?:^|/)fish_history$|(?:^|/)\.zsh_sessions/."
    r"|(?:^|/)\.ssh/(?!known_hosts|config$)"           # ~/.ssh/* except known_hosts/config
    r"|(?:^|/)\.(?:shushkit|airlock)(?:/?$|/(?:key|stream-map\.json))",   # what turns tokens back into people
    re.IGNORECASE,
)
_OWN = re.compile(r"(?:^|/)\.(?:shushkit|airlock)(?:/?$|/(?:key|stream-map\.json))", re.IGNORECASE)


def _load_cfg(cwd):
    for p in (os.path.join(cwd, ".shushkit.json"),
              os.path.expanduser("~/.shushkit/config.json")):
        try:
            if os.path.exists(p):
                with open(p) as f:
                    return json.load(f)
        except (OSError, ValueError):
            continue
    return {}


def _compile(pats):
    out = []
    for p in [pats] if isinstance(pats, str) else pats or []:
        try:
            out.append(re.compile(p, re.IGNORECASE))
        except re.error:
            pass
    return out


def _private_dirs(cwd, cfg):
    """Folders and files you marked private (`shushkit private add PATH`): nothing in them reaches the AI.
    From ~/.shushkit/config.json and the project's .shushkit.json, both."""
    out = []
    for src, base in ((cfg, cwd), (_global_cfg(), os.path.expanduser("~"))):
        for d in src.get("private") or [] if isinstance(src, dict) else []:
            if isinstance(d, str) and d.strip():
                d = os.path.expanduser(d.strip())
                out.append(os.path.realpath(os.path.join(base, d)))
    return out


def _global_cfg():
    try:
        with open(os.path.expanduser("~/.shushkit/config.json")) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


_HIT = {}                                        # what the last refusal was about: secret / private / own


def _in_private(path, dirs):
    if not dirs or not path:
        return False
    p = os.path.realpath(path)
    return any(p == d or p.startswith(d.rstrip("/") + "/") for d in dirs)


def _note(kind):
    """For the line under replies: what was blocked in this session. No paths, no content."""
    try:
        home = os.path.expanduser("~/.shushkit")
        os.makedirs(home, mode=0o700, exist_ok=True)
        fd = os.open(os.path.join(home, "blocked.jsonl"), os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "a") as f:
            f.write(json.dumps({"t": int(__import__("time").time()), "session": _HIT.get("session", ""),
                                "kind": kind}) + "\n")
    except OSError:
        pass


def _is_secret(path, extra_block, allow):
    if not path:
        return False
    norm = os.path.normpath(path.replace("\\", "/")) + ("/" if path.endswith("/") else "")
    if _OWN.search(norm):                        # never negotiable through allow_files
        return True
    if any(r.search(norm) for r in allow):
        return False
    return bool(_SECRET.search(norm)) or any(r.search(norm) for r in extra_block)


# ───────────────────────── shell commands ─────────────────────────
# may name a secret file without showing what's in it
_HARMLESS = set("ls stat test [ [[ rm rmdir touch mkdir chmod chown file wc tee basename dirname realpath "
                "readlink echo printf true false du cd pushd popd source . ssh ssh-add ssh-keygen ssh-copy-id export unset "
                "declare".split())
# env-file loaders: start a program with the file, don't print it
_LOADER_FLAG = re.compile(r"^(?:-e|--env|--env-file|-f|--env-file-if-exists)$")
_LOADERS = set("dotenv docker docker-compose podman node bun tsx ts-node nodemon uvicorn env-cmd op".split())
# options whose value is not a file to be read: a count, a file type, or a key that is used but not shown
_VALUE_FLAGS = {"grep": {"-A", "-B", "-C", "-m", "--color"}, "rg": {"-A", "-B", "-C", "-m", "-t", "-T", "-g", "-j", "--type", "--glob"},
                "scp": {"-i", "-P", "-F"}, "sftp": {"-i"}, "rsync": {"-e"}, "openssl": {"-keyout", "-out", "-inkey", "-key"},
                "curl": {"--key", "--cert", "-E", "--cacert"}, "git": {"-C", "-c"}, "kubectl": {"--kubeconfig"}}
# print the environment, which after `source .env` means printing the file
_PRINT_ENV = re.compile(r"^(?:env|printenv|set|export|declare)$")
# the first plain argument is a pattern, not a file
_PATTERN_FIRST = set("grep egrep fgrep rg ag ack sed awk gawk jq yq".split())
_TEXT_FLAGS = {"-m", "--message", "-b", "--body", "-t", "--title", "--notes", "-F"}
_CODE_RUNNERS = re.compile(r"^(?:python[\d.]*|node|bun|deno|ruby|perl|php|sh|bash|zsh|tsx|ts-node)$")
_WRAPPERS = set("sudo command time nohup env exec xargs rtk builtin nice then do else if while until ! {".split())
_HEREDOC = re.compile(r"(?<!<)<<(?!<)-?[ \t]*(['\"]?)([A-Za-z_]\w*)\1(?![ \t]*\))([^\n]*)\n(.*?)(?:\n[ \t]*\2(?=\s|$)|\Z)", re.S)
_SUBST = re.compile(r"\$\(([^()]*(?:\([^()]*\)[^()]*)*)\)|`([^`]*)`")
_PATHISH = re.compile(r"[~\w./*?\[\]{},-]*[./][\w./*?\[\]{},-]+|[\w-]+")


_EXPANDED = [0]                                  # brace expansions in this command


def _expand(word, cwd):
    """The paths a shell word may stand for: ~ and $HOME, {a,b}, globs, and cwd-relative names."""
    if re.fullmatch(r"\$\{?HISTFILE\}?", word):     # the shell's history file, whatever it is called
        return [os.path.join(os.path.expanduser("~"), ".zsh_history")]
    w = re.sub(r"^(?:~|\$HOME|\$\{HOME\})(?=/|$)", os.path.expanduser("~"), word)
    if not re.search(r"[./*?\[{]", w) and not os.path.exists(os.path.join(cwd, w)):
        return []                                # `kubectl get secrets`: a word, not a file
    m = re.search(r"\{([\w.*/~-]*,[\w.*/~,-]*)\}", w)   # {.env,.env.local}: shell braces, not code ({"a":1,"b":2})
    if m:
        _EXPANDED[0] += 1
        if _EXPANDED[0] > 2000:                  # a word that expands without end: stop, don't stall the tool call
            return []
        return [p for alt in m.group(1).split(",")[:50] for p in _expand(w[:m.start()] + alt + w[m.end():], cwd)]
    full = w if os.path.isabs(w) else os.path.join(cwd, w)
    out = [w, full]
    if re.search(r"[*?\[]", w):
        out += glob.glob(full)[:500]
    elif os.path.islink(full):
        out.append(os.path.realpath(full))
    if not w.endswith("/") and re.search(r"(?:^|/)\.env(?:\.[\w-]+)?$", w) and os.path.isdir(full):
        out.append(full + "/x")
    return out


_ASSIGN = re.compile(r"(?:^|[;&|(\s])(?:export\s+|local\s+|readonly\s+|declare\s+(?:-\w+\s+)*)?([A-Za-z_]\w*)="
                     r"(\"[^\"]*\"|'[^']*'|[^\s;&|)]*)")
_FOR = re.compile(r"\bfor\s+([A-Za-z_]\w*)\s+in\s+([^;\n]*?)\s*(?:;|\n)\s*do\b")
_PRINTS = set("echo printf ls find fd realpath readlink dirname basename printenv".split())


_WRITTEN = {}                                     # path -> text this command writes into it before using it
_TEMP_DIRS = tuple(os.path.realpath(d) + os.sep for d in {"/tmp", "/private/tmp", "/var/folders", os.environ.get("TMPDIR") or "/tmp"})


def _note_writes(cmd, cwd):
    """`cat > f <<EOF … EOF`, `echo … > f`, `printf … > f`, `tee f <<EOF`: what a file will hold when a later
    part of the same command runs or reads it, which the file on disk can't say yet."""
    for m in _HEREDOC.finditer(cmd):
        head = cmd[cmd.rfind("\n", 0, m.start()) + 1:m.start()] + " " + m.group(3)
        c = re.search(r"(?:^|[;&|]\s*)(cat|tee)\b(.*)$", head)
        if not c:
            continue
        r = re.search(r">>?\s*([^\s;&|<>]+)", c.group(2))
        t = re.search(r"(?:^|\s)(?!-)([^\s;&|<>]+)", c.group(2)) if c.group(1) == "tee" else None
        dst = r.group(1) if r else t.group(1) if t else None
        if dst:
            _WRITTEN[_abs(dst, cwd)] = _WRITTEN.get(_abs(dst, cwd), "") + m.group(4) + "\n"
    flat = _HEREDOC.sub("", cmd)
    # possessive: the alternatives can't overlap or give back, so a line without a redirect costs one pass
    for m in re.finditer(r"(?:^|[;&|(]\s*)(echo|printf)\s++((?:'[^']*+'|\"[^\"]*+\"|[^;&|<>\n'\"])*+)(>>?)\s*+([^\s;&|<>]+)", flat, re.M):
        try:
            words = shlex.split(m.group(2))
        except ValueError:
            continue
        text = (" ".join(words) + "\n").replace("\\n", "\n") if m.group(1) == "echo" else \
            (words[0] if words else "").replace("\\n", "\n")
        key = _abs(m.group(4), cwd)
        _WRITTEN[key] = (_WRITTEN.get(key, "") if m.group(3) == ">>" else "") + text


def _abs(path, cwd):
    return os.path.normpath(os.path.join(cwd, os.path.expanduser(path.strip("\"'"))))


def _file_text(path, cwd, sec, limit=64 * 1024):
    """What a file the command reads names or code from holds: as this command writes it, or from disk if it is
    small and isn't a secret itself (then the command is refused for that anyway)."""
    full = _abs(path, cwd)
    if full in _WRITTEN:
        return _WRITTEN[full]
    if sec(path) or sec(full) or not os.path.isfile(full):
        return None
    try:
        if os.path.getsize(full) > limit:
            return None
        with open(full, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


_READS_NAMES = set("cat head tail".split())


def _substitute(cmd, cwd, sec):
    """The command line with what it computes put in place, as far as it can be known before it runs:
    variables set earlier on the same line (`f=~/.zsh_history; cat $f`), loop lists, and $( ) or backticks
    whose output is a path they print (`cat $(echo ~/.zsh_history)`)."""
    vals = {}
    for m in _ASSIGN.finditer(cmd):
        vals.setdefault(m.group(1), m.group(2).strip("\"'"))
    for m in _FOR.finditer(cmd):
        vals.setdefault(m.group(1), m.group(2).split()[0] if m.group(2).split() else "")
    out = cmd
    for _ in range(3):                           # a variable made from another one
        new = re.sub(r"\$\{?([A-Za-z_]\w*)\}?", lambda m: vals.get(m.group(1), m.group(0)), out)
        if new == out:
            break
        out = new

    dq = [m.span() for m in re.finditer(r'"(?:[^"\\]|\\.)*"', re.sub(r"'[^']*'", lambda q: "_" * len(q.group()), out))]

    def printed(m):
        inner = (m.group(1) or m.group(2) or "").strip()
        words = inner.split()
        if words and os.path.basename(words[0]) in _PRINTS:
            return " ".join(w for w in words[1:] if not w.startswith("-"))
        files = [w for w in words[1:] if not w.startswith("-") and not w.isdigit()] if words and \
            os.path.basename(words[0]) in _READS_NAMES else words[1:2] if words[:1] == ["<"] else []
        if any(a < m.start() < b for a, b in dq):
            files = []                           # "$(cat spec.md)": one piece of text, not a list of names
        if files:                                # cat $(cat list.txt): the names that file holds
            texts = [_file_text(f, cwd, sec) for f in files[:4]]
            if all(t is not None for t in texts):
                return " ".join(" ".join(shlex.quote(w) for w in t.split()[:200]) for t in texts)
        return m.group(0)
    quoted = [m.span() for m in re.finditer(r"'[^']*'", out)]   # the shell runs no $( ) inside single quotes
    return _SUBST.sub(lambda m: m.group(0) if any(a <= m.start() < b for a, b in quoted) else printed(m), out)


# in a script file, a path counts only where it is handed to a read: a test or a scanner names paths as text
_READ_CALL = re.compile(r"\b(?:open|io\.open|codecs\.open|readFileSync|readFile|createReadStream|File\.read|IO\.read|"
                        r"file_get_contents|fopen|read_csv|read_json|read_table|read_excel|loadtxt|load_dotenv|"
                        r"dotenv_values|copyfile|copy2?|fileinput\.input|Bun\.file|readTextFile|readTextFileSync)\s*\("
                        r"|\bPath\s*\(")
# code that hands a string to a shell or starts a program with it
_RUN_CALL = re.compile(r"\b(?:subprocess\.(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)|"
                       r"os\.(?:system|popen|exec\w*|spawn\w*)|execSync|execFileSync|spawnSync|spawn|exec|execFile|"
                       r"system|popen|shell_exec|passthru|proc_open)\s*\(")
_ASSIGN_STR = re.compile(r"""(?:^|[;\n{])[ \t]*(?:const |let |var |my |\$)?([A-Za-z_]\w*)[ \t]*=[ \t]*(?:[rbfu]{0,2})["']([^"'\n]+)["']""")
_WRITE_MODE = re.compile(r"""^\s*["'][wax]""")


def _read_args(text):
    """The text of the arguments of every read call in a script, write modes left out."""
    out = []
    for m in _READ_CALL.finditer(text):
        line = text[text.rfind("\n", 0, m.start()) + 1:m.start()]
        if len(re.findall(r'(?<!\\)"', line)) % 2 or len(re.findall(r"(?<!\\)'", line)) % 2:
            continue                             # inside a string: a command written down as text
        depth, i, end = 1, m.end(), min(len(text), m.end() + 300)
        while i < end and depth:
            depth += {"(": 1, ")": -1}.get(text[i], 0)
            i += 1
        args = text[m.end():i - 1]
        tail = text[i:i + 30]
        if m.group().startswith("Path") and not re.match(r"\s*\.(?:read|open)", tail):
            continue                             # Path("x") that isn't read here
        parts = [a for a in re.split(r",(?![^()]*\))", args)]
        if any(_WRITE_MODE.match(a) or re.match(r"\s*mode\s*=\s*[\"'][wax]", a) for a in parts[1:]):
            continue
        def joined(j):                           # os.path.join(home, ".x", "key") -> "x/.x/key"
            pieces = [x.strip() for x in re.split(r",(?![^()]*\))", j.group(1))]
            lit = [re.fullmatch(r"""["']([^"']*)["']""", x) for x in pieces]
            path = "/".join(l.group(1) if l else "x" for l in lit)
            return '"' + path + '"'
        args = re.sub(r"(?:os\.)?path\.join\(((?:[^()]|\([^()]*\))*)\)", joined, args)
        for _ in range(8):                       # '.e' + 'nv' and '.e' 'nv': one string
            new = re.sub(r"""(["'])([^"'\n]*)\1\s*\+?\s*(["'])([^"'\n]*)\3""", lambda q: '"' + q.group(2) + q.group(4) + '"', args)
            if new == args:
                break
            args = new
        out.append(args)
    return "\n".join(out)


def _secret_in_inline(code, cwd, sec, depth):
    """Code run straight from the command line (`python3 - <<EOF`, `node -e '...'`): the same rule as a script
    file. What it reads counts, with a name it set earlier on (`p = ".env"; open(p)`), and so does a command
    it runs. A path it only writes down (an edit to a file, a test, a .gitignore line) doesn't."""
    named = {m.group(1): m.group(2) for m in _ASSIGN_STR.finditer(code)}
    args = _read_args(code)
    if named and args:
        args = re.sub(r"(?<![\w.'\"])([A-Za-z_]\w*)(?![\w'\"(])",
                      lambda m: '"' + named[m.group(1)] + '"' if m.group(1) in named else m.group(0), args)
    hit = _secret_in_code(args, cwd, sec)
    if hit:
        return hit
    for m in _RUN_CALL.finditer(code):
        d, i, end = 1, m.end(), min(len(code), m.end() + 600)
        while i < end and d:
            d += {"(": 1, ")": -1}.get(code[i], 0)
            i += 1
        strs = [named.get(w, w) for w in re.findall(r"""["']([^"'\n]*)["']|\b([A-Za-z_]\w*)\b""", code[m.end():i - 1])
                for w in w if w]
        line = " ".join(x for x in strs if x in named.values() or x not in named)
        if line.strip() and _secret_in_command(line, cwd, sec, depth + 1):
            return _secret_in_command(line, cwd, sec, depth + 1)
    return None


def _script_of(name, args, cwd):
    """A script file this command runs, if it is in the workspace and can be read now: (path, is_shell)."""
    cand = None
    if name in ("sh", "bash", "zsh", "source", ".") and args and not args[0].startswith("-"):
        cand, shell = args[0], True
    elif _CODE_RUNNERS.match(name) and args and not args[0].startswith("-"):
        cand, shell = args[0], name in ("sh", "bash", "zsh")
    elif "/" in name or name.endswith((".sh", ".py")):
        cand, shell = name, None
    if not cand:
        return None
    path = os.path.realpath(os.path.join(cwd, os.path.expanduser(cand)))
    written = _WRITTEN.get(_abs(cand, cwd))
    if written is not None:                      # cat > run.sh <<EOF … EOF; bash run.sh
        text = written
    else:
        roots = [os.path.realpath(r) for r in (cwd, os.environ.get("CLAUDE_PROJECT_DIR") or cwd)]
        # the workspace, and temp folders where scripts written for the moment go; not tools installed
        # elsewhere (nvm.sh and alike name such files for good reasons)
        temp = path.startswith(_TEMP_DIRS) and not path.startswith(os.path.realpath(os.path.expanduser("~")) + os.sep)
        if not (any(path == r or path.startswith(r + os.sep) for r in roots) or temp) or not os.path.isfile(path):
            return None
        try:
            if os.path.getsize(path) > 256 * 1024:
                return None
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError:
            return None
    if shell is None:
        first = text.split("\n", 1)[0]
        shell = not re.search(r"python|node|ruby|perl|php|deno|bun", first) and not path.endswith((".py", ".js", ".rb"))
    return path, text, shell


def _secret_in_command(cmd, cwd, sec, depth=0):
    """Return the secret path a shell command would reveal, or None."""
    if depth > 4:
        return None
    if depth == 0:
        _WRITTEN.clear()
        _EXPANDED[0] = 0
        _note_writes(cmd, cwd)
    if depth == 0 and ("$" in cmd or "`" in cmd):
        sub = _substitute(cmd, cwd, sec)
        if sub != cmd:
            hit = _secret_in_command(sub, cwd, sec, depth + 1)
            if hit:
                return hit
    bodies = []

    def heredoc(m):
        bodies.append((cmd[cmd.rfind("\n", 0, m.start()) + 1:m.start()], m.group(4)))
        return m.group(3) + "\n"

    flat = _HEREDOC.sub(heredoc, cmd)
    # the body runs wherever an earlier `cd` left it, so relative names count from every folder it went to
    dirs, here = [cwd], cwd
    for to in re.findall(r"(?:^|[;&|(]\s*)(?:cd|pushd)\s+([^\s;&|)]+)", re.sub(r"'[^']*'", "''", flat), re.M):
        here = os.path.normpath(os.path.join(here, re.sub(r"^(?:~|\$HOME)(?=/|$)", os.path.expanduser("~"), to.strip("\"'"))))
        dirs.append(here)
    for head, body in bodies:                    # `python3 <<EOF` runs its body; `cat <<EOF` just writes it
        first = [w for w in re.split(r"[|;&]\s*", head)[-1].split() if w not in _WRAPPERS]
        if first and _CODE_RUNNERS.match(os.path.basename(first[0])):
            shell = os.path.basename(first[0]) in ("sh", "bash", "zsh")
            for d in dirs:
                hit = _secret_in_command(body, d, sec, depth + 1) if shell else _secret_in_inline(body, d, sec, depth)
                if hit:
                    return hit
    flat = _QUOTED_OR_COMMENT.sub(lambda m: "" if m.group()[0] == "#" else m.group(), flat)
    single = re.sub(r"'[^']*'", "''", flat)      # substitutions don't run inside single quotes
    for m in _SUBST.finditer(single):
        hit = _secret_in_command(m.group(1) or m.group(2) or "", cwd, sec, depth + 1)
        if hit:
            return hit
    try:
        lex = shlex.shlex(flat.replace("\\\n", " ").replace("\n", " ; "), posix=True, punctuation_chars="();<>|&")
        lex.whitespace_split, lex.commenters = True, ""
        toks = list(lex)
    except ValueError:                           # unbalanced quotes: fall back to a plain word scan
        return next((w for w in _PATHISH.findall(flat) if any(sec(p) for p in _expand(w, cwd))), None)
    seg, listed, sourced, fed = [], None, None, None
    for t in toks + [";"]:
        if not t or t.strip("();|&"):
            seg.append(t)
            continue
        hit = _segment(seg, cwd, sec, depth)
        if hit:
            return hit
        words = _simple(seg)
        name = os.path.basename(words[0]) if words else ""
        named = next((w for w in words[1:] if any(sec(p) for p in _expand(w, cwd)) or _glob_hits_env(w)), None)
        if listed and "xargs" in seg and not set(words[:1]) & _HARMLESS:
            return listed                        # ls .env* | xargs cat
        if "xargs" in seg and words and words[0] not in _HARMLESS and not (
                words[0] in ("grep", "egrep", "fgrep", "rg") and _quiet_grep(words[1:])):
            src = fed if fed else None           # cat list.txt | xargs cat
            for i, w in enumerate(seg[:-1]):
                if w == "<" or (w == "-a" and seg.index("xargs") < i):
                    src = [seg[i + 1]]           # xargs cat < list.txt, xargs -a list.txt cat
            for f in src or []:
                ft = _file_text(f, cwd, sec)
                hit = ft and next((n for n in ft.split()[:500] if any(sec(p) for p in _expand(n, cwd))), None)
                if hit:
                    return hit
        fed = [w for w in words[1:] if not w.startswith("-")] if t.strip() == "|" and name in _READS_NAMES else None
        listed = named if t.strip() == "|" and name in ("ls", "find", "fd", "echo", "printf") else None
        if name in ("source", ".") and named:
            sourced = named
        elif sourced and ((_PRINT_ENV.match(name) and len(words) == 1) or name == "printenv" or
                          (name in ("echo", "printf") and re.search(r"\$\{?[A-Za-z_]", " ".join(words)))):
            return sourced                       # source .env && echo $DB_PASSWORD
        if name in ("cd", "pushd") and len(words) > 1:
            to = re.sub(r"^(?:~|\$HOME)(?=/|$)", os.path.expanduser("~"), words[1])
            cwd = os.path.normpath(os.path.join(cwd, to))
        seg = []
    return None


def _quiet_grep(args):
    for a in args:
        if a in ("--count", "--files-with-matches", "--files-without-match", "--quiet", "--silent"):
            return True
        if re.fullmatch(r"-[A-Za-z]+", a) and re.search(r"[clLq]", a) and not re.search(r"[efmABCgtTjoO]", a):
            return True
    return False


def _glob_hits_env(g):
    """A pattern aimed at env files: .env*, .env.*, {.env,.env.local} — but not a plain * or *.ts."""
    for alt in re.sub(r"[{}]", ",", g).split(","):
        alt = alt.rsplit("/", 1)[-1]
        if alt[:1] not in ("", "*") and any(fnmatch.fnmatch(n, alt) for n in (".env", ".env.local", ".env.production")):
            return True
    return False


def _simple(seg):
    """The words of a simple command, without redirects, VAR=x and wrappers such as sudo."""
    words, i = [], 0
    while i < len(seg):
        if seg[i] and not seg[i].strip("<>&") and ("<" in seg[i] or ">" in seg[i]):
            i += 2
            continue
        words.append(seg[i])
        i += 1
    first = words[:1]
    while words and (words[0] in _WRAPPERS or re.match(r"^\w+=", words[0])):
        opts = words.pop(0) in ("env", "sudo", "xargs", "nice", "time", "command", "exec")
        while opts and words and words[0].startswith("-"):           # sudo -u me, xargs -n 1
            if words.pop(0) in ("-u", "-n", "-I", "-P", "-L", "-g", "-S") and words:
                words.pop(0)
    return words or (first if first == ["env"] else [])


def _secret_in_code(code, cwd, sec):
    for q in re.findall(r"""["'`]([^"'`\n]+)["'`]""", code):
        for w in [q] + q.split():
            if any(sec(p) for p in _expand(w, cwd)):
                return w
    return None


def _segment(seg, cwd, sec, depth):
    """One simple command, already split into words."""
    for i, t in enumerate(seg):                  # reading FROM a secret is a leak, writing TO one isn't
        if t and not t.strip("<>&") and "<" in t and t != "<<<" and i + 1 < len(seg):
            if any(sec(p) for p in _expand(seg[i + 1], cwd)):
                return seg[i + 1]
    words = _simple(seg)
    if not words:
        return None
    name, args = os.path.basename(words[0]), words[1:]
    if name.startswith("shushkit-mask") or any(a.endswith("shushkit-mask.py") for a in args[:1]):
        if "--unmask" in args:
            return "--unmask"
    if name in ("sh", "bash", "zsh", "eval") and args:
        for a in args:
            if " " in a or name == "eval":
                hit = _secret_in_command(a, cwd, sec, depth + 1)
                if hit:
                    return hit
    script = _script_of(name, args, cwd) if depth < 3 else None
    if script:                                   # bash read.sh: what the script itself reads
        path, text, shell = script
        here = os.path.dirname(path)
        hit = _secret_in_command(text, here, sec, depth + 1) if shell else _secret_in_code(_read_args(text), here, sec)
        if hit:
            return hit
    if _CODE_RUNNERS.match(name):
        for k, a in enumerate(args[:-1]):
            if a in ("-c", "-e", "-p", "-pe", "--eval", "--print", "-r", "-ne"):
                hit = (_secret_in_command(args[k + 1], cwd, sec, depth + 1) if name in ("sh", "bash", "zsh")
                       else _secret_in_inline(args[k + 1], cwd, sec, depth))
                if hit:
                    return hit
    if name == "fc" and any(re.match(r"-\w*[lR]", a) for a in args):
        return "fc " + " ".join(args)           # fc -l / fc -R: the shell's history, by another door
    if name == "history" and any(re.match(r"-\w*[rn]", a) for a in args):
        return "history " + " ".join(args)      # bash: history -r reads the history file
    if name in _HARMLESS:
        return None
    if name in ("grep", "egrep", "fgrep", "rg", "ag", "ack") and _quiet_grep(args):
        return None                              # grep -c / -l / -q: counts, file names or nothing
    if name == "find" and not any(a.startswith(("-exec", "-ok")) for a in args):
        return None
    if name == "git":
        while args[:1] and args[0] in ("-C", "-c", "--git-dir", "--work-tree") or args[:1] and args[0].startswith("-"):
            args = args[2:] if args[0] in ("-C", "-c", "--git-dir", "--work-tree") else args[1:]
        sub = args[0] if args else ""
        if sub in ("branch", "switch", "tag", "push", "pull", "fetch", "merge", "rebase", "add", "rm", "status", "check-ignore", "ls-files", "restore", "checkout"):
            return None
        if sub in ("show", "diff", "log", "blame", "cat-file", "grep", "stash"):
            args = [p for a in args for p in (a, a.split(":", 1)[-1])]
    skip_pattern = name in _PATTERN_FIRST and not any(a in ("-e", "-f", "--regexp") for a in args)
    plain = [a for a in args if not a.startswith("-")]
    writes_last = name in ("cp", "mv", "ln", "install") and len(plain) > 1
    k = 0
    while k < len(args):
        a = args[k]
        if a in _TEXT_FLAGS and name in ("git", "gh"):
            k += 2
            continue
        if _LOADER_FLAG.match(a) and (name in _LOADERS or any(x in _LOADERS for x in args[:k])):
            k += 2
            continue
        if a in _VALUE_FLAGS.get(name, ()):
            k += 2
            continue
        if a.startswith(("--env-file=", "--message=", "--body=", "--exclude", "--ignore")):
            k += 1
            continue
        if not a.startswith("-") and skip_pattern:
            skip_pattern = False
            k += 1
            continue
        if writes_last and a == plain[-1] and k == len(args) - 1:
            break
        w = a.split("=", 1)[1] if a.startswith("--") and "=" in a else a
        w = w[1:] if w.startswith("@") else w    # curl -d @.env
        if w and any(sec(p) for p in _expand(w, cwd)):
            return w
        k += 1
    return None


def _deny(reason):
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": reason,
    }}))


_WHY = ("Shushkit blocked reading {what} — it's a secret file whose contents (DB passwords, API keys) "
        "must not reach the AI. Ask the human for the specific value, or use the names only. "
        "To allow, add it to allow_files in ~/.shushkit/config.json.")
_WHY_PRIVATE = ("Shushkit blocked {what}: the user marked this folder private, so nothing in it may reach the AI. "
                "Don't look for another way in; ask the user to describe what you need, or to paste the part that is "
                "safe to share.")
_WHY_OWN = ("Shushkit blocked this: it would turn masked tokens back into real personal data. Only the human "
            "can do that, in their own terminal. Work with the tokens as they are — the same token always "
            "means the same value.")


def _refuse(what):
    own = what == "--unmask" or _OWN.search(what)
    kind = "own" if own else "private" if _HIT.get("private") else "secret"
    _note(kind)
    _deny(_WHY_OWN if own else _WHY_PRIVATE.format(what=what) if kind == "private" else _WHY.format(what=what))


def main():
    try:
        data = json.load(sys.stdin)
    except ValueError:
        return                                   # malformed -> no change
    tool = data.get("tool_name")
    ti = data.get("tool_input", {}) or {}
    cwd = data.get("cwd") or os.getcwd()
    cfg = _load_cfg(cwd)
    extra_block = _compile(cfg.get("block_files"))
    allow = _compile(cfg.get("allow_files"))
    private = _private_dirs(cwd, cfg)
    _HIT["session"] = data.get("session_id") or ""

    def sec(p):
        if _in_private(os.path.join(cwd, p) if p and not p.startswith("/") else p, private):
            _HIT["private"] = True
            return True
        return _is_secret(p, extra_block, allow)

    if tool in ("Edit", "MultiEdit", "Write", "NotebookEdit", "Glob") and private:
        p = ti.get("file_path") or ti.get("notebook_path") or ti.get("path") or ""
        if p and sec(p) and _HIT.get("private"):
            _refuse(p)
            return

    if tool in ("Read", "Grep"):                 # deny secrets, following symlinks and cwd
        p = ti.get("file_path") or ti.get("path") or ""
        for cand in _expand(p, cwd) if p else []:
            if sec(cand):
                _refuse(p if _OWN.search(cand) else os.path.basename(p.rstrip("/")) or cand)
                return
        g = str(ti.get("glob") or "")
        if g and (sec(g) or _glob_hits_env(g)) and not any(a.search(g) for a in allow):
            _refuse(g)
        return

    if tool == "Write":                          # the gateway puts a file's own values back; whatever token is
        path = os.path.join(cwd, ti.get("file_path") or "")       # left over would overwrite real data
        left = set(re.findall(r"⟦[A-Z]+-PII-[0-9a-f]{8}⟧", str(ti.get("content") or "")))
        if left and os.path.isfile(path):
            try:
                with open(path, encoding="utf-8") as f:
                    now = f.read()
            except (OSError, ValueError):
                now = ""
            if any(t not in now for t in left):
                _deny("Shushkit stopped this Write: it would replace real data in an existing file with masked tokens. "
                      "Use Edit and change only the lines you need, leaving lines with tokens as they are.")
        return

    if tool not in ("Bash", "Monitor"):
        return
    cmd = ti.get("command", "")
    if not cmd:
        return

    # (2) block a command that would reveal a secret file's contents
    hit = _secret_in_command(cmd, cwd, sec)
    if hit:
        _refuse(hit)
        return

    # (1) mask program output
    if _MARK in cmd:
        return                                   # already masked
    new = _wrap_programs(cmd)
    if new:
        print(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse", "updatedInput": {**ti, "command": new}}}))


if __name__ == "__main__":
    main()
