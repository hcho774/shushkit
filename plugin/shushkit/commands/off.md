---
description: Turn Shushkit's gateway off, here only (this folder or chat) or everywhere
allowed-tools: Bash(shushkit off:*)
---
The user asked: $ARGUMENTS

Decide where to turn it off, from the user's words in this request and the message that led to it:
- "here", "this chat", "this folder", "this project", "여기", "이 채팅", "이 폴더" or anything about one place: run `shushkit off --here` (sessions opened in this folder go to the AI directly; Shushkit stays on everywhere else).
- "everywhere", "all", "completely", "전부", "다", "전체": run `shushkit off` (every new session).
- Not clear which: ask the user "Off for this folder only, or everywhere?" and wait. Never turn it off everywhere on a guess.

Then tell the user in their language, briefly, what the command printed: sessions open now keep working (the gateway goes on serving them); new sessions in that scope reach the AI unmasked, except logs and .env files (still covered by the hooks). `/shushkit:on` (with `--here` for one folder) turns it back on.
