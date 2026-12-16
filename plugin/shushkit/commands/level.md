---
description: How much Shushkit masks, 1 (secrets only) to 5 (everything); without a number, show the levels
allowed-tools: Bash(shushkit level:*)
argument-hint: "[1-5]"
---
!`shushkit level $ARGUMENTS 2>&1`

Show the user the levels above as a short table in their language, marking the current one. If a level was just set, say it applies from the next message in every session. If the level is 4 or 5 and their terms list is empty, tell them to add entries with /shushkit:terms. Don't repeat anything else.
