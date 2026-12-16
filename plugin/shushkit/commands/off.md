---
description: Turn Shushkit's gateway off (files and pasted text will reach the AI unmasked)
allowed-tools: Bash(shushkit off:*)
---
!`shushkit off 2>&1`

Tell the user in their language, briefly: the gateway is off for sessions opened from now on; logs and .env files are still covered by the hooks, but files the AI reads and pasted text are not. `/shushkit:on` turns it back on.
