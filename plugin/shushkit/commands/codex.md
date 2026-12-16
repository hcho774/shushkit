---
description: Send Codex (the CLI and the ChatGPT app) through Shushkit too, or stop; without an argument, show whether it does
allowed-tools: Bash(shushkit codex:*)
argument-hint: "[on | off]"
---
!`shushkit codex $ARGUMENTS 2>&1`

Tell the user in their language, in one or two sentences, what the output says. If it was turned on, add that it applies from Codex's next session and that Codex shows tokens where personal data was.
