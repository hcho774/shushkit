---
description: When the gateway isn't running, have Claude Code told so at once (on) instead of retrying for 3 minutes, or not (off)
allowed-tools: Bash(shushkit front:*)
argument-hint: "on | off"
---
!`shushkit front $ARGUMENTS 2>&1`

Tell the user in their language what changed, in one or two sentences. If it is now on, add that nothing is ever sent unmasked either way: it only changes how quickly a stopped gateway is reported.
