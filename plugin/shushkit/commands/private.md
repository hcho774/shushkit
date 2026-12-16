---
description: Block a folder completely (the AI can't read, search or edit it), unblock it, or list blocked ones
allowed-tools: Bash(shushkit private:*)
argument-hint: "add PATH | remove PATH"
---
!`shushkit private $ARGUMENTS 2>&1`

Tell the user in their language what the output says, in one or two sentences. Blocking works at every masking level and from the next tool call.
