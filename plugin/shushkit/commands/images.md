---
description: Let images and PDFs through to the AI (on), or withhold them again (off)
allowed-tools: Bash(shushkit images:*)
argument-hint: "on | off"
---
!`shushkit images $ARGUMENTS 2>&1`

Tell the user in their language what changed, in one sentence. If images are now allowed, add that text inside images is not masked. It applies right away, also in this session.
