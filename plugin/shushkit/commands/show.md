---
description: See exactly what the AI received in recent requests (opens a report in your browser)
allowed-tools: Bash(shushkit show:*)
argument-hint: "[number of requests, default 5]"
---
!`shushkit show $ARGUMENTS --html 2>&1`

Shushkit opened a report in the user's browser: on the left what the AI received, on the right the real values, which stay on this computer. Tell the user that in one short sentence, in their language. Do not try to read the report.
