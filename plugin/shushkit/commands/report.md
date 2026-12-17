---
description: One report over many sessions - what was masked, what may have been missed, what the AI saw of this computer (opens in your browser)
allowed-tools: Bash(shushkit report:*)
argument-hint: "[--days N | --since YYYY-MM-DD --until YYYY-MM-DD]"
---
!`shushkit report $ARGUMENTS --html 2>&1`

Shushkit opened a report in the user's browser, made from the logs on this computer only. Tell the user that in one short sentence, in their language. Do not try to read the report.
