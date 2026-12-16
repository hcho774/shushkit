---
description: Preview what the AI would see of a file before you use it (opens a report in your browser)
allowed-tools: Bash(shushkit check:*)
argument-hint: "<file>"
---
!`shushkit check "$ARGUMENTS" --html 2>&1`

Shushkit opened a report in the user's browser showing what the AI would see of that file. Tell the user that in one short sentence, in their language. Do not open or read the file yourself.
