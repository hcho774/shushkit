---
description: Check that Shushkit works — made-up personal data goes to Claude, PASS if it never arrives
allowed-tools: Bash(shushkit test:*)
---
!`shushkit test 2>&1`

Above is the result of Shushkit's self-test. Tell the user, in their language and in two or three short lines, whether it passed and what each line means. Do not run anything else.
