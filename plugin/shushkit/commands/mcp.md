---
description: Other AI apps' MCP connections (Claude Desktop, Cursor, Windsurf, VS Code) — list them, or mask them all
allowed-tools: Bash(shushkit mcp:*)
argument-hint: "[protect [--keychain] | unprotect]"
---
!`shushkit mcp $ARGUMENTS 2>&1`

Tell the user in their language, briefly, which apps and servers were found and whether each is protected. If something changed, say those apps must be restarted. If nothing is protected yet, suggest `/shushkit:mcp protect`. Don't repeat the rest.
