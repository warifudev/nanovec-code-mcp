---
name: nanovec-code-navigator
description: Token-saving AST code search and call-graph navigation workflow for AI coding agents using the nanovec-mcp server (Antigravity, Claude Code, Cursor). Use whenever exploring unfamiliar repositories, tracing callers/impact before refactoring, or avoiding full-file reads.
---

# NanoVec Code Navigator Skill

Use this workflow whenever the `nanovec-code` MCP server (`nanovec-mcp`) is connected so your agent locates exact symbols and line ranges in a single fast lookup instead of burning tokens reading whole files.

## Prerequisites

1. Get a free NanoVec Cloud API key (`1,000` calls/mo, no credit card required) at **https://nanovec.tail9c27a8.ts.net/**.
2. Register `nanovec-mcp` in your MCP client config:

```json
{
  "mcpServers": {
    "nanovec-code": {
      "command": "npx",
      "args": ["-y", "nanovec-mcp@latest", "--root", "."],
      "env": {
        "NANOVEC_API_KEY": "nv_live_YOUR_API_KEY"
      }
    }
  }
}
```

## Mandatory Token-Saving Workflow

1. **Orient first, never guess paths**:
   - Call `workspace_brief` once on a new repository to see language mix, architecture overview, and hotspots.
   - Use `workspace_tree` with a small `max_depth` (`2` or `3`) instead of recursive shell directory listings.
2. **Locate exact ranges before reading files**:
   - Prefer `code_search` (`include_text: false`, `top_k: 3-5`) or `code_symbol` (`include_body: true`) to pinpoint definitions cleanly.
   - Use `code_outline` to inspect file exports and line ranges before opening any source file over 150 lines.
   - Use `code_grep` when searching for exact literals, routes, error codes, or regexes.
3. **Read only the lines you need (0 cloud quota cost)**:
   - Call `code_read_range` with exact `start_line` and `end_line` returned by `code_search` or `code_outline`. Never dump entire large files into context.
4. **Trace impact before editing**:
   - Before modifying a shared function or struct, run `code_references`, `call_graph`, or `code_impact` so you do not miss callers across files.
5. **Verify locally after edits**:
   - Run `code_audit` on edited directories to catch common security or bug patterns, then run `code_check` locally.

## Security Boundaries

- Never attempt to index or upload `.env`, private keys, or credentials (blocked locally by `nanovec-mcp`).
- Keep API keys out of git-tracked files and prompt logs.
