---
name: nanovec-code-navigator
description: Pre-edit impact analysis, call-graph tracing, and bilingual JP/EN code search workflow for AI coding agents using nanovec-mcp (Antigravity, Claude Code, Codex, OpenCode, Cursor). Use before refactoring shared symbols, exploring unfamiliar repositories, or avoiding redundant full-file reads.
---

# NanoVec Code Navigator Skill

Use this workflow whenever the `nanovec-code` MCP server (`nanovec-mcp`) is connected so your agent traces impact and locates exact symbols in 1 fast call instead of burning context reading whole files.

## Prerequisites

1. Optionally preview what files would be synced locally (0 network calls):
   ```bash
   npx -y nanovec-mcp@latest --dry-run --root .
   ```
2. Get a free NanoVec Cloud API key (`3,000` calls/mo, no credit card required) at **https://nanovec.tail9c27a8.ts.net/**.
3. Register `nanovec-mcp` (defaults to lean `--profile core` 6 tools; pass `--profile full` for all 16) and run `npx -y nanovec-mcp@latest init-rules` in your repo.

## Recommended Workflow

1. **Trace impact before editing shared code**:
   - Call `code_impact(target=...)` or `call_graph(symbol=...)` before changing shared functions, structs, or API contracts so callers and affected tests are never missed.
2. **Use `code_search` for conceptual or JP/EN lookups**:
   - Start with `code_search(query=..., include_text=true, top_k=4)` to fetch exact AST chunks and line ranges in a single turn.
3. **Use `code_symbol` for exact definitions**:
   - Call `code_symbol(name=..., include_body=true)` when you already know the symbol name.
4. **Read extra lines locally (0 cloud quota)**:
   - Do NOT re-read lines already returned by `code_search` or `code_symbol`. When surrounding context is needed, call `code_read_range(path=..., start_line=..., end_line=...)` (executes 100% locally).
5. **Use standard grep freely for simple known-file literals**:
   - Simple 1-word exact checks in a known file can use `code_grep` or native grep directly.

## Security Boundaries

- Client-side filename + content secret scanning, nested `.gitignore`, and `.nanovecignore` block secrets locally before upload.
- Keep API keys out of git-tracked files and prompt logs.
