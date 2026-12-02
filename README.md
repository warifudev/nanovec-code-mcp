# `nanovec-mcp` (v0.8.1)

Thin, transparent, **zero-dependency** Node.js (`>= 18`) MCP client for **NanoVec Code Cloud** — stop Antigravity, Claude Code, and Cursor from wasting tokens reading entire files just to locate one function.

- **Measured on a 102-file polyglot repo**: **98.7% token reduction** (`126,837 -> 1,632 tokens`) and **1.41 ms** avg server search latency.
- **Free Beta Key (1,000 calls/mo, no credit card)**: https://nanovec.tail9c27a8.ts.net/
- **Pro Plan ($9/mo, 100,000 calls/mo fair-use, 50 MB/repo)**: instant activation & self-serve usage/savings tracker on the site.

---

## Security & Privacy Guarantees

- **0 External npm Dependencies**: Built 100% on Node.js built-in modules (`node:fs`, `node:path`, `node:crypto`, `node:child_process`) so you can audit every line of file handling in minutes.
- **Client-Side Secret Blocking**: `.env`, `.env.*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `id_rsa`, `id_ed25519`, `*secret*`, `*credential*`, `.npmrc`, `.netrc`, `.pypirc`, `.gitignore`-excluded files, and binaries never leave your machine.
- **Zero-Disk Cloud RAM Server**: Source files never touch server SSD (`0 B` persisted). In-memory indexes automatically wipe after 60 minutes of inactivity, with transparent SHA-256 diff resync when you resume.
- **Hybrid Local Execution**: `code_read_range` and `code_check` execute 100% locally on your machine without consuming cloud quota.

---

## Quick Setup (30 Seconds)

1. Grab a free API key (`nv_live_...`) at **https://nanovec.tail9c27a8.ts.net/** (no card required).
2. Add to your Antigravity / Claude Code / Cursor `mcp_config.json`:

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

> `NANOVEC_API_URL` defaults to `https://nanovec.tail9c27a8.ts.net` and can be overridden in `env` if needed.

---

## Included MCP Tools (16)

| Category | Tools |
|---|---|
| **Discovery & Search** | `workspace_brief`, `workspace_overview`, `workspace_tree`, `code_search`, `code_grep` |
| **AST & Graph Intelligence** | `code_outline`, `code_symbol`, `code_references`, `call_graph`, `code_impact` |
| **Local Read & Checks (0 Quota)** | `code_read_range`, `code_check` |
| **Quality & Memory** | `code_audit`, `code_idioms`, `project_memory`, `workspace_sync` |

Also exposes MCP resources `nanovec://overview` and `nanovec://usage` (real-time saved tokens & monthly quota).

---

## 日本語サマリー

- **無料枠**: 月 1,000 コール・最大 10 MB / リポジトリ（クレカ不要・30秒で `nv_live_...` キー発行）: https://nanovec.tail9c27a8.ts.net/
- **秘密情報の完全保護**: 外部 npm 依存ゼロ。`.env*`・`*.pem`・`*.key`・`.gitignore` 対象はローカルで自動除外され、サーバーもディスク保存ゼロ（60分でメモリ自動消去）です。
- **ライセンス**: MIT License ([LICENSE](./LICENSE))
