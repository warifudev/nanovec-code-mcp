# `nanovec-mcp` (v0.9.2)

Zero-dependency Node.js (`>= 18`) MCP client for **NanoVec Code Cloud** — give **Antigravity, Claude Code, Codex, OpenCode, Cursor, and Windsurf** 1-call pre-edit impact analysis (`code_impact`), call graphs (`call_graph`), and bilingual JP/EN code search (`code_search`) without Docker, GPU, or 400 MB model downloads.

![NanoVec MCP vs git grep 15-second comparison demo](https://raw.githubusercontent.com/warifudev/nanovec-code-mcp/main/docs/nanovec-vs-grep-demo.gif)

- **Try in 1 command — no signup or API key required (100 free calls/month guest trial)**:
  ```bash
  npx -y nanovec-mcp@latest setup
  ```
  Automatically adds the ultra-lean 4-tool MCP config (`.mcp.json` / `.cursor/mcp.json` / `opencode.json` / `.codex/config.toml`) and appends concise agent rules (`AGENTS.md` / `CLAUDE.md`) without touching your existing servers.
- **Pre-edit impact & call graph in 1 call**: Trace callers, implementations, and affected tests before editing shared code — things `grep` cannot do accurately.
- **Ultra-lean `core` profile by default (4 tools, 359 tok)**: `code_impact`, `call_graph`, `code_search`, and local `code_read_range` — cutting per-turn MCP tool schema overhead by ~75% vs 16-tool profiles while letting native `grep` handle simple 1-word literals. Pass `--profile full` whenever you want all 16 tools.
- **Verify before syncing (`--dry-run`)**: Audit every file that would be synced and every secret blocked locally with 0 network calls.
- **Unlock 3,000 FREE calls/month (1-click GitHub/Google, no card)**: https://nanovec.tail9c27a8.ts.net/#pricing → then run `npx -y nanovec-mcp@latest setup --key nv_live_...`.

---

## Security & Privacy Guarantees

- **0 External npm Dependencies**: Built 100% on Node.js built-ins (`node:fs`, `node:path`, `node:crypto`, `node:child_process`) so you can audit the entire client in minutes.
- **Layered Local Secret Blocking (Filename + Content Scan)**:
  - Blocks `.env*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `*.tfvars`, `id_rsa`, `id_ed25519`, `*secret*`, `*credential*`, `.npmrc`, `.netrc`, `.pypirc`.
  - **Content scanner** inspects file text locally and blocks private key headers (`-----BEGIN ... PRIVATE KEY-----`), AWS/GitHub/Stripe/Slack/OpenAI/Anthropic/Google/NanoVec keys, DB URLs with passwords, and plaintext secret assignments in `.cfg`/`.conf`/`.ini`/`.yaml`/`.toml`/`.json`.
  - Respects **nested `.gitignore`** files at every directory level plus custom **`.nanovecignore`**.
- **Zero-Disk Cloud RAM Server**: Source files never touch server SSD (`0 B` persisted). In-memory indexes wipe automatically after 60 minutes of inactivity.
- **Hybrid Local Execution (0 Cloud Quota)**: `code_read_range` and `code_check` run 100% locally.

---

## Quick Setup (1 Command — No API Key Needed to Try!)

Run inside your repository (preview first with `--dry-run`):

```bash
npx -y nanovec-mcp@latest setup
```

This configures the 4-tool MCP server in **100 calls/month keyless guest mode** and appends concise agent rules to `AGENTS.md` / `CLAUDE.md`. When ready for **3,000 FREE calls/month**, grab a free key at **https://nanovec.tail9c27a8.ts.net/#pricing** and run:

```bash
npx -y nanovec-mcp@latest setup --key nv_live_YOUR_API_KEY
```

### Optional: Audit Locally or Configure Manually

Inspect exactly what will be synced before connecting (0 network calls):

```bash
npx -y nanovec-mcp@latest --dry-run --root .
```

Manual config snippets (omit `env` to use the 100 calls/month keyless guest trial):

**Antigravity / Cursor (`mcp_config.json`)**:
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

**OpenAI Codex CLI (`~/.codex/config.toml`)**:
```toml
[mcp_servers.nanovec-code]
command = "npx"
args = ["-y", "nanovec-mcp@latest", "--root", "."]

[mcp_servers.nanovec-code.env]
NANOVEC_API_KEY = "nv_live_YOUR_API_KEY"
```

**OpenCode (`opencode.json`)**:
```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "nanovec-code": {
      "type": "local",
      "command": ["npx", "-y", "nanovec-mcp@latest", "--root", "."],
      "enabled": true,
      "environment": {
        "NANOVEC_API_KEY": "nv_live_YOUR_API_KEY"
      }
    }
  }
}
```

**Claude Code CLI**:
```bash
claude mcp add nanovec-code -e NANOVEC_API_KEY=nv_live_YOUR_API_KEY -- npx -y nanovec-mcp@latest --root .
```

### Step 2: Add Agent Rules so AI Actually Uses NanoVec

```bash
npx -y nanovec-mcp@latest init-rules
```

This safely appends a marked, idempotent section to your project's `AGENTS.md` / `CLAUDE.md` / `.cursor/rules/nanovec.mdc` (use `--target claude|agents|cursor|all` or `--dry-run` to preview).

Check your saved tokens and remaining monthly quota anytime:
```bash
NANOVEC_API_KEY=nv_live_... npx -y nanovec-mcp@latest stats
```

---

## Tool Profiles

- **Default (`--profile core`, 4 tools — recommended)**: `code_impact`, `call_graph`, `code_search`, `code_read_range` (local, 0 quota). Simple 1-word exact lookups stay on native `grep` (0 schema overhead).
- **Full (`--profile full`, 16 tools)**: Adds `code_symbol`, `code_grep`, `workspace_brief`, `workspace_overview`, `workspace_tree`, `code_outline`, `code_references`, `code_audit`, `code_check` (local, 0 quota), `code_idioms`, `project_memory`, `workspace_sync`.

---

## 日本語サマリー

- **強み**: Docker / GPU / 重量モデルのダウンロード不要。`npx` 1 本で **変更前の影響範囲 (`code_impact`)・呼び出しグラフ (`call_graph`)・日本語↔英語のコード検索 (`code_search`)** を利用できます。
- **安心のローカル防御**: ファイル名だけでなく **ファイル中身の API キー・秘密鍵スキャン**、**サブディレクトリ含むネスト `.gitignore` & `.nanovecignore`** に対応。事前に `npx -y nanovec-mcp@latest --dry-run` で送信対象を全件確認できます。
- **AI に使わせる `.md` 追記フォロー**: `npx -y nanovec-mcp@latest init-rules` 1 コマンドで `AGENTS.md` / `CLAUDE.md` / `.cursor/rules/nanovec.mdc` へ安全にルールを追記できます。
- **無料枠**: 月 3,000 コール・最大 10 MB 純粋コード（約 25 万行相当・クレカ不要）: https://nanovec.tail9c27a8.ts.net/
- **ライセンス**: MIT License ([LICENSE](./LICENSE))
