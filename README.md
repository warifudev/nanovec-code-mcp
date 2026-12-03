# `nanovec-mcp` (v0.9.4)

**Cut AI coding search tokens by 82% for Claude Code, Antigravity, Cursor, Codex & OpenCode** — 1-call edit-impact analysis (`code_impact`), call graphs (`call_graph`), and bilingual JP/EN code search (`code_search`) with zero Docker, zero GPU, and zero npm dependencies.

![NanoVec MCP vs git grep 15-second comparison demo](https://raw.githubusercontent.com/warifudev/nanovec-code-mcp/main/docs/nanovec-vs-grep-demo-en.gif)

- **1-Command Setup — Try 100 Calls/Month With NO Signup**:
  ```bash
  npx -y nanovec-mcp@0.9.4 setup
  ```
  Automatically pins `nanovec-mcp@0.9.4` in your project MCP config (`.mcp.json` / `.cursor/mcp.json` / `opencode.json` / `.codex/config.toml`) **and** appends concise AI usage rules (`AGENTS.md` / `CLAUDE.md`) without touching existing servers. When you add `--key nv_live_...`, the key is saved strictly outside your repo in `~/.nanovec/credentials.json` (`0600`) — **never written in plaintext to git-tracked project files**.
- **Proven on Unseen Public OSS (`gin`, `reqwest`, `hono`)**: **-82.0% net tokens** (including 4-tool schema overhead), **37 → 6 tool turns**, **6/6 (100%) hit rate**, **~1.8 ms** JP→EN search vs `git grep` + ±20-line reads ([full benchmark](./docs/PUBLIC_OSS_BENCHMARK.md)).
- **Ultra-Lean 4-Tool Default (`359 tok` schema, -75% vs 16-tool profiles)**: Focuses strictly on what plain `grep` cannot do (`code_impact`, `call_graph`, `code_search`, local `code_read_range`) so your agent keeps using native `grep` for simple 1-word lookups.
- **Offline Security Audit (`--dry-run`)**: Verify every file that would sync and every secret blocked locally with 0 network calls.
- **Unlock 3,000 FREE Calls/Month (1-click GitHub/Google, no card)**: https://nanovec.dev/#pricing → then run `npx -y nanovec-mcp@latest setup --key nv_live_...`.

---

## Security & Privacy Guarantees

- **0 External npm Dependencies**: Built 100% on Node.js built-ins (`node:fs`, `node:path`, `node:crypto`, `node:child_process`) so you can audit the entire client in minutes.
- **Layered Local Secret Blocking (Path + Content + Network CLI Scan)**:
  - Blocks `.env*`, `kubeconfig`, `.kube/config`, `*.tfstate*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `*.kdbx`, `*.ovpn`, `*.tfvars`, `id_rsa`, `id_ed25519`, `*secret*`, `*credential*`, `.npmrc`, `.netrc`, `.pypirc`.
  - **Content scanner** inspects file text locally and blocks private key headers (`-----BEGIN ... PRIVATE KEY-----`), AWS/GitHub/Stripe/Slack/OpenAI/Anthropic/Google/NanoVec keys, DB URLs with passwords, **network device CLI credentials** (Cisco IOS / NEC IX / Juniper `password plain`, `ike preshared-key`, `snmp-server community`, `enable secret` regardless of file extension), and plaintext secret/token assignments in `.cfg`/`.conf`/`.ini`/`.yaml`/`.toml`/`.json`/`.sh`/`.py` (with locale/i18n false-positive protection).
  - Respects **nested `.gitignore`** files at every directory level plus custom **`.nanovecignore`**.
  - **Out-of-repo credential storage**: `setup --key` saves your API key strictly to `~/.nanovec/credentials.json` (`0600`) and pins the installed package version (`nanovec-mcp@0.9.4`) instead of floating `@latest`.
- **Zero-Disk Cloud RAM Server**: Source files never touch server SSD (`0 B` persisted). In-memory indexes wipe automatically after 60 minutes of inactivity.
- **Hybrid Local Execution (0 Cloud Quota)**: `code_read_range` and `code_check` run 100% locally.

---

## Quick Setup (1 Command — No API Key Needed to Try!)

Run inside your repository (preview first with `--dry-run`):

```bash
npx -y nanovec-mcp@latest setup
```

This configures the 4-tool MCP server in **100 calls/month keyless guest mode** and appends concise agent rules to `AGENTS.md` / `CLAUDE.md`. When ready for **3,000 FREE calls/month**, grab a free key at **https://nanovec.dev/#pricing** and run:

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

### For Manual Setup Only: Add Agent Rules (`init-rules`)

*(Already handled automatically when you run `npx -y nanovec-mcp@latest setup` above.)* If you configured JSON manually, run this once so your AI agent actively uses NanoVec:

```bash
npx -y nanovec-mcp@latest init-rules
```

Check your saved tokens and remaining monthly quota anytime (works in keyless guest mode too):
```bash
npx -y nanovec-mcp@latest stats
```

---

## Tool Profiles

- **Default (`--profile core`, 4 tools — recommended)**: `code_impact`, `call_graph`, `code_search`, `code_read_range` (local, 0 quota). Simple 1-word exact lookups pair seamlessly with native `grep`.
- **Full (`--profile full`, 16 tools)**: Adds `code_symbol`, `code_grep`, `workspace_brief`, `workspace_overview`, `workspace_tree`, `code_outline`, `code_references`, `code_audit`, `code_check` (local, 0 quota), `code_idioms`, `project_memory`, `workspace_sync`.

---

## 日本語サマリー

- **特長**: Claude Code・Antigravity・Cursor・Codex の探索トークンを **最大 82% 削減**。Docker / GPU / 重量モデル不要で、**修正前の影響調査・呼び出し関係・日本語からの英語コード検索（約 1.8 ms）** を追加できます。
- **登録不要・1 コマンドで月 100 回お試し**: リポジトリで `npx -y nanovec-mcp@latest setup` を 1 回実行するだけで、MCP 設定と `AGENTS.md` / `CLAUDE.md` ルール追記が一括完了します。
- **安心のローカル防御**: `.env` や秘密鍵に加え、ファイル中身の API キー・パスワードもローカルで自動遮断。`npx -y nanovec-mcp@latest --dry-run` で送信対象を事前確認できます（サーバーはディスク保存ゼロ・60 分でメモリ消去）。
- **無料 3,000 回/月プラン**: 気に入ったら 1 クリック認証（GitHub / Google・クレカ不要）で月 3,000 回へ拡張可能: https://nanovec.dev/
- **ライセンス**: MIT License ([LICENSE](./LICENSE))
