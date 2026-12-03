# `nanovec-mcp` (v0.9.6)

**Cut AI coding search tokens by 82% for Claude Code, Antigravity, Cursor, Codex & OpenCode** — 1-call edit-impact analysis (`code_impact`), call graphs (`call_graph`), and bilingual JP/EN code search (`code_search`) with zero Docker, zero GPU, and zero npm dependencies.

![NanoVec MCP vs git grep 15-second comparison demo](https://raw.githubusercontent.com/warifudev/nanovec-code-mcp/main/docs/nanovec-vs-grep-demo-en.gif)

- **1-Command Setup — Try 100 Calls/Month With NO Signup**:
  ```bash
  npx -y nanovec-mcp@0.9.6 setup
  ```
  Automatically pins `nanovec-mcp@0.9.6` in your MCP config (`.mcp.json` / `.cursor/mcp.json` / `opencode.json` / `.codex/config.toml` / `~/.gemini/antigravity/mcp_config.json` with `--client antigravity`) **and** appends concise AI usage rules (`AGENTS.md` / `CLAUDE.md`) without touching existing servers. API keys are saved strictly outside your repo in `~/.nanovec/credentials.json` (`0600`) — **never written in plaintext to git-tracked project files**.
- **Proven on Unseen Public OSS (`gin`, `reqwest`, `hono`)**: **-82.0% net tokens** (including 4-tool schema overhead), **37 → 6 tool turns**, **6/6 (100%) hit rate**, **~1.8 ms** JP→EN search vs `git grep` + ±20-line reads ([full benchmark](./docs/PUBLIC_OSS_BENCHMARK.md)).
- **Ultra-Lean 4-Tool Default (`359 tok` schema, -75% vs 16-tool profiles)**: Focuses strictly on what plain `grep` cannot do (`code_impact`, `call_graph`, `code_search`, local `code_read_range`) so your agent keeps using native `grep` for simple 1-word lookups.
- **Offline Security Audit (`--dry-run`)**: Verify every file that would sync and every secret blocked locally with 0 network calls.
- **Unlock 3,000 FREE Calls/Month (1-click GitHub/Google, no card)**: https://nanovec.dev/#pricing

---

## Security & Privacy Guarantees

- **0 External npm Dependencies**: Built 100% on Node.js built-ins (`node:fs`, `node:os`, `node:path`, `node:crypto`, `node:child_process`) so you can audit the entire client in minutes.
- **Strict Workspace & Home-Directory Boundaries**:
  - Refuses to scan filesystem root (`/`, `C:\`) or user home directory (`~`) by default.
  - Rejects MCP `arguments.root` escapes outside the configured `--root` boundary (mitigating prompt-injection exfiltration of sibling repositories or `~/.nanovec`).
  - Local `code_read_range` enforces the exact same secret path & secret content filters as cloud upload (cannot be abused to read `.env` or secret configs into LLM context).
- **Layered Local Secret Blocking (Path + Content + Network CLI Scan)**:
  - Blocks `.env*`, `.envrc`, `kubeconfig`, `.kube/config`, `*.tfstate*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `*.kdbx`, `*.ovpn`, `*.jwk`, `*.tfvars`, `id_rsa`, `id_ed25519`, `.npmrc`, `.netrc`, `.pypirc`, plus `*secret*`/`*credential*` non-code config/data files (while allowing normal source code like `src/credentials.ts` or `secret_manager.go` through content scanning).
  - **Content scanner** inspects file text locally and blocks private key headers (`-----BEGIN ... PRIVATE KEY-----`), AWS/GitHub/Stripe/Slack/OpenAI/Anthropic/Google/npm/PyPI/HuggingFace/SendGrid/Age/JWT/GCP service-account/NanoVec keys, DB URLs with passwords, **network device CLI credentials** (Cisco IOS / NEC IX / Yamaha RTX / Juniper `password plain`, `administrator password`, `pp auth username`, `ipsec ike pre-shared-key`, `snmp-server community`, `enable secret`, `crypto isakmp key`, `radius-server key` regardless of extension), XML `<password>` tags, quoted passphrases (including spaces), and hardcoded secret assignments in configs, scripts, and source code (with i18n/locale & UI-label false-positive protection).
  - Respects **nested `.gitignore`** files at every directory level plus custom **`.nanovecignore`**.
  - **Out-of-repo credential storage & version pinning**: `setup` pins `nanovec-mcp@0.9.6` (never floating `@latest` unless `--floating` is explicitly passed) and stores keys strictly in `~/.nanovec/credentials.json` (`0600`).
- **Zero-Disk Cloud RAM Server & Per-Client Guest Isolation**: Source files never touch server SSD (`0 B` persisted). In-memory indexes wipe automatically after 60 minutes of inactivity. Guest mode enforces fail-closed per-client `X-Nanovec-Guest-Id` isolation even behind shared corporate NAT.
- **Hybrid Local Execution (0 Cloud Quota)**: `code_read_range` and `code_check` run 100% locally.

---

## Quick Setup (1 Command — No API Key Needed to Try!)

Run inside your repository (preview first with `--dry-run`):

```bash
npx -y nanovec-mcp@0.9.6 setup
```

For **Antigravity** (writes `~/.gemini/antigravity/mcp_config.json` with your repository's absolute path):
```bash
npx -y nanovec-mcp@0.9.6 setup --client antigravity
```

When ready for **3,000 FREE calls/month**, grab a free key at **https://nanovec.dev/#pricing** and save it outside git (without leaving the key in shell history):

```bash
# Recommended (avoids recording key in shell history):
printf '%s\n' "nv_live_YOUR_API_KEY" | npx -y nanovec-mcp@0.9.6 setup --key-stdin

# Or via environment variable:
NANOVEC_API_KEY=nv_live_YOUR_API_KEY npx -y nanovec-mcp@0.9.6 setup
```

### Optional: Audit Locally or Configure Manually

Inspect exactly what will be synced before connecting (0 network calls):

```bash
npx -y nanovec-mcp@0.9.6 --dry-run --root .
```

Manual config snippets (never paste plaintext API keys into git-tracked files — save your key once to `~/.nanovec/credentials.json` via `setup --key-stdin`, or export `NANOVEC_API_KEY` in your shell):

**Claude Code (`.mcp.json`) / Cursor (`.cursor/mcp.json`)**:
```json
{
  "mcpServers": {
    "nanovec-code": {
      "command": "npx",
      "args": ["-y", "nanovec-mcp@0.9.6", "--root", "."]
    }
  }
}
```

**OpenAI Codex CLI (`~/.codex/config.toml`)**:
```toml
[mcp_servers.nanovec-code]
command = "npx"
args = ["-y", "nanovec-mcp@0.9.6", "--root", "."]
```

**OpenCode (`opencode.json`)**:
```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "nanovec-code": {
      "type": "local",
      "command": ["npx", "-y", "nanovec-mcp@0.9.6", "--root", "."],
      "enabled": true
    }
  }
}
```

**Claude Code CLI**:
```bash
claude mcp add nanovec-code -- npx -y nanovec-mcp@0.9.6 --root .
```

### For Manual Setup Only: Add Agent Rules (`init-rules`)

*(Already handled automatically when you run `npx -y nanovec-mcp@0.9.6 setup` above.)* If you configured JSON manually, run this once so your AI agent actively uses NanoVec:

```bash
npx -y nanovec-mcp@0.9.6 init-rules
```

Check your saved tokens and remaining monthly quota anytime (works in keyless guest mode too):
```bash
npx -y nanovec-mcp@0.9.6 stats
```

---

## Tool Profiles

- **Default (`--profile core`, 4 tools — recommended)**: `code_impact`, `call_graph`, `code_search`, `code_read_range` (local, 0 quota). Simple 1-word exact lookups pair seamlessly with native `grep`.
- **Full (`--profile full`, 16 tools)**: Adds `code_symbol`, `code_grep`, `workspace_brief`, `workspace_overview`, `workspace_tree`, `code_outline`, `code_references`, `code_audit`, `code_check` (local, 0 quota), `code_idioms`, `project_memory`, `workspace_sync`.

---

## 日本語サマリー

- **特長**: Claude Code・Antigravity・Cursor・Codex の探索トークンを **最大 82% 削減**。Docker / GPU / 重量モデル不要で、**修正前の影響調査・呼び出し関係・日本語からの英語コード検索（約 1.8 ms）** を追加できます。
- **登録不要・1 コマンドで月 100 回お試し**: リポジトリで `npx -y nanovec-mcp@0.9.6 setup` を 1 回実行するだけで、バージョン固定の MCP 設定と `AGENTS.md` / `CLAUDE.md` ルール追記が一括完了します（Antigravity は `--client antigravity` 対応）。
- **安心のローカル防御**: `.env` や秘密鍵、Cisco / NEC IX / Yamaha RTX 機器設定、空白入りパスフレーズ、JWT・トークン類をローカルで自動遮断。`--root` 境界保護・ホームディレクトリ誤送信防止・`code_read_range` 秘密遮断も標準装備し、`npx -y nanovec-mcp@0.9.6 --dry-run` で送信対象を事前確認できます（サーバーはディスク保存ゼロ・60 分でメモリ消去・共有 NAT 下でも端末単位で完全分離）。
- **無料 3,000 回/月プラン**: 気に入ったら 1 クリック認証（GitHub / Google・クレカ不要）で月 3,000 回へ拡張可能: https://nanovec.dev/
- **ライセンス**: MIT License ([LICENSE](./LICENSE))
