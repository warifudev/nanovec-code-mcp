# Public OSS Fair Benchmark Report — NanoVec Cloud (`v0.9.1`)

> Measured on **2026-12-02T13:48:19.713Z** across **3 unseen public OSS repositories** (781 scanned text files total) comparing a realistic baseline (**`git grep` + bounded ±20-line range reads**, *not* full-file dumps) against **NanoVec Cloud (`--profile core`, 4 tools)**.
> Note: While this reproducible benchmark focuses on Go, Rust, and TypeScript, NanoVec Cloud supports **13 programming languages** (`Python`, `TypeScript`, `JavaScript`, `Go`, `Rust`, `Java`, `C#`, `C`, `C++`, `PHP`, `Ruby`, `Kotlin`, `Swift`) and **multilingual natural-language queries** (`EN`, `JA`, `ZH`, `KO`, and European languages).

## 1. Methodology & Honesty Rules

- **No full-file strawman**: Baseline uses native `git grep -n` plus bounded `±20` line snippets (max 41 lines/file) — similar to how a disciplined AI coding agent explores code.
- **MCP tool schema overhead disclosed**: `--profile core` (4 tools: `code_impact`, `call_graph`, `code_search`, `code_read_range`) adds only **359 tokens** (1435 B) — **75% smaller** than `--profile full` (16 tools, **1421 tokens**, 5684 B).
- **Ablation transparency**: Exact 1-word symbol lookups (`code_symbol` / `code_grep`) were intentionally removed from `--profile core` in `v0.9.1` because native `grep` is already optimal there. Their raw measurements are published unmodified in Section 5.

## 2. Target Repositories (Unseen Public OSS)

| Repository | Language | Commit | Scanned Files | Pure Code Size | Secrets Blocked | Initial Sync |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: |
| `gin-gonic/gin` | Go | `eb4d4b5` | 128 | 0.87 MB | 2 | 171 ms |
| `seanmonstar/reqwest` | Rust | `11ea959` | 91 | 1.19 MB | 3 | 156 ms |
| `honojs/hono` | TypeScript | `717dc17` | 562 | 3.45 MB | 1 | 566 ms |

## 3. Summary by Category (`--profile core`, 4 tools)

| Category | Hit Rate | Baseline Calls | NanoVec Calls | Baseline Tokens | NanoVec Payload Tokens | Delta | Avg Search Latency |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1. Pre-Edit Impact & Affected Tests (`code_impact`) | **3/3** | 19 | 3 | 11,292 | 1,626 | **-85.6%** | 85.03 ms |
| 2. Japanese Query -> English Code (`code_search`) | **3/3** | 18 | 3 | 10,201 | 1,878 | **-81.6%** | 1.84 ms |

- **Core 6 tasks combined (payload)**: `21,493 tok` (37 tool calls) → `3,504 tok` (6 tool calls), Hit Rate **6/6**, Raw Payload Reduction **-83.7%**.
- **Including `core` 4-tool schema overhead (+359 tok)**: `3,863 tok` (**-82%** net session reduction, **37 → 6 tool turns**, avg latency **43.44 ms**).

## 4. Per-Task Raw Measurements (`--profile core`)

| Task | Category | Baseline (Calls / Tok) | NanoVec Tool (Calls / Tok / +Schema) | Search ms | Hit? | Verdict |
| :--- | :--- | :---: | :---: | ---: | :---: | :--- |
| [gin / Go] Pre-Edit Impact & Affected Tests: ClientIP | `pre_edit_impact` | 6 / 3,938 | `code_impact` (1 / 480 / 839) (tests=2) | 83.59 ms | Yes | NanoVec wins |
| [reqwest / Rust] Pre-Edit Impact & Callers: redirect Policy | `pre_edit_impact` | 6 / 3,587 | `code_impact` (1 / 555 / 914) (tests=1) | 71.83 ms | Yes | NanoVec wins |
| [hono / TS] Pre-Edit Impact & Affected Tests: HTTPException | `pre_edit_impact` | 7 / 3,767 | `code_impact` (1 / 591 / 950) (tests=8) | 99.66 ms | Yes | NanoVec wins |
| [gin / Go] Japanese Concept Query: Trusted Proxy & Client IP | `cross_lingual_jp` | 6 / 2,315 | `code_search` (1 / 749 / 1,108) (direct JP grep=0) | 1.92 ms | Yes | NanoVec wins |
| [reqwest / Rust] Japanese Concept Query: Strip Auth Headers on Redirect | `cross_lingual_jp` | 6 / 5,193 | `code_search` (1 / 665 / 1,024) (direct JP grep=0) | 1.73 ms | Yes | NanoVec wins |
| [hono / TS] Japanese Concept Query: CORS Preflight Origin & Headers | `cross_lingual_jp` | 6 / 2,693 | `code_search` (1 / 464 / 823) (direct JP grep=0) | 1.88 ms | Yes | NanoVec wins |

## 5. Reference Ablation: Why `code_symbol` & `code_grep` Were Removed from `core`

For exact 1-word known-declaration lookups, native `git grep` + bounded read has `0` MCP schema overhead and is already faster/lighter. Therefore `v0.9.1` leaves exact literals to native `grep` (still available in `--profile full` if needed):

| Reference Task | Native `git grep` (Calls / Tok) | `--profile full` `code_symbol` (Calls / Tok) | Verdict |
| :--- | :---: | :---: | :--- |
| [gin / Go] Exact Symbol Lookup: ClientIP() | 2 / 512 | 1 / 679 | **Native grep is lighter** |
| [reqwest / Rust] Exact Symbol Lookup: remove_sensitive_headers | 2 / 394 | 1 / 869 | **Native grep is lighter** |
| [hono / TS] Exact Symbol Lookup: HTTPException | 2 / 416 | 1 / 793 | **Native grep is lighter** |

## 6. Key Takeaways

1. **Use plain `grep` for exact 1-word known-file lookups**: That is why `--profile core` dropped `code_grep` & `code_symbol`, cutting schema overhead down to **4 tools**.
2. **Use `code_impact` before editing shared code**: Replacing multi-turn grep + file verification with 1 structured `code_impact` call cuts tokens and tool turns dramatically while listing affected test files automatically.
3. **Use `code_search` for multilingual / conceptual exploration**: Non-English grep queries return `0` hits on English codebases; NanoVec locates the target implementation with focused snippets in 1 call.

## 7. What Can Be Verified Independently (Public Client)

You can independently verify the 4-tool MCP schema size, local `--dry-run` secret filtering & file counts, and live `code_impact` / `code_search` tool responses against the same 3 public OSS repositories using the public `nanovec-mcp` package (works immediately in keyless 100 calls/month guest mode):

```bash
# 1. Clone the 3 public OSS repos (pin exact commits above for 1:1 file counts)
mkdir -p oss-repos
git clone --depth 1 https://github.com/gin-gonic/gin.git oss-repos/gin
git clone --depth 1 https://github.com/seanmonstar/reqwest.git oss-repos/reqwest
git clone --depth 1 https://github.com/honojs/hono.git oss-repos/hono

# 2. Verify local secret filtering & pure code size (0 network calls)
npx -y nanovec-mcp@latest --dry-run --root ./oss-repos/gin
npx -y nanovec-mcp@latest --dry-run --root ./oss-repos/reqwest
npx -y nanovec-mcp@latest --dry-run --root ./oss-repos/hono

# 3. Measure exact 4-tool MCP schema size via JSON-RPC stdio (0 network calls)
printf '{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n' | npx -y nanovec-mcp@latest --root ./oss-repos/gin

# 4. Run a live query against https://nanovec.dev (keyless guest mode)
printf '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"code_impact","arguments":{"target":"ClientIP"}}}\n' \
  | npx -y nanovec-mcp@latest --root ./oss-repos/gin
```

> Transparency note: The commands above verify schema overhead, local scanning, and live NanoVec Cloud responses directly. The comparative `git grep` + ±20-line baseline measurements in Sections 3–5 were produced by an internal evaluation harness not bundled in the npm package, and server-side guarantees (zero-disk RAM storage, 60-minute TTL, guest tenant isolation) run on the hosted backend (`https://nanovec.dev`).
