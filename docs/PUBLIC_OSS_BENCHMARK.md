# Public OSS Fair Benchmark Report — NanoVec Cloud (`v0.9.0`)

> Measured on **2026-12-02T12:36:35.845Z** across **3 unseen public OSS repositories** (781 scanned text files total) comparing a realistic baseline (**`git grep` + bounded ±20-line range reads**, *not* full-file dumps) against **NanoVec Cloud (`--profile core`, 6 tools)**.

## 1. Methodology & Honesty Rules

- **No full-file strawman**: Baseline uses native `git grep -n` plus bounded `±20` line snippets (max 41 lines/file) — similar to how a disciplined AI coding agent explores code.
- **MCP tool schema overhead disclosed**: `--profile core` (6 tools) adds **575 tokens** (2299 B) vs `--profile full` (16 tools, **1421 tokens**, 5684 B).
- **Losses & ties included**: Category 1 tests known exact-identifier lookups where plain `grep` is already optimal, and we publish those results unmodified.

## 2. Target Repositories (Unseen Public OSS)

| Repository | Language | Commit | Scanned Files | Pure Code Size | Secrets Blocked | Initial Sync |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: |
| `gin-gonic/gin` | Go | `eb4d4b5` | 128 | 0.87 MB | 2 | 178 ms |
| `seanmonstar/reqwest` | Rust | `11ea959` | 91 | 1.19 MB | 3 | 152 ms |
| `honojs/hono` | TypeScript | `717dc17` | 562 | 3.45 MB | 1 | 533 ms |

## 3. Summary by Category

| Category | Hit Rate | Baseline Calls | NanoVec Calls | Baseline Tokens | NanoVec Payload Tokens | Delta | Avg Search Latency |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1. Exact Identifier Lookup (`grep` strong area) | 3/3 | 6 | 3 | 1,322 | 2,341 | **+77.1%** | 0.62 ms |
| 2. Pre-Edit Impact & Affected Tests (`code_impact`) | 3/3 | 19 | 3 | 11,292 | 3,824 | **-66.1%** | 103.03 ms |
| 3. Japanese Query -> English Code (`code_search`) | 2/3 | 18 | 3 | 10,201 | 6,175 | **-39.5%** | 2.05 ms |

- **All 9 tasks combined (payload)**: `22,815 tok` (43 tool calls) → `12,340 tok` (9 tool calls).
- **Including `core` 6-tool schema overhead (+575 tok)**: `12,915 tok` (**-43.4%** net session reduction, **43 → 9 tool turns**).

## 4. Per-Task Raw Measurements

| Task | Category | Baseline (Calls / Tok) | NanoVec Tool (Calls / Tok / +Schema) | Search ms | Hit? | Verdict |
| :--- | :--- | :---: | :---: | ---: | :---: | :--- |
| [gin / Go] Exact Symbol Lookup: ClientIP() | `exact_identifier` | 2 / 512 | `code_symbol` (1 / 679 / 1,254) | 0.58 ms | Yes | **Grep wins / lighter** |
| [reqwest / Rust] Exact Symbol Lookup: remove_sensitive_headers | `exact_identifier` | 2 / 394 | `code_symbol` (1 / 869 / 1,444) | 0.54 ms | Yes | **Grep wins / lighter** |
| [hono / TS] Exact Symbol Lookup: HTTPException | `exact_identifier` | 2 / 416 | `code_symbol` (1 / 793 / 1,368) | 0.74 ms | Yes | **Grep wins / lighter** |
| [gin / Go] Pre-Edit Impact & Affected Tests: ClientIP | `pre_edit_impact` | 6 / 3,938 | `code_impact` (1 / 1,230 / 1,805) (tests=2) | 91.39 ms | Yes | NanoVec wins |
| [reqwest / Rust] Pre-Edit Impact & Callers: redirect Policy | `pre_edit_impact` | 6 / 3,587 | `code_impact` (1 / 1,271 / 1,846) (tests=1) | 75.98 ms | Yes | NanoVec wins |
| [hono / TS] Pre-Edit Impact & Affected Tests: HTTPException | `pre_edit_impact` | 7 / 3,767 | `code_impact` (1 / 1,323 / 1,898) (tests=8) | 141.73 ms | Yes | NanoVec wins |
| [gin / Go] Japanese Concept Query: Trusted Proxy & Client IP | `cross_lingual_jp` | 6 / 2,315 | `code_search` (1 / 1,910 / 2,485) (direct JP grep=0) | 1.79 ms | Yes | NanoVec wins |
| [reqwest / Rust] Japanese Concept Query: Strip Auth Headers on Redirect | `cross_lingual_jp` | 6 / 5,193 | `code_search` (1 / 1,864 / 2,439) (direct JP grep=0) | 1.69 ms | No | **NanoVec miss** |
| [hono / TS] Japanese Concept Query: CORS Preflight Origin & Headers | `cross_lingual_jp` | 6 / 2,693 | `code_search` (1 / 2,401 / 2,976) (direct JP grep=0) | 2.66 ms | Yes | NanoVec wins |

## 5. Key Takeaways

1. **Use plain `grep` for exact 1-word known-file lookups**: When you already know the exact declaration syntax, native `grep` + bounded read has 0 schema overhead and can be lighter than a single MCP turn.
2. **Use `code_impact` before editing shared code**: Replacing multi-turn grep + file verification with 1 structured `code_impact` call cuts tool turns dramatically and automatically lists affected test files.
3. **Use `code_search` for Japanese / conceptual exploration**: Direct Japanese grep returns `0` hits on English codebases; NanoVec locates the target implementation in 1 call.

## 6. How to Reproduce

```bash
# 1. Clone the 3 public OSS repos
mkdir -p oss-repos
git clone --depth 1 https://github.com/gin-gonic/gin.git oss-repos/gin
git clone --depth 1 https://github.com/seanmonstar/reqwest.git oss-repos/reqwest
git clone --depth 1 https://github.com/honojs/hono.git oss-repos/hono

# 2. Build server and run harness
cargo build --manifest-path nanovec-rs/Cargo.toml --release --features server --bin nanovec-server
node scripts/bench_public_oss.mjs --oss-dir ./oss-repos
```
