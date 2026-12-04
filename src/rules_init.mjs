import fs from "node:fs";
import path from "node:path";
import { isSymlinkPath } from "./credentials.mjs";

export const RULE_START_MARKER = "<!-- nanovec-code:start -->";
export const RULE_END_MARKER = "<!-- nanovec-code:end -->";

export const NANOVEC_RULE_BODY = [
  RULE_START_MARKER,
  "## Code Intelligence & Impact Rules (NanoVec MCP — 4-Tool Core)",
  "",
  "When the `nanovec-code` MCP server is connected in this workspace:",
  "",
  "1. **Before modifying any shared function, type, or API**: run `code_impact(target=...)` or `call_graph(symbol=...)` first to trace callers and affected tests in 1 call.",
  "2. **For conceptual, cross-file, or Japanese/English queries**: call `code_search(query=..., include_text=true, top_k=4)` (returns focused snippet for top match + pointers for remaining hits).",
  "3. **Read extra lines locally at 0 cloud quota**: do NOT re-read lines already returned by `code_search`; call `code_read_range(path=..., start_line=..., end_line=...)` only for lines you still need.",
  "4. **Simple known-file literal lookups**: use native `grep` / `rg` directly (0 schema overhead, fastest for exact 1-word matches).",
  RULE_END_MARKER,
].join("\n");

const CURSOR_MDC_FRONTMATTER = [
  "---",
  "description: Use nanovec-code MCP for pre-edit impact analysis, call graphs, and multilingual code search across 13 programming languages",
  "alwaysApply: true",
  "---",
  "",
].join("\n");

export function upsertMarkedSection(existingContent, block, leadingHeader = "") {
  const startIdx = existingContent.indexOf(RULE_START_MARKER);
  const endIdx = existingContent.indexOf(RULE_END_MARKER);
  if (startIdx >= 0 && endIdx > startIdx) {
    const before = existingContent.slice(0, startIdx);
    const after = existingContent.slice(endIdx + RULE_END_MARKER.length);
    const updated = `${before}${block}${after}`;
    const normalized = updated.endsWith("\n") ? updated : `${updated}\n`;
    return {
      content: normalized,
      status: normalized === existingContent ? "unchanged" : "updated",
    };
  }
  if (startIdx >= 0 || endIdx >= 0) {
    // Broken, unpaired, or reversed markers — refuse to corrupt existing file
    return {
      content: existingContent,
      status: "skipped_corrupt_markers",
    };
  }

  if (!existingContent.trim()) {
    const fresh = `${leadingHeader}${block}\n`;
    return { content: fresh, status: "created" };
  }

  const sep = existingContent.endsWith("\n\n")
    ? ""
    : existingContent.endsWith("\n")
      ? "\n"
      : "\n\n";
  return {
    content: `${existingContent}${sep}${block}\n`,
    status: "appended",
  };
}

function resolveTargets(rootDir, targetMode) {
  const mode = String(targetMode || "auto").trim().toLowerCase();
  const agentsPath = path.join(rootDir, "AGENTS.md");
  const claudePath = path.join(rootDir, "CLAUDE.md");
  const cursorPath = path.join(rootDir, ".cursor", "rules", "nanovec.mdc");

  if (mode === "agents") {
    return [{ rel: "AGENTS.md", abs: agentsPath, header: "" }];
  }
  if (mode === "claude") {
    return [{ rel: "CLAUDE.md", abs: claudePath, header: "" }];
  }
  if (mode === "cursor") {
    return [{ rel: ".cursor/rules/nanovec.mdc", abs: cursorPath, header: CURSOR_MDC_FRONTMATTER }];
  }
  if (mode === "all") {
    return [
      { rel: "AGENTS.md", abs: agentsPath, header: "" },
      { rel: "CLAUDE.md", abs: claudePath, header: "" },
      { rel: ".cursor/rules/nanovec.mdc", abs: cursorPath, header: CURSOR_MDC_FRONTMATTER },
    ];
  }
  if (mode !== "auto") {
    throw new Error(`Unknown --target '${targetMode}' (expected auto, agents, claude, cursor, or all)`);
  }

  // auto: update any existing rule files in the repo; if none exist, create AGENTS.md (works with Antigravity, Codex, OpenCode)
  const found = [];
  if (fs.existsSync(agentsPath)) {
    found.push({ rel: "AGENTS.md", abs: agentsPath, header: "" });
  }
  if (fs.existsSync(claudePath)) {
    found.push({ rel: "CLAUDE.md", abs: claudePath, header: "" });
  }
  if (fs.existsSync(path.join(rootDir, ".cursor")) || fs.existsSync(cursorPath)) {
    found.push({ rel: ".cursor/rules/nanovec.mdc", abs: cursorPath, header: CURSOR_MDC_FRONTMATTER });
  }
  if (found.length === 0) {
    found.push({ rel: "AGENTS.md", abs: agentsPath, header: "" });
  }
  return found;
}

export function initAgentRules(rootDir, { target = "auto", dryRun = false } = {}) {
  const canonRoot = fs.realpathSync(rootDir);
  const targets = resolveTargets(canonRoot, target);
  const results = [];

  for (const t of targets) {
    if (isSymlinkPath(t.abs) || isSymlinkPath(path.dirname(t.abs))) {
      results.push({
        path: t.rel,
        absPath: t.abs,
        status: "skipped_symlink",
        error: "refusing to write rules through symlink",
      });
      continue;
    }
    const exists = fs.existsSync(t.abs);
    const existing = exists ? fs.readFileSync(t.abs, "utf8") : "";
    const { content, status } = upsertMarkedSection(existing, NANOVEC_RULE_BODY, t.header);
    const finalStatus = !exists ? "created" : status;

    if (!dryRun && finalStatus !== "unchanged" && finalStatus !== "skipped_corrupt_markers") {
      fs.mkdirSync(path.dirname(t.abs), { recursive: true });
      fs.writeFileSync(t.abs, content, "utf8");
    }

    results.push({
      path: t.rel,
      absPath: t.abs,
      status:
        finalStatus === "skipped_corrupt_markers"
          ? finalStatus
          : dryRun
            ? `would_${finalStatus}`
            : finalStatus,
    });
  }

  return {
    root: canonRoot,
    target,
    dryRun: Boolean(dryRun),
    files: results,
    ruleBlock: NANOVEC_RULE_BODY,
  };
}
