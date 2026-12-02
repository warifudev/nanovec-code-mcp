import fs from "node:fs";
import path from "node:path";

export const RULE_START_MARKER = "<!-- nanovec-code:start -->";
export const RULE_END_MARKER = "<!-- nanovec-code:end -->";

export const NANOVEC_RULE_BODY = [
  RULE_START_MARKER,
  "## Code Intelligence & Impact Rules (NanoVec MCP)",
  "",
  "When the `nanovec-code` MCP server is connected in this workspace:",
  "",
  "1. **Before modifying any shared function, type, or API**: run `code_impact(target=...)` or `call_graph(symbol=...)` first to trace callers, implementations, and affected tests in 1 call.",
  "2. **For conceptual, cross-file, or Japanese/English queries**: call `code_search(query=..., include_text=true, top_k=4)` instead of reading whole files.",
  "3. **For exact symbol bodies**: use `code_symbol(name=..., include_body=true)`.",
  "4. **Avoid redundant full-file reads**: do NOT re-read lines already returned by `code_search` or `code_symbol`; when more context is needed, call `code_read_range(path=..., start_line=..., end_line=...)` (runs 100% locally at 0 cloud quota).",
  "5. **Simple known-file lookups**: standard `grep` or direct edits remain fine when you already know the exact file and line.",
  RULE_END_MARKER,
].join("\n");

const CURSOR_MDC_FRONTMATTER = [
  "---",
  "description: Use nanovec-code MCP for pre-edit impact analysis, call graphs, and conceptual JP/EN code search",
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
    return {
      content: updated.endsWith("\n") ? updated : `${updated}\n`,
      status: updated === existingContent ? "unchanged" : "updated",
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
    const exists = fs.existsSync(t.abs);
    const existing = exists ? fs.readFileSync(t.abs, "utf8") : "";
    const { content, status } = upsertMarkedSection(existing, NANOVEC_RULE_BODY, t.header);
    const finalStatus = !exists ? "created" : status;

    if (!dryRun && finalStatus !== "unchanged") {
      fs.mkdirSync(path.dirname(t.abs), { recursive: true });
      fs.writeFileSync(t.abs, content, "utf8");
    }

    results.push({
      path: t.rel,
      absPath: t.abs,
      status: dryRun ? `would_${finalStatus}` : finalStatus,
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
