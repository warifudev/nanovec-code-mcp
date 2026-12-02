import fs from "node:fs";
import path from "node:path";
import { initAgentRules } from "./rules_init.mjs";

export const VALID_SETUP_CLIENTS = new Set(["auto", "claude", "cursor", "opencode", "codex", "antigravity"]);

function normalizeSetupClient(raw) {
  const c = String(raw || "auto").trim().toLowerCase();
  return VALID_SETUP_CLIENTS.has(c) ? c : "auto";
}

function buildServerEntry({ apiKey, profile }) {
  const args = ["-y", "nanovec-mcp@latest", "--root", "."];
  if (profile === "full") {
    args.push("--profile", "full");
  }
  const entry = {
    command: "npx",
    args,
  };
  if (apiKey && String(apiKey).trim()) {
    entry.env = { NANOVEC_API_KEY: String(apiKey).trim() };
  }
  return entry;
}

function upsertJsonMcpConfig(absPath, rootKey, serverName, serverObj, { dryRun = false, extraRoot = {} } = {}) {
  const exists = fs.existsSync(absPath);
  let doc = {};
  if (exists) {
    const raw = fs.readFileSync(absPath, "utf8");
    if (raw.trim().length > 0) {
      try {
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          return { path: absPath, status: "skipped_invalid_json", error: "root is not a JSON object" };
        }
        doc = parsed;
      } catch (err) {
        return { path: absPath, status: "skipped_invalid_json", error: err.message };
      }
    }
  } else {
    doc = { ...extraRoot };
  }

  if (!doc[rootKey] || typeof doc[rootKey] !== "object" || Array.isArray(doc[rootKey])) {
    doc[rootKey] = {};
  }

  const prevJson = JSON.stringify(doc[rootKey][serverName] || null);
  const nextJson = JSON.stringify(serverObj);
  if (exists && prevJson === nextJson) {
    return { path: absPath, status: "unchanged" };
  }

  doc[rootKey][serverName] = serverObj;
  const serialized = JSON.stringify(doc, null, 2) + "\n";

  if (!dryRun) {
    fs.mkdirSync(path.dirname(absPath), { recursive: true });
    fs.writeFileSync(absPath, serialized, "utf8");
  }
  return {
    path: absPath,
    status: exists ? (dryRun ? "would_update" : "updated") : (dryRun ? "would_create" : "created"),
  };
}

function upsertCodexToml(absPath, { apiKey, profile, dryRun = false }) {
  const exists = fs.existsSync(absPath);
  const prev = exists ? fs.readFileSync(absPath, "utf8") : "";
  const markerStart = "# nanovec-code:start";
  const markerEnd = "# nanovec-code:end";

  const args = profile === "full"
    ? '["-y", "nanovec-mcp@latest", "--root", ".", "--profile", "full"]'
    : '["-y", "nanovec-mcp@latest", "--root", "."]';

  const blockLines = [
    markerStart,
    "[mcp_servers.nanovec-code]",
    'command = "npx"',
    `args = ${args}`,
  ];
  if (apiKey && String(apiKey).trim()) {
    blockLines.push("", "[mcp_servers.nanovec-code.env]", `NANOVEC_API_KEY = "${String(apiKey).trim()}"`);
  }
  blockLines.push(markerEnd);
  const block = blockLines.join("\n");

  let next;
  let status;
  const sIdx = prev.indexOf(markerStart);
  const eIdx = prev.indexOf(markerEnd);
  if (sIdx !== -1 && eIdx !== -1 && eIdx > sIdx) {
    next = prev.slice(0, sIdx) + block + prev.slice(eIdx + markerEnd.length);
    status = next === prev ? "unchanged" : (dryRun ? "would_update" : "updated");
  } else if (prev.includes("[mcp_servers.nanovec-code]")) {
    return { path: absPath, status: "unchanged" };
  } else {
    const sep = prev.length === 0 ? "" : (prev.endsWith("\n\n") ? "" : prev.endsWith("\n") ? "\n" : "\n\n");
    next = prev + sep + block + "\n";
    status = exists ? (dryRun ? "would_update" : "updated") : (dryRun ? "would_create" : "created");
  }

  if (!dryRun && status !== "unchanged") {
    fs.mkdirSync(path.dirname(absPath), { recursive: true });
    fs.writeFileSync(absPath, next, "utf8");
  }
  return { path: absPath, status };
}

export function runSetupWizard(rootDir, { client = "auto", apiKey = "", profile = "core", dryRun = false } = {}) {
  const canonRoot = fs.realpathSync(rootDir);
  const normClient = normalizeSetupClient(client);
  const cleanKey = String(apiKey || "").trim();
  const mode = cleanKey ? "api_key" : "guest_trial";

  const configChanges = [];
  const stdEntry = buildServerEntry({ apiKey: cleanKey, profile });

  // Detect which project-scoped MCP config(s) to write
  const targets = [];
  if (normClient === "auto") {
    if (fs.existsSync(path.join(canonRoot, ".cursor"))) {
      targets.push("cursor");
    }
    if (fs.existsSync(path.join(canonRoot, "opencode.json"))) {
      targets.push("opencode");
    }
    if (fs.existsSync(path.join(canonRoot, ".codex"))) {
      targets.push("codex");
    }
    // Always ensure standard project .mcp.json (Claude Code / MCP-compatible tools)
    targets.push("claude");
  } else {
    targets.push(normClient);
  }

  const seenTargets = new Set();
  for (const t of targets) {
    if (seenTargets.has(t)) continue;
    seenTargets.add(t);

    if (t === "cursor") {
      configChanges.push(
        upsertJsonMcpConfig(path.join(canonRoot, ".cursor", "mcp.json"), "mcpServers", "nanovec-code", stdEntry, {
          dryRun,
        })
      );
    } else if (t === "opencode") {
      const ocEntry = {
        type: "local",
        command: ["npx", ...stdEntry.args],
        enabled: true,
      };
      if (cleanKey) {
        ocEntry.environment = { NANOVEC_API_KEY: cleanKey };
      }
      configChanges.push(
        upsertJsonMcpConfig(path.join(canonRoot, "opencode.json"), "mcp", "nanovec-code", ocEntry, {
          dryRun,
          extraRoot: { $schema: "https://opencode.ai/config.json" },
        })
      );
    } else if (t === "codex") {
      configChanges.push(
        upsertCodexToml(path.join(canonRoot, ".codex", "config.toml"), {
          apiKey: cleanKey,
          profile,
          dryRun,
        })
      );
    } else {
      // claude / antigravity project-level .mcp.json
      configChanges.push(
        upsertJsonMcpConfig(path.join(canonRoot, ".mcp.json"), "mcpServers", "nanovec-code", stdEntry, {
          dryRun,
        })
      );
    }
  }

  // Also append/update concise .md rules so the AI agent actually uses NanoVec
  const ruleTarget = normClient === "cursor" ? "cursor" : normClient === "claude" ? "claude" : "auto";
  const rulesRes = initAgentRules(canonRoot, { target: ruleTarget, dryRun });

  return {
    root: canonRoot,
    client: normClient,
    profile,
    mode,
    dryRun,
    configs: configChanges,
    rules: rulesRes.files,
  };
}
