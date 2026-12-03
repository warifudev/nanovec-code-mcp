import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { isSymlinkPath, loadSavedApiKey, saveApiKey } from "./credentials.mjs";
import { CLIENT_VERSION } from "./mcp_stdio.mjs";
import { initAgentRules } from "./rules_init.mjs";

export const VALID_SETUP_CLIENTS = new Set(["auto", "claude", "cursor", "opencode", "codex", "antigravity"]);

function normalizeSetupClient(raw) {
  const c = String(raw || "auto").trim().toLowerCase();
  return VALID_SETUP_CLIENTS.has(c) ? c : "auto";
}

function buildPackageSpec(floating = false) {
  return floating ? "nanovec-mcp@latest" : `nanovec-mcp@${CLIENT_VERSION}`;
}

function buildServerEntry({ profile, floating = false, rootArg = "." }) {
  // Never write plaintext API keys into git-trackable project MCP configs!
  // Keys are stored strictly outside the repo in ~/.nanovec/credentials.json (0600) or NANOVEC_API_KEY env.
  const args = ["-y", buildPackageSpec(floating), "--root", rootArg];
  if (profile === "full") {
    args.push("--profile", "full");
  }
  return {
    command: "npx",
    args,
  };
}

export function getAntigravityMcpConfigPath(overridePath = "") {
  const clean = String(overridePath || process.env.NANOVEC_ANTIGRAVITY_MCP_CONFIG || "").trim();
  if (clean) return clean;
  return path.join(os.homedir(), ".gemini", "antigravity", "mcp_config.json");
}

function hasSymlinkInWriteTarget(absPath, stopDir = "") {
  if (isSymlinkPath(absPath)) return true;
  let cur = path.dirname(absPath);
  const stop = stopDir ? path.resolve(stopDir) : "";
  for (let depth = 0; depth < 6; depth += 1) {
    if (isSymlinkPath(cur)) return true;
    if (stop && path.resolve(cur) === stop) break;
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return false;
}

function upsertJsonMcpConfig(absPath, rootKey, serverName, serverObj, { dryRun = false, extraRoot = {}, stopDir = "" } = {}) {
  if (hasSymlinkInWriteTarget(absPath, stopDir)) {
    return { path: absPath, status: "skipped_symlink", error: "refusing to write through symlink" };
  }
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

function upsertCodexToml(absPath, { profile, floating = false, dryRun = false, stopDir = "" }) {
  if (hasSymlinkInWriteTarget(absPath, stopDir)) {
    return { path: absPath, status: "skipped_symlink", error: "refusing to write through symlink" };
  }
  const exists = fs.existsSync(absPath);
  const prev = exists ? fs.readFileSync(absPath, "utf8") : "";
  const markerStart = "# nanovec-code:start";
  const markerEnd = "# nanovec-code:end";

  const pkgSpec = buildPackageSpec(floating);
  const args = profile === "full"
    ? `["-y", "${pkgSpec}", "--root", ".", "--profile", "full"]`
    : `["-y", "${pkgSpec}", "--root", "."]`;

  const block = [
    markerStart,
    "[mcp_servers.nanovec-code]",
    'command = "npx"',
    `args = ${args}`,
    markerEnd,
  ].join("\n");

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

export function runSetupWizard(
  rootDir,
  {
    client = "auto",
    apiKey = "",
    profile = "core",
    floating = false,
    configDir = "",
    antigravityConfigPath = "",
    dryRun = false,
  } = {}
) {
  const canonRoot = fs.realpathSync(rootDir);
  const normClient = normalizeSetupClient(client);
  const cleanKey = String(apiKey || "").trim();

  let credentials = null;
  if (cleanKey) {
    credentials = saveApiKey(cleanKey, { configDir, dryRun });
  }
  const hasKey = Boolean(cleanKey || loadSavedApiKey({ configDir }));
  const mode = hasKey ? "api_key" : "guest_trial";

  const configChanges = [];
  const stdEntry = buildServerEntry({ profile, floating, rootArg: "." });
  const agEntry = buildServerEntry({ profile, floating, rootArg: canonRoot });

  // Detect which MCP config(s) to write (always 0 secrets inside project files)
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
    // Only write .mcp.json if no other client was detected, OR Claude config/rules already exist
    if (
      targets.length === 0 ||
      fs.existsSync(path.join(canonRoot, ".mcp.json")) ||
      fs.existsSync(path.join(canonRoot, "CLAUDE.md"))
    ) {
      targets.push("claude");
    }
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
          stopDir: canonRoot,
        })
      );
    } else if (t === "antigravity") {
      const agPath = getAntigravityMcpConfigPath(antigravityConfigPath);
      configChanges.push(
        upsertJsonMcpConfig(agPath, "mcpServers", "nanovec-code", agEntry, {
          dryRun,
          stopDir: path.dirname(path.dirname(agPath)),
        })
      );
    } else if (t === "opencode") {
      const ocEntry = {
        type: "local",
        command: ["npx", ...stdEntry.args],
        enabled: true,
      };
      configChanges.push(
        upsertJsonMcpConfig(path.join(canonRoot, "opencode.json"), "mcp", "nanovec-code", ocEntry, {
          dryRun,
          extraRoot: { $schema: "https://opencode.ai/config.json" },
          stopDir: canonRoot,
        })
      );
    } else if (t === "codex") {
      configChanges.push(
        upsertCodexToml(path.join(canonRoot, ".codex", "config.toml"), {
          profile,
          floating,
          dryRun,
          stopDir: canonRoot,
        })
      );
    } else {
      configChanges.push(
        upsertJsonMcpConfig(path.join(canonRoot, ".mcp.json"), "mcpServers", "nanovec-code", stdEntry, {
          dryRun,
          stopDir: canonRoot,
        })
      );
    }
  }

  const ruleTarget = normClient === "cursor" ? "cursor" : normClient === "claude" ? "claude" : "auto";
  const rulesRes = initAgentRules(canonRoot, { target: ruleTarget, dryRun });

  return {
    root: canonRoot,
    client: normClient,
    profile,
    packageSpec: buildPackageSpec(floating),
    mode,
    dryRun,
    credentials,
    configs: configChanges,
    rules: rulesRes.files,
  };
}
