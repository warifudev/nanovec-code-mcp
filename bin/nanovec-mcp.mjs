#!/usr/bin/env node
import fs from "node:fs";
import { CloudClient, DEFAULT_API_URL } from "../src/cloud_client.mjs";
import { resolveApiKey } from "../src/credentials.mjs";
import { CLIENT_VERSION, McpSession, normalizeProfile, serveStdio } from "../src/mcp_stdio.mjs";
import { initAgentRules } from "../src/rules_init.mjs";
import { scanWorkspace } from "../src/scanner.mjs";
import { runSetupWizard } from "../src/setup_wizard.mjs";

function printHelp() {
  process.stdout.write(
    [
      `nanovec-mcp v${CLIENT_VERSION} — Zero-dependency MCP client for NanoVec Code Cloud`,
      "",
      "Usage:",
      "  nanovec-mcp setup [--root DIR] [--client auto|claude|cursor|opencode|codex|antigravity] [--key KEY | --key-stdin] [--floating] [--dry-run]",
      "  nanovec-mcp [--root DIR] [--profile core|full] [--api-url URL] [--api-key KEY] [--allow-external-roots]",
      "  nanovec-mcp --dry-run [--root DIR] [--json]",
      "  nanovec-mcp init-rules [--root DIR] [--target auto|agents|claude|cursor|all] [--dry-run]",
      "  nanovec-mcp stats [--api-url URL] [--api-key KEY] [--json]",
      "",
      "Options:",
      "  --root DIR              Workspace root directory (default: current directory or NANOVEC_ROOT)",
      "  --client NAME           For setup: auto (default), claude, cursor, opencode, codex, or antigravity",
      "  --profile NAME          Tool schema profile: core (4 tools, default) or full (16 tools)",
      "  --floating              For setup: write nanovec-mcp@latest instead of pinning current version",
      "  --key-stdin             For setup: read API key from stdin (avoids shell history exposure)",
      "  --allow-external-roots  Allow tool arguments.root outside the configured --root boundary",
      "  --dry-run               Preview actions/files with 0 writes and 0 network calls",
      "  --target TARGET         For init-rules: auto (default), agents, claude, cursor, or all",
      "  --api-url URL           Cloud endpoint URL (default: NANOVEC_API_URL or built-in endpoint)",
      "  --api-key, --key        NanoVec API key (saved to ~/.nanovec/credentials.json; never written to repo)",
      "  --json                  Output JSON for setup, --dry-run, or stats",
      "  -v, --version           Show client version",
      "  -h, --help              Show this help",
      "",
      `Default API URL: ${DEFAULT_API_URL}`,
    ].join("\n") + "\n"
  );
}

function parseArgs(argv) {
  let command = "serve";
  let startIdx = 0;
  if (argv[0] === "setup" || argv[0] === "init-rules" || argv[0] === "stats") {
    command = argv[0];
    startIdx = 1;
  }

  let root = process.env.NANOVEC_ROOT || process.cwd();
  let apiUrl = process.env.NANOVEC_API_URL || DEFAULT_API_URL;
  let explicitKey = "";
  let keyStdin = false;
  let profile = process.env.NANOVEC_PROFILE || "core";
  let client = "auto";
  let floating = false;
  let allowExternalRoots = false;
  let dryRun = false;
  let jsonOut = false;
  let target = "auto";
  let showHelp = false;
  let showVersion = false;

  for (let i = startIdx; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--root" && argv[i + 1]) {
      root = argv[++i];
    } else if (a === "--api-url" && argv[i + 1]) {
      apiUrl = argv[++i];
    } else if ((a === "--api-key" || a === "--key") && argv[i + 1]) {
      explicitKey = argv[++i];
    } else if (a === "--key-stdin") {
      keyStdin = true;
    } else if (a === "--profile" && argv[i + 1]) {
      profile = argv[++i];
    } else if (a === "--client" && argv[i + 1]) {
      client = argv[++i];
    } else if (a === "--target" && argv[i + 1]) {
      target = argv[++i];
    } else if (a === "--floating") {
      floating = true;
    } else if (a === "--allow-external-roots") {
      allowExternalRoots = true;
    } else if (a === "--dry-run") {
      dryRun = true;
    } else if (a === "--json") {
      jsonOut = true;
    } else if (a === "--version" || a === "-v") {
      showVersion = true;
    } else if (a === "--help" || a === "-h") {
      showHelp = true;
    }
  }

  if (keyStdin && !explicitKey) {
    try {
      explicitKey = fs.readFileSync(0, "utf8").trim();
    } catch {
      explicitKey = "";
    }
  }

  const apiKey = resolveApiKey({ explicitKey });

  return {
    command,
    root,
    apiUrl,
    explicitKey,
    apiKey,
    profile: normalizeProfile(profile),
    client,
    floating,
    allowExternalRoots,
    dryRun,
    jsonOut,
    target,
    showHelp,
    showVersion,
  };
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

const opts = parseArgs(process.argv.slice(2));

if (opts.showHelp) {
  printHelp();
  process.exit(0);
}

if (opts.showVersion) {
  process.stdout.write(`${CLIENT_VERSION}\n`);
  process.exit(0);
}

if (opts.command === "setup") {
  const res = runSetupWizard(opts.root, {
    client: opts.client,
    apiKey: opts.explicitKey || process.env.NANOVEC_API_KEY || "",
    profile: opts.profile,
    floating: opts.floating,
    dryRun: opts.dryRun,
  });
  if (opts.jsonOut) {
    process.stdout.write(JSON.stringify(res, null, 2) + "\n");
  } else {
    process.stdout.write(
      `[nanovec-mcp v${CLIENT_VERSION}] setup (root=${res.root}, client=${res.client}, profile=${res.profile}, pkg=${res.packageSpec}${res.dryRun ? ", dry-run" : ""})\n`
    );
    process.stdout.write(
      `  Mode : ${res.mode === "api_key" ? "API Key configured (stored outside repo in user credentials)" : "Keyless Guest Trial (100 free calls/month, no signup required)"}\n`
    );
    if (res.credentials) {
      process.stdout.write(`  Credentials (0600, NOT git-tracked):\n    - ${res.credentials.path}: ${res.credentials.status}\n`);
    }
    process.stdout.write("  MCP Config (0 plaintext keys written):\n");
    for (const c of res.configs) {
      process.stdout.write(`    - ${c.path}: ${c.status}${c.error ? ` (${c.error})` : ""}\n`);
    }
    process.stdout.write("  Agent Rules:\n");
    for (const r of res.rules) {
      process.stdout.write(`    - ${r.path}: ${r.status}\n`);
    }
    if (!res.dryRun) {
      process.stdout.write(
        [
          "",
          "Done! Reload your AI coding client (Claude Code / Cursor / Antigravity / Codex / OpenCode).",
          res.mode === "guest_trial"
            ? `Enjoy 100 free calls/month immediately. When ready for 3,000 FREE calls/month (1-click GitHub/Google): ${opts.apiUrl}/#pricing`
            : `Check your saved tokens anytime: npx -y nanovec-mcp@${CLIENT_VERSION} stats`,
        ].join("\n") + "\n"
      );
    }
  }
  process.exit(0);
}

if (opts.command === "init-rules") {
  const res = initAgentRules(opts.root, { target: opts.target, dryRun: opts.dryRun });
  if (opts.jsonOut) {
    process.stdout.write(JSON.stringify(res, null, 2) + "\n");
  } else {
    process.stdout.write(
      `[nanovec-mcp v${CLIENT_VERSION}] init-rules (root=${res.root}, target=${res.target}${res.dryRun ? ", dry-run" : ""})\n`
    );
    for (const f of res.files) {
      process.stdout.write(`  - ${f.path}: ${f.status}\n`);
    }
    if (res.dryRun) {
      process.stdout.write("\nPreview block:\n" + res.ruleBlock + "\n");
    } else {
      process.stdout.write("\nDone! Your AI agent will now prefer code_impact / call_graph / code_search automatically.\n");
    }
  }
  process.exit(0);
}

if (opts.command === "stats") {
  const client = new CloudClient({ apiUrl: opts.apiUrl, apiKey: opts.apiKey });
  try {
    const usage = await client.getUsage();
    const saved = Number(usage.total_saved_tokens || 0);
    const estUsd = ((saved / 1_000_000) * 3.0).toFixed(2);
    const planUpper = String(usage.plan || "guest").toUpperCase();
    if (opts.jsonOut) {
      process.stdout.write(JSON.stringify({ ...usage, estimated_usd_saved: Number(estUsd) }, null, 2) + "\n");
    } else {
      const used = Number(usage.used_calls || 0).toLocaleString();
      const quota = Number(usage.monthly_quota || 0).toLocaleString();
      const lines = [
        `NanoVec Cloud Stats (${usage.key_prefix || "guest"} | plan: ${planUpper})`,
        `  Monthly calls : ${used} / ${quota}`,
        `  Total calls   : ${Number(usage.total_calls || 0).toLocaleString()}`,
        `  Tokens saved  : ${saved.toLocaleString()} tok (~$${estUsd} est. at $3/1M tok)`,
        `  Max repo size : ${usage.max_workspace_mb || 10} MB pure code`,
      ];
      if (planUpper === "GUEST") {
        lines.push(`  Upgrade FREE  : 3,000 calls/mo (1-click GitHub/Google): ${opts.apiUrl}/#pricing`);
      }
      process.stdout.write(lines.join("\n") + "\n");
    }
    process.exit(0);
  } catch (err) {
    process.stderr.write(`Error: ${err.message || err}\n`);
    process.exit(1);
  }
}

if (opts.dryRun) {
  const scanned = scanWorkspace(opts.root);
  const fileList = Array.from(scanned.files.entries()).map(([p, meta]) => ({
    path: p,
    bytes: meta.bytes,
  }));
  if (opts.jsonOut) {
    process.stdout.write(
      JSON.stringify(
        {
          version: CLIENT_VERSION,
          root: scanned.canonRoot,
          workspace_id: scanned.workspaceId,
          sync_file_count: fileList.length,
          sync_total_bytes: scanned.totalBytes,
          skipped_secrets: scanned.skippedSecrets,
          skipped_by_reason: scanned.skippedByReason,
          blocked_secret_files: scanned.blockedSecretFiles,
          files: fileList,
        },
        null,
        2
      ) + "\n"
    );
  } else {
    process.stdout.write(
      [
        `[nanovec-mcp v${CLIENT_VERSION}] --dry-run (0 bytes sent to cloud)`,
        `  Root           : ${scanned.canonRoot}`,
        `  Workspace ID   : ${scanned.workspaceId}`,
        `  Would sync     : ${fileList.length} files (${formatBytes(scanned.totalBytes)} pure text)`,
        `  Secrets blocked: ${scanned.skippedSecrets} (path=${scanned.skippedByReason.secret_path}, content=${scanned.skippedByReason.secret_content})`,
        `  Ignored/Skipped: gitignore=${scanned.skippedByReason.gitignore}, nanovecignore=${scanned.skippedByReason.nanovecignore}, binary=${scanned.skippedByReason.binary}, non_utf8=${scanned.skippedByReason.non_utf8}, >512KB=${scanned.skippedByReason.too_large}`,
      ].join("\n") + "\n"
    );
    if (scanned.blockedSecretFiles.length > 0) {
      process.stdout.write("\nBlocked secret files (NEVER uploaded):\n");
      for (const b of scanned.blockedSecretFiles) {
        process.stdout.write(`  [BLOCKED] ${b.path} (${b.reason})\n`);
      }
    }
    process.stdout.write("\nFiles that would be synced:\n");
    for (const f of fileList) {
      process.stdout.write(`  ${f.path} (${formatBytes(f.bytes)})\n`);
    }
  }
  process.exit(0);
}

const session = new McpSession({
  defaultRoot: opts.root,
  apiUrl: opts.apiUrl,
  apiKey: opts.apiKey,
  profile: opts.profile,
  allowExternalRoots: opts.allowExternalRoots,
});

process.stderr.write(
  `[nanovec-mcp-client v${CLIENT_VERSION}] ready (profile=${session.profile}, api=${opts.apiUrl}, root=${session.activeRoot}, zero-deps)\n`
);

await serveStdio(session, process.stdin, process.stdout);
