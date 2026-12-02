#!/usr/bin/env node
import { McpSession, serveStdio } from "../src/mcp_stdio.mjs";

function parseArgs(argv) {
  let root = process.env.NANOVEC_ROOT || process.cwd();
  let apiUrl = process.env.NANOVEC_API_URL || "https://nanovec.tail9c27a8.ts.net";
  let apiKey = process.env.NANOVEC_API_KEY || "";

  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--root" && argv[i + 1]) {
      root = argv[++i];
    } else if (a === "--api-url" && argv[i + 1]) {
      apiUrl = argv[++i];
    } else if (a === "--api-key" && argv[i + 1]) {
      apiKey = argv[++i];
    } else if (a === "--help" || a === "-h") {
      process.stderr.write(
        "Usage: nanovec-mcp [--root DIR] [--api-url URL] [--api-key KEY]\n" +
          "Env: NANOVEC_API_URL (default https://nanovec.tail9c27a8.ts.net), NANOVEC_API_KEY\n"
      );
      process.exit(0);
    }
  }
  return { root, apiUrl, apiKey };
}

const opts = parseArgs(process.argv.slice(2));
const session = new McpSession({
  defaultRoot: opts.root,
  apiUrl: opts.apiUrl,
  apiKey: opts.apiKey,
});

process.stderr.write(
  `[nanovec-mcp-client v0.8.0] ready (api=${opts.apiUrl}, root=${session.activeRoot}, zero-deps)\n`
);

await serveStdio(session, process.stdin, process.stdout);
