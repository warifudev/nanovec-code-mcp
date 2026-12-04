import fs from "node:fs";
import path from "node:path";
import { CloudClient } from "./cloud_client.mjs";
import { localCodeCheck, localReadRange } from "./local_tools.mjs";

export const CLIENT_VERSION = "0.9.7";
const MCP_PROTOCOL_VERSION = "2024-11-05";

export const CORE_TOOL_NAMES = new Set([
  "code_impact",
  "call_graph",
  "code_search",
  "code_read_range",
]);

export function normalizeProfile(profile) {
  const p = String(profile || "core").trim().toLowerCase();
  if (p === "full") return "full";
  return "core";
}

export function cloudToolDefinitions(profile = "core") {
  const all = [
    {
      name: "workspace_brief",
      description: "One-shot repo onboarding overview. Skip for targeted bug/symbol lookups; call code_search directly.",
      inputSchema: {
        type: "object",
        properties: {
          max_findings: { type: "integer", default: 10 },
          root: { type: "string" },
        },
      },
    },
    {
      name: "workspace_overview",
      description: "Returns workspace index statistics and language breakdown.",
      inputSchema: {
        type: "object",
        properties: { root: { type: "string" } },
      },
    },
    {
      name: "workspace_tree",
      description: "Lists workspace directory tree respecting .gitignore (allows .github/.gitlab/.circleci).",
      inputSchema: {
        type: "object",
        properties: {
          path: { type: "string", default: "." },
          max_depth: { type: "integer", default: 3 },
          include_hidden: { type: "boolean", default: false },
          ext: { type: "string" },
          limit: { type: "integer", default: 200 },
          root: { type: "string" },
        },
      },
    },
    {
      name: "code_grep",
      description: "Fast parallel literal/regex search across synced workspace files.",
      inputSchema: {
        type: "object",
        required: ["pattern"],
        properties: {
          pattern: { type: "string" },
          is_regex: { type: "boolean", default: false },
          case_sensitive: { type: "boolean", default: false },
          path_prefix: { type: "string" },
          ext: { type: "string" },
          include_unindexed: { type: "boolean", default: true },
          context_lines: { type: "integer", default: 0 },
          limit: { type: "integer", default: 50 },
          root: { type: "string" },
        },
      },
    },
    {
      name: "code_search",
      description: "Fast multilingual (EN/JA/ZH/KO & more) codebase search across 13 programming languages returning symbol locations and line ranges. Set include_text:true, top_k:4 for 1-call context.",
      inputSchema: {
        type: "object",
        required: ["query"],
        properties: {
          query: { type: "string" },
          top_k: { type: "integer", default: 8 },
          lang: { type: "string" },
          kind: { type: "string" },
          path_prefix: { type: "string" },
          dedupe_symbols: { type: "boolean", default: true },
          include_text: { type: "boolean", default: false },
          root: { type: "string" },
        },
      },
    },
    {
      name: "code_outline",
      description: "Lists extracted symbols and line ranges for a file or directory; auto-summarizes large trees.",
      inputSchema: {
        type: "object",
        properties: {
          path: { type: "string", default: "." },
          exported_only: { type: "boolean", default: false },
          summary_only: { type: "boolean" },
          verbose: { type: "boolean", default: false },
          max_depth: { type: "integer", default: 0 },
          limit: { type: "integer", default: 0 },
          root: { type: "string" },
        },
      },
    },
    {
      name: "code_symbol",
      description: "Looks up symbol definition + body by name.",
      inputSchema: {
        type: "object",
        required: ["name"],
        properties: {
          name: { type: "string" },
          kind: { type: "string" },
          lang: { type: "string" },
          include_body: { type: "boolean", default: true },
          verbose: { type: "boolean", default: false },
          root: { type: "string" },
        },
      },
    },
    {
      name: "code_references",
      description: "Finds identifier definitions, calls, and references skipping comments and string literals.",
      inputSchema: {
        type: "object",
        required: ["symbol"],
        properties: {
          symbol: { type: "string" },
          path_prefix: { type: "string" },
          receiver_or_type: { type: "string" },
          limit: { type: "integer", default: 50 },
          root: { type: "string" },
        },
      },
    },
    {
      name: "call_graph",
      description: "Builds intra-workspace callers/callees graph up to depth 3.",
      inputSchema: {
        type: "object",
        required: ["symbol"],
        properties: {
          symbol: { type: "string" },
          direction: { type: "string", default: "both" },
          depth: { type: "integer", default: 2 },
          lang: { type: "string" },
          root: { type: "string" },
        },
      },
    },
    {
      name: "code_impact",
      description: "Analyzes change impact for a file path or symbol (importers, callers, affected tests).",
      inputSchema: {
        type: "object",
        required: ["target"],
        properties: {
          target: { type: "string" },
          verbose: { type: "boolean", default: false },
          root: { type: "string" },
        },
      },
    },
    {
      name: "code_read_range",
      description: "Reads bounded 1-based line range from a local file (executed 100% locally).",
      inputSchema: {
        type: "object",
        required: ["path"],
        properties: {
          path: { type: "string" },
          start_line: { type: "integer", default: 1 },
          end_line: { type: "integer" },
          root: { type: "string" },
        },
      },
    },
    {
      name: "code_audit",
      description: "Parallel static audit for Go, Rust, TypeScript/JS, Python, C, and C# bug, concurrency, and safety patterns.",
      inputSchema: {
        type: "object",
        properties: {
          path_prefix: { type: "string" },
          lang: { type: "string" },
          min_severity: { type: "string", default: "warning" },
          rule_id: { type: "string" },
          limit: { type: "integer", default: 50 },
          root: { type: "string" },
        },
      },
    },
    {
      name: "code_check",
      description: "Safe allowlisted local compiler/linter/test runner (executed 100% locally).",
      inputSchema: {
        type: "object",
        properties: {
          lang: { type: "string" },
          action: { type: "string" },
          target: { type: "string" },
          test_filter: { type: "string" },
          timeout_sec: { type: "integer", default: 60 },
          root: { type: "string" },
        },
      },
    },
    {
      name: "code_idioms",
      description: "Lookup of curated Go, Rust, TypeScript, and Go-to-Rust best-practice idioms.",
      inputSchema: {
        type: "object",
        required: ["query"],
        properties: {
          query: { type: "string" },
          lang: { type: "string" },
          top_k: { type: "integer", default: 4 },
          root: { type: "string" },
        },
      },
    },
    {
      name: "project_memory",
      description: "Stores, recalls, lists, or deletes session notes inside RAM workspace.",
      inputSchema: {
        type: "object",
        required: ["action"],
        properties: {
          action: { type: "string" },
          title: { type: "string" },
          content: { type: "string" },
          category: { type: "string" },
          tags: { type: "array", items: { type: "string" } },
          files: { type: "array", items: { type: "string" } },
          query: { type: "string" },
          id: { type: "string" },
          top_k: { type: "integer", default: 5 },
          root: { type: "string" },
        },
      },
    },
    {
      name: "workspace_sync",
      description: "Synchronizes changed local workspace files (SHA-256 diff) to NanoVec Cloud RAM.",
      inputSchema: {
        type: "object",
        properties: { root: { type: "string" } },
      },
    },
  ];
  return normalizeProfile(profile) === "full" ? all : all.filter((t) => CORE_TOOL_NAMES.has(t.name));
}

export class McpSession {
  constructor({ defaultRoot, apiUrl, apiKey, profile = "core", allowExternalRoots = false }) {
    this.baseRoot = fs.realpathSync(defaultRoot || process.cwd());
    this.activeRoot = this.baseRoot;
    this.allowExternalRoots = Boolean(
      allowExternalRoots || process.env.NANOVEC_ALLOW_EXTERNAL_ROOTS === "1"
    );
    this.profile = normalizeProfile(profile);
    this.cloud = new CloudClient({ apiUrl, apiKey });
  }

  _resolveTargetRoot(args) {
    const reqRoot = typeof args?.root === "string" ? args.root.trim() : "";
    if (!reqRoot) {
      return this.activeRoot;
    }
    if (reqRoot.includes("\0")) {
      throw new Error("invalid root: contains NUL byte");
    }
    const candidate = path.isAbsolute(reqRoot)
      ? reqRoot
      : path.resolve(this.activeRoot, reqRoot);
    const resolved = fs.realpathSync(candidate);
    if (!this.allowExternalRoots) {
      const rel = path.relative(this.baseRoot, resolved);
      if (rel.startsWith("..") || path.isAbsolute(rel)) {
        throw new Error(
          `Access denied: requested root '${reqRoot}' escapes configured workspace boundary '${this.baseRoot}'.`
        );
      }
    }
    return resolved;
  }

  async handleRequest(req) {
    const id = req.id ?? null;
    const method = String(req.method || "");
    const params = req.params || {};

    if (method === "initialize") {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: MCP_PROTOCOL_VERSION,
          capabilities: {
            tools: { listChanged: false },
            resources: { subscribe: false, listChanged: false },
            prompts: { listChanged: false },
          },
          serverInfo: {
            name: "nanovec-mcp-client",
            title: "NanoVec Cloud Thin MCP Client",
            version: CLIENT_VERSION,
          },
        },
      };
    }

    if (method === "ping") {
      return { jsonrpc: "2.0", id, result: {} };
    }

    if (method === "prompts/list") {
      return { jsonrpc: "2.0", id, result: { prompts: [] } };
    }

    if (method === "tools/list") {
      return { jsonrpc: "2.0", id, result: { tools: cloudToolDefinitions(this.profile) } };
    }

    if (method === "resources/list") {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          resources: [
            {
              uri: "nanovec://overview",
              name: "Cloud Workspace Overview",
              mimeType: "application/json",
            },
            {
              uri: "nanovec://usage",
              name: "Cloud Account Usage & Saved Tokens",
              mimeType: "application/json",
            },
          ],
        },
      };
    }

    if (method === "resources/read") {
      const uri = String(params.uri || "");
      try {
        let text;
        if (uri === "nanovec://overview") {
          const r = await this.cloud.callTool(this.activeRoot, "workspace_overview", {});
          text = JSON.stringify(r.result, null, 2);
        } else if (uri === "nanovec://usage") {
          const u = await this.cloud.getUsage();
          text = JSON.stringify(u, null, 2);
        } else {
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32602, message: `unknown resource uri: ${uri}` },
          };
        }
        return {
          jsonrpc: "2.0",
          id,
          result: { contents: [{ uri, mimeType: "application/json", text }] },
        };
      } catch (err) {
        return {
          jsonrpc: "2.0",
          id,
          error: { code: -32602, message: err.message || String(err) },
        };
      }
    }

    if (method === "tools/call") {
      const toolName = String(params.name || "");
      const args = params.arguments && typeof params.arguments === "object" ? params.arguments : {};
      try {
        if (this.profile !== "full" && !CORE_TOOL_NAMES.has(toolName)) {
          throw new Error(
            `Tool '${toolName}' is not enabled in '${this.profile}' profile (restart with --profile full to enable).`
          );
        }
        const targetRoot = this._resolveTargetRoot(args);
        let resultVal;
        if (toolName === "code_read_range") {
          resultVal = localReadRange(targetRoot, args);
        } else if (toolName === "code_check") {
          resultVal = localCodeCheck(targetRoot, args);
        } else if (toolName === "workspace_sync") {
          this.activeRoot = targetRoot;
          resultVal = await this.cloud.syncWorkspace(targetRoot, true);
        } else {
          const cleanArgs = { ...args };
          delete cleanArgs.root;
          const cloudRes = await this.cloud.callTool(targetRoot, toolName, cleanArgs);
          resultVal = cloudRes?.result;
        }
        const textOut = JSON.stringify(resultVal === undefined ? null : resultVal);
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: textOut }],
          },
        };
      } catch (err) {
        return {
          jsonrpc: "2.0",
          id,
          result: {
            isError: true,
            content: [{ type: "text", text: err.message || String(err) }],
          },
        };
      }
    }

    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `method not found: ${method}` },
    };
  }
}

function writeResponse(stdout, obj, useContentLength) {
  const payload = JSON.stringify(obj);
  if (useContentLength) {
    const buf = Buffer.from(payload, "utf8");
    stdout.write(`Content-Length: ${buf.length}\r\n\r\n`);
    stdout.write(buf);
  } else {
    stdout.write(`${payload}\n`);
  }
}

export function serveStdio(session, stdin = process.stdin, stdout = process.stdout) {
  let buf = Buffer.alloc(0);
  let queue = Promise.resolve();

  const processBuffer = () => {
    while (buf.length > 0) {
      // Strip UTF-8 BOM and leading ASCII whitespace
      while (buf.length > 0) {
        if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) {
          buf = buf.subarray(3);
          continue;
        }
        if (buf[0] === 0x20 || buf[0] === 0x09 || buf[0] === 0x0d || buf[0] === 0x0a) {
          buf = buf.subarray(1);
          continue;
        }
        break;
      }
      if (buf.length === 0) break;

      const looksLikeHeader =
        buf.subarray(0, 15).toString("ascii").toLowerCase().startsWith("content-length:");
      if (looksLikeHeader) {
        const sepIdx = buf.indexOf("\r\n\r\n");
        const lfSepIdx = sepIdx >= 0 ? -1 : buf.indexOf("\n\n");
        const headerEnd = sepIdx >= 0 ? sepIdx : lfSepIdx;
        const delimLen = sepIdx >= 0 ? 4 : 2;
        if (headerEnd < 0) break;

        const headerStr = buf.subarray(0, headerEnd).toString("ascii");
        const match = /content-length:\s*(\d+)/i.exec(headerStr);
        if (!match) {
          buf = buf.subarray(headerEnd + delimLen);
          continue;
        }
        const len = Number(match[1]);
        const bodyStart = headerEnd + delimLen;
        if (buf.length < bodyStart + len) break;

        const bodyBytes = buf.subarray(bodyStart, bodyStart + len);
        buf = buf.subarray(bodyStart + len);
        dispatchBytes(bodyBytes, true);
      } else {
        const nlIdx = buf.indexOf(0x0a);
        if (nlIdx < 0) break;
        const lineBytes = buf.subarray(0, nlIdx);
        buf = buf.subarray(nlIdx + 1);
        dispatchBytes(lineBytes, false);
      }
    }
  };

  const dispatchBytes = (rawBytes, useContentLength) => {
    const trimmed = rawBytes.toString("utf8").trim();
    if (!trimmed) return;
    let req;
    try {
      req = JSON.parse(trimmed);
    } catch (err) {
      queue = queue.then(() =>
        writeResponse(
          stdout,
          { jsonrpc: "2.0", id: null, error: { code: -32700, message: `parse error: ${err.message}` } },
          useContentLength
        )
      );
      return;
    }

    if (!req || typeof req !== "object" || Array.isArray(req)) {
      queue = queue.then(() =>
        writeResponse(
          stdout,
          { jsonrpc: "2.0", id: null, error: { code: -32600, message: "invalid request: expected JSON object" } },
          useContentLength
        )
      );
      return;
    }

    if (req.id === undefined || req.id === null || String(req.method || "").startsWith("notifications/")) {
      return;
    }

    queue = queue
      .then(async () => {
        const resp = await session.handleRequest(req);
        writeResponse(stdout, resp, useContentLength);
      })
      .catch((err) => {
        try {
          writeResponse(
            stdout,
            {
              jsonrpc: "2.0",
              id: req.id ?? null,
              error: { code: -32603, message: `internal error: ${err?.message || String(err)}` },
            },
            useContentLength
          );
        } catch {
          // Ignore broken pipe on stdout close
        }
      });
  };

  return new Promise((resolve) => {
    stdin.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      processBuffer();
    });
    stdin.on("end", () => {
      if (buf.length > 0) {
        const tail = buf.toString("utf8").trim();
        if (tail.startsWith("{")) {
          buf = Buffer.concat([buf, Buffer.from("\n")]);
          processBuffer();
        }
      }
      queue.then(resolve, resolve);
    });
  });
}
