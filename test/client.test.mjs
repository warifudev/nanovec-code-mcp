import assert from "node:assert/strict";
import { execFile, execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
import { localReadRange } from "../src/local_tools.mjs";
import { cloudToolDefinitions, McpSession } from "../src/mcp_stdio.mjs";
import { initAgentRules, RULE_END_MARKER, RULE_START_MARKER } from "../src/rules_init.mjs";
import { assertSafeWorkspaceRoot, detectSecretContent, scanWorkspace } from "../src/scanner.mjs";
import { runSetupWizard } from "../src/setup_wizard.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN_PATH = path.resolve(__dirname, "../bin/nanovec-mcp.mjs");

test("scanWorkspace excludes path secrets, content secrets, nested .gitignore, .nanovecignore, and binaries", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "nv_client_scan_"));
  try {
    fs.mkdirSync(path.join(tmp, "src/nested"), { recursive: true });
    fs.mkdirSync(path.join(tmp, "ignored_dir"), { recursive: true });
    fs.writeFileSync(path.join(tmp, ".gitignore"), "ignored_dir/\n*.log\n");
    fs.writeFileSync(path.join(tmp, ".nanovecignore"), "private_notes/\n");
    fs.mkdirSync(path.join(tmp, "private_notes"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "private_notes/todo.md"), "internal note\n");

    // Nested .gitignore inside src/nested
    fs.writeFileSync(path.join(tmp, "src/nested/.gitignore"), "generated.ts\n");
    fs.writeFileSync(path.join(tmp, "src/nested/generated.ts"), "export const x = 1;\n");
    fs.writeFileSync(path.join(tmp, "src/nested/keep.ts"), "export const ok = true;\n");

    fs.writeFileSync(path.join(tmp, "ignored_dir/skip.rs"), "pub fn skipped() {}\n");
    fs.writeFileSync(path.join(tmp, "debug.log"), "secret log line\n");
    fs.writeFileSync(path.join(tmp, ".env"), "API_KEY=do_not_send\n");
    fs.writeFileSync(path.join(tmp, ".env.local"), "TOKEN=do_not_send\n");
    fs.writeFileSync(path.join(tmp, "private.key"), "PRIVATE KEY\n");
    fs.writeFileSync(path.join(tmp, "cert.pem"), "CERT\n");
    fs.writeFileSync(path.join(tmp, "my_secret.json"), "{}\n");

    // Content-based secret files with innocuous names (e.g., ix01.cfg / prod.toml)
    fs.writeFileSync(path.join(tmp, "ix01.cfg"), "router_password = SuperRealRouterPass99\n");
    fs.writeFileSync(path.join(tmp, "src/leaked_aws.txt"), "aws = AKIAIOSFODNN7REALKEY\n");
    fs.writeFileSync(path.join(tmp, "src/leaked_pem.txt"), "-----BEGIN RSA PRIVATE KEY-----\nabc\n");
    // Safe config with placeholder should NOT be falsely blocked
    fs.writeFileSync(path.join(tmp, "src/sample.toml"), 'api_key = "nv_live_YOUR_API_KEY"\n');

    fs.writeFileSync(path.join(tmp, "bin.dat"), Buffer.from([0x00, 0x01, 0x02]));
    const rsBody = "pub fn verify_token(t: &str) -> bool {\n    !t.is_empty()\n}\n";
    fs.writeFileSync(path.join(tmp, "src/lib.rs"), rsBody, "utf8");

    const res = scanWorkspace(tmp);
    assert.ok(res.workspaceId.startsWith("ws-"));
    assert.equal(res.skippedByReason.secret_path, 5);
    assert.equal(res.skippedByReason.secret_content, 3);
    assert.equal(res.skippedSecrets, 8);
    assert.ok(res.files.has("src/lib.rs"));
    assert.ok(res.files.has("src/nested/keep.ts"));
    assert.ok(res.files.has("src/sample.toml"));

    assert.equal(res.files.has(".env"), false);
    assert.equal(res.files.has(".env.local"), false);
    assert.equal(res.files.has("private.key"), false);
    assert.equal(res.files.has("cert.pem"), false);
    assert.equal(res.files.has("my_secret.json"), false);
    assert.equal(res.files.has("ix01.cfg"), false);
    assert.equal(res.files.has("src/leaked_aws.txt"), false);
    assert.equal(res.files.has("src/leaked_pem.txt"), false);
    assert.equal(res.files.has("ignored_dir/skip.rs"), false);
    assert.equal(res.files.has("debug.log"), false);
    assert.equal(res.files.has("src/nested/generated.ts"), false);
    assert.equal(res.files.has("private_notes/todo.md"), false);
    assert.equal(res.files.has("bin.dat"), false);

    assert.ok(res.blockedSecretFiles.some((b) => b.path === "ix01.cfg" && b.reason.startsWith("secret_content:")));
    const expectedSha = crypto.createHash("sha256").update(rsBody, "utf8").digest("hex");
    assert.equal(res.manifest["src/lib.rs"], expectedSha);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("detectSecretContent distinguishes real credentials from safe placeholders", () => {
  assert.equal(detectSecretContent("AKIA1234567890ABCDEF", "app.js"), "aws_access_key");
  assert.equal(detectSecretContent("ghp_abcdefghijklmnopqrstuvwxyz1234567890", "run.sh"), "github_token");
  assert.equal(detectSecretContent("postgres://admin:S3cretPass!@db.internal/prod", "db.ts"), "db_connection_password");
  assert.equal(detectSecretContent("api_key = nv_live_YOUR_API_KEY", "config.toml"), null);
  assert.equal(detectSecretContent('password = "changeme123"', "config.cfg"), null);
  assert.equal(detectSecretContent('password = "RealProdPassword42!"', "config.cfg"), "config_secret_assignment");
});

test("cloudToolDefinitions core profile cuts schema size vs full profile", () => {
  const core = cloudToolDefinitions("core");
  const full = cloudToolDefinitions("full");
  assert.equal(core.length, 4);
  assert.equal(full.length, 16);
  const coreBytes = Buffer.byteLength(JSON.stringify(core), "utf8");
  const fullBytes = Buffer.byteLength(JSON.stringify(full), "utf8");
  assert.ok(coreBytes < fullBytes * 0.35, `expected core (${coreBytes}B) << full (${fullBytes}B)`);
  assert.deepEqual(
    core.map((t) => t.name).sort(),
    ["call_graph", "code_impact", "code_read_range", "code_search"]
  );
});

test("initAgentRules creates, safely appends, and stays idempotent on re-run", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "nv_client_rules_"));
  try {
    // 1. Fresh repo -> creates AGENTS.md
    const r1 = initAgentRules(tmp, { target: "auto" });
    assert.equal(r1.files.length, 1);
    assert.equal(r1.files[0].path, "AGENTS.md");
    assert.equal(r1.files[0].status, "created");
    const body1 = fs.readFileSync(path.join(tmp, "AGENTS.md"), "utf8");
    assert.ok(body1.includes(RULE_START_MARKER) && body1.includes(RULE_END_MARKER));

    // 2. Re-run -> unchanged (idempotent)
    const r2 = initAgentRules(tmp, { target: "auto" });
    assert.equal(r2.files[0].status, "unchanged");

    // 3. Existing CLAUDE.md with user notes -> preserves user content & appends cleanly
    const claudePath = path.join(tmp, "CLAUDE.md");
    fs.writeFileSync(claudePath, "# My Project Rules\n- Always run tests.\n", "utf8");
    const r3 = initAgentRules(tmp, { target: "claude" });
    assert.equal(r3.files[0].status, "appended");
    const claudeBody = fs.readFileSync(claudePath, "utf8");
    assert.ok(claudeBody.startsWith("# My Project Rules\n- Always run tests.\n"));
    assert.equal(claudeBody.split(RULE_START_MARKER).length - 1, 1);

    // 4. Cursor target creates .cursor/rules/nanovec.mdc with frontmatter
    const r4 = initAgentRules(tmp, { target: "cursor" });
    assert.equal(r4.files[0].path, ".cursor/rules/nanovec.mdc");
    assert.equal(r4.files[0].status, "created");
    const cursorBody = fs.readFileSync(path.join(tmp, ".cursor/rules/nanovec.mdc"), "utf8");
    assert.ok(cursorBody.startsWith("---\n") && cursorBody.includes("alwaysApply: true"));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("CLI --dry-run and init-rules --dry-run operate offline with zero writes", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "nv_client_cli_"));
  try {
    fs.writeFileSync(path.join(tmp, "app.ts"), "export function hello() { return 1; }\n");
    fs.writeFileSync(path.join(tmp, "router.cfg"), "admin_password = RealRouterSecret999\n");

    const dryJsonRaw = execFileSync(process.execPath, [BIN_PATH, "--dry-run", "--json", "--root", tmp], {
      encoding: "utf8",
    });
    const dry = JSON.parse(dryJsonRaw);
    assert.equal(dry.sync_file_count, 1);
    assert.equal(dry.files[0].path, "app.ts");
    assert.equal(dry.skipped_secrets, 1);
    assert.equal(dry.blocked_secret_files[0].path, "router.cfg");

    const rulesPreview = execFileSync(process.execPath, [BIN_PATH, "init-rules", "--dry-run", "--root", tmp], {
      encoding: "utf8",
    });
    assert.ok(rulesPreview.includes("AGENTS.md: would_created"));
    assert.equal(fs.existsSync(path.join(tmp, "AGENTS.md")), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("localReadRange blocks traversal and reads bounded lines", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "nv_client_read_"));
  try {
    fs.mkdirSync(path.join(tmp, "src"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "src/a.txt"), "line1\nline2\nline3\nline4\n");

    const rr = localReadRange(tmp, { path: "src/a.txt", start_line: 2, end_line: 3 });
    assert.equal(rr.start_line, 2);
    assert.equal(rr.end_line, 3);
    assert.equal(rr.total_lines, 4);
    assert.equal(rr.truncated, true);
    assert.equal(rr.next_start_line, 4);
    assert.equal(rr.content, "2: line2\n3: line3");

    assert.throws(() => localReadRange(tmp, { path: "../../etc/passwd", start_line: 1, end_line: 2 }));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("MCP stdio client defaults to core (4 tools), supports 410 resync, local tools, Content-Length, and stats CLI", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "nv_client_mcp_"));
  let serverCalls = [];
  let expiredOnce = true;

  const mockServer = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const bodyStr = Buffer.concat(chunks).toString("utf8");
      const body = bodyStr ? JSON.parse(bodyStr) : null;
      serverCalls.push({ method: req.method, url: req.url, body });

      res.setHeader("Content-Type", "application/json");
      if (req.url === "/v1/account/usage") {
        res.end(
          JSON.stringify({
            key_prefix: "nv_live_test",
            plan: "free",
            used_calls: 12,
            monthly_quota: 3000,
            total_calls: 12,
            total_saved_tokens: 42000,
            max_workspace_mb: 10,
          })
        );
        return;
      }
      if (req.url === "/v1/sync/manifest") {
        const files = body.files || {};
        res.end(
          JSON.stringify({
            workspace_exists: !expiredOnce,
            need_upload: Object.keys(files),
            to_delete: [],
          })
        );
        return;
      }
      if (req.url === "/v1/sync/upload") {
        res.end(
          JSON.stringify({
            sync: { added: (body.files || []).length, updated: 0, deleted: 0, total_files: (body.files || []).length },
            ram_bytes: 1024,
            overview: { total_files: (body.files || []).length },
          })
        );
        return;
      }
      if (req.url === "/v1/mcp/call") {
        if (expiredOnce) {
          expiredOnce = false;
          res.statusCode = 410;
          res.end(JSON.stringify({ error: "WORKSPACE_EXPIRED", message: "evicted" }));
          return;
        }
        res.end(
          JSON.stringify({
            result: {
              query: body.arguments.query,
              hits: [{ path: "src/app.rs", symbol: "main", score: 0.9 }],
              total_hits: 1,
            },
            metrics: { elapsed_ms: 0.5, saved_tokens: 420 },
          })
        );
        return;
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ error: "NOT_FOUND" }));
    });
  });

  await new Promise((resolve) => mockServer.listen(0, "127.0.0.1", resolve));
  const { port } = mockServer.address();

  try {
    fs.mkdirSync(path.join(tmp, "src"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "src/app.rs"), "pub fn main() -> i32 { 42 }\n");
    fs.writeFileSync(path.join(tmp, ".env"), "SECRET=skip_me\n");

    const child = spawn(
      process.execPath,
      [BIN_PATH, "--root", tmp, "--api-url", `http://127.0.0.1:${port}`, "--api-key", "nv_live_test"],
      { stdio: ["pipe", "pipe", "pipe"] }
    );

    const responses = [];
    let outBuf = Buffer.alloc(0);
    const waitForCount = (n) =>
      new Promise((resolve, reject) => {
        const timer = setTimeout(
          () => reject(new Error(`Timeout waiting for ${n} responses; got ${responses.length}`)),
          10000
        );
        const check = () => {
          while (outBuf.length > 0) {
            if (outBuf.subarray(0, 15).toString("ascii").toLowerCase().startsWith("content-length:")) {
              const sep = outBuf.indexOf("\r\n\r\n");
              if (sep < 0) break;
              const hdr = outBuf.subarray(0, sep).toString("ascii");
              const m = /content-length:\s*(\d+)/i.exec(hdr);
              const len = Number(m[1]);
              if (outBuf.length < sep + 4 + len) break;
              const body = outBuf.subarray(sep + 4, sep + 4 + len).toString("utf8");
              outBuf = outBuf.subarray(sep + 4 + len);
              responses.push(JSON.parse(body));
            } else {
              const nl = outBuf.indexOf(0x0a);
              if (nl < 0) break;
              const line = outBuf.subarray(0, nl).toString("utf8").trim();
              outBuf = outBuf.subarray(nl + 1);
              if (line) responses.push(JSON.parse(line));
            }
          }
          if (responses.length >= n) {
            clearTimeout(timer);
            resolve();
          }
        };
        child.stdout.on("data", (d) => {
          outBuf = Buffer.concat([outBuf, d]);
          check();
        });
        check();
      });

    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }) + "\n");
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }) + "\n");
    child.stdin.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "code_search", arguments: { query: "main", include_text: true } },
      }) + "\n"
    );
    child.stdin.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: { name: "code_read_range", arguments: { path: "src/app.rs", start_line: 1, end_line: 1 } },
      }) + "\n"
    );
    const clBody = JSON.stringify({ jsonrpc: "2.0", id: 5, method: "resources/read", params: { uri: "nanovec://usage" } });
    child.stdin.write(`Content-Length: ${Buffer.byteLength(clBody, "utf8")}\r\n\r\n${clBody}`);
    child.stdin.end();

    await waitForCount(5);

    assert.equal(responses[0].result.serverInfo.version, "0.9.6");
    assert.equal(responses[1].result.tools.length, 4);

    const searchPayload = JSON.parse(responses[2].result.content[0].text);
    assert.equal(searchPayload.hits[0].path, "src/app.rs");
    assert.equal(searchPayload.total_hits, 1);

    const readPayload = JSON.parse(responses[3].result.content[0].text);
    assert.equal(readPayload.content, "1: pub fn main() -> i32 { 42 }");

    const usagePayload = JSON.parse(responses[4].result.contents[0].text);
    assert.equal(usagePayload.total_saved_tokens, 42000);

    const callReqs = serverCalls.filter((c) => c.url === "/v1/mcp/call");
    const uploadReqs = serverCalls.filter((c) => c.url === "/v1/sync/upload");
    assert.equal(callReqs.length, 2);
    assert.equal(uploadReqs.length, 2);
    for (const u of uploadReqs) {
      assert.ok(u.body.files.every((f) => f.path !== ".env"));
    }

    // Also test stats CLI against mock server (async so in-process mockServer responds)
    const { stdout: statsOut } = await execFileAsync(
      process.execPath,
      [BIN_PATH, "stats", "--api-url", `http://127.0.0.1:${port}`, "--api-key", "nv_live_test"],
      { encoding: "utf8" }
    );
    assert.ok(statsOut.includes("12 / 3,000"));
    assert.ok(statsOut.includes("42,000 tok"));
  } finally {
    mockServer.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("setup wizard pins version, stores key outside repo in 0600 credentials.json, and strips plaintext keys", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "nanovec_setup_test_"));
  const cfgDir = fs.mkdtempSync(path.join(os.tmpdir(), "nanovec_cfg_test_"));
  const env = { ...process.env, NANOVEC_CONFIG_DIR: cfgDir };
  delete env.NANOVEC_API_KEY;
  try {
    // Existing .mcp.json with another server + legacy plaintext key must preserve other server and remove plaintext key
    fs.writeFileSync(
      path.join(tmp, ".mcp.json"),
      JSON.stringify(
        {
          mcpServers: {
            other: { command: "echo", args: ["ok"] },
            "nanovec-code": { command: "npx", args: ["-y", "nanovec-mcp@latest"], env: { NANOVEC_API_KEY: "nv_live_old_leak" } },
          },
        },
        null,
        2
      ) + "\n"
    );

    // 1. Dry-run writes nothing
    const { stdout: dryOut } = await execFileAsync(
      process.execPath,
      [BIN_PATH, "setup", "--root", tmp, "--dry-run", "--json"],
      { encoding: "utf8", env }
    );
    const dryJson = JSON.parse(dryOut);
    assert.equal(dryJson.mode, "guest_trial");
    assert.equal(dryJson.packageSpec, "nanovec-mcp@0.9.6");
    assert.equal(dryJson.configs[0].status, "would_update");
    assert.ok(!fs.existsSync(path.join(tmp, "AGENTS.md")));

    // 2. Real run (keyless guest mode) pins version and strips old plaintext key
    const { stdout: runOut } = await execFileAsync(
      process.execPath,
      [BIN_PATH, "setup", "--root", tmp, "--json"],
      { encoding: "utf8", env }
    );
    const runJson = JSON.parse(runOut);
    assert.equal(runJson.mode, "guest_trial");
    assert.equal(runJson.configs[0].status, "updated");

    const mcpDoc = JSON.parse(fs.readFileSync(path.join(tmp, ".mcp.json"), "utf8"));
    assert.deepEqual(mcpDoc.mcpServers.other, { command: "echo", args: ["ok"] });
    assert.equal(mcpDoc.mcpServers["nanovec-code"].command, "npx");
    assert.equal(mcpDoc.mcpServers["nanovec-code"].args[1], "nanovec-mcp@0.9.6");
    assert.equal(mcpDoc.mcpServers["nanovec-code"].env, undefined);
    assert.ok(fs.readFileSync(path.join(tmp, "AGENTS.md"), "utf8").includes("nanovec-code:start"));

    // 3. Re-run with --key stores key ONLY in user credentials.json (NEVER in .mcp.json)
    const { stdout: keyOut } = await execFileAsync(
      process.execPath,
      [BIN_PATH, "setup", "--root", tmp, "--key", "nv_live_demo1234567890", "--json"],
      { encoding: "utf8", env }
    );
    const keyJson = JSON.parse(keyOut);
    assert.equal(keyJson.mode, "api_key");
    assert.equal(keyJson.credentials.status, "created");
    const savedCred = JSON.parse(fs.readFileSync(path.join(cfgDir, "credentials.json"), "utf8"));
    assert.equal(savedCred.apiKey, "nv_live_demo1234567890");
    const mcpRaw = fs.readFileSync(path.join(tmp, ".mcp.json"), "utf8");
    assert.ok(!mcpRaw.includes("nv_live_demo1234567890"), ".mcp.json must never contain plaintext API key");
    assert.equal(keyJson.rules[0].status, "unchanged");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.rmSync(cfgDir, { recursive: true, force: true });
  }
});

test("scanner blocks network device CLI configs, kubeconfig, tfstate, scripts, and token= while allowing i18n and normal code", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "nanovec_sec_audit_"));
  try {
    // 1. Network device CLI configs (.cfg, .txt, extensionless)
    fs.writeFileSync(path.join(tmp, "router.cfg"), "administrator password plain SuperSecret99\n");
    fs.writeFileSync(path.join(tmp, "vpn.txt"), "ike preshared-key 10.0.0.1 text VpnSharedKey2026\n");
    fs.writeFileSync(path.join(tmp, "switch_conf"), "snmp-server community ProdReadOnly99 RO\n");
    fs.writeFileSync(path.join(tmp, "core.cfg"), "enable secret 5 $1$abcd$efghijkl123456\n");

    // 2. Infra / script / app configs
    fs.writeFileSync(path.join(tmp, "kubeconfig"), "apiVersion: v1\nkind: Config\n");
    fs.mkdirSync(path.join(tmp, ".kube"), { recursive: true });
    fs.writeFileSync(path.join(tmp, ".kube", "config"), "apiVersion: v1\n");
    fs.writeFileSync(path.join(tmp, "terraform.tfstate"), '{"version": 4}\n');
    fs.writeFileSync(path.join(tmp, "deploy.sh"), '#!/bin/bash\nexport API_TOKEN="prod_deploy_token_9988"\n');
    fs.writeFileSync(path.join(tmp, "settings.py"), 'DEBUG = False\nSECRET_KEY = "prod-django-key-99887766"\n');
    fs.writeFileSync(path.join(tmp, "app.toml"), '[auth]\ntoken = "live_toml_token_998877"\n');

    // 3. Benign i18n & normal source files MUST NOT be falsely blocked
    fs.mkdirSync(path.join(tmp, "locales"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "locales", "en.yml"), "login:\n  password: Password\n  secret: Secret\n");
    fs.writeFileSync(path.join(tmp, "en.yml"), "password: Password\n");
    fs.mkdirSync(path.join(tmp, "src"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "src", "auth.py"), 'import os\nSECRET_KEY = os.environ["SECRET_KEY"]\npassword = user.password\n');
    fs.writeFileSync(path.join(tmp, "src", "app.ts"), "export function getAuth(token: string) { return token.trim(); }\n");

    const res = scanWorkspace(tmp);

    // Every secret file must be blocked
    for (const bad of [
      "router.cfg",
      "vpn.txt",
      "switch_conf",
      "core.cfg",
      "kubeconfig",
      ".kube/config",
      "terraform.tfstate",
      "deploy.sh",
      "settings.py",
      "app.toml",
    ]) {
      assert.ok(!res.files.has(bad), `Expected secret file to be blocked: ${bad}`);
    }

    // Every benign file must be included (0 false positives)
    for (const ok of ["locales/en.yml", "en.yml", "src/auth.py", "src/app.ts"]) {
      assert.ok(res.files.has(ok), `Expected benign file NOT to be blocked: ${ok}`);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("keyless guest client persists 128-bit X-Nanovec-Guest-Id header for cross-NAT isolation", async () => {
  const cfgDir = fs.mkdtempSync(path.join(os.tmpdir(), "nanovec_gid_test_"));
  const seenHeaders = [];
  const mockServer = http.createServer((req, res) => {
    seenHeaders.push(req.headers["x-nanovec-guest-id"] || "");
    res.setHeader("Content-Type", "application/json");
    res.end(JSON.stringify({ plan: "guest", used_calls: 0, monthly_quota: 100, total_calls: 0, total_saved_tokens: 0 }));
  });
  await new Promise((r) => mockServer.listen(0, "127.0.0.1", r));
  const { port } = mockServer.address();
  try {
    const env = { ...process.env, NANOVEC_CONFIG_DIR: cfgDir };
    delete env.NANOVEC_API_KEY;
    await execFileAsync(process.execPath, [BIN_PATH, "stats", "--api-url", `http://127.0.0.1:${port}`], { env });
    await execFileAsync(process.execPath, [BIN_PATH, "stats", "--api-url", `http://127.0.0.1:${port}`], { env });
    assert.equal(seenHeaders.length, 2);
    assert.match(seenHeaders[0], /^[0-9a-f]{32}$/);
    assert.equal(seenHeaders[0], seenHeaders[1], "guest_id must persist across calls");
  } finally {
    mockServer.close();
    fs.rmSync(cfgDir, { recursive: true, force: true });
  }
});

test("H-1: McpSession blocks external args.root escape and localReadRange blocks secrets", async () => {
  const parent = fs.mkdtempSync(path.join(os.tmpdir(), "nanovec_boundary_"));
  const repoA = path.join(parent, "repo_a");
  const repoB = path.join(parent, "repo_b");
  fs.mkdirSync(path.join(repoA, "src"), { recursive: true });
  fs.mkdirSync(repoB, { recursive: true });
  try {
    fs.writeFileSync(path.join(repoA, "src", "safe.ts"), "export const ok = 1;\n");
    fs.writeFileSync(path.join(repoA, ".env"), "DATABASE_URL=postgres://user:pass@host/db\n");
    fs.writeFileSync(path.join(repoA, "router.cfg"), "administrator password SuperSecret99\n");
    fs.writeFileSync(path.join(repoB, "other.ts"), "export const secret = 42;\n");

    const session = new McpSession({ defaultRoot: repoA, apiUrl: "http://127.0.0.1:1", apiKey: "nv_live_dummy" });

    // 1. Escaping via args.root to sibling repoB MUST fail
    const escResp = await session.handleRequest({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "code_read_range",
        arguments: { root: repoB, path: "other.ts", start_line: 1, end_line: 1 },
      },
    });
    assert.equal(escResp.result.isError, true);
    assert.match(escResp.result.content[0].text, /escapes configured workspace boundary/i);

    // 2. Reading .env or secret-containing file via code_read_range MUST fail
    assert.throws(() => localReadRange(repoA, { path: ".env" }), /Access denied.*secret path/i);
    assert.throws(() => localReadRange(repoA, { path: "router.cfg" }), /Access denied.*secret content/i);

    // 3. Normal file inside repoA succeeds
    const okRead = localReadRange(repoA, { path: "src/safe.ts", start_line: 1, end_line: 1 });
    assert.equal(okRead.content, "1: export const ok = 1;");
  } finally {
    fs.rmSync(parent, { recursive: true, force: true });
  }
});

test("M-1 & M-2: scanner blocks passphrases, Yamaha/Cisco CLI, hardcoded TS/XML/JWT while allowing credentials.ts & secret_manager.go; refuses $HOME", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "nanovec_m1_m2_"));
  const cfgDir = fs.mkdtempSync(path.join(os.tmpdir(), "nanovec_ag_cfg_"));
  try {
    // 1. New secret bypasses closed
    fs.writeFileSync(path.join(tmp, "passphrase.json"), '{\n  "password": "correct horse battery staple"\n}\n');
    fs.writeFileSync(path.join(tmp, "short.ini"), "redis_password = abc123\n");
    fs.writeFileSync(path.join(tmp, "rtx.txt"), "administrator password RtxAdmin2026\n");
    fs.writeFileSync(path.join(tmp, "rtx_vpn.cfg"), "ipsec ike pre-shared-key 1 text YamahaPsk99\n");
    fs.writeFileSync(path.join(tmp, "cisco_aaa.cfg"), "radius-server host 10.0.0.1 key RadiusSecret88\n");
    fs.writeFileSync(path.join(tmp, "hardcoded.ts"), 'export const JWT_SECRET = "9f8e7d6c5b4a39281726";\n');
    fs.writeFileSync(path.join(tmp, "settings.xml"), "<server><password>MavenProdPass99</password></server>\n");
    fs.writeFileSync(
      path.join(tmp, "token_dump.txt"),
      "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U\n"
    );
    fs.writeFileSync(path.join(tmp, "npm_leak.txt"), "npm_1234567890abcdef1234567890abcdef1234\n");

    // 2. Normal code files with "credential" / "secret" in filename MUST NOT be falsely blocked
    fs.mkdirSync(path.join(tmp, "src"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "src", "credentials.ts"), "export function loadCreds() { return process.env.API_KEY; }\n");
    fs.writeFileSync(path.join(tmp, "src", "secret_manager.go"), "package auth\nfunc GetSecret(name string) string { return name }\n");
    fs.writeFileSync(path.join(tmp, "ui_form.yml"), 'password_label: "Enter your password"\npassword_hint: "At least 8 characters"\n');

    const res = scanWorkspace(tmp);
    for (const bad of [
      "passphrase.json",
      "short.ini",
      "rtx.txt",
      "rtx_vpn.cfg",
      "cisco_aaa.cfg",
      "hardcoded.ts",
      "settings.xml",
      "token_dump.txt",
      "npm_leak.txt",
    ]) {
      assert.ok(!res.files.has(bad), `Expected secret file to be blocked: ${bad}`);
    }
    for (const ok of ["src/credentials.ts", "src/secret_manager.go", "ui_form.yml"]) {
      assert.ok(res.files.has(ok), `Expected benign file NOT to be falsely excluded: ${ok}`);
    }

    // 3. Home directory & filesystem root guard
    assert.throws(() => assertSafeWorkspaceRoot(fs.realpathSync(os.homedir())), /Refusing to scan user home directory/i);

    // 4. --client antigravity writes real Antigravity mcp_config.json with absolute repo root
    const agMcpPath = path.join(cfgDir, "mcp_config.json");
    const wiz = runSetupWizard(tmp, {
      client: "antigravity",
      configDir: cfgDir,
      antigravityConfigPath: agMcpPath,
    });
    assert.equal(wiz.configs[0].path, agMcpPath);
    const agDoc = JSON.parse(fs.readFileSync(agMcpPath, "utf8"));
    assert.equal(agDoc.mcpServers["nanovec-code"].args[1], "nanovec-mcp@0.9.6");
    assert.equal(agDoc.mcpServers["nanovec-code"].args[3], fs.realpathSync(tmp));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.rmSync(cfgDir, { recursive: true, force: true });
  }
});

test("M-5: setup --key-stdin stores API key without passing it in CLI argv", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "nanovec_stdin_key_"));
  const cfgDir = fs.mkdtempSync(path.join(os.tmpdir(), "nanovec_stdin_cfg_"));
  try {
    const env = { ...process.env, NANOVEC_CONFIG_DIR: cfgDir };
    delete env.NANOVEC_API_KEY;
    const out = execFileSync(
      process.execPath,
      [BIN_PATH, "setup", "--root", tmp, "--key-stdin", "--json"],
      { input: "nv_live_stdin_secret_99887766\n", encoding: "utf8", env }
    );
    const parsed = JSON.parse(out);
    assert.equal(parsed.mode, "api_key");
    const cred = JSON.parse(fs.readFileSync(path.join(cfgDir, "credentials.json"), "utf8"));
    assert.equal(cred.apiKey, "nv_live_stdin_secret_99887766");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.rmSync(cfgDir, { recursive: true, force: true });
  }
});
