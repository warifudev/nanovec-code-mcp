import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { localReadRange } from "../src/local_tools.mjs";
import { scanWorkspace } from "../src/scanner.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN_PATH = path.resolve(__dirname, "../bin/nanovec-mcp.mjs");

test("scanWorkspace excludes secrets, gitignored files, and binaries", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "nv_client_scan_"));
  try {
    fs.mkdirSync(path.join(tmp, "src"), { recursive: true });
    fs.writeFileSync(path.join(tmp, ".gitignore"), "ignored_dir/\n*.log\n");
    fs.mkdirSync(path.join(tmp, "ignored_dir"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "ignored_dir/skip.rs"), "pub fn skipped() {}\n");
    fs.writeFileSync(path.join(tmp, "debug.log"), "secret log line\n");
    fs.writeFileSync(path.join(tmp, ".env"), "API_KEY=do_not_send\n");
    fs.writeFileSync(path.join(tmp, ".env.local"), "TOKEN=do_not_send\n");
    fs.writeFileSync(path.join(tmp, "private.key"), "PRIVATE KEY\n");
    fs.writeFileSync(path.join(tmp, "cert.pem"), "CERT\n");
    fs.writeFileSync(path.join(tmp, "my_secret.json"), "{}\n");
    fs.writeFileSync(path.join(tmp, "bin.dat"), Buffer.from([0x00, 0x01, 0x02]));
    const rsBody = "pub fn verify_token(t: &str) -> bool {\n    !t.is_empty()\n}\n";
    fs.writeFileSync(path.join(tmp, "src/lib.rs"), rsBody, "utf8");

    const res = scanWorkspace(tmp);
    assert.ok(res.workspaceId.startsWith("ws-"));
    assert.equal(res.skippedSecrets, 5);
    assert.ok(res.files.has("src/lib.rs"));
    assert.equal(res.files.has(".env"), false);
    assert.equal(res.files.has(".env.local"), false);
    assert.equal(res.files.has("private.key"), false);
    assert.equal(res.files.has("cert.pem"), false);
    assert.equal(res.files.has("my_secret.json"), false);
    assert.equal(res.files.has("ignored_dir/skip.rs"), false);
    assert.equal(res.files.has("debug.log"), false);
    assert.equal(res.files.has("bin.dat"), false);

    const expectedSha = crypto.createHash("sha256").update(rsBody, "utf8").digest("hex");
    assert.equal(res.manifest["src/lib.rs"], expectedSha);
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

test("MCP stdio client handles 410 WORKSPACE_EXPIRED resync, local tools, Content-Length, and resources", async () => {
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
        res.end(JSON.stringify({ plan: "pro", used_calls: 1, monthly_quota: 10000, total_saved_tokens: 420 }));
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

    const child = spawn(process.execPath, [BIN_PATH, "--root", tmp, "--api-url", `http://127.0.0.1:${port}`, "--api-key", "nv_live_test"], {
      stdio: ["pipe", "pipe", "pipe"],
    });

    const responses = [];
    let outBuf = Buffer.alloc(0);
    const waitForCount = (n) =>
      new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`Timeout waiting for ${n} responses; got ${responses.length}`)), 10000);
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

    // 1. Initialize + tools/list + code_search (triggers 410 -> transparent resync -> retry!)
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
    // 2. Local tool code_read_range (must NOT hit mock HTTP server!)
    child.stdin.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: { name: "code_read_range", arguments: { path: "src/app.rs", start_line: 1, end_line: 1 } },
      }) + "\n"
    );
    // 3. Content-Length framed resources/read
    const clBody = JSON.stringify({ jsonrpc: "2.0", id: 5, method: "resources/read", params: { uri: "nanovec://usage" } });
    child.stdin.write(`Content-Length: ${Buffer.byteLength(clBody, "utf8")}\r\n\r\n${clBody}`);
    child.stdin.end();

    await waitForCount(5);

    assert.equal(responses[0].result.serverInfo.version, "0.8.1");
    assert.equal(responses[1].result.tools.length, 16);

    const searchPayload = JSON.parse(responses[2].result.content[0].text);
    assert.equal(searchPayload.hits[0].path, "src/app.rs");
    assert.equal(searchPayload.total_hits, 1);

    const readPayload = JSON.parse(responses[3].result.content[0].text);
    assert.equal(readPayload.content, "1: pub fn main() -> i32 { 42 }");

    const usagePayload = JSON.parse(responses[4].result.contents[0].text);
    assert.equal(usagePayload.total_saved_tokens, 420);

    // Verify 410 triggered second manifest/upload + retry, and uploaded files never included .env
    const callReqs = serverCalls.filter((c) => c.url === "/v1/mcp/call");
    const uploadReqs = serverCalls.filter((c) => c.url === "/v1/sync/upload");
    assert.equal(callReqs.length, 2);
    assert.equal(uploadReqs.length, 2);
    for (const u of uploadReqs) {
      assert.ok(u.body.files.every((f) => f.path !== ".env"));
    }
  } finally {
    mockServer.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
