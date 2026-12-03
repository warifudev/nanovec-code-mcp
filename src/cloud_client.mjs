import fs from "node:fs";
import { getOrCreateGuestId } from "./credentials.mjs";
import { assertSafeWorkspaceRoot, computeWorkspaceId, scanWorkspace } from "./scanner.mjs";

const SYNC_DEBOUNCE_MS = 2000;
const MAX_BATCH_BYTES = 6 * 1024 * 1024;
const DEFAULT_FETCH_TIMEOUT_MS = 25_000;

export const DEFAULT_API_URL = "https://nanovec.dev";

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);

export function validateApiUrl(rawUrl) {
  const clean = String(rawUrl || DEFAULT_API_URL).trim().replace(/\/+$/, "");
  let parsed;
  try {
    parsed = new URL(clean);
  } catch {
    throw new Error(`Invalid API URL: '${rawUrl}'`);
  }
  const proto = parsed.protocol.toLowerCase();
  const host = parsed.hostname.toLowerCase();
  if (proto === "https:") {
    return clean;
  }
  if (proto === "http:" && (LOOPBACK_HOSTS.has(host) || process.env.NANOVEC_ALLOW_INSECURE_HTTP === "1")) {
    return clean;
  }
  throw new Error(
    `Refusing insecure API URL '${clean}': HTTPS is required for non-loopback hosts (set NANOVEC_ALLOW_INSECURE_HTTP=1 only for trusted local networks).`
  );
}

export class CloudClient {
  constructor({ apiUrl, apiKey, guestId = "", timeoutMs = DEFAULT_FETCH_TIMEOUT_MS }) {
    this.apiUrl = validateApiUrl(apiUrl || DEFAULT_API_URL);
    this.apiKey = String(apiKey || "").trim();
    this.guestId = this.apiKey ? "" : (String(guestId || "").trim() || getOrCreateGuestId());
    this.timeoutMs = Math.max(1000, Number(timeoutMs) || DEFAULT_FETCH_TIMEOUT_MS);
    this.lastSyncedAt = new Map();
    this.lastScanMeta = new Map();
    this.syncedRoots = new Map();
    this.statCaches = new Map();
  }

  async _jsonFetch(endpoint, method = "GET", body = null) {
    const headers = {};
    if (this.apiKey) {
      headers.Authorization = `Bearer ${this.apiKey}`;
    } else if (this.guestId) {
      headers["X-Nanovec-Guest-Id"] = this.guestId;
    }
    if (body !== null) {
      headers["Content-Type"] = "application/json";
    }
    let resp;
    try {
      resp = await fetch(`${this.apiUrl}${endpoint}`, {
        method,
        headers,
        body: body !== null ? JSON.stringify(body) : undefined,
        redirect: "error",
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (err) {
      if (err?.name === "TimeoutError" || err?.name === "AbortError") {
        throw new Error(`request to ${endpoint} timed out after ${this.timeoutMs}ms`);
      }
      throw err;
    }
    const text = await resp.text();
    let json;
    try {
      json = JSON.parse(text);
    } catch {
      json = { raw: text };
    }
    return { status: resp.status, ok: resp.ok, data: json };
  }

  async getHealth() {
    const r = await this._jsonFetch("/v1/health", "GET", null);
    if (!r.ok) {
      throw new Error(`health error (${r.status}): ${JSON.stringify(r.data)}`);
    }
    return r.data;
  }

  async getUsage() {
    const r = await this._jsonFetch("/v1/account/usage", "GET", null);
    if (!r.ok) {
      throw new Error(`usage error (${r.status}): ${r.data?.message || JSON.stringify(r.data)}`);
    }
    return r.data;
  }

  async syncWorkspace(rootDir, force = false) {
    const canon = fs.realpathSync(rootDir);
    assertSafeWorkspaceRoot(canon);
    const workspaceId = computeWorkspaceId(canon);
    const now = Date.now();
    const prevTs = this.lastSyncedAt.get(workspaceId) || 0;
    const prevMeta = this.lastScanMeta.get(workspaceId);
    // Check debounce BEFORE touching the filesystem (0ms on rapid consecutive tool calls)
    if (!force && prevMeta && now - prevTs < SYNC_DEBOUNCE_MS) {
      return {
        skipped_debounce: true,
        workspace_id: workspaceId,
        total_files: prevMeta.totalFiles,
        skipped_secrets: prevMeta.skippedSecrets,
        skipped_secret_contents: prevMeta.skippedSecretContents,
      };
    }

    let statCache = this.statCaches.get(workspaceId);
    if (!statCache) {
      statCache = new Map();
      this.statCaches.set(workspaceId, statCache);
    }
    const scanned = scanWorkspace(canon, { statCache });
    this.lastScanMeta.set(workspaceId, {
      totalFiles: scanned.files.size,
      skippedSecrets: scanned.skippedSecrets,
      skippedSecretContents: scanned.skippedByReason?.secret_content || 0,
    });

    const manResp = await this._jsonFetch("/v1/sync/manifest", "POST", {
      workspace_id: scanned.workspaceId,
      files: scanned.manifest,
    });
    if (!manResp.ok) {
      throw new Error(
        `manifest sync failed (${manResp.status}): ${manResp.data?.message || JSON.stringify(manResp.data)}`
      );
    }

    const needUpload = Array.isArray(manResp.data.need_upload) ? manResp.data.need_upload : [];
    const toDelete = Array.isArray(manResp.data.to_delete) ? manResp.data.to_delete : [];
    const wsExists = Boolean(manResp.data.workspace_exists);

    let lastUploadResp = null;
    if (needUpload.length === 0 && toDelete.length === 0 && wsExists) {
      this.lastSyncedAt.set(scanned.workspaceId, Date.now());
      this.syncedRoots.set(scanned.workspaceId, canon);
      return {
        workspace_id: scanned.workspaceId,
        added: 0,
        updated: 0,
        deleted: 0,
        unchanged: scanned.files.size,
        total_files: scanned.files.size,
        skipped_secrets: scanned.skippedSecrets,
        skipped_secret_contents: scanned.skippedByReason?.secret_content || 0,
      };
    }

    // Batch uploads into <= 6MB chunks; apply deletions on final batch
    const batches = [];
    let current = [];
    let currentBytes = 0;
    for (const rel of needUpload) {
      const entry = scanned.files.get(rel);
      if (!entry) continue;
      if (current.length > 0 && currentBytes + entry.bytes > MAX_BATCH_BYTES) {
        batches.push(current);
        current = [];
        currentBytes = 0;
      }
      current.push({ path: rel, content: entry.content });
      currentBytes += entry.bytes;
    }
    if (current.length > 0 || batches.length === 0) {
      batches.push(current);
    }

    for (let i = 0; i < batches.length; i += 1) {
      const isLast = i === batches.length - 1;
      const upResp = await this._jsonFetch("/v1/sync/upload", "POST", {
        workspace_id: scanned.workspaceId,
        files: batches[i],
        deletions: isLast ? toDelete : [],
      });
      if (!upResp.ok) {
        throw new Error(
          `upload failed (${upResp.status}): ${upResp.data?.message || JSON.stringify(upResp.data)}`
        );
      }
      lastUploadResp = upResp.data;
    }

    this.lastSyncedAt.set(scanned.workspaceId, Date.now());
    this.syncedRoots.set(scanned.workspaceId, canon);
    return {
      workspace_id: scanned.workspaceId,
      skipped_secrets: scanned.skippedSecrets,
      skipped_secret_contents: scanned.skippedByReason?.secret_content || 0,
      uploaded_files: needUpload.length,
      deleted_files: toDelete.length,
      sync: lastUploadResp?.sync || null,
      overview: lastUploadResp?.overview || null,
      ram_bytes: lastUploadResp?.ram_bytes || 0,
    };
  }

  async callTool(rootDir, toolName, args = {}) {
    const syncInfo = await this.syncWorkspace(rootDir, false);
    const workspaceId = syncInfo.workspace_id;

    let res = await this._jsonFetch("/v1/mcp/call", "POST", {
      workspace_id: workspaceId,
      tool: toolName,
      arguments: args,
    });

    // Transparent 410 WORKSPACE_EXPIRED auto-resync + single retry
    if (res.status === 410 && res.data?.error === "WORKSPACE_EXPIRED") {
      await this.syncWorkspace(rootDir, true);
      res = await this._jsonFetch("/v1/mcp/call", "POST", {
        workspace_id: workspaceId,
        tool: toolName,
        arguments: args,
      });
    }

    if (!res.ok) {
      throw new Error(
        `cloud tool '${toolName}' failed (${res.status}): ${res.data?.message || JSON.stringify(res.data)}`
      );
    }
    return res.data;
  }
}
