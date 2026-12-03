import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export function getCredentialsPath(configDir = "") {
  const base = String(configDir || process.env.NANOVEC_CONFIG_DIR || "").trim()
    || path.join(os.homedir(), ".nanovec");
  return path.join(base, "credentials.json");
}

export function loadSavedApiKey({ configDir = "" } = {}) {
  const credPath = getCredentialsPath(configDir);
  try {
    if (!fs.existsSync(credPath)) return "";
    const parsed = JSON.parse(fs.readFileSync(credPath, "utf8"));
    return typeof parsed?.apiKey === "string" ? parsed.apiKey.trim() : "";
  } catch {
    return "";
  }
}

export function saveApiKey(apiKey, { configDir = "", dryRun = false } = {}) {
  const clean = String(apiKey || "").trim();
  const credPath = getCredentialsPath(configDir);
  if (!clean) {
    return { path: credPath, status: "skipped_empty" };
  }
  const existed = fs.existsSync(credPath);
  const prev = existed ? loadSavedApiKey({ configDir }) : "";
  if (existed && prev === clean) {
    return { path: credPath, status: "unchanged" };
  }
  if (!dryRun) {
    const dir = path.dirname(credPath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(
      credPath,
      JSON.stringify({ apiKey: clean, updatedAt: new Date().toISOString() }, null, 2) + "\n",
      { encoding: "utf8", mode: 0o600 }
    );
    try {
      fs.chmodSync(dir, 0o700);
      fs.chmodSync(credPath, 0o600);
    } catch {
      // Windows NTFS ACLs ignore POSIX chmod; safe to continue
    }
  }
  return {
    path: credPath,
    status: existed ? (dryRun ? "would_update" : "updated") : (dryRun ? "would_create" : "created"),
  };
}

export function resolveApiKey({ explicitKey = "", envKey = process.env.NANOVEC_API_KEY || "", configDir = "" } = {}) {
  const e1 = String(explicitKey || "").trim();
  if (e1) return e1;
  const e2 = String(envKey || "").trim();
  if (e2) return e2;
  return loadSavedApiKey({ configDir });
}
