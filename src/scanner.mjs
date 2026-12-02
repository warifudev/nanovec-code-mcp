import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const MAX_FILE_BYTES = 512 * 1024;
const SKIP_DIRS = new Set([
  ".git",
  ".hg",
  ".svn",
  "node_modules",
  "target",
  "dist",
  "build",
  "out",
  "bin",
  "obj",
  "vendor",
  ".nanovec",
  ".vscode",
  ".idea",
  "__pycache__",
  ".next",
  ".nuxt",
  ".turbo",
  "coverage",
]);
const ALLOWED_DOT_DIRS = new Set([".github", ".gitlab", ".circleci"]);
const BINARY_EXTS = new Set([
  ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".svgz",
  ".pdf", ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".zst",
  ".exe", ".dll", ".so", ".dylib", ".pdb", ".lib", ".a", ".o", ".obj",
  ".class", ".jar", ".war", ".pyc", ".pyo", ".wasm", ".m2v", ".nvtr",
  ".nvrs", ".db", ".db-wal", ".db-shm", ".sqlite", ".sqlite3",
  ".mp3", ".mp4", ".wav", ".ogg", ".webm", ".woff", ".woff2", ".ttf", ".eot",
]);
const CONFIG_EXTS = new Set([
  ".cfg", ".conf", ".ini", ".yaml", ".yml", ".toml", ".json", ".properties", ".hcl", ".tfvars",
]);

const utf8FatalDecoder = new TextDecoder("utf-8", { fatal: true });

const HIGH_CONFIDENCE_SECRET_PATTERNS = [
  { reason: "private_key_block", re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ },
  { reason: "aws_access_key", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { reason: "github_token", re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b/ },
  { reason: "github_pat", re: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/ },
  { reason: "stripe_key", re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/ },
  { reason: "stripe_webhook_secret", re: /\bwhsec_[A-Za-z0-9]{16,}\b/ },
  { reason: "slack_token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { reason: "google_api_key", re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { reason: "openai_or_anthropic_key", re: /\bsk-(?:proj-|ant-api\d+-)[A-Za-z0-9_-]{20,}\b/ },
  { reason: "openai_legacy_key", re: /\bsk-[A-Za-z0-9]{32,}\b/ },
  {
    reason: "db_connection_password",
    re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?):\/\/[^/\s:@]+:[^@\s]{6,}@[^\s/]+/i,
  },
];

const PLACEHOLDER_RE =
  /(your[_-]?|example|changeme|placeholder|replace[_-]?me|dummy|sample|test[_-]?key|xxxx|^\*+$|^<.+>$|\$\{|\{\{|process\.env)/i;

const CONFIG_SECRET_LINE_RE =
  /^\s*["']?(?:[a-z0-9_.-]*(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret))["']?\s*[:=]\s*["']?([^"'\s#;,]{8,})["']?/i;

export function computeWorkspaceId(canonRoot) {
  const digest = crypto.createHash("sha256").update(canonRoot, "utf8").digest("hex");
  return `ws-${digest.slice(0, 16)}`;
}

export function isBlockedSecretPath(relPath) {
  const low = relPath.replace(/\\/g, "/").toLowerCase();
  const base = low.split("/").pop() || low;
  if (
    base === ".env" ||
    base.startsWith(".env.") ||
    base === ".npmrc" ||
    base === ".netrc" ||
    base === ".pypirc" ||
    base === ".htpasswd" ||
    base === "id_rsa" ||
    base === "id_ed25519" ||
    base === "id_ecdsa" ||
    base === "id_dsa"
  ) {
    return true;
  }
  if (
    base.endsWith(".pem") ||
    base.endsWith(".key") ||
    base.endsWith(".p12") ||
    base.endsWith(".pfx") ||
    base.endsWith(".jks") ||
    base.endsWith(".tfvars")
  ) {
    return true;
  }
  if (base.includes("secret") || base.includes("credential")) {
    return true;
  }
  return false;
}

export function detectSecretContent(text, relPath = "") {
  if (!text) return null;

  for (const item of HIGH_CONFIDENCE_SECRET_PATTERNS) {
    const m = item.re.exec(text);
    if (m && !PLACEHOLDER_RE.test(m[0])) {
      return item.reason;
    }
  }

  // Detect live NanoVec keys while allowing documentation placeholders (nv_live_YOUR_API_KEY)
  const nvMatches = text.match(/\bnv_live_[A-Za-z0-9_-]{16,}\b/g);
  if (nvMatches) {
    for (const tok of nvMatches) {
      if (!PLACEHOLDER_RE.test(tok)) {
        return "nanovec_live_key";
      }
    }
  }

  // Extra strict check on config files (.cfg/.conf/.ini/.yaml/.toml/.json/.properties)
  const ext = path.extname(relPath).toLowerCase();
  if (CONFIG_EXTS.has(ext)) {
    const lines = text.split(/\r?\n/);
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith(";") || trimmed.startsWith("//")) {
        continue;
      }
      const m = CONFIG_SECRET_LINE_RE.exec(line);
      if (m) {
        const val = m[1].trim();
        if (val.length >= 8 && !PLACEHOLDER_RE.test(val) && !/^(true|false|null|none|disabled)$/i.test(val)) {
          return "config_secret_assignment";
        }
      }
    }
  }

  return null;
}

function globToRegex(pat) {
  let re = "";
  for (let i = 0; i < pat.length; i += 1) {
    const ch = pat[i];
    if (ch === "*") {
      if (pat[i + 1] === "*") {
        re += ".*";
        i += 1;
      } else {
        re += "[^/]*";
      }
    } else if (ch === "?") {
      re += "[^/]";
    } else if ("\\^$.|+()[]{}".includes(ch)) {
      re += "\\" + ch;
    } else {
      re += ch;
    }
  }
  return new RegExp(`^${re}$`);
}

function parseIgnoreFile(filePath) {
  if (!fs.existsSync(filePath)) {
    return null;
  }
  let raw = "";
  try {
    raw = fs.readFileSync(filePath, "utf8");
  } catch {
    return null;
  }
  const rules = [];
  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) {
      continue;
    }
    const negated = line.startsWith("!");
    let body = negated ? line.slice(1).trim() : line;
    const dirOnly = body.endsWith("/");
    if (dirOnly) {
      body = body.slice(0, -1);
    }
    const anchored = body.startsWith("/");
    if (anchored) {
      body = body.slice(1);
    }
    if (!body) {
      continue;
    }
    const hasSlash = body.includes("/");
    const regex = globToRegex(body);
    rules.push({ negated, dirOnly, anchored, hasSlash, regex });
  }
  return rules.length > 0 ? rules : null;
}

function applyRuleList(localRel, isDir, rules, state) {
  const slash = localRel.replace(/\\/g, "/");
  const base = slash.split("/").pop() || slash;
  let ignored = state.ignored;
  let matched = false;

  for (const rule of rules) {
    if (rule.dirOnly && !isDir) {
      const parts = slash.split("/");
      let dirMatch = false;
      for (let i = 1; i < parts.length; i += 1) {
        const sub = parts.slice(0, i).join("/");
        const target = rule.hasSlash || rule.anchored ? sub : parts[i - 1];
        if (rule.regex.test(target)) {
          dirMatch = true;
          break;
        }
      }
      if (dirMatch) {
        ignored = !rule.negated;
        matched = true;
      }
      continue;
    }
    const target = rule.hasSlash || rule.anchored ? slash : base;
    if (rule.regex.test(target)) {
      ignored = !rule.negated;
      matched = true;
    }
  }
  return { ignored, matched };
}

export function loadRootGitignore(rootDir) {
  const rules = parseIgnoreFile(path.join(rootDir, ".gitignore"));
  if (!rules) {
    return () => false;
  }
  return (relPath, isDir) => applyRuleList(relPath, isDir, rules, { ignored: false }).ignored;
}

function evaluateIgnoreLayers(relPath, isDir, layers) {
  const slash = relPath.replace(/\\/g, "/");
  let ignored = false;
  let reason = null;

  for (const layer of layers) {
    let localRel = slash;
    if (layer.baseRel) {
      const prefix = `${layer.baseRel}/`;
      if (!slash.startsWith(prefix)) {
        continue;
      }
      localRel = slash.slice(prefix.length);
    }
    const res = applyRuleList(localRel, isDir, layer.rules, { ignored });
    if (res.matched) {
      ignored = res.ignored;
      reason = ignored ? layer.source : null;
    }
  }
  return { ignored, reason };
}

export function scanWorkspace(rootDir) {
  const canonRoot = fs.realpathSync(rootDir);
  const workspaceId = computeWorkspaceId(canonRoot);
  const manifest = Object.create(null);
  const files = new Map();
  const skippedByReason = {
    secret_path: 0,
    secret_content: 0,
    gitignore: 0,
    nanovecignore: 0,
    binary: 0,
    too_large: 0,
  };
  const blockedSecretFiles = [];
  let totalBytes = 0;

  function walk(absDir, relDir, parentLayers) {
    let entries;
    try {
      entries = fs.readdirSync(absDir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));

    let layers = parentLayers;
    const giRules = parseIgnoreFile(path.join(absDir, ".gitignore"));
    const nvRules = parseIgnoreFile(path.join(absDir, ".nanovecignore"));
    if (giRules || nvRules) {
      layers = parentLayers.slice();
      if (giRules) {
        layers.push({ baseRel: relDir, rules: giRules, source: "gitignore" });
      }
      if (nvRules) {
        layers.push({ baseRel: relDir, rules: nvRules, source: "nanovecignore" });
      }
    }

    for (const ent of entries) {
      if (ent.isSymbolicLink()) {
        continue;
      }
      const name = ent.name;
      const rel = relDir ? `${relDir}/${name}` : name;
      const abs = path.join(absDir, name);

      if (ent.isDirectory()) {
        if (SKIP_DIRS.has(name)) {
          continue;
        }
        if (name.startsWith(".") && !ALLOWED_DOT_DIRS.has(name)) {
          continue;
        }
        const ign = evaluateIgnoreLayers(rel, true, layers);
        if (ign.ignored) {
          if (ign.reason === "nanovecignore") skippedByReason.nanovecignore += 1;
          else skippedByReason.gitignore += 1;
          continue;
        }
        walk(abs, rel, layers);
        continue;
      }

      if (!ent.isFile()) {
        continue;
      }
      if (isBlockedSecretPath(rel)) {
        skippedByReason.secret_path += 1;
        blockedSecretFiles.push({ path: rel, reason: "secret_path" });
        continue;
      }
      const ign = evaluateIgnoreLayers(rel, false, layers);
      if (ign.ignored) {
        if (ign.reason === "nanovecignore") skippedByReason.nanovecignore += 1;
        else skippedByReason.gitignore += 1;
        continue;
      }

      const ext = path.extname(name).toLowerCase();
      if (BINARY_EXTS.has(ext)) {
        skippedByReason.binary += 1;
        continue;
      }

      let st;
      try {
        st = fs.statSync(abs);
      } catch {
        continue;
      }
      if (!st.isFile() || st.size > MAX_FILE_BYTES) {
        if (st.isFile() && st.size > MAX_FILE_BYTES) {
          skippedByReason.too_large += 1;
        }
        continue;
      }

      let buf;
      try {
        buf = fs.readFileSync(abs);
      } catch {
        continue;
      }
      const probe = buf.subarray(0, Math.min(buf.length, 512));
      if (probe.includes(0)) {
        skippedByReason.binary += 1;
        continue;
      }

      let text;
      try {
        text = utf8FatalDecoder.decode(buf);
      } catch {
        skippedByReason.binary += 1;
        continue;
      }

      const contentSecretReason = detectSecretContent(text, rel);
      if (contentSecretReason) {
        skippedByReason.secret_content += 1;
        blockedSecretFiles.push({ path: rel, reason: `secret_content:${contentSecretReason}` });
        continue;
      }

      const sha256 = crypto.createHash("sha256").update(buf).digest("hex");
      manifest[rel] = sha256;
      totalBytes += buf.length;
      files.set(rel, {
        content: text,
        bytes: buf.length,
        sha256,
      });
    }
  }

  walk(canonRoot, "", []);
  const skippedSecrets = skippedByReason.secret_path + skippedByReason.secret_content;
  return {
    workspaceId,
    canonRoot,
    manifest,
    files,
    totalBytes,
    skippedSecrets,
    skippedByReason,
    blockedSecretFiles,
  };
}
