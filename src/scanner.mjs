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
  ".cfg", ".conf", ".ini", ".yaml", ".yml", ".toml", ".json", ".properties", ".hcl", ".tfvars", "",
]);
const SCRIPT_SECRET_EXTS = new Set([
  ".sh", ".bash", ".zsh", ".ps1", ".py", ".rb", ".php",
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

// Extension-agnostic network device CLI patterns (Cisco IOS / NEC IX / Juniper / VyOS)
const NETWORK_CLI_SECRET_PATTERNS = [
  {
    reason: "network_cli_password",
    re: /^\s*(?:set\s+)?(?:[a-z0-9_./-]+\s+){0,4}password\s+(?:plain|cipher|encrypted|md5|sha\d*|0|5|7|8|9)\s+([^\s#;!]{4,})/i,
  },
  {
    reason: "network_cli_ike_psk",
    re: /^\s*ike\s+preshared-key\b.*?\b(?:text|key|encrypted|hex|ascii)\s+([^\s#;!]{4,})/i,
  },
  {
    reason: "network_cli_preshared_key",
    re: /^\s*(?:pre-?shared-?key|preshared-?key)\s+(?:(?:text|key|ascii|hex|plain|cipher|encrypted)\s+)?([^\s#;!]{4,})/i,
  },
  {
    reason: "network_cli_snmp_community",
    re: /^\s*snmp-server\s+community\s+([^\s#;!]{3,})/i,
  },
  {
    reason: "network_cli_enable_secret",
    re: /^\s*enable\s+(?:secret|password)\s+(?:(?:0|5|7|8|9|plain|cipher|encrypted|level\s+\d+)\s+)*([^\s#;!]{4,})/i,
  },
  {
    reason: "network_cli_username_secret",
    re: /^\s*username\s+\S+\s+.*?\b(?:secret|password)\s+(?:(?:0|5|7|8|9|plain|cipher|encrypted)\s+)*([^\s#;!]{4,})/i,
  },
];

const PLACEHOLDER_RE =
  /(your[_-]?|example|changeme|placeholder|replace[_-]?me|dummy|sample|test[_-]?key|xxxx|^\*+$|^<.+>$|\$\{|\{\{|process\.env|os\.environ|os\.getenv)/i;

const NON_SECRET_LITERALS = new Set([
  "true", "false", "null", "none", "disabled", "enabled", "required", "optional",
  "password", "passwd", "secret", "token", "apikey", "api_key", "string", "integer",
  "boolean", "undefined", "default", "bearer", "basic", "oauth2", "anonymous",
]);

const CONFIG_SECRET_LINE_RE =
  /^\s*(?:export\s+)?["']?([a-z0-9_.-]*(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|api[_-]?token|bearer[_-]?token|private[_-]?key|client[_-]?secret|signing[_-]?key|encryption[_-]?key|master[_-]?key)|token)["']?\s*[:=]\s*(?!=)["']?([^"'\s#;,]{8,})["']?/i;

const SCRIPT_QUOTED_SECRET_RE =
  /^\s*(?:export\s+)?([a-z0-9_]*(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|api[_-]?token|private[_-]?key|client[_-]?secret|secret[_-]?key)|token)\s*=\s*(?!=)(?:(["'])([^"'\r\n]{8,})\2|([^\s#;,$"'()[\]{}]{8,}))/i;

function isLocaleFilePath(relPath) {
  const low = String(relPath || "").replace(/\\/g, "/").toLowerCase();
  if (/(?:^|\/)(?:i18n|locales?|lang|languages|translations?)\//.test(low)) {
    return true;
  }
  const base = low.split("/").pop() || low;
  if (/^[a-z]{2}(?:[_-][a-z]{2,4})?\.(?:ya?ml|json|toml|po|properties)$/.test(base)) {
    return true;
  }
  if (/^messages(?:[_-][a-z]{2}(?:[_-][a-z]{2,4})?)?\.properties$/.test(base)) {
    return true;
  }
  return false;
}

function isBenignConfigValue(keyName, val) {
  const lowVal = val.toLowerCase();
  const lowKey = String(keyName || "").toLowerCase().replace(/[^a-z0-9]/g, "");
  const cleanVal = lowVal.replace(/[^a-z0-9]/g, "");
  if (NON_SECRET_LITERALS.has(lowVal)) return true;
  if (lowKey && cleanVal === lowKey) return true;
  if (PLACEHOLDER_RE.test(val)) return true;
  if (val.startsWith("$") || val.startsWith("env.")) return true;
  return false;
}

export function computeWorkspaceId(canonRoot) {
  const digest = crypto.createHash("sha256").update(canonRoot, "utf8").digest("hex");
  return `ws-${digest.slice(0, 16)}`;
}

export function isBlockedSecretPath(relPath) {
  const low = relPath.replace(/\\/g, "/").toLowerCase();
  const base = low.split("/").pop() || low;
  if (low === ".kube/config" || low.endsWith("/.kube/config")) {
    return true;
  }
  if (
    base === ".env" ||
    base.startsWith(".env.") ||
    base === ".npmrc" ||
    base === ".netrc" ||
    base === ".pypirc" ||
    base === ".htpasswd" ||
    base === "kubeconfig" ||
    base.startsWith("kubeconfig.") ||
    base.endsWith(".kubeconfig") ||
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
    base.endsWith(".kdbx") ||
    base.endsWith(".ovpn") ||
    base.endsWith(".jwk") ||
    base.endsWith(".tfvars") ||
    base.endsWith(".tfstate") ||
    base.includes(".tfstate.")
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

  const lines = text.split(/\r?\n/);

  // Extension-agnostic network device CLI config secret check (Cisco / NEC IX / Juniper)
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("!") || trimmed.startsWith("#") || trimmed.startsWith("//")) {
      continue;
    }
    for (const pat of NETWORK_CLI_SECRET_PATTERNS) {
      const m = pat.re.exec(line);
      if (m) {
        const val = m[1].trim();
        if (!PLACEHOLDER_RE.test(val) && !NON_SECRET_LITERALS.has(val.toLowerCase())) {
          return pat.reason;
        }
      }
    }
  }

  // Skip generic key=value heuristics on i18n/locale dictionaries (e.g. en.yml `password: Password`)
  // High-confidence patterns (AWS/GitHub/Stripe/PEM/DB-URL/nv_live) above STILL run on locale files.
  if (isLocaleFilePath(relPath)) {
    return null;
  }

  const ext = path.extname(relPath).toLowerCase();

  // Config files (.cfg/.conf/.ini/.yaml/.toml/.json/.properties/.hcl or extensionless)
  if (CONFIG_EXTS.has(ext)) {
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith(";") || trimmed.startsWith("//") || trimmed.startsWith("!")) {
        continue;
      }
      const m = CONFIG_SECRET_LINE_RE.exec(line);
      if (m) {
        const keyName = m[1];
        const val = m[2].trim();
        if (val.length >= 8 && !isBenignConfigValue(keyName, val)) {
          return "config_secret_assignment";
        }
      }
    }
  } else if (SCRIPT_SECRET_EXTS.has(ext)) {
    // Shell / Python / Ruby / PHP / PowerShell literal secret assignments (e.g. settings.py, deploy.sh)
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("//")) {
        continue;
      }
      const m = SCRIPT_QUOTED_SECRET_RE.exec(line);
      if (m) {
        const keyName = m[1];
        const quotedVal = m[3];
        const unquotedVal = m[4];
        // For non-shell scripts (.py/.rb/.php), require quoted string literal so code expressions aren't falsely flagged
        if (quotedVal === undefined && ![".sh", ".bash", ".zsh"].includes(ext)) {
          continue;
        }
        const val = (quotedVal !== undefined ? quotedVal : unquotedVal || "").trim();
        if (val.length >= 8 && !/\s/.test(val) && !isBenignConfigValue(keyName, val)) {
          return "script_secret_assignment";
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
