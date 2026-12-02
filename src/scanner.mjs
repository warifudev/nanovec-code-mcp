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

const utf8FatalDecoder = new TextDecoder("utf-8", { fatal: true });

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
    base === "id_rsa" ||
    base === "id_ed25519"
  ) {
    return true;
  }
  if (
    base.endsWith(".pem") ||
    base.endsWith(".key") ||
    base.endsWith(".p12") ||
    base.endsWith(".pfx") ||
    base.endsWith(".jks")
  ) {
    return true;
  }
  if (base.includes("secret") || base.includes("credential")) {
    return true;
  }
  return false;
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

export function loadRootGitignore(rootDir) {
  const giPath = path.join(rootDir, ".gitignore");
  if (!fs.existsSync(giPath)) {
    return () => false;
  }
  let raw = "";
  try {
    raw = fs.readFileSync(giPath, "utf8");
  } catch {
    return () => false;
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

  return (relPath, isDir) => {
    let ignored = false;
    const slash = relPath.replace(/\\/g, "/");
    const base = slash.split("/").pop() || slash;
    for (const rule of rules) {
      if (rule.dirOnly && !isDir) {
        // Also ignore files living beneath a matched directory rule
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
        }
        continue;
      }
      const target = rule.hasSlash || rule.anchored ? slash : base;
      if (rule.regex.test(target)) {
        ignored = !rule.negated;
      }
    }
    return ignored;
  };
}

export function scanWorkspace(rootDir) {
  const canonRoot = fs.realpathSync(rootDir);
  const workspaceId = computeWorkspaceId(canonRoot);
  const isGitIgnored = loadRootGitignore(canonRoot);
  const manifest = Object.create(null);
  const files = new Map();
  let skippedSecrets = 0;

  function walk(absDir, relDir) {
    let entries;
    try {
      entries = fs.readdirSync(absDir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));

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
        if (isGitIgnored(rel, true)) {
          continue;
        }
        walk(abs, rel);
        continue;
      }

      if (!ent.isFile()) {
        continue;
      }
      if (isBlockedSecretPath(rel)) {
        skippedSecrets += 1;
        continue;
      }
      if (isGitIgnored(rel, false)) {
        continue;
      }

      const ext = path.extname(name).toLowerCase();
      if (BINARY_EXTS.has(ext)) {
        continue;
      }

      let st;
      try {
        st = fs.statSync(abs);
      } catch {
        continue;
      }
      if (!st.isFile() || st.size > MAX_FILE_BYTES) {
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
        continue;
      }

      let text;
      try {
        text = utf8FatalDecoder.decode(buf);
      } catch {
        continue;
      }

      const sha256 = crypto.createHash("sha256").update(buf).digest("hex");
      manifest[rel] = sha256;
      files.set(rel, {
        content: text,
        bytes: buf.length,
        sha256,
      });
    }
  }

  walk(canonRoot, "");
  return {
    workspaceId,
    canonRoot,
    manifest,
    files,
    skippedSecrets,
  };
}
