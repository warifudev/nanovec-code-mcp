import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { detectSecretContent, isBlockedSecretPath } from "./scanner.mjs";

const MAX_READ_RANGE_BYTES = 16 * 1024 * 1024;
const MAX_READ_RANGE_LINES = 250;
const BLOCKED_VCS_DIRS = new Set([".git", ".hg", ".svn"]);
const SAFE_SUBPROCESS_ENV_KEYS = new Set([
  "PATH", "Path", "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH",
  "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "TMPDIR",
  "SystemRoot", "SYSTEMROOT", "ComSpec", "COMSPEC", "PATHEXT", "WINDIR",
  "CARGO_HOME", "RUSTUP_HOME", "GOPATH", "GOMODCACHE", "GOCACHE", "GOROOT",
  "NODE_PATH", "LANG", "LC_ALL", "TERM", "CI", "NO_COLOR", "FORCE_COLOR",
]);

function buildSanitizedEnv(sourceEnv = process.env) {
  const out = {};
  for (const [k, v] of Object.entries(sourceEnv || {})) {
    if (v !== undefined && SAFE_SUBPROCESS_ENV_KEYS.has(k)) {
      out[k] = v;
    }
  }
  return out;
}

export function resolveSafeLocalPath(rootDir, relPath) {
  const canonRoot = fs.realpathSync(rootDir);
  const raw = String(relPath ?? "").trim();
  if (!raw || raw === ".") {
    return canonRoot;
  }
  if (raw.includes("\0")) {
    throw new Error("invalid path: contains NUL byte");
  }
  const candidate = path.isAbsolute(raw) ? raw : path.resolve(canonRoot, raw);
  const canonTarget = fs.realpathSync(candidate);
  const rel = path.relative(canonRoot, canonTarget);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error(`path escapes workspace root: ${relPath}`);
  }
  return canonTarget;
}

export function localReadRange(rootDir, args = {}) {
  const relPath = String(args.path ?? "");
  if (!relPath.trim()) {
    throw new Error("missing required argument: path");
  }
  const abs = resolveSafeLocalPath(rootDir, relPath);
  const canonRoot = fs.realpathSync(rootDir);
  const normRel = path.relative(canonRoot, abs).replace(/\\/g, "/");
  const segments = normRel.split("/");
  if (segments.some((seg) => BLOCKED_VCS_DIRS.has(seg.toLowerCase()))) {
    throw new Error(`Access denied: '${relPath}' inside VCS metadata directory cannot be read.`);
  }
  if (isBlockedSecretPath(normRel)) {
    throw new Error(`Access denied: '${relPath}' is blocked by local secret path protection.`);
  }
  const st = fs.statSync(abs);
  if (!st.isFile()) {
    throw new Error(`not a regular file: ${relPath}`);
  }
  if (st.size > MAX_READ_RANGE_BYTES) {
    throw new Error(
      `file too large for read_range (${st.size} bytes > ${MAX_READ_RANGE_BYTES} limit): ${relPath}`
    );
  }
  const raw = fs.readFileSync(abs, "utf8");
  const secretReason = detectSecretContent(raw, normRel);
  if (secretReason) {
    throw new Error(
      `Access denied: '${relPath}' contains detected secret content (${secretReason}) and cannot be read.`
    );
  }
  const lines = raw.length === 0 ? [] : raw.split(/\r?\n/);
  // Trim single trailing empty line if file ended with newline to match Rust .lines()
  if (lines.length > 0 && raw.endsWith("\n") && lines[lines.length - 1] === "") {
    lines.pop();
  }
  const totalLines = lines.length;
  if (totalLines === 0) {
    return {
      path: relPath,
      start_line: 1,
      end_line: 0,
      total_lines: 0,
      truncated: false,
      content: "",
    };
  }

  const start = Math.max(1, Number(args.start_line) || 1);
  if (start > totalLines) {
    throw new Error(`start_line ${start} exceeds total_lines ${totalLines} in ${relPath}`);
  }
  const reqEnd = Number(args.end_line) || 0;
  if (reqEnd !== 0 && reqEnd < start) {
    throw new Error(`end_line (${reqEnd}) cannot be less than start_line (${start})`);
  }
  const requestedEnd = reqEnd === 0 ? start + MAX_READ_RANGE_LINES - 1 : reqEnd;
  const clampedEnd = Math.min(requestedEnd, start + MAX_READ_RANGE_LINES - 1, totalLines);
  const truncated = clampedEnd < totalLines;
  const outLines = [];
  for (let i = start - 1; i < clampedEnd; i += 1) {
    outLines.push(`${i + 1}: ${lines[i]}`);
  }
  const res = {
    path: relPath,
    start_line: start,
    end_line: clampedEnd,
    total_lines: totalLines,
    truncated,
    content: outLines.join("\n"),
  };
  if (truncated) {
    res.next_start_line = clampedEnd + 1;
  }
  return res;
}

function validateSafeArg(raw, label, allowGoTripleDot = false) {
  const val = String(raw ?? "").trim();
  if (!val) {
    return "";
  }
  const checkStr =
    allowGoTripleDot && val === "..."
      ? ""
      : allowGoTripleDot && (val.endsWith("/...") || val.endsWith("\\..."))
        ? val.slice(0, -4)
        : val;

  if (checkStr.startsWith("-") || checkStr.startsWith("@")) {
    throw new Error(`${label} cannot start with '-' or '@'`);
  }
  if (checkStr.includes("..") || val.includes("\0")) {
    throw new Error(`unsafe sequence rejected in ${label}`);
  }
  if (/[\x00-\x1f\x7f;|&$`><\n\r]/.test(val)) {
    throw new Error(`unsafe character rejected in ${label}`);
  }
  return val;
}

export function localCodeCheck(rootDir, args = {}) {
  const canonRoot = fs.realpathSync(rootDir);
  const t0 = Date.now();
  const target = validateSafeArg(args.target, "target", true);
  const filter = validateSafeArg(args.test_filter, "test_filter", false);

  let lang = String(args.lang ?? "").trim().toLowerCase();
  if (!lang) {
    if (fs.existsSync(path.join(canonRoot, "Cargo.toml"))) lang = "rust";
    else if (fs.existsSync(path.join(canonRoot, "go.mod"))) lang = "go";
    else if (fs.existsSync(path.join(canonRoot, "package.json"))) lang = "ts";
    else lang = "rust";
  }
  const action = String(args.action ?? "all").trim().toLowerCase();
  const timeoutMs = Math.min(300, Math.max(5, Number(args.timeout_sec) || 60)) * 1000;

  let cmd;
  let cmdArgs;
  let workDir = canonRoot;

  if (lang === "rust") {
    cmd = "cargo";
    if (action === "test") {
      cmdArgs = filter ? ["test", filter] : ["test"];
    } else if (action === "clippy") {
      cmdArgs = ["clippy", "--all-targets", "--", "-D", "warnings"];
    } else {
      cmdArgs = ["check", "--all-targets"];
    }
    if (target && target !== "." && fs.existsSync(path.join(canonRoot, target, "Cargo.toml"))) {
      workDir = resolveSafeLocalPath(canonRoot, target);
    }
  } else if (lang === "go") {
    cmd = "go";
    const goTgt = target || "./...";
    if (action === "test") {
      cmdArgs = filter ? ["test", "-run", filter, goTgt] : ["test", goTgt];
    } else if (action === "build") {
      cmdArgs = ["build", goTgt];
    } else {
      cmdArgs = ["vet", goTgt];
    }
  } else if (lang === "ts" || lang === "typescript" || lang === "js") {
    const localTscJs = path.join(canonRoot, "node_modules", "typescript", "bin", "tsc");
    if (fs.existsSync(localTscJs)) {
      cmd = process.execPath;
      cmdArgs = [localTscJs, "--noEmit"];
    } else if (process.platform === "win32") {
      throw new Error("local TypeScript compiler not found at node_modules/typescript/bin/tsc");
    } else {
      cmd = "npx";
      cmdArgs = ["tsc", "--noEmit"];
    }
  } else {
    throw new Error(`unsupported local code_check lang: ${lang}`);
  }

  try {
    const out = execFileSync(cmd, cmdArgs, {
      cwd: workDir,
      env: buildSanitizedEnv(process.env),
      timeout: timeoutMs,
      encoding: "utf8",
      shell: false,
      stdio: ["ignore", "pipe", "pipe"],
    });
    return {
      success: true,
      lang,
      action,
      command: `${cmd} ${cmdArgs.join(" ")}`,
      elapsed_ms: Date.now() - t0,
      output: out.slice(0, 8192),
    };
  } catch (err) {
    return {
      success: false,
      lang,
      action,
      command: `${cmd} ${cmdArgs.join(" ")}`,
      elapsed_ms: Date.now() - t0,
      error: String(err.stderr || err.stdout || err.message || err).slice(0, 8192),
    };
  }
}
