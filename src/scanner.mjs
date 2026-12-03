import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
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
  ".cfg", ".conf", ".cnf", ".ini", ".yaml", ".yml", ".toml", ".json",
  ".properties", ".hcl", ".tf", ".tfvars", "",
]);
const SCRIPT_SECRET_EXTS = new Set([
  ".sh", ".bash", ".zsh", ".ps1", ".py", ".rb", ".php", ".envrc",
]);
const CODE_HARDCODED_SECRET_EXTS = new Set([
  ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".go", ".rs", ".java", ".cs", ".kt", ".swift",
]);
const XML_CONFIG_EXTS = new Set([".xml", ".config"]);
const DOC_EXTS = new Set([".md", ".markdown", ".rst"]);

// Explicit ISO 639-1 language codes so 2-letter infra files (db.yml, ci.yaml, pg.json, k8.yml)
// are NEVER misclassified as locale dictionaries.
const ISO_LANG_CODES = new Set([
  "en", "ja", "zh", "ko", "fr", "de", "es", "pt", "it", "ru", "nl", "pl",
  "sv", "da", "fi", "no", "nb", "nn", "tr", "ar", "he", "hi", "th", "vi",
  "id", "uk", "cs", "ro", "hu", "el", "bg", "sk", "hr", "sr", "sl", "et",
  "lv", "lt", "ms", "tl", "bn", "ta", "fa", "ca", "eu", "gl", "is", "mt",
  "sq", "mk", "bs", "af", "sw", "cy", "ga", "gd",
]);

const utf8FatalDecoder = new TextDecoder("utf-8", { fatal: true });

// Fast whole-file prefilters avoid running dozens of line-by-line regexes on normal source files.
const FAST_HIGH_CONF_PREFILTER_RE =
  /(?:PRIVATE KEY|PuTTY-User-Key-File-|\b(?:AKIA|ASIA|gh[pousr]_|github_pat_|sk_|rk_|whsec_|xox[baprs]-|AIza|sk-|npm_|hf_|pypi-|SG\.|AGE-SECRET-KEY-1|eyJ|nv_live_|AccountKey=|service_account)|:\/\/[^/\s:@"'<>]+:|\b(?:Password|Pwd)\s*=)/i;

const FAST_NET_CLI_PREFILTER_RE =
  /\b(?:password|preshared|pre-shared|community|enable\s+(?:secret|password)|isakmp|radius-server|tacacs-server|wpa-psk|pp\s+auth|authentication-key|key-string|message-digest-key|standby|plaintext-password|encrypted-password|pre-shared-secret|snmp-server|ntp\s+authentication-key|neighbor\s+\S+\s+password|line\s+(?:vty|con|aux))\b/i;

const FAST_ASSIGN_PREFILTER_RE =
  /(?:password|passwd|passphrase|secret|api[_-]?key|access[_-]?key|private[_-]?key|signing[_-]?key|encryption[_-]?key|master[_-]?key|auth[_-]?key|token|pass|pwd)/i;

// All high-confidence patterns use global flag so a placeholder on line 1 can NEVER mask a real key on line 2.
const HIGH_CONFIDENCE_SECRET_PATTERNS = [
  { reason: "private_key_block", re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/g },
  { reason: "putty_private_key", re: /PuTTY-User-Key-File-\d+:/g },
  { reason: "aws_access_key", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { reason: "github_token", re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b/g },
  { reason: "github_pat", re: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g },
  { reason: "stripe_key", re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g },
  { reason: "stripe_webhook_secret", re: /\bwhsec_[A-Za-z0-9]{16,}\b/g },
  { reason: "slack_token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  { reason: "google_api_key", re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { reason: "openai_or_anthropic_key", re: /\bsk-(?:proj-|ant-api\d+-)[A-Za-z0-9_-]{20,}\b/g },
  { reason: "openai_legacy_key", re: /\bsk-[A-Za-z0-9]{32,}\b/g },
  { reason: "npm_token", re: /\bnpm_[A-Za-z0-9]{30,}\b/g },
  { reason: "huggingface_token", re: /\bhf_[A-Za-z0-9]{20,}\b/g },
  { reason: "pypi_token", re: /\bpypi-[A-Za-z0-9_-]{20,}\b/g },
  { reason: "sendgrid_key", re: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g },
  { reason: "age_secret_key", re: /\bAGE-SECRET-KEY-1[0-9A-Z]{20,}\b/g },
  { reason: "azure_storage_key", re: /\bAccountKey=[A-Za-z0-9+/=]{20,}/g },
  { reason: "jwt_token", re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  {
    reason: "gcp_service_account",
    re: /"type"\s*:\s*"service_account"[\s\S]{0,1200}"private_key_id"\s*:\s*"[a-f0-9]{16,}"/gi,
  },
  {
    reason: "db_connection_password",
    re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?):\/\/[^/\s:@"'<>]+:[^@\s"'<>]{6,}@[^\s/"'<>]+/gi,
  },
  {
    reason: "http_basic_auth_url",
    re: /\bhttps?:\/\/[^/\s:@"'<>]{1,64}:([^@\s"'<>]{4,})@[^\s/"'<>]+/gi,
  },
  {
    reason: "conn_string_password",
    re: /(?:;\s*(?:Password|Pwd)\s*=\s*([^;\s"'}{]{6,})|\b(?:Password|Pwd)\s*=\s*([^;\s"'}{]{6,})\s*;)/gi,
  },
];

// Extension-agnostic network device CLI patterns (Cisco IOS / NEC IX / Yamaha RTX / Juniper / VyOS)
const NETWORK_CLI_SECRET_PATTERNS = [
  {
    reason: "network_cli_password",
    re: /^\s*(?:set\s+)?(?:[a-z0-9_./-]+\s+){0,4}password\s+(?:plain|cipher|encrypted|md5|sha\d*|0|5|7|8|9)\s+([^\s#;!]{4,})/i,
  },
  {
    reason: "network_cli_ike_psk",
    re: /^\s*(?:ipsec\s+)?ike(?:v2)?\s+(?:pre-?shared-?key|preshared-?key|authentication\s+psk)\b.*?\b(?:text|key|encrypted|hex|ascii|plain|cipher)\s+([^\s#;!]{4,})/i,
  },
  {
    reason: "network_cli_preshared_key",
    re: /^\s*(?:pre-?shared-?key|preshared-?key)\s+(?:(?:text|key|ascii|hex|plain|cipher|encrypted)\s+)?([^\s#;!]{4,})/i,
  },
  {
    reason: "network_cli_snmp_community",
    re: /^\s*(?:set\s+snmp\s+community|snmp-server\s+community)\s+([^\s#;!]{3,})/i,
  },
  {
    reason: "network_cli_snmp_host",
    re: /^\s*snmp-server\s+host\s+\S+\s+(?:vrf\s+\S+\s+)?(?:informs\s+|traps\s+)?(?:version\s+(?:1|2c|3\s+(?:noauth|auth|priv))\s+)?([^\s#;!]{4,})/i,
  },
  {
    reason: "network_cli_snmp_v3_user",
    re: /^\s*snmp-server\s+user\s+\S+\s+\S+\s+v3\s+.*?\b(?:auth\s+(?:md5|sha\d*)|priv\s+(?:des|3des|aes\d*))\s+([^\s#;!]{4,})/i,
  },
  {
    reason: "network_cli_ntp_key",
    re: /^\s*ntp\s+authentication-key\s+\d+\s+(?:md5|sha\d*)\s+([^\s#;!]{4,})/i,
  },
  {
    reason: "network_cli_enable_secret",
    re: /^\s*enable\s+(?:secret|password)\s+(?:(?:0|5|7|8|9|plain|cipher|encrypted|level\s+\d+)\s+)*([^\s#;!]{4,})/i,
  },
  {
    reason: "network_cli_username_secret",
    re: /^\s*username\s+\S+\s+.*?\b(?:secret|password)\s+(?:(?:0|5|7|8|9|plain|cipher|encrypted)\s+)*([^\s#;!]{4,})/i,
  },
  {
    reason: "yamaha_rtx_admin_password",
    re: /^\s*(?:administrator|login)\s+password\s+([^\s#;!]{4,})/i,
  },
  {
    reason: "yamaha_rtx_pp_auth",
    re: /^\s*pp\s+auth\s+username\s+\S+\s+([^\s#;!]{4,})/i,
  },
  {
    reason: "network_cli_isakmp_key",
    re: /^\s*crypto\s+isakmp\s+key\s+(?:(?:0|6|7)\s+)?([^\s#;!]{4,})/i,
  },
  {
    reason: "network_cli_aaa_key",
    re: /^\s*(?:radius-server|tacacs-server)\b.*?\bkey\s+(?:(?:0|6|7|plain|cipher|encrypted)\s+)?([^\s#;!]{4,})/i,
  },
  {
    reason: "network_cli_ppp_password",
    re: /^\s*ppp\s+(?:chap|pap)\s+(?:sent-username\s+\S+\s+)?password\s+(?:(?:0|7|plain|cipher|encrypted)\s+)?([^\s#;!]{4,})/i,
  },
  {
    reason: "network_cli_wpa_psk",
    re: /^\s*wpa-psk\s+(?:ascii|hex)\s+(?:(?:0|7)\s+)?([^\s#;!]{6,})/i,
  },
  {
    reason: "network_cli_bgp_neighbor_password",
    re: /^\s*neighbor\s+\S+\s+password\s+(?:(?:0|7)\s+)?([^\s#;!]{4,})/i,
  },
  {
    reason: "network_cli_ospf_auth",
    re: /^\s*ip\s+ospf\s+(?:authentication-key\s+(?:(?:0|7)\s+)?|message-digest-key\s+\d+\s+md5\s+(?:(?:0|7)\s+)?)([^\s#;!]{4,})/i,
  },
  {
    reason: "network_cli_key_string",
    re: /^\s*key-string\s+(?:(?:0|7)\s+)?([^\s#;!]{4,})/i,
  },
  {
    reason: "network_cli_hsrp_auth",
    re: /^\s*standby\s+\d+\s+authentication\s+(?:(?:md5\s+key-string|text)\s+)?(?:(?:0|7)\s+)?([^\s#;!]{4,})/i,
  },
  {
    reason: "network_cli_junos_vyos_secret",
    re: /^\s*(?:set\s+.*?\s+)?(?:encrypted-password|plaintext-password|pre-shared-secret|authentication-key)\s+["']?([^\s"';#]{4,})["']?/i,
  },
];

// Structural markers identifying a network device configuration file (for ambiguous `password <val>` lines like under `line vty`)
const NETWORK_CONFIG_STRUCTURAL_RE =
  /^\s*(?:hostname\s+\S+|interface\s+\S+|line\s+(?:vty|con|aux)\b|router\s+(?:bgp|ospf|eigrp|rip)\b|ip\s+route\s+|snmp-server\s+|enable\s+(?:secret|password)|crypto\s+|vlan\s+\d+|set\s+(?:system|interfaces|protocols|vpn|service)\s+|pp\s+select\s+)/i;
const NETWORK_VTY_PLAIN_PASSWORD_RE = /^\s*password\s+(?:(?:0|7)\s+)?([^\s#;!]{4,})\s*$/i;

const PLACEHOLDER_RE =
  /(your[_-]?|example|changeme|placeholder|replace[_-]?me|dummy|sample|test[_-]?key|xxxx|^\*+$|^<.+>$|\$\{|\{\{|process\.env|os\.environ|os\.getenv)/i;

const UI_LABEL_PHRASE_RE =
  /\b(?:enter your|please enter|invalid password|wrong password|forgot password|confirm password|reset password|current password|new password)\b/i;

const BENIGN_KEY_SUFFIX_RE =
  /(?:^|[_.-])(?:label|hint|message|msg|placeholder|title|error|help|desc|description|text|prompt|field|column|header|env|var|file|path|url|uri|type|format|mode|policy|rules?|min|max|length|regex|pattern|required|optional|enabled|disabled|header_name|name|ref|id)$/i;

const NON_SECRET_LITERALS = new Set([
  "true", "false", "null", "none", "disabled", "enabled", "required", "optional",
  "password", "passwd", "passphrase", "pass", "pwd", "secret", "token", "apikey", "api_key",
  "string", "integer", "boolean", "undefined", "default", "bearer", "basic", "oauth2",
  "anonymous", "login", "local", "radius", "tacacs", "none", "public", "private",
]);

const SECRET_KEY_CORE =
  "(?:[a-z0-9_.-]*(?:password|passwd|passphrase|secret(?:[_-][a-z0-9_.-]*)?|api[_-]?key|access[_-]?key|private[_-]?key|signing[_-]?key|encryption[_-]?key|master[_-]?key|auth[_-]?key|token)|(?:[a-z0-9_.-]+[_-])?(?:pass|pwd))";

const CONFIG_SECRET_LINE_RE = new RegExp(
  `^\\s*(?:export\\s+)?["']?(${SECRET_KEY_CORE})["']?\\s*[:=]\\s*(?!=)(?:(["'])([^"'\\r\\n]{6,})\\2|([^"'\\s#;,]{6,}))`,
  "i"
);

const SCRIPT_SECRET_ASSIGN_RE = new RegExp(
  `^\\s*(?:export\\s+)?["']?(${SECRET_KEY_CORE})["']?\\s*[:=]\\s*(?!=)(?:(["'])([^"'\\r\\n]{6,})\\2|([^\\s#;,$"'()[\\]{}]{6,}))`,
  "i"
);

const CODE_HARDCODED_SECRET_RE = new RegExp(
  `^\\s*(?:export\\s+)?(?:(?:const|let|var|final|static|public|private|protected|pub|val|readonly)\\s+)*(?:[A-Za-z_][A-Za-z0-9_<>\\[\\]*&]*\\s+)?["']?(${SECRET_KEY_CORE})["']?\\s*(?::=|=|:)\\s*(?!=)(["'])([^"'\\r\\n]{8,})\\2`,
  "i"
);

const INLINE_OBJECT_SECRET_RE = new RegExp(
  `(?:^|[{,\\s])["']?(${SECRET_KEY_CORE})["']?\\s*:\\s*(["'])([^"'\\r\\n]{6,})\\2`,
  "gi"
);

const XML_SECRET_TAG_RE =
  /<([a-z0-9_.-]*(?:password|passwd|passphrase|secret|apiKey|accessToken|clientSecret|privateKey|signingKey|token))>([^<\r\n]{6,})<\/\1>/i;

const SHORT_PASSWORD_KEY_RE = /(?:password|passwd|passphrase|pass|pwd)$/i;
const KEBAB_RESOURCE_SLUG_RE = /^[a-z]{2,}(?:-[a-z]{2,}){1,4}$/;

function isLocaleFilePath(relPath) {
  const low = String(relPath || "").replace(/\\/g, "/").toLowerCase();
  if (/(?:^|\/)(?:i18n|locales?|lang|languages|translations?)\//.test(low)) {
    return true;
  }
  const base = low.split("/").pop() || low;
  const m = /^([a-z]{2})(?:[_-](?:[a-z]{2}|[a-z]{4}))?\.(?:ya?ml|json|toml|po|properties)$/.exec(base);
  if (m && ISO_LANG_CODES.has(m[1])) {
    return true;
  }
  if (/^messages(?:[_-]([a-z]{2})(?:[_-](?:[a-z]{2}|[a-z]{4}))?)?\.properties$/.test(base)) {
    return true;
  }
  return false;
}

function isBenignConfigValue(keyName, val, { isCode = false } = {}) {
  const lowVal = val.toLowerCase();
  const keyStr = String(keyName || "");
  const lowKey = keyStr.toLowerCase().replace(/[^a-z0-9]/g, "");
  const cleanVal = lowVal.replace(/[^a-z0-9]/g, "");
  if (BENIGN_KEY_SUFFIX_RE.test(keyStr)) return true;
  if (NON_SECRET_LITERALS.has(lowVal)) return true;
  if (lowKey && cleanVal === lowKey) return true;
  if (PLACEHOLDER_RE.test(val)) return true;
  if (UI_LABEL_PHRASE_RE.test(val)) return true;
  if (val.startsWith("$") || val.startsWith("env.")) return true;
  if (isCode && KEBAB_RESOURCE_SLUG_RE.test(val)) return true;
  return false;
}

function minLenForKey(keyName) {
  return SHORT_PASSWORD_KEY_RE.test(String(keyName || "")) ? 6 : 8;
}

export function assertSafeWorkspaceRoot(canonRoot) {
  if (process.env.NANOVEC_ALLOW_HOME_ROOT === "1") {
    return;
  }
  const norm = process.platform === "win32" ? canonRoot.toLowerCase() : canonRoot;
  const fsRoot = path.parse(canonRoot).root;
  const normFsRoot = process.platform === "win32" ? fsRoot.toLowerCase() : fsRoot;
  if (norm === normFsRoot) {
    throw new Error(
      `Refusing to scan filesystem root '${canonRoot}'. Pass --root <project-dir> pointing to a repository.`
    );
  }
  try {
    const homeCanon = fs.realpathSync(os.homedir());
    const normHome = process.platform === "win32" ? homeCanon.toLowerCase() : homeCanon;
    if (norm === normHome) {
      throw new Error(
        `Refusing to scan user home directory '${canonRoot}'. Pass --root <project-dir> pointing to a repository (or set NANOVEC_ALLOW_HOME_ROOT=1 to override).`
      );
    }
  } catch (err) {
    if (String(err?.message || "").startsWith("Refusing to scan")) {
      throw err;
    }
  }
}

export function computeWorkspaceId(canonRoot) {
  const digest = crypto.createHash("sha256").update(canonRoot, "utf8").digest("hex");
  return `ws-${digest.slice(0, 32)}`;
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
    base === ".envrc" ||
    base === ".npmrc" ||
    base === ".netrc" ||
    base === ".pypirc" ||
    base === ".htpasswd" ||
    base === ".pgpass" ||
    base === ".my.cnf" ||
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
    base.endsWith(".ppk") ||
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

  // 1. High-confidence patterns (global scan so earlier placeholders never mask later real secrets)
  if (FAST_HIGH_CONF_PREFILTER_RE.test(text)) {
    for (const item of HIGH_CONFIDENCE_SECRET_PATTERNS) {
      item.re.lastIndex = 0;
      for (const m of text.matchAll(item.re)) {
        const candidate = m[1] !== undefined ? m[1] : (m[2] !== undefined ? m[2] : m[0]);
        if (item.reason === "http_basic_auth_url") {
          const lowPass = candidate.toLowerCase();
          if (lowPass === "pass" || lowPass === "password" || PLACEHOLDER_RE.test(m[0])) {
            continue;
          }
          return item.reason;
        }
        if (item.reason === "conn_string_password") {
          if (isBenignConfigValue("password", candidate)) {
            continue;
          }
          return item.reason;
        }
        if (!PLACEHOLDER_RE.test(m[0])) {
          return item.reason;
        }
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
  }

  const ext = path.extname(relPath).toLowerCase();
  const isDoc = DOC_EXTS.has(ext);
  const needNetCli = !isDoc && FAST_NET_CLI_PREFILTER_RE.test(text);
  const isLocale = isLocaleFilePath(relPath);
  const needAssign =
    !isLocale &&
    (CONFIG_EXTS.has(ext) ||
      SCRIPT_SECRET_EXTS.has(ext) ||
      CODE_HARDCODED_SECRET_EXTS.has(ext) ||
      XML_CONFIG_EXTS.has(ext)) &&
    FAST_ASSIGN_PREFILTER_RE.test(text);

  if (!needNetCli && !needAssign) {
    return null;
  }

  // Handle CRLF, LF, and legacy CR-only line endings
  const lines = text.split(/\r\n|\n|\r/);

  // 2. Network device CLI config secret check (Cisco / NEC IX / Yamaha RTX / Juniper / VyOS)
  if (needNetCli) {
    let structuralHits = 0;
    let sawPlainVtyPassword = false;
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("!") || trimmed.startsWith("#") || trimmed.startsWith("//")) {
        continue;
      }
      if (NETWORK_CONFIG_STRUCTURAL_RE.test(line)) {
        structuralHits += 1;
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
      if (!sawPlainVtyPassword) {
        const pm = NETWORK_VTY_PLAIN_PASSWORD_RE.exec(line);
        if (pm) {
          const val = pm[1].trim();
          if (!PLACEHOLDER_RE.test(val) && !NON_SECRET_LITERALS.has(val.toLowerCase())) {
            sawPlainVtyPassword = true;
          }
        }
      }
    }
    if (sawPlainVtyPassword && structuralHits >= 2) {
      return "network_cli_plain_password";
    }
  }

  if (!needAssign) {
    return null;
  }

  // 3. Config files (.cfg/.conf/.cnf/.ini/.yaml/.toml/.json/.properties/.hcl/.tf or extensionless)
  if (CONFIG_EXTS.has(ext)) {
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith(";") || trimmed.startsWith("//") || trimmed.startsWith("!")) {
        continue;
      }
      const m = CONFIG_SECRET_LINE_RE.exec(line);
      if (m) {
        const keyName = m[1];
        const val = (m[3] !== undefined ? m[3] : m[4] || "").trim();
        if (val.length >= minLenForKey(keyName) && !isBenignConfigValue(keyName, val)) {
          return "config_secret_assignment";
        }
      }
      // Also catch inline JSON/object pairs like {"password": "..."}
      if (trimmed.includes(":")) {
        INLINE_OBJECT_SECRET_RE.lastIndex = 0;
        for (const om of line.matchAll(INLINE_OBJECT_SECRET_RE)) {
          const keyName = om[1];
          const val = om[3].trim();
          if (val.length >= minLenForKey(keyName) && !isBenignConfigValue(keyName, val)) {
            return "config_secret_assignment";
          }
        }
      }
    }
  } else if (SCRIPT_SECRET_EXTS.has(ext)) {
    // Shell / Python / Ruby / PHP / PowerShell literal assignments & dict literals
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("//")) {
        continue;
      }
      const m = SCRIPT_SECRET_ASSIGN_RE.exec(line);
      if (m) {
        const keyName = m[1];
        const quotedVal = m[3];
        const unquotedVal = m[4];
        if (quotedVal === undefined && ![".sh", ".bash", ".zsh", ".envrc"].includes(ext)) {
          continue;
        }
        const val = (quotedVal !== undefined ? quotedVal : unquotedVal || "").trim();
        if (val.length >= minLenForKey(keyName) && !isBenignConfigValue(keyName, val)) {
          return "script_secret_assignment";
        }
      }
      if (trimmed.includes(":")) {
        INLINE_OBJECT_SECRET_RE.lastIndex = 0;
        for (const om of line.matchAll(INLINE_OBJECT_SECRET_RE)) {
          const keyName = om[1];
          const val = om[3].trim();
          if (val.length >= minLenForKey(keyName) && !isBenignConfigValue(keyName, val, { isCode: true })) {
            return "script_secret_assignment";
          }
        }
      }
    }
  } else if (CODE_HARDCODED_SECRET_EXTS.has(ext)) {
    // Hardcoded quoted secret constants & object/struct literals in TS/JS/Go/Rust/Java/C#/Kotlin/Swift
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("*") || trimmed.startsWith("/*")) {
        continue;
      }
      const m = CODE_HARDCODED_SECRET_RE.exec(line);
      if (m) {
        const keyName = m[1];
        const val = m[3].trim();
        if (val.length >= 8 && !/\s/.test(val) && !isBenignConfigValue(keyName, val, { isCode: true })) {
          return "code_hardcoded_secret";
        }
      }
      if (trimmed.includes(":")) {
        INLINE_OBJECT_SECRET_RE.lastIndex = 0;
        for (const om of line.matchAll(INLINE_OBJECT_SECRET_RE)) {
          const keyName = om[1];
          const val = om[3].trim();
          if (val.length >= minLenForKey(keyName) && !/\s/.test(val) && !isBenignConfigValue(keyName, val, { isCode: true })) {
            return "code_hardcoded_secret";
          }
        }
      }
    }
  } else if (XML_CONFIG_EXTS.has(ext)) {
    // XML configs (Maven settings.xml, web.config, NuGet.Config)
    for (const line of lines) {
      const m = XML_SECRET_TAG_RE.exec(line);
      if (m) {
        const keyName = m[1];
        const val = m[2].trim();
        if (val.length >= minLenForKey(keyName) && !isBenignConfigValue(keyName, val)) {
          return "xml_secret_tag";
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
        if (pat[i + 2] === "/") {
          re += "(?:.*/)?";
          i += 2;
        } else {
          re += ".*";
          i += 1;
        }
      } else {
        re += "[^/]*";
      }
    } else if (ch === "?") {
      re += "[^/]";
    } else if (ch === "[") {
      const closeIdx = pat.indexOf("]", i + 1);
      if (closeIdx > i + 1) {
        let cls = pat.slice(i + 1, closeIdx);
        if (cls.startsWith("!")) {
          cls = "^" + cls.slice(1);
        }
        re += `[${cls}]`;
        i = closeIdx;
      } else {
        re += "\\[";
      }
    } else if ("\\^$.|+()]{}".includes(ch)) {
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
  for (const rawLine of raw.split(/\r\n|\n|\r/)) {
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

export function scanWorkspace(rootDir, { statCache = null } = {}) {
  const canonRoot = fs.realpathSync(rootDir);
  assertSafeWorkspaceRoot(canonRoot);
  const workspaceId = computeWorkspaceId(canonRoot);
  const manifest = Object.create(null);
  const files = new Map();
  const skippedByReason = {
    secret_path: 0,
    secret_content: 0,
    gitignore: 0,
    nanovecignore: 0,
    binary: 0,
    non_utf8: 0,
    too_large: 0,
  };
  const blockedSecretFiles = [];
  let totalBytes = 0;

  // Load .git/info/exclude as base layer if present (F7)
  const rootLayers = [];
  const gitExcludeRules = parseIgnoreFile(path.join(canonRoot, ".git", "info", "exclude"));
  if (gitExcludeRules) {
    rootLayers.push({ baseRel: "", rules: gitExcludeRules, source: "gitignore" });
  }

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

      // Fast path: reuse cached scan result when mtimeMs & size are unchanged
      const cached = statCache?.get(abs);
      if (cached && cached.mtimeMs === st.mtimeMs && cached.size === st.size) {
        if (cached.skipReason === "binary") {
          skippedByReason.binary += 1;
          continue;
        }
        if (cached.skipReason === "non_utf8") {
          skippedByReason.non_utf8 += 1;
          continue;
        }
        if (cached.skipReason === "secret_content") {
          skippedByReason.secret_content += 1;
          blockedSecretFiles.push({ path: rel, reason: `secret_content:${cached.secretDetail}` });
          continue;
        }
        manifest[rel] = cached.sha256;
        totalBytes += cached.bytes;
        files.set(rel, {
          content: cached.content,
          bytes: cached.bytes,
          sha256: cached.sha256,
        });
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
        statCache?.set(abs, { mtimeMs: st.mtimeMs, size: st.size, skipReason: "binary" });
        continue;
      }

      let text;
      try {
        text = utf8FatalDecoder.decode(buf);
      } catch {
        skippedByReason.non_utf8 += 1;
        statCache?.set(abs, { mtimeMs: st.mtimeMs, size: st.size, skipReason: "non_utf8" });
        continue;
      }

      const contentSecretReason = detectSecretContent(text, rel);
      if (contentSecretReason) {
        skippedByReason.secret_content += 1;
        blockedSecretFiles.push({ path: rel, reason: `secret_content:${contentSecretReason}` });
        statCache?.set(abs, {
          mtimeMs: st.mtimeMs,
          size: st.size,
          skipReason: "secret_content",
          secretDetail: contentSecretReason,
        });
        continue;
      }

      const sha256 = crypto.createHash("sha256").update(buf).digest("hex");
      manifest[rel] = sha256;
      totalBytes += buf.length;
      const entry = {
        content: text,
        bytes: buf.length,
        sha256,
      };
      files.set(rel, entry);
      statCache?.set(abs, {
        mtimeMs: st.mtimeMs,
        size: st.size,
        skipReason: null,
        ...entry,
      });
    }
  }

  walk(canonRoot, "", rootLayers);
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
