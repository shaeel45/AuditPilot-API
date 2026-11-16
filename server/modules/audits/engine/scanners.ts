import type { ScanFinding, ScanFile } from "./types";

/**
 * Deterministic scanner rule packs (M6, audit-engine.md §2–§3).
 *
 * These are in-repo, independently authored rule sets — NOT the Semgrep or
 * Gitleaks binaries (which cannot run on Cloudflare Workers; see the decision
 * in audit-engine.md §2). Rule ids are namespaced `secret.*`, `static.*`,
 * `heuristics.*`; OSV results use `osv.<id>`. Every rule is a pure function
 * over file content → findings, so scanner output is reproducible and the AI
 * never has to discover these issues itself (fingerprints ground truth).
 */

interface RuleHit {
  description: string;
  recommendation: string | null;
  ruleId: string;
  severity: ScanFinding["severity"];
  category: ScanFinding["category"];
  /** 1-based line of the match. */
  line: number;
  /** The matched line (evidence) — repo-level rules have none. */
  excerpt: string | null;
  /** Set by runContentRules; repo heuristics default in findingFromHit. */
  confidence?: number;
}

interface ContentRule {
  id: string;
  severity: ScanFinding["severity"];
  category: ScanFinding["category"];
  pattern: RegExp;
  /** Restrict to path substrings (case-insensitive); empty = all files. */
  onlyPaths?: RegExp;
  languages?: string[];
  description: string;
  recommendation: string;
}

// ---------------------------------------------------------------------------
// Secret rules (stage 5) — also the pre-prompt redaction source
// (security-review.md: found secrets are redacted before AI chunks).
// ---------------------------------------------------------------------------

export const SECRET_RULES: ContentRule[] = [
  {
    id: "secret.aws-access-key",
    severity: "critical",
    category: "security",
    pattern: /AKIA[0-9A-Z]{16}/g,
    description: "AWS access key id committed in source.",
    recommendation: "Revoke the key in AWS IAM, move secrets to environment configuration, and purge it from history.",
  },
  {
    id: "secret.aws-secret-key",
    severity: "critical",
    category: "security",
    pattern: /(?<![A-Za-z0-9/+=])aws(.{0,20})?['\"][A-Za-z0-9/+=]{40}['\"]|(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])/g,
    onlyPaths: /(^|\/)(\.env|env|config|aws)/i,
    description: "Possible AWS secret access key committed in a config/env file.",
    recommendation: "Rotate the credential and load it from a secret manager instead.",
  },
  {
    id: "secret.github-token",
    severity: "critical",
    category: "security",
    pattern: /gh[pousr]_[A-Za-z0-9]{36,255}/g,
    description: "GitHub token (ghp_/gho_/ghu_/ghs_/ghr_) committed in source.",
    recommendation: "Revoke the token in GitHub settings and switch to environment configuration.",
  },
  {
    id: "secret.stripe-key",
    severity: "critical",
    category: "security",
    pattern: /(sk|rk)_(live|test)_[A-Za-z0-9]{16,}/g,
    description: "Stripe secret key committed in source.",
    recommendation: "Rotate the key in the Stripe dashboard and reference it via environment variables.",
  },
  {
    id: "secret.slack-token",
    severity: "high",
    category: "security",
    pattern: /xox[baprs]-[A-Za-z0-9-]{10,}/g,
    description: "Slack token committed in source.",
    recommendation: "Rotate the Slack token and load it from environment configuration.",
  },
  {
    id: "secret.openai-key",
    severity: "critical",
    category: "security",
    pattern: /sk-(proj-)?[A-Za-z0-9_-]{20,}\b(?!\.)/g,
    onlyPaths: /\.(ts|js|py|env|json|yml|yaml)$/i,
    description: "Possible OpenAI API key committed in source.",
    recommendation: "Rotate the key and reference it via environment variables.",
  },
  {
    id: "secret.private-key-block",
    severity: "critical",
    category: "security",
    pattern: /-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g,
    description: "Private key material committed in source.",
    recommendation: "Remove the key, rotate it, and store it in a secret manager or CI secret store.",
  },
  {
    id: "secret.generic-credential",
    severity: "high",
    category: "security",
    pattern: /(password|passwd|pwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*["'][^"'\s]{8,}["']/gi,
    onlyPaths: /\.(env|ts|js|py|rb|php|java|yml|yaml|json|toml|ini|conf)$/i,
    description: "Hardcoded credential-like assignment in source.",
    recommendation: "Move the value to environment configuration or a secret manager; verify whether it is a real credential.",
  },
  {
    id: "secret.connection-string",
    severity: "high",
    category: "security",
    pattern: /(mongodb(\+srv)?|mongo|postgres(ql)?|mysql|redis|amqp):\/\/[^:\s"']+:[^@\s"']+@[^\s"']+/g,
    description: "Connection string with embedded credentials committed in source.",
    recommendation: "Use environment configuration for the credentials and rotate the exposed password.",
  },
  {
    id: "secret.jwt-token",
    severity: "medium",
    category: "security",
    pattern: /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}/g,
    description: "JWT committed in source — likely a leaked session or API token.",
    recommendation: "Invalidate the token and reference it via environment configuration.",
  },
];

// ---------------------------------------------------------------------------
// Static-analysis rules (stage 6) — curated security/perf/config heuristics.
// ---------------------------------------------------------------------------

export const STATIC_RULES: ContentRule[] = [
  {
    id: "static.eval-usage",
    severity: "high",
    category: "security",
    pattern: /\beval\s*\(/g,
    languages: ["javascript", "typescript"],
    description: "`eval()` executes strings as code — a code-injection sink when input is influenced by users.",
    recommendation: "Replace eval with explicit parsing (JSON.parse) or logic tables; never evaluate dynamic strings.",
  },
  {
    id: "static.unsafe-html-sink",
    severity: "high",
    category: "security",
    pattern: /(innerHTML\s*=|dangerouslySetInnerHTML\s*=)/g,
    languages: ["javascript", "typescript"],
    description: "Direct assignment into innerHTML / dangerouslySetInnerHTML — an XSS sink if the value contains user data.",
    recommendation: "Sanitize with DOMPurify or render text nodes; never interpolate user input into HTML.",
  },
  {
    id: "static.child-process-concat",
    severity: "critical",
    category: "security",
    pattern: /(child_process|execSync|spawnSync|require\(["']child_process["']\)).*?\b(exec|execSync)\s*\(/g,
    languages: ["javascript", "typescript"],
    description: "Synchronous child_process exec call — command injection when arguments are built from request data.",
    recommendation: "Use execFile/spawn with argument arrays and never interpolate user input into command strings.",
  },
  {
    id: "static.sql-concat",
    severity: "critical",
    category: "security",
    pattern: /(SELECT|INSERT|UPDATE|DELETE)\s[^;\n]*?(\$\{|["']\s*\+|\+\s*["']|%\s*\()/gi,
    languages: ["javascript", "typescript", "python", "php", "java"],
    description: "SQL built by string interpolation/concatenation — a classic SQL-injection sink.",
    recommendation: "Use parameterized queries / prepared statements for every value reaching SQL.",
  },
  {
    id: "static.tls-verify-off",
    severity: "critical",
    category: "security",
    pattern: /(NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|verify\s*=\s*False)/g,
    description: "TLS certificate verification disabled — opens the runtime to man-in-the-middle attacks.",
    recommendation: "Remove the bypass; fix certificate chains properly (trust stores / CA bundles).",
  },
  {
    id: "static.permissive-cors",
    severity: "high",
    category: "security",
    pattern: /(Access-Control-Allow-Origin["']?\s*[:,]\s*["']\*["']|origin\s*:\s*true)/gi,
    description: "Permissive CORS (`*` / reflect-any-origin) — user credentials can be exfiltrated cross-site.",
    recommendation: "Enumerate the exact origins allowed and set credentials policy explicitly.",
  },
  {
    id: "static.math-random-token",
    severity: "medium",
    category: "security",
    pattern: /(token|secret|nonce|session_?id|password|otp)[^\n]{0,40}Math\.random\(\)|Math\.random\(\)[^\n]{0,40}(token|secret|nonce|otp)/gi,
    languages: ["javascript", "typescript"],
    description: "Math.random() used near credential/token generation — not cryptographically secure.",
    recommendation: "Use crypto.randomBytes / crypto.getRandomValues for any security-relevant value.",
  },
  {
    id: "static.yaml-unsafe-load",
    severity: "high",
    category: "security",
    pattern: /yaml\.load\s*\((?![^)]*Loader\s*=\s*yaml\.SafeLoader)/g,
    languages: ["python"],
    description: "`yaml.load` without a SafeLoader — arbitrary object deserialization on hostile YAML.",
    recommendation: "Use yaml.safe_load (or Loader=yaml.SafeLoader) for all untrusted YAML.",
  },
  {
    id: "static.debug-flag-left",
    severity: "medium",
    category: "configuration",
    pattern: /(app\.run\([^)]*debug\s*=\s*True|DEBUG\s*=\s*True)/g,
    languages: ["python", "javascript", "typescript"],
    description: "Debug mode enabled — verbose error pages can leak source and configuration.",
    recommendation: "Disable debug mode in deployed environments via environment configuration.",
  },
  {
    id: "static.subprocess-shell",
    severity: "high",
    category: "security",
    pattern: /subprocess\.(call|run|Popen)\([^)]*shell\s*=\s*True/g,
    languages: ["python"],
    description: "subprocess with shell=True — command injection when arguments come from users.",
    recommendation: "Pass argument arrays with shell=False (the default).",
  },
  {
    id: "static.sequelize-raw",
    severity: "high",
    category: "security",
    pattern: /\.(query|rawQuery|queryRaw)\s*\(\s*[`"'][^`"']*?(\$\{|['"]\s*\+)/g,
    languages: ["javascript", "typescript"],
    description: "Raw ORM query built with interpolation — SQL injection sink.",
    recommendation: "Use the ORM's binding/replacement parameters instead of string interpolation.",
  },
  {
    id: "static.redirect-user-input",
    severity: "medium",
    category: "security",
    pattern: /(res\.redirect|location\.href\s*=|window\.location\s*=)\s*[^;\n]*(req\.(query|body|params)|searchParams\.get)/g,
    languages: ["javascript", "typescript"],
    description: "Redirect target taken from request input — open-redirect vector.",
    recommendation: "Validate redirect targets against an allowlist of relative paths or trusted origins.",
  },
];

// ---------------------------------------------------------------------------
// Repo-level heuristics (stage 7) — run over the discovered tree, no content.
// ---------------------------------------------------------------------------

export function heuristicFindings(entries: Array<{ path: string; type: "file" | "dir"; size: number | null }>): RuleHit[] {
  const hits: RuleHit[] = [];
  const paths = new Set(entries.filter(e => e.type === "file").map(e => e.path));
  const hasEnvCommitted = Array.from(paths).some(p => /(^|\/)\.env$/i.test(p));
  const hasEnvExample = Array.from(paths).some(p => /(^|\/)\.env\.(example|sample|template)$/i.test(p));
  if (hasEnvCommitted) {
    hits.push({
      ruleId: "heuristics.env-committed",
      severity: "high",
      category: "configuration",
      line: 1,
      excerpt: null,
      description: "A `.env` file is committed to the repository — real credentials often leak this way.",
      recommendation: "Untrack .env (add it to .gitignore), rotate any credentials inside, and commit a .env.example instead.",
    });
  } else if (!hasEnvExample && Array.from(paths).some(p => /package\.json$/i.test(p))) {
    hits.push({
      ruleId: "heuristics.no-env-example",
      severity: "low",
      category: "configuration",
      line: 1,
      excerpt: null,
      description: "Node project has no .env.example — configuration contract is undocumented.",
      recommendation: "Commit a .env.example listing required variables (no real values).",
    });
  }
  const hasPackageJson = Array.from(paths).some(p => /(^|\/)package\.json$/i.test(p));
  const hasLockfile = Array.from(paths).some(p => /package-lock\.json$|yarn\.lock$|pnpm-lock\.yaml$/i.test(p));
  if (hasPackageJson && !hasLockfile) {
    hits.push({
      ruleId: "heuristics.no-lockfile",
      severity: "medium",
      category: "dependency",
      line: 1,
      excerpt: null,
      description: "package.json without a committed lockfile — dependency installs are not reproducible.",
      recommendation: "Commit package-lock.json (or yarn.lock / pnpm-lock.yaml).",
    });
  }
  const hasTests = Array.from(paths).some(p => /(^|\/)(tests?|__tests__|spec)\//i.test(p) || /\.test\.[jt]sx?$|\.spec\.[jt]sx?$/i.test(p));
  const hasSource = Array.from(paths).some(p => /\.(js|ts|py|go|rb|java|php)$/i.test(p));
  if (hasSource && !hasTests) {
    hits.push({
      ruleId: "heuristics.no-tests",
      severity: "medium",
      category: "quality",
      line: 1,
      excerpt: null,
      description: "No test files detected in the repository — regressions have no safety net.",
      recommendation: "Add a test suite and wire it into CI.",
    });
  }
  return hits;
}

// ---------------------------------------------------------------------------
// Shared runner for content rules (stages 5–6)
// ---------------------------------------------------------------------------

/**
 * M7 verification: resolve a rule id (`secret.*` / `static.*`) back to its
 * pattern so fix application can re-check the patched file. Content rules are
 * the only re-verifiable kind — `osv.*` and `heuristics.*` findings return null
 * (their fix correctness cannot be asserted from file text alone).
 */
export function contentRuleById(id: string): ContentRule | null {
  if (!id.startsWith("secret.") && !id.startsWith("static.")) return null;
  return [...SECRET_RULES, ...STATIC_RULES].find(rule => rule.id === id) ?? null;
}

export function runContentRules(
  file: ScanFile,
  rules: ContentRule[],
  confidence = 0.95,
): RuleHit[] {
  const lang = file.path.toLowerCase().includes(".") ? file.path.toLowerCase().split(".").pop()! : "";
  const langName: string | undefined =
    ({ js: "javascript", jsx: "javascript", mjs: "javascript", cjs: "javascript",
      ts: "typescript", tsx: "typescript", py: "python", go: "go", rb: "ruby",
      php: "php", java: "java", yml: "yaml", yaml: "yaml", json: "json" })[lang];
  const hits: RuleHit[] = [];
  for (const rule of rules) {
    if (rule.languages && (!langName || !rule.languages.includes(langName))) continue;
    if (rule.onlyPaths && !rule.onlyPaths.test(file.path)) continue;
    // Reset lastIndex: rules may be global regexes reused across files.
    rule.pattern.lastIndex = 0;
    const lines = file.content.split("\n");
    for (const match of matchAllSafe(rule.pattern, file.content)) {
      const line = file.content.slice(0, match.index).split("\n").length;
      if (line < 1 || line > lines.length) continue;
      hits.push({
        description: rule.description,
        recommendation: rule.recommendation,
        ruleId: rule.id,
        severity: rule.severity,
        category: rule.category,
        line,
        excerpt: lines[line - 1]?.trim().slice(0, 300) ?? "",
        confidence,
      });
      // One hit per rule per file keeps findings bounded on noisy files.
      if (hits.filter(h => h.ruleId === rule.id).length >= 3) break;
    }
  }
  return hits;
}

function matchAllSafe(pattern: RegExp, content: string): Array<{ index: number; match: string }> {
  const out: Array<{ index: number; match: string }> = [];
  try {
    pattern.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = pattern.exec(content)) !== null) {
      out.push({ index: m.index, match: m[0] });
      if (out.length >= 10) break;
      if (m.index === pattern.lastIndex) pattern.lastIndex += 1; // zero-width guard
    }
  } catch {
    // malformed pattern — skip deterministically
  }
  return out;
}

/** Redacts secret material from file content before it reaches AI prompts. */
export function redactSecrets(content: string): { content: string; redacted: boolean } {
  let redacted = content;
  for (const rule of SECRET_RULES) {
    redacted = redacted.replace(rule.pattern, m => `${m.slice(0, 4)}…REDACTED`);
  }
  return { content: redacted, redacted: redacted !== content };
}

export function findingFromHit(
  hit: RuleHit,
  filePath: string,
  redact: boolean,
): ScanFinding {
  let excerpt = hit.excerpt ?? null;
  if (redact && excerpt) {
    excerpt = redactSecrets(excerpt).content;
  }
  return {
    category: hit.category,
    severity: hit.severity,
    filePath,
    lineStart: hit.line,
    lineEnd: hit.line,
    excerpt,
    description: hit.description,
    recommendation: hit.recommendation,
    ruleId: hit.ruleId,
    confidence: hit.confidence ?? 0.95,
    source: "scanner",
  };
}
