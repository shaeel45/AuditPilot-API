import { createHash } from "node:crypto";

/**
 * Deterministic finding fingerprint (M4, database-design.md §3).
 *
 * Hash inputs — (normalized file path, issue class, symbol anchor):
 * - path is separator/case-normalized so the same issue survives trivial churn;
 * - the issue class is the AI-issued type (security/performance/…), lowercased;
 * - the anchor is the first meaningful line of `old_code` (whitespace/case
 *   normalized, capped) — that keeps the hash stable when surrounding lines
 *   shift, while distinguishing two different snippets in the same file.
 *   Findings without an excerpt fall back to a normalized description prefix,
 *   which is deterministic but weaker (documented in the schema doc).
 *
 * The `v1:` prefix versions the algorithm: if the formula evolves later, new
 * fingerprints and old ones simply don't collide (one-time re-detection).
 */
export interface FingerprintInput {
  filePath?: string | null;
  issueType?: string | null;
  code?: string | null;
  description?: string | null;
}

export function computeFingerprint(input: FingerprintInput): string {
  const path = normalizePath(input.filePath);
  const issueClass = (input.issueType ?? "unknown").trim().toLowerCase() || "unknown";
  const anchor = anchorOf(input);
  const hash = createHash("sha256")
    .update(`${path}\u0000${issueClass}\u0000${anchor}`)
    .digest("hex")
    .slice(0, 32);
  return `v1:${hash}`;
}

function normalizePath(filePath?: string | null): string {
  return (filePath ?? "unknown-path")
    .replace(/\\/g, "/")
    .replace(/^\.\/+/, "")
    .replace(/^\/+/, "")
    .trim()
    .toLowerCase();
}

function anchorOf(input: FingerprintInput): string {
  const code = input.code?.trim();
  if (code) {
    const firstLine = code
      .replace(/\r\n/g, "\n")
      .split("\n")
      .find(line => line.trim().length > 0);
    return normalizeAnchor(firstLine ?? "");
  }
  const description = input.description?.trim();
  if (description) return normalizeAnchor(description);
  return "no-anchor";
}

function normalizeAnchor(value: string): string {
  return value.trim().toLowerCase().replace(/\s+/g, " ").slice(0, 120);
}
