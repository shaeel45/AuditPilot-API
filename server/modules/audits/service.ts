import mongoose from "mongoose";
import { Audit, type AuditDocument } from "../../models/Audit";
import { AuditItem, type AuditItemDocument } from "../../models/AuditItem";
import { Report } from "../../models/Report";
import { Repository } from "../../models/Repository";
import { WorkspaceMember } from "../../models/WorkspaceMember";
import { Finding } from "../../models/Finding";
import { PullRequest } from "../../models/PullRequest";
import { GitHubClient, GitHubApiError } from "../../integrations/github/client";
import type { SourceControlProvider } from "../../integrations/source-control/types";
import { logger } from "../../config/logger";
import { AppError } from "../../middleware/errorHandler";
import { computeFingerprint } from "../findings/fingerprint";
import { recordFindingsForAudit, type RawFinding, type RecordFindingsResult } from "../findings/service";
import { runStagedAudit } from "./engine/pipeline";
import { contentRuleById } from "./engine/scanners";

// --- CRUD (thin wrappers; ownership filtering is enforced by callers) ---

export async function createAudit(data: Partial<AuditDocument>) {
  const newAudit = new Audit(data);
  return newAudit.save();
}

export async function getAuditWithItems(id: string) {
  const audit = await Audit.findById(id).lean();
  if (!audit) return undefined;
  const items = await AuditItem.find({ auditId: id }).lean();
  return { ...audit, items };
}

/**
 * Ownership-enforced audit fetch: a foreign OR untagged (legacy, unbackfilled)
 * audit is indistinguishable from a missing one (404 upstream).
 */
export async function findOwnAuditWithItems(id: string, userId: string) {
  const audit = await Audit.findOne({ _id: id, userId }).lean();
  if (!audit) return undefined;
  const items = await AuditItem.find({ auditId: audit._id }).lean();
  return { ...audit, items };
}

/**
 * Ownership gate for directly-addressed audit items.
 * New items carry their own `userId`; legacy items fall back to the ownership
 * of the parent audit. Any mismatch → 404 (existence not disclosed).
 */
export async function assertItemAccess(itemId: string, userId: string): Promise<AuditItemDocument> {
  const item = await AuditItem.findById(itemId).lean();
  if (!item) {
    throw AppError.notFound("Audit item not found");
  }
  const itemOwner = item.userId != null ? String(item.userId) : null;
  if (itemOwner === userId) {
    return item as AuditItemDocument;
  }
  if (itemOwner !== null) {
    throw AppError.notFound("Audit item not found");
  }
  const parent = await Audit.findById(item.auditId).lean();
  const parentOwner = parent?.userId != null ? String(parent.userId) : null;
  if (parentOwner !== userId) {
    throw AppError.notFound("Audit item not found");
  }
  return item as AuditItemDocument;
}

export async function listAudits(filter: Record<string, unknown> = {}) {
  return Audit.find(filter).sort({ createdAt: -1 }).lean();
}

export async function updateAudit(id: string, patch: Partial<AuditDocument>) {
  return Audit.findByIdAndUpdate(id, { ...patch, updatedAt: new Date() }, { new: true }).lean();
}

export async function deleteAudit(id: string) {
  await AuditItem.deleteMany({ auditId: id });
  await Report.deleteMany({ auditId: id });
  await Audit.findByIdAndDelete(id);
}

export async function createAuditItem(item: Partial<AuditItemDocument>) {
  const newItem = new AuditItem(item);
  return newItem.save();
}

export async function updateAuditItem(id: string, patch: Partial<AuditItemDocument>) {
  return AuditItem.findByIdAndUpdate(id, patch, { new: true }).lean();
}

export async function deleteAuditItem(id: string) {
  return AuditItem.findByIdAndDelete(id);
}

export async function findAuditItem(id: string) {
  return AuditItem.findById(id).lean();
}

// --- Repository deep audit --------------------------------------------------

interface RepoAuditInput {
  owner: string;
  repo: string;
  requestedBranch?: string;
  /** Provider-agnostic source-control adapter (M6 staged engine). */
  provider: SourceControlProvider;
  /** Owning user — stamped onto the audit and every item it produces. */
  userId: string;
  /**
   * Progress hook — the job worker passes one that funnels into the queue;
   * HTTP callers may omit it.
   */
  onProgress?: (snapshot: { stage: "fetching" | "analyzing" | "verifying"; percent: number; message?: string }) => void | Promise<void>;
}

interface AuditIssue {
  type?: string;
  severity?: string;
  description?: string;
  file?: string;
  fix?: { old_code?: string; new_code?: string };
  [k: string]: unknown;
}

interface RepoBinding {
  workspaceId: string;
  repositoryId: string;
  provider: "github" | "bitbucket";
}

/** Severity free-form → the four-value enum, medium fallback. */
function normalizeSeverity(severity?: unknown): RawFinding["severity"] {
  return (["critical", "high", "medium", "low"] as const).includes(severity as never)
    ? (severity as RawFinding["severity"])
    : "medium";
}

/**
 * M4: binds a repo audit to the repository mirror so its results feed the
 * long-lived Finding lifecycle. Resolution is strict: the (owner, name) pair
 * must match a registered repository inside one of the requesting user's
 * ACTIVE workspaces — otherwise the audit stays legacy (user-scoped) and the
 * migration report keeps reporting it as legacy-unlinked.
 */
async function resolveRepoBinding(userId: string, owner: string, repo: string): Promise<RepoBinding | null> {
  const memberships = await WorkspaceMember.find({ userId, status: "active" })
    .select("workspaceId")
    .lean();
  if (memberships.length === 0) return null;
  // Provider-agnostic (M6): audits run against whatever provider hosts the
  // mirrored repository — the workspace connection supplies the credentials.
  const repoRow = await Repository.findOne({
    "ownerLabels.account": owner,
    name: repo,
    workspaceId: { $in: memberships.map(m => m.workspaceId) },
    syncState: { $ne: "removed" },
  })
    .sort({ createdAt: 1 })
    .lean();
  if (!repoRow) return null;
  return {
    workspaceId: String(repoRow.workspaceId),
    repositoryId: String(repoRow._id),
    provider: repoRow.provider,
  };
}

/** Paths whose lines should never be treated as auditable source. */
function isGeneratedPath(p: string): boolean {
  return /(^|\/)(node_modules|dist|build|\.git|vendor|target)(\/|$)/i.test(p);
}

/**
 * Resolves a (possibly sloppy) AI file hint to a REAL path in the repository
 * tree. AI models frequently answer with basenames, partial paths, or
 * placeholders like "Root" — this maps them back onto the actual tree:
 *   1. exact (case-insensitive) match
 *   2. same basename, ranked by longest shared path suffix
 *   3. token overlap (≥50% of the hint's meaningful tokens appear in the path)
 * Returns null when nothing plausible matches — callers must never invent a
 * fake path (the "Root" placeholder bug).
 */
export function resolveFilePath(hint: string | null | undefined, treePaths: string[]): string | null {
  if (!treePaths.length) return null;
  const clean = (hint ?? "").trim().replace(/^["'`]|["'`]$/g, "").replace(/\\/g, "/").replace(/^[./]+/, "");
  if (!clean || clean.length < 3) return null;

  const candidates = treePaths.filter(p => !isGeneratedPath(p));
  if (candidates.length === 0) return null;

  // 1) Exact (case-insensitive)
  const low = clean.toLowerCase();
  const exact = candidates.find(p => p.toLowerCase() === low);
  if (exact) return exact;

  // 2) Same basename — rank by longest shared suffix with the hint
  const base = low.split("/").pop() ?? low;
  const byBase = candidates.filter(p => {
    const pl = p.toLowerCase();
    return pl === base || pl.endsWith("/" + base) || pl.split("/").pop() === base;
  });
  if (byBase.length === 1) return byBase[0];
  if (byBase.length > 1) {
    const sharedSuffix = (p: string) => {
      const pl = p.toLowerCase();
      let n = 0;
      let i = pl.length - 1;
      let j = low.length - 1;
      while (i >= 0 && j >= 0 && pl[i] === low[j]) {
        n++;
        i--;
        j--;
      }
      return n;
    };
    return byBase.sort((a, b) => sharedSuffix(b) - sharedSuffix(a))[0];
  }

  // 3) Token overlap (e.g. hint "binance config" → "src/config/binance.js")
  const tokens = low.split(/[^\w.\-]+/).filter(t => t.length >= 3);
  if (!tokens.length) return null;
  // Boundary-aware containment: a placeholder like "root" must NOT match a
  // longer filename such as "RootScreen.tsx" (letters may not touch the token).
  const includesToken = (pl: string, token: string) =>
    new RegExp(`(^|[^a-z0-9])${token.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}([^a-z0-9]|$)`).test(pl);
  let best: { p: string; score: number } | null = null;
  for (const p of candidates) {
    const pl = p.toLowerCase();
    let score = 0;
    for (const t of tokens) if (includesToken(pl, t)) score++;
    if (score > 0 && (!best || score > best.score)) best = { p, score };
  }
  return best && best.score / tokens.length >= 0.5 ? best.p : null;
}

// --- Deterministic anchor recovery ------------------------------------------
// The AI frequently describes a finding WITHOUT file/code excerpts (it returns
// only label/type/severity). Instead of leaving those items unanchored, scan
// the file content we already fetched for strong tokens quoted in the finding
// label (e.g. 'menubtn') and recover: which file, which line, the snippet.

const ANCHOR_STOPWORDS = new Set([
  "unchecked", "reference", "referenced", "referencing", "before", "attaching", "attached", "onclick",
  "handler", "handlers", "element", "elements", "exist", "exists", "existing", "missing", "error",
  "errors", "uncaught", "referenceerror", "typeerror", "halt", "halts", "script", "scripts",
  "execution", "executing", "code", "this", "that", "with", "without", "will", "would", "should",
  "could", "does", "when", "while", "then", "there", "here", "only", "must", "also", "have", "has",
  "been", "from", "into", "same", "within", "inside", "outside", "every", "each", "which", "what",
  "security", "performance", "accessibility", "issue", "issues", "potential", "possibly", "undefined",
  "null", "empty", "page", "site", "website", "user", "users", "browser", "component", "function",
  "variable", "value", "content", "property", "props", "state", "text", "link", "image", "button",
  "input", "form", "list", "items", "screen", "screens", "using", "used", "usage", "files",
]);

export interface RecoveredAnchor {
  file: string;
  /** 1-based line of the best token hit. */
  line: number;
  /** Trimmed source line to keep as anchor evidence (`old_code`). */
  oldCode: string;
  score: number;
}

/**
 * Strong anchor tokens in order of confidence: quoted words first (`'menubtn'`),
 * then longer identifiers not in the stopword list.
 */
export function anchorTokens(label: string): Array<{ token: string; weight: number }> {
  const quoted = Array.from(label.matchAll(/[`'"]([^`'"@\n]{3,80})[`'"]/g))
    .map(m => m[1].trim())
    .filter(t => t.length >= 3);
  if (quoted.length > 0) {
    return Array.from(new Set(quoted.map(t => t.toLowerCase()))).map(token => ({ token, weight: 3 }));
  }
  const generic = Array.from(new Set(label.split(/[^A-Za-z0-9$.@/-]+/))).filter(
    t => t.length >= 5 && !ANCHOR_STOPWORDS.has(t.toLowerCase()) && /^[A-Za-z_$][\w$.@/-]*$/.test(t),
  );
  return generic.map(t => ({ token: t.toLowerCase(), weight: 1 }));
}

/**
 * Token-scan a set of file contents for the anchor tokens of one finding.
 * A hinted file gets a strong bias; files with token hits in their PATH get a
 * small one. Only confident hits pass the score threshold, so this never
 * fabricates anchors when the label has no code identifiers to look for.
 */
export function recoverAnchor(
  label: string,
  hintedFile: string | null,
  fileContents: Map<string, string>,
): RecoveredAnchor | null {
  const tokens = anchorTokens(label);
  if (!tokens.length) return null;

  let best: { file: string; line: number; score: number; codeLine: string } | null = null;
  for (const [path, content] of Array.from(fileContents)) {
    if (!content) continue;
    const lines = content.split("\n");
    const pathLow = path.toLowerCase();
    const fileBias = hintedFile === path ? 3 : tokens.some(({ token }) => pathLow.includes(token)) ? 1 : 0;
    for (let i = 0; i < lines.length; i++) {
      const l = lines[i].toLowerCase();
      let score = fileBias;
      let hit = false;
      for (const { token, weight } of tokens) {
        if (l.includes(token)) {
          score += weight * (token.length >= 4 ? 2 : 1);
          hit = true;
        }
      }
      if (!hit) continue;
      if (!best || score > best.score) {
        best = { file: path, line: i + 1, score, codeLine: lines[i].trim() };
      }
    }
  }

  // Confidence floor: one quoted token hit (≥6) or two-or-more generic hits.
  const minScore = tokens.some(({ weight }) => weight >= 3) ? 6 : 3;
  if (!best || best.score < minScore) return null;
  return { file: best.file, line: best.line, oldCode: best.codeLine, score: best.score };
}

export interface RepoAuditResult {
  audit: { _id: unknown; title: string; status: string; priority: string };
  issues: AuditIssue[];
  auditId: string;
  itemIds: string[];
  branch: string;
  /** Findings lifecycle stats — null when the audit stayed legacy (no repository binding). */
  findings: RecordFindingsResult | null;
}

/** Runs the full repo audit through the M6 staged engine (protected by user's plan check in the route). */
export async function runRepoAudit(input: RepoAuditInput): Promise<RepoAuditResult> {
  const { owner, repo, requestedBranch, provider, onProgress } = input;
  const ownerObjectId = new mongoose.Types.ObjectId(input.userId);

  // 1. Resolve target branch (provider-agnostic: the adapter knows defaults).
  const repoInfo = await provider.fetchRepository(owner, repo);
  const targetBranch = requestedBranch || repoInfo.defaultBranch || "main";

  // 1b. Workspace binding (M4/M6): audits for registered repositories get
  // workspace/repository/provider stamped on so their issues can feed the
  // long-lived Finding lifecycle.
  const binding = await resolveRepoBinding(input.userId, owner, repo);

  await onProgress?.({ stage: "fetching", percent: 5, message: "Starting staged audit…" });

  // 2. Staged engine: discovery → classify → dependencies → secrets → static
  // → heuristics → ai-chunks → validation → fingerprinting (audit-engine.md).
  const engine = await runStagedAudit({
    owner,
    repo,
    branch: targetBranch,
    provider,
    userId: input.userId,
    onProgress,
  });

  // 3. Persist: fingerprint each finding ONCE with the same formula the engine
  // used internally so Finding/findingId lookups line up exactly. Repo-level
  // heuristics (".repo" pseudo-path) anchor to owner/repo instead.
  await onProgress?.({ stage: "verifying", percent: 90, message: "Saving audit results…" });
  const enriched = engine.findings.map(f => {
    const persistPath = f.filePath === ".repo" ? `${owner}/${repo}` : f.filePath;
    const fingerprint = computeFingerprint({
      filePath: persistPath,
      issueType: f.category,
      code: f.excerpt ?? null,
      description: f.description,
    });
    return { finding: f, persistPath, fingerprint };
  });

  const audit = await createAudit({
    userId: ownerObjectId,
    title: `Audit: ${repo}`,
    description: `Staged audit for ${owner}/${repo} @ ${targetBranch} — ${engine.scanSummary.filesDiscovered} files discovered, ${engine.findings.length} findings.`,
    status: "completed",
    priority: engine.findings.some(f => f.severity === "critical") ? "critical" : "medium",
    scope: "Global Repository Scan",
    branch: targetBranch,
    stages: engine.stages,
    scanSummary: engine.scanSummary,
    ...(binding
      ? {
          workspaceId: new mongoose.Types.ObjectId(binding.workspaceId),
          repositoryId: new mongoose.Types.ObjectId(binding.repositoryId),
          provider: binding.provider,
          commitSha: engine.headSha,
          auditType: "repo_full" as const,
        }
      : {}),
  });

  // 3b. Findings lifecycle (M4): upsert the run's findings into the long-lived
  // Finding collection — dedupe on insert, reopen on regression. Unbound
  // (legacy) audits keep their user-scoped shape with no Finding writes.
  let findings: RecordFindingsResult | null = null;
  const findingIdMap = new Map<string, string>();
  if (binding) {
    const rawFindings: RawFinding[] = enriched.map(e => ({
      category: e.finding.category,
      severity: normalizeSeverity(e.finding.severity),
      filePath: e.persistPath,
      lineStart: e.finding.lineStart,
      lineEnd: e.finding.lineEnd,
      excerpt: e.finding.excerpt,
      description: e.finding.description,
      recommendation: e.finding.recommendation,
      ruleId: e.finding.ruleId,
    }));
    if (rawFindings.length > 0) {
      findings = await recordFindingsForAudit({
        workspaceId: binding.workspaceId,
        repositoryId: binding.repositoryId,
        auditId: String(audit._id),
        findings: rawFindings,
      });
      const findingDocs = await Finding.find({
        repositoryId: binding.repositoryId,
        fingerprint: { $in: findings.fingerprints },
      })
        .select("_id fingerprint")
        .lean();
      for (const doc of findingDocs) {
        findingIdMap.set(doc.fingerprint, String(doc._id));
      }
      logger.info(
        { owner, repo, created: findings.created, updated: findings.updated, reopened: findings.reopened },
        "findings lifecycle updated by repo audit",
      );
    }
  }

  // 4. AuditItems — the report's rows (A-09: finally readable via UI).
  const itemIds: string[] = [];
  for (const e of enriched) {
    const findingId = findingIdMap.get(e.fingerprint);
    const item = await createAuditItem({
      auditId: audit._id,
      userId: ownerObjectId,
      label: e.finding.description,
      type: e.finding.category,
      value: e.persistPath,
      severity: normalizeSeverity(e.finding.severity),
      old_code: e.finding.excerpt ?? undefined,
      new_code: e.finding.recommendation ?? undefined,
      complianceStatus: "non_compliant",
      auditorNotes: `Rule: ${e.finding.ruleId} (source: ${e.finding.source}, confidence: ${e.finding.confidence.toFixed(2)})`,
      fingerprint: e.fingerprint,
      ...(findingId ? { findingId: new mongoose.Types.ObjectId(findingId) } : {}),
    });
    itemIds.push(String(item._id));
  }

  return {
    audit: audit as unknown as { _id: unknown; title: string; status: string; priority: string },
    issues: engine.findings.map(f => ({
      type: f.category,
      severity: f.severity,
      description: f.description,
      file: f.filePath,
      ...(f.recommendation ? { fix: { old_code: f.excerpt ?? "", new_code: f.recommendation } } : {}),
    })),
    auditId: String(audit._id),
    itemIds,
    branch: targetBranch,
    findings,
  };
}

// --- Fix application ------------------------------------------------------

export interface CodeLocation {
  /** Line number (1-based) of the first line of the matched snippet. */
  line: number;
  /** true when the file contains the snippet verbatim; false = whitespace-normalized match. */
  exact: boolean;
}

/**
 * Locates `oldCode` inside current file content: exact substring first, then
 * the same whitespace-flexible pattern applyReplacement uses. Returns null
 * when neither matches (the fix cannot be anchored to the live file).
 */
export function locateCode(content: string, oldCode: string): CodeLocation | null {
  if (!oldCode || !oldCode.trim()) return null;
  const exactIdx = content.indexOf(oldCode);
  if (exactIdx >= 0) {
    return { line: content.slice(0, exactIdx).split("\n").length, exact: true };
  }
  const escaped = oldCode.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/\s+/g, "\\s+");
  try {
    const regex = new RegExp(escaped);
    const match = regex.exec(content);
    if (match) {
      return { line: content.slice(0, match.index).split("\n").length, exact: false };
    }
  } catch {
    // malformed pattern — treat as not found
  }
  return null;
}

/** Whitespace-flexible single-replacing of old→new; returns null if no match. */
export function applyReplacement(currentContent: string, oldCode: string, newCode: string): string | null {
  if (currentContent.includes(oldCode)) {
    const next = currentContent.replace(oldCode, newCode);
    if (next !== currentContent) return next;
  }
  // normalized match
  const normalize = (s: string) => s.replace(/\r\n/g, "\n").trim();
  if (!normalize(currentContent).includes(normalize(oldCode))) return null;
  const escaped = oldCode.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/\s+/g, "\\s+");
  try {
    const regex = new RegExp(escaped, "g");
    const next = currentContent.replace(regex, newCode);
    return next !== currentContent ? next : null;
  } catch {
    return null;
  }
}

export async function checkBranchExists(owner: string, repo: string, ref: string, gh: GitHubClient): Promise<string> {
  const refData = await gh.get<{ object: { sha: string } }>(`/repos/${owner}/${repo}/git/ref/heads/${ref}`);
  return refData.object.sha;
}

// --- M7 safe-remediation helpers --------------------------------------------

/**
 * Branch-protection state via `GET …/branches/{ref}/protection`:
 * 200 → protected; 403 → protected but the token lacks admin rights to read
 * the payload (GitHub's real behavior); 404 → unprotected; anything else
 * (network oddities) → unknown. The fix flow NEVER bypasses protection — a
 * protected target branch is fine (PRs are the write path) and a 403 on any
 * mutation is surfaced as an explicit denial instead of a raw 500.
 */
export async function describeBranchProtection(owner: string, repo: string, ref: string, gh: GitHubClient): Promise<BranchProtectionState> {
  try {
    await gh.get(`/repos/${owner}/${repo}/branches/${encodeURIComponent(ref)}/protection`);
    return "protected";
  } catch (err) {
    if (err instanceof GitHubApiError) {
      if (err.status === 403) return "protected";
      if (err.status === 404) return "unprotected";
    }
    logger.debug({ err: (err as Error).message }, "branch protection lookup inconclusive");
    return "unknown";
  }
}

function headShaInfo(current: string, audited?: string | null): HeadShaInfo {
  const auditedSha = audited?.trim() || null;
  return { audited: auditedSha, current, stale: !!auditedSha && auditedSha !== current };
}

function isForbiddenWrite(err: unknown): err is GitHubApiError {
  return err instanceof GitHubApiError && err.status === 403;
}

/** Explicit denial path (M7): GitHub refused a mutation — say WHY, plainly. */
function deniedByProtection(err: unknown, action: string): AppError {
  const detail = err instanceof Error ? err.message : "unknown GitHub error";
  return AppError.badRequest(
    `Denied by branch protection or repository rules while trying to ${action}: ${detail}. ` +
      "AuditPilot never bypasses branch protection — adjust the rules or apply this fix manually.",
  );
}

/**
 * `Rule: <id> (source: <scanner|ai>, confidence: 0.95)` → parsed ref, or null.
 * This is the string the M6 engine stamps on every AuditItem, so parsing it
 * (instead of adding a column) keeps one source of truth.
 */
export function parseAuditorRule(notes: string | null | undefined): { ruleId: string; source: string } | null {
  const m = /Rule:\s*([A-Za-z0-9._-]+)\s*\(source:\s*([a-z]+)\s*[,)]/.exec(notes ?? "");
  return m ? { ruleId: m[1], source: m[2] } : null;
}

function issueFilePath(issue: AuditIssue): string | null {
  return (
    (typeof issue.file === "string" ? issue.file : null) ||
    (typeof issue.file_path === "string" ? issue.file_path : null) ||
    (typeof issue.path === "string" ? issue.path : null) ||
    (typeof issue.value === "string" ? issue.value : null) ||
    null
  );
}

/** Fresh RegExp per test — registry rules are /g and carry lastIndex state. */
function ruleStillPresent(ruleId: string, content: string): boolean {
  const rule = contentRuleById(ruleId);
  if (!rule) return false;
  const re = new RegExp(rule.pattern.source, rule.pattern.flags);
  re.lastIndex = 0;
  try {
    return re.test(content);
  } catch {
    return false;
  }
}

export function summarizeVerification(rows: FixVerificationRow[]): FixVerification {
  const checked = rows.length;
  const confirmed = rows.filter(r => r.status === "verified").length;
  const stillPresent = rows.filter(r => r.status === "still-present").length;
  const manual = rows.filter(r => r.status === "manual").length;
  // No rows → manual (nothing was checkable). Any still-present row → the fix
  // is applied but the rule evidence says the pattern survived → partial.
  const status: FixVerification["status"] =
    checked === 0 ? "manual" : stillPresent > 0 ? "partial" : manual > 0 ? "manual" : "verified";
  return { status, checked, confirmed, stillPresent, manual, rows: rows.slice(0, 50) };
}

/** Item identity for finding linkage — tolerant, never throws. */
async function itemIdentity(itemId: string): Promise<{ fingerprint?: string | null; findingId?: string | null }> {
  if (!mongoose.isValidObjectId(itemId)) return {};
  try {
    const item = (await AuditItem.findById(itemId)
      .select("fingerprint findingId")
      .lean()) as AuditItemDocument | null;
    if (!item) return {};
    return { fingerprint: item.fingerprint ?? null, findingId: item.findingId ? String(item.findingId) : null };
  } catch (err) {
    logger.debug({ err: (err as Error).message }, "fix linkage: audit item lookup failed");
    return {};
  }
}

/**
 * M7 finding linkage (best-effort, runs AFTER the PR exists — a linkage
 * failure must never fail a fix the user already approved):
 * 1. resolve the GitHub repository mirror by owner/repo;
 * 2. upsert a PullRequest row (the mirror every workspace surface reads);
 * 3. move matching Findings open→in_progress (never downgrading fixed/
 *    ignored/accepted_risk) and link the PR row into relatedPullRequests.
 */
export async function linkFixPrToFindings(input: {
  owner: string;
  repo: string;
  prNumber: number;
  prUrl: string;
  branch: string;
  baseBranch: string;
  title: string;
  identities: Array<{ fingerprint?: string | null; findingId?: string | null }>;
}): Promise<FixFindingLinkage | null> {
  const candidates = input.identities.filter(i => !!i.fingerprint || !!i.findingId);
  if (candidates.length === 0) return null;

  const mirror = await Repository.findOne({
    provider: "github",
    "ownerLabels.account": input.owner,
    name: input.repo,
    syncState: { $ne: "removed" },
  })
    .select("_id workspaceId")
    .lean();
  if (!mirror) return null;

  const fps = Array.from(new Set(candidates.map(c => c.fingerprint).filter((f): f is string => !!f)));
  const findingIds = Array.from(
    new Set(candidates.map(c => c.findingId).filter((f): f is string => !!f && mongoose.isValidObjectId(f))),
  ).map(id => new mongoose.Types.ObjectId(id));
  const orClause = [
    ...(fps.length ? [{ fingerprint: { $in: fps } }] : []),
    ...(findingIds.length ? [{ _id: { $in: findingIds } }] : []),
  ];
  if (orClause.length === 0) return { attempted: candidates.length, linked: 0, repositoryId: String(mirror._id) };

  const docs = (await Finding.find({ repositoryId: mirror._id, $or: orClause })
    .select("_id status")
    .lean()) as unknown as Array<{ _id: mongoose.Types.ObjectId; status: string }>;
  if (docs.length === 0) return { attempted: candidates.length, linked: 0, repositoryId: String(mirror._id) };

  const prRow = await PullRequest.findOneAndUpdate(
    { repositoryId: mirror._id, provider: "github", number: input.prNumber },
    {
      $setOnInsert: {
        workspaceId: mirror.workspaceId,
        repositoryId: mirror._id,
        provider: "github",
        number: input.prNumber,
        title: input.title,
        author: { login: "auditpilot" },
        sourceBranch: input.branch,
        destinationBranch: input.baseBranch,
        state: "open",
        isDraft: false,
        url: input.prUrl,
      },
    },
    { upsert: true, returnDocument: "after", setDefaultsOnInsert: true },
  );

  const allIds = docs.map(d => d._id);
  const stillOpenIds = docs.filter(d => d.status === "open" || d.status === "reopened").map(d => d._id);

  // Open/reopened → in_progress (a fix is being reviewed); others keep their
  // lifecycle but still get the PR link.
  if (stillOpenIds.length) {
    await Finding.bulkWrite([
      {
        updateMany: {
          filter: { _id: { $in: stillOpenIds } },
          update: {
            $set: { status: "in_progress" },
            $addToSet: { relatedPullRequests: prRow._id },
          },
        },
      },
    ]);
  }
  await Finding.bulkWrite([
    {
      updateMany: {
        filter: { _id: { $in: allIds }, status: { $nin: ["open", "reopened"] } },
        update: { $addToSet: { relatedPullRequests: prRow._id } },
      },
    },
  ]);

  // After both writes every matched doc carries the PR link; the count is
  // findings-linked, not mutations-performed ($addToSet is idempotent).
  return { attempted: candidates.length, linked: docs.length, repositoryId: String(mirror._id) };
}


/**
 * Derives the fix-branch suffix from a PR title so the branch itself is
 * descriptive (`auditpilot-fix-security-patch-for-voting` instead of
 * `auditpilot-fix-1772297270476`). Anything outside [a-z0-9] collapses to a
 * single dash; a title with no usable characters falls back to "fixes".
 */
export function slugifyBranchTitle(title: string): string {
  const slug = (title || "")
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 60)
    .replace(/-+$/g, "");
  return slug || "fixes";
}

async function refExists(owner: string, repo: string, ref: string, gh: GitHubClient): Promise<boolean> {
  try {
    await checkBranchExists(owner, repo, ref, gh);
    return true;
  } catch (err) {
    // A genuine 404 means the ref is free; anything else is a real failure we
    // must not swallow (rate limits, network errors…).
    if (err instanceof GitHubApiError && err.status === 404) return false;
    throw err;
  }
}

/**
 * `auditpilot-fix-<slug(title)>` with collision handling — an already-existing
 * branch (e.g. the same title reused) gets `-2`, `-3`, … appended so branch
 * creation can never hard-fail on a duplicate name.
 */
export async function uniqueFixBranchName(owner: string, repo: string, prTitle: string, gh: GitHubClient): Promise<string> {
  const base = `auditpilot-fix-${slugifyBranchTitle(prTitle)}`;
  if (!(await refExists(owner, repo, base, gh))) return base;
  for (let n = 2; n <= 25; n++) {
    const candidate = `${base}-${n}`;
    if (!(await refExists(owner, repo, candidate, gh))) return candidate;
  }
  return `${base}-${Date.now()}`;
}

export interface ApplyFixInput {
  owner: string;
  repo: string;
  targetBranch: string;
  issues: AuditIssue[];
  /** PR title — ALSO seeds the branch name (`auditpilot-fix-<slug(title)>`). */
  title?: string;
  /** PR description composed in the review UI; falls back to a stats summary. */
  description?: string;
  /** The commit the audit ran against — enables M7 stale-head detection. */
  auditedCommitSha?: string | null;
  gh: GitHubClient;
}

export type BranchProtectionState = "protected" | "unprotected" | "unknown";

export interface HeadShaInfo {
  /** Commit the audit was produced from (null when unknown). */
  audited: string | null;
  /** Branch head right now. */
  current: string;
  /** True when the branch moved since the audit — anchors are still
   * revalidated per-file, but the user deserves the warning. */
  stale: boolean;
}

export type VerificationStatus = "verified" | "still-present" | "manual";

export interface FixVerificationRow {
  file: string;
  ruleId: string | null;
  status: VerificationStatus;
  reason?: string;
}

/**
 * M7 verification evidence. `status` only reads "verified" when every
 * re-checkable rule was re-run against the PATCHED file text and no longer
 * matches; anything else is honestly partial or manual.
 */
export interface FixVerification {
  status: "verified" | "partial" | "manual";
  checked: number;
  confirmed: number;
  stillPresent: number;
  manual: number;
  rows: FixVerificationRow[];
}

/** M7 finding linkage — null when the payload carried no item identity. */
export interface FixFindingLinkage {
  attempted: number;
  linked: number;
  repositoryId: string | null;
}

export interface ApplyFixResult {
  prUrl: string;
  prNumber: number;
  branch: string;
  modifiedFiles: number;
  appliedIssues: number;
  /** Issues that could not be anchored to a file, with reasons (A-25). */
  skipped: Array<{ file: string; reason: string }>;
  /** True when ANY issue/file was skipped or verification found leftovers. */
  partial: boolean;
  headSha: HeadShaInfo;
  targetBranchProtection: BranchProtectionState;
  verification: FixVerification;
  /** null = no item identity in the payload / no repository mirror. */
  findingsLinked: number | null;
}

/** Bounded snapshot of current file content for the review UI. */
const MAX_PREVIEW_LINES = 1500;

export interface FixPreviewResult {
  auditId: string;
  /** Branch the preview (and the PR) is based on. */
  branch: string;
  /** path → bounded current content. */
  files: Record<string, { content: string; truncated: boolean; totalLines: number }>;
  /** M7 stale detection — omitted only when the head SHA is unknowable. */
  headSha?: HeadShaInfo;
  items: Array<{
    itemId: string;
    label: string;
    type: string;
    severity: string;
    file: string | null;
    oldCode: string | null;
    newCode: string | null;
    /** null = snippet not found in the current file / file unreadable. */
    match: { line: number; exact: boolean } | null;
  }>;
}

/**
 * Builds per-item REAL current-code context for the fix-review UI — the UI
 * always shows the live file content, never the AI's stale quote. Each
 * unique file is fetched once; content is capped so big repositories don't
 * blow up the payload.
 */
export async function buildFixPreview(input: {
  owner: string;
  repo: string;
  auditId: string;
  targetBranch: string;
  items: Array<Record<string, unknown>>;
  /** The commit the audit ran against — enables M7 stale-head detection. */
  auditedCommitSha?: string | null;
  gh: GitHubClient;
}): Promise<FixPreviewResult> {
  const { owner, repo, auditId, targetBranch, items, gh } = input;

  let headSha: HeadShaInfo | undefined;
  try {
    const currentSha = await checkBranchExists(owner, repo, targetBranch, gh);
    headSha = headShaInfo(currentSha, input.auditedCommitSha);
  } catch (err) {
    logger.debug({ err: (err as Error).message }, "fix preview: head SHA lookup failed — stale state unknown");
  }

  // Repo tree ONCE — used to validate/repair the AI's file hints so a bogus
  // hint ("Root", a bare basename…) never gets treated as a real path.
  let treePaths: string[] = [];
  try {
    const treeData = await gh.get<{ tree: { type: string; path: string }[] }>(
      `/repos/${owner}/${repo}/git/trees/${targetBranch}?recursive=1`,
    );
    treePaths = (treeData.tree || []).filter(f => f.type === "blob").map(f => f.path);
  } catch (err) {
    logger.warn({ err: (err as Error).message }, "fix preview: tree fetch failed — hints used unvalidated");
  }

  const fileToPath = (item: Record<string, unknown>): string | null => {
    const raw =
      (typeof item.value === "string" ? item.value.trim() : "") ||
      (typeof item.file === "string" ? item.file.trim() : "");
    const resolved = resolveFilePath(raw, treePaths);
    if (resolved) return resolved;
    // No tree available (fetch failed): accept a hint only when it already
    // looks like a real path — never a placeholder like "Root".
    const looksLikePath = /^[.\w\-/]+\.[A-Za-z0-9]{1,8}$/.test(raw.replace(/\\/g, "/").replace(/^[./]+/, ""));
    if (!treePaths.length && raw.length > 2 && !/^root$/i.test(raw) && looksLikePath) {
      return raw.replace(/\\/g, "/").replace(/^[./]+/, "");
    }
    return null;
  };

  // Unique RESOLVED file paths across all items
  const paths = Array.from(new Set(items.map(fileToPath).filter((p): p is string => !!p)));

  // Fetch each referenced file once
  const contents = new Map<string, string>();
  for (const p of paths) {
    try {
      const fileData = await gh.get<{ content: string }>(
        `/repos/${owner}/${repo}/contents/${p}?ref=${encodeURIComponent(targetBranch)}`,
      );
      contents.set(p, Buffer.from(fileData.content, "base64").toString("utf-8"));
    } catch {
      // unreadable file — item renders with match: null (no usable anchor)
      contents.set(p, "");
    }
  }

  const files: FixPreviewResult["files"] = {};
  for (const [p, content] of Array.from(contents.entries())) {
    if (!content) continue; // a path that 404'd must not appear as an empty file entry
    const normalized = content.replace(/\r\n/g, "\n");
    const totalLines = normalized.split("\n").length;
    const lines = normalized.split("\n");
    files[p] = {
      content: lines.slice(0, MAX_PREVIEW_LINES).join("\n"),
      truncated: totalLines > MAX_PREVIEW_LINES,
      totalLines,
    };
  }

  return {
    auditId,
    branch: targetBranch,
    files,
    ...(headSha ? { headSha } : {}),
    items: items.map(item => {
      const filePath = fileToPath(item);
      const label = typeof item.label === "string" ? item.label : "Issue";
      const oldCode = typeof item.old_code === "string" ? item.old_code : null;
      const newCode = typeof item.new_code === "string" ? item.new_code : null;
      const content = filePath ? contents.get(filePath) ?? "" : "";
      let match = oldCode ? locateCode(content, oldCode) : null;
      let anchoredOldCode = oldCode;

      // Recovery at query time: items that never got code anchors (label-only
      // AI output) are token-scanned against the content we just fetched so
      // the edit view can pin a real line. Never fabricate: recovery returns
      // null when the label has no code-searchable tokens.
      if ((!match || !anchoredOldCode) && filePath && content) {
        const recovered = recoverAnchor(label, filePath, new Map([[filePath, content]]));
        if (recovered) {
          if (!anchoredOldCode) anchoredOldCode = recovered.oldCode;
          match = { line: recovered.line, exact: false };
        }
      }

      return {
        itemId: String(item._id),
        label,
        type: typeof item.type === "string" ? item.type : "issue",
        severity: typeof item.severity === "string" ? item.severity : "medium",
        file: filePath,
        oldCode: anchoredOldCode,
        newCode,
        match,
      };
    }),
  };
}

export async function applyFixesAndCreatePR(input: ApplyFixInput): Promise<ApplyFixResult> {
  const { owner, repo, targetBranch, issues, title, description, gh } = input;

  const baseSha = await checkBranchExists(owner, repo, targetBranch, gh);

  // M7 stale-head detection: anchors are revalidated per file below no matter
  // what — the flag just tells the user (and the PR body) the branch moved
  // since the audit produced these findings.
  const headSha = headShaInfo(baseSha, input.auditedCommitSha);
  // M7 protected-branch respect: the target branch is only ever the PR BASE —
  // commits land on a fresh auditpilot-fix branch. The state is surfaced
  // honestly, and any GitHub refusal becomes an explicit denial.
  const protection = await describeBranchProtection(owner, repo, targetBranch, gh);

  // Branch is named AFTER the PR title so every GitHub side-tab is readable
  // (`auditpilot-fix-<slug(title)>` instead of a timestamp).
  const prTitle = title?.trim() || "AuditPilot: Fix security and performance issues";
  const newBranchName = await uniqueFixBranchName(owner, repo, prTitle, gh);
  try {
    await gh.post(`/repos/${owner}/${repo}/git/refs`, {
      ref: `refs/heads/${newBranchName}`,
      sha: baseSha,
    });
  } catch (err) {
    if (isForbiddenWrite(err)) throw deniedByProtection(err, `create the fix branch "${newBranchName}"`);
    throw err;
  }

  // Group issues by file: read each file ONCE, apply all its substitutions
  // cumulatively, then make a SINGLE commit per changed file (instead of one
  // commit per issue).
  const perFile = new Map<string, { content: string; sha: string }>();
  const changed = new Set<string>();
  const skipped: Array<{ file: string; reason: string }> = [];
  /** Issues that actually landed — feeds verification + finding linkage. */
  const applied: Array<{
    file: string;
    ruleId: string | null;
    fingerprint?: string | null;
    findingId?: string | null;
  }> = [];

  for (const issue of issues) {
    const oldCode = issue.fix?.old_code || (issue.old_code as string);
    const newCode = issue.fix?.new_code || (issue.new_code as string);
    const filePath = issueFilePath(issue);
    if (!oldCode || !newCode || !filePath) {
      skipped.push({ file: filePath || "?", reason: "incomplete fix data — missing old/new code or file path" });
      continue;
    }

    let ctx = perFile.get(filePath);
    if (!ctx) {
      try {
        const fileData = await gh.get<{ content: string; sha: string }>(
          `/repos/${owner}/${repo}/contents/${filePath}?ref=${newBranchName}`,
        );
        ctx = {
          content: Buffer.from(fileData.content, "base64").toString("utf-8"),
          sha: fileData.sha,
        };
        perFile.set(filePath, ctx);
      } catch {
        skipped.push({ file: filePath, reason: "file not found on the target branch" });
        continue;
      }
    }

    const next = applyReplacement(ctx.content, oldCode, newCode);
    if (!next) {
      skipped.push({
        file: filePath,
        reason: "the issue's quoted code no longer matches the current file (version or whitespace drift)",
      });
      continue;
    }
    ctx.content = next;
    changed.add(filePath);

    const parsed = parseAuditorRule((issue.auditorNotes as string) ?? null);
    const fromItem = issue.itemId ? await itemIdentity(String(issue.itemId)) : {};
    applied.push({
      file: filePath,
      ruleId: (typeof issue.ruleId === "string" ? issue.ruleId : null) ?? parsed?.ruleId ?? null,
      fingerprint: typeof issue.fingerprint === "string" ? issue.fingerprint : fromItem.fingerprint ?? null,
      findingId: typeof issue.findingId === "string" ? issue.findingId : fromItem.findingId ?? null,
    });
  }

  let modifiedFilesCount = 0;
  const committedFiles = new Set<string>();
  for (const filePath of Array.from(changed)) {
    const ctx = perFile.get(filePath)!;
    try {
      await gh.put(`/repos/${owner}/${repo}/contents/${filePath}`, {
        message: `AuditPilot: apply fixes in ${filePath}`,
        content: Buffer.from(ctx.content).toString("base64"),
        sha: ctx.sha,
        branch: newBranchName,
      });
      modifiedFilesCount++;
      committedFiles.add(filePath);
    } catch (err) {
      if (isForbiddenWrite(err)) throw deniedByProtection(err, `commit to "${newBranchName}"`);
      skipped.push({ file: filePath, reason: `commit failed: ${(err as Error).message}` });
    }
  }

  const appliedIssues = issues.length - skipped.length;
  if (modifiedFilesCount === 0) {
    throw AppError.badRequest(
      "No changes could be applied — none of the issue snippets matched the current files. Review and edit the fixes, or refresh the preview (the repository may have moved on).",
      skipped,
    );
  }

  // M7 verification: re-run each applied scanner rule against the PATCHED
  // file text. AI/OSV/heuristics findings have no deterministic pattern to
  // re-check and are honestly marked manual — never silently "verified".
  const verificationRows: FixVerificationRow[] = applied.map(a => {
    if (a.ruleId && contentRuleById(a.ruleId)) {
      const finalContent = perFile.get(a.file)?.content ?? "";
      return ruleStillPresent(a.ruleId, finalContent)
        ? {
            file: a.file,
            ruleId: a.ruleId,
            status: "still-present",
            reason: "the rule pattern still appears in the patched file — inspect before merging",
          }
        : { file: a.file, ruleId: a.ruleId, status: "verified" };
    }
    return {
      file: a.file,
      ruleId: a.ruleId,
      status: "manual",
      reason: a.ruleId ? "rule is not re-verifiable against file text" : "no deterministic rule recorded for this issue",
    };
  });
  const verification = summarizeVerification(verificationRows);

  const stats = [
    `**Applied:** ${appliedIssues} issue(s) across ${modifiedFilesCount} file(s)`,
    ...(skipped.length
      ? ["", `**Skipped (${skipped.length}):**`, ...skipped.slice(0, 15).map(s => `- \`${s.file}\` — ${s.reason}`)]
      : []),
    "",
    `**Verification:** ${verification.confirmed}/${verification.checked} applied fixes re-checked against the patched files`,
    ...(verification.stillPresent
      ? [
          `⚠ ${verification.stillPresent} fix(es) did NOT clear their rule — the pattern is still present:`,
          ...verification.rows
            .filter(r => r.status === "still-present")
            .slice(0, 15)
            .map(r => `- \`${r.file}\` (${r.ruleId}) — ${r.reason}`),
        ]
      : []),
    ...(verification.manual ? [`ℹ ${verification.manual} fix(es) need manual review (no deterministic re-check available).`] : []),
    ...(headSha.stale ? [`⚠ The branch moved since the audit (\`${input.auditedCommitSha}\` → \`${headSha.current}\`); every anchor was revalidated at apply time.`] : []),
    ...(protection === "protected" ? [`ℹ Target branch \`${targetBranch}\` is protected — merge requires review, as intended.`] : []),
  ];
  let createdPR: { html_url: string; number: number };
  try {
    createdPR = await gh.post<{ html_url: string; number: number }>(`/repos/${owner}/${repo}/pulls`, {
      title: prTitle,
      body: [
        description?.trim() || "This PR applies automated fixes for issues identified during the AI audit.",
        "",
        "---",
        "",
        ...stats,
      ].join("\n"),
      head: newBranchName,
      base: targetBranch,
    });
  } catch (err) {
    if (isForbiddenWrite(err)) throw deniedByProtection(err, "open the pull request");
    throw err;
  }

  // M7 finding linkage — strictly after the PR exists; failure never fails
  // the fix the user already approved.
  let linkage: FixFindingLinkage | null = null;
  try {
    linkage = await linkFixPrToFindings({
      owner,
      repo,
      prNumber: createdPR.number,
      prUrl: createdPR.html_url,
      branch: newBranchName,
      baseBranch: targetBranch,
      title: prTitle,
      identities: applied,
    });
  } catch (err) {
    logger.warn({ err: (err as Error).message }, "fix PR finding linkage failed (PR already created)");
  }

  return {
    prUrl: createdPR.html_url,
    prNumber: createdPR.number,
    branch: newBranchName,
    modifiedFiles: modifiedFilesCount,
    appliedIssues,
    skipped,
    partial: skipped.length > 0 || verification.status === "partial",
    headSha,
    targetBranchProtection: protection,
    verification,
    findingsLinked: linkage ? linkage.linked : null,
  };
}

export interface ApplyContentsInput {
  owner: string;
  repo: string;
  targetBranch: string;
  /** path → FULL new file content (UTF-8) produced by the review/edit UI. */
  files: Record<string, string>;
  /** PR title — ALSO seeds the branch name (`auditpilot-fix-<slug(title)>`). */
  title?: string;
  /** PR description composed in the review UI; falls back to a stats summary. */
  description?: string;
  /** The commit the audit ran against — enables M7 stale-head detection. */
  auditedCommitSha?: string | null;
  gh: GitHubClient;
}

/**
 * Commits user-reviewed FULL file contents to a fresh branch and opens a PR.
 * Unlike applyFixesAndCreatePR (old→new snippet substitution), this accepts
 * whole files exactly as the user left them in the edit UI — insertions,
 * deletions and rewrites are all preserved verbatim.
 */
export async function applyEditedContentsAndCreatePR(input: ApplyContentsInput): Promise<ApplyFixResult> {
  const { owner, repo, targetBranch, files, title, description, gh } = input;

  const entries = Object.entries(files).filter(([path]) => path && typeof files[path] === "string");
  if (entries.length === 0) {
    throw AppError.badRequest("files (path → content) must contain at least one edited file");
  }

  const baseSha = await checkBranchExists(owner, repo, targetBranch, gh);
  const headSha = headShaInfo(baseSha, input.auditedCommitSha);
  const protection = await describeBranchProtection(owner, repo, targetBranch, gh);

  // Branch is named AFTER the PR title so it is identifiable at a glance
  // (`auditpilot-fix-<slug(title)>` instead of `auditpilot-fix-<timestamp>`).
  const prTitle = title?.trim() || "AuditPilot: Apply reviewed code fixes";
  const newBranchName = await uniqueFixBranchName(owner, repo, prTitle, gh);
  try {
    await gh.post(`/repos/${owner}/${repo}/git/refs`, {
      ref: `refs/heads/${newBranchName}`,
      sha: baseSha,
    });
  } catch (err) {
    if (isForbiddenWrite(err)) throw deniedByProtection(err, `create the fix branch "${newBranchName}"`);
    throw err;
  }

  const skipped: Array<{ file: string; reason: string }> = [];
  let committed = 0;
  for (const [filePath, content] of entries) {
    try {
      const fileData = await gh.get<{ sha: string }>(
        `/repos/${owner}/${repo}/contents/${filePath}?ref=${newBranchName}`,
      );
      await gh.put(`/repos/${owner}/${repo}/contents/${filePath}`, {
        message: `AuditPilot: apply reviewed edits in ${filePath}`,
        content: Buffer.from(content).toString("base64"),
        sha: fileData.sha,
        branch: newBranchName,
      });
      committed++;
    } catch (err) {
      if (isForbiddenWrite(err)) throw deniedByProtection(err, `commit "${filePath}" to "${newBranchName}"`);
      skipped.push({ file: filePath, reason: `commit failed: ${(err as Error).message}` });
    }
  }

  if (committed === 0) {
    throw AppError.badRequest(
      "No edited files could be committed to the fix branch.",
      skipped,
    );
  }

  // M7: user-authored full-file content has no old→new anchor to re-check —
  // the honest verification answer is "manual", never a fabricated pass.
  const verification = summarizeVerification([]);

  const stats = [
    `**Updated:** ${committed} file(s)`,
    ...(skipped.length
      ? ["", `**Skipped (${skipped.length}):**`, ...skipped.slice(0, 15).map(s => `- \`${s.file}\` — ${s.reason}`)]
      : []),
    "",
    "**Verification:** reviewed by you before commit — no automated re-check runs on free-form edits.",
    ...(headSha.stale ? [`⚠ The branch moved since the audit (\`${input.auditedCommitSha}\` → \`${headSha.current}\`).`] : []),
    ...(protection === "protected" ? [`ℹ Target branch \`${targetBranch}\` is protected — merge requires review, as intended.`] : []),
  ];
  let createdPR: { html_url: string; number: number };
  try {
    createdPR = await gh.post<{ html_url: string; number: number }>(`/repos/${owner}/${repo}/pulls`, {
      title: prTitle,
      body: [
        description?.trim() || "This PR applies code fixes reviewed and edited in AuditPilot.",
        "",
        "---",
        "",
        ...stats,
      ].join("\n"),
      head: newBranchName,
      base: targetBranch,
    });
  } catch (err) {
    if (isForbiddenWrite(err)) throw deniedByProtection(err, "open the pull request");
    throw err;
  }

  return {
    prUrl: createdPR.html_url,
    prNumber: createdPR.number,
    branch: newBranchName,
    modifiedFiles: committed,
    appliedIssues: committed,
    skipped,
    partial: skipped.length > 0,
    headSha,
    targetBranchProtection: protection,
    verification,
    findingsLinked: null,
  };
}
