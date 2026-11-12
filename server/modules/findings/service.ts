import mongoose from "mongoose";
import { z } from "zod";
import { Finding, type FindingCategory, type FindingDocument, type FindingSeverity, type FindingStatus } from "../../models/Finding";
import { Audit, type AuditDocument } from "../../models/Audit";
import { AuditItem } from "../../models/AuditItem";
import { AppError } from "../../middleware/errorHandler";
import { computeFingerprint } from "./fingerprint";

const idSchema = z.string().regex(/^[a-f0-9]{24}$/i, "Invalid id");

/**
 * Findings lifecycle (M4, target-architecture §5 + database-design.md §3):
 * the long-lived issue rows live behind the fingerprint spine so the same
 * problem detected by two audits is ONE row that gets `lastDetectedAt`
 * bumped — not a duplicate.
 */

const OPEN_STATUSES: FindingStatus[] = ["open", "in_progress", "reopened"];
const RESOLVED_STATUSES: FindingStatus[] = ["fixed", "verified"];

/** Weighted load per severity — the only knob of the health score (published formula). */
export const SEVERITY_WEIGHT: Record<FindingSeverity, number> = {
  critical: 8,
  high: 4,
  medium: 2,
  low: 1,
};

/** Weighted open load at which the health score reaches 0. */
export const HEALTH_SATURATION = 24;

/** Health data older than this many days is flagged stale (missing data ≠ healthy). */
export const HEALTH_STALE_DAYS = 30;

export interface RawFinding {
  category: FindingCategory;
  severity: FindingSeverity;
  filePath: string;
  lineStart?: number | null;
  lineEnd?: number | null;
  excerpt?: string | null;
  description: string;
  recommendation?: string | null;
  ruleId?: string | null;
  confidence?: number;
}

export interface RecordFindingsInput {
  workspaceId: string;
  repositoryId: string;
  auditId: string;
  findings: RawFinding[];
}

export interface RecordFindingsResult {
  total: number;
  created: number;
  updated: number;
  reopened: number;
  /** detections on accepted_risk/ignored findings — seen, but lifecycle untouched */
  suppressed: number;
  fingerprints: string[];
}

/**
 * Upserts one audit run's issues into the long-lived Finding collection.
 *
 * Lifecycle rules per (repositoryId, fingerprint):
 * - unseen        → create (status open, firstDetectedAt = lastDetectedAt = now)
 * - open/in_progress/reopened → lastDetectedAt + auditId updated (still open)
 * - fixed/verified→ REOPENED: status reopened, resolvedAt cleared, regression
 *                   flag set, regressionCount incremented (it came back after
 *                   being fixed — the classic regression signal)
 * - accepted_risk/ignored → timestamps bumped only; the human's decision stands
 */
export async function recordFindingsForAudit(input: RecordFindingsInput): Promise<RecordFindingsResult> {
  const result: RecordFindingsResult = {
    total: 0,
    created: 0,
    updated: 0,
    reopened: 0,
    suppressed: 0,
    fingerprints: [],
  };
  if (!idSchema.safeParse(input.repositoryId).success || !idSchema.safeParse(input.auditId).success) {
    throw AppError.badRequest("repositoryId and auditId are required");
  }
  const auditId = new mongoose.Types.ObjectId(input.auditId);
  const now = new Date();

  // Collapse duplicates within one run: same fingerprint = same row, once.
  const unique = new Map<string, { raw: RawFinding; fingerprint: string }>();
  for (const raw of input.findings) {
    if (!raw.filePath || !raw.description) continue;
    const fingerprint = computeFingerprint({
      filePath: raw.filePath,
      issueType: raw.category,
      code: raw.excerpt,
      description: raw.description,
    });
    if (!unique.has(fingerprint)) unique.set(fingerprint, { raw, fingerprint });
  }
  result.total = unique.size;

  for (const [fingerprint, entry] of Array.from(unique)) {
    const raw = entry.raw;
    const existing = await Finding.findOne({ repositoryId: input.repositoryId, fingerprint });
    if (!existing) {
      try {
        await Finding.create({
          workspaceId: input.workspaceId,
          repositoryId: input.repositoryId,
          auditId,
          fingerprint,
          ruleId: raw.ruleId ?? null,
          severity: raw.severity,
          category: raw.category,
          confidence: raw.confidence ?? 0.5,
          filePath: raw.filePath,
          lineStart: raw.lineStart ?? null,
          lineEnd: raw.lineEnd ?? null,
          evidence: { excerpt: raw.excerpt ?? null },
          description: raw.description,
          recommendation: raw.recommendation ?? null,
          status: "open",
          firstDetectedAt: now,
          lastDetectedAt: now,
        });
        result.created += 1;
        result.fingerprints.push(fingerprint);
        continue;
      } catch (err) {
        // Lost a create race against a concurrent audit → fall through to the
        // update path instead of failing the whole run (unique index does the
        // "cannot happen twice" enforcement).
        if ((err as { code?: number }).code !== 11000) throw err;
        return recordFindingsForAudit(input);
      }
    }

    const status = existing.status;
    const patch: Record<string, unknown> = { lastDetectedAt: now, auditId };
    if (status === "open" || status === "reopened") {
      result.updated += 1;
    } else if (status === "in_progress") {
      // A human is working on it — keep their status, just record the sighting.
      result.updated += 1;
    } else if (RESOLVED_STATUSES.includes(status)) {
      patch.status = "reopened";
      patch.resolvedAt = null;
      patch.regression = true;
      patch.$inc = { regressionCount: 1 };
      result.reopened += 1;
    } else {
      // accepted_risk / ignored — bump visibility timestamps, keep the call.
      result.suppressed += 1;
    }
    await Finding.updateOne({ _id: existing._id }, patch);
    result.fingerprints.push(fingerprint);
  }

  return result;
}

export interface FindingsPage {
  findings: Array<Record<string, unknown>>;
  total: number;
  counts: Record<FindingStatus | "all", number>;
}

const SEVERITY_RANK: Record<FindingSeverity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

/** Severity-first page of findings for a repository (bounded — volume is small). */
export async function listFindings(params: {
  workspaceId: string;
  repositoryId: string;
  status?: string | null;
  severity?: string | null;
  limit?: number;
  skip?: number;
}): Promise<FindingsPage> {
  const filter: Record<string, unknown> = {
    workspaceId: params.workspaceId,
    repositoryId: params.repositoryId,
  };
  if (params.status && params.status !== "all") filter.status = params.status;
  if (params.severity) filter.severity = params.severity;

  const MAX_FETCH = 500;
  const docs = await Finding.find(filter)
    .sort({ lastDetectedAt: -1 })
    .limit(MAX_FETCH)
    .lean();

  const sorted = [...(docs as unknown as FindingDocument[])].sort(
    (a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || b.lastDetectedAt.getTime() - a.lastDetectedAt.getTime(),
  );

  const statuses: (FindingStatus | "all")[] = [
    "all", "open", "in_progress", "fixed", "verified", "accepted_risk", "ignored", "reopened",
  ];
  const baseFilter = { workspaceId: params.workspaceId, repositoryId: params.repositoryId };
  const countPairs = await Promise.all(
    statuses.map(async status => {
      const query = status === "all" ? baseFilter : { ...baseFilter, status };
      const value = await Finding.countDocuments(query);
      return [status, value] as const;
    }),
  );

  const skip = params.skip ?? 0;
  const limit = params.limit ?? 50;
  return {
    findings: sorted.slice(skip, skip + limit) as unknown as Array<Record<string, unknown>>,
    total: sorted.length,
    counts: Object.fromEntries(countPairs) as Record<FindingStatus | "all", number>,
  };
}

/**
 * Health score (PUBLISHED FORMULA — keep this doc in sync with roadmap.md):
 *
 *   weightedOpen = Σ SEVERITY_WEIGHT[severity] over findings whose status is
 *                  open | in_progress | reopened        (critical 8, high 4,
 *                                                       medium 2, low 1)
 *   score        = clamp(round(100 − 100 · weightedOpen / HEALTH_SATURATION), 0, 100)
 *                  (saturation = 24 weighted points ⇒ score 0)
 *
 * Missing data is NEVER healthy: until the repository has at least one
 * completed repo audit bound to it, score is null and status "unaudited".
 * A last audit older than HEALTH_STALE_DAYS marks the score "stale" instead
 * of silently presenting old data as current.
 */
export async function getRepoHealth(params: { workspaceId: string; repositoryId: string }) {
  const findings = (await Finding.find({ workspaceId: params.workspaceId, repositoryId: params.repositoryId })
    .select("severity status regression")
    .lean()) as unknown as Array<Pick<FindingDocument, "severity" | "status" | "regression">>;

  const openCounts: Record<string, number> = { open: 0, in_progress: 0, reopened: 0, fixed: 0, verified: 0, accepted_risk: 0, ignored: 0 };
  let weightedOpen = 0;
  let regressions = 0;
  for (const f of findings) {
    openCounts[f.status] = (openCounts[f.status] ?? 0) + 1;
    if (OPEN_STATUSES.includes(f.status)) weightedOpen += SEVERITY_WEIGHT[f.severity];
    if (f.regression) regressions += 1;
  }
  const score = weightedOpen === 0
    ? 100
    : Math.max(0, Math.round(100 - (weightedOpen / HEALTH_SATURATION) * 100));

  const lastAudit = (await Audit.findOne({
    workspaceId: params.workspaceId,
    repositoryId: params.repositoryId,
    status: "completed",
    auditType: "repo_full",
  })
    .sort({ createdAt: -1 })
    .select("createdAt branch commitSha")
    .lean()) as unknown as Pick<AuditDocument, "createdAt" | "branch" | "commitSha"> | null;

  let dataStatus: "unaudited" | "stale" | "current" = "unaudited";
  if (lastAudit) {
    const ageDays = (Date.now() - new Date(lastAudit.createdAt).getTime()) / 86_400_000;
    dataStatus = ageDays > HEALTH_STALE_DAYS ? "stale" : "current";
  }

  return {
    // Missing data ≠ healthy: null score until an audit exists.
    score: lastAudit ? score : null,
    status: dataStatus,
    weightedOpen,
    openCounts,
    regressions,
    lastAudit: lastAudit
      ? { at: lastAudit.createdAt, branch: lastAudit.branch ?? null, commitSha: lastAudit.commitSha ?? null }
      : null,
    formula: {
      saturation: HEALTH_SATURATION,
      weights: SEVERITY_WEIGHT,
      staleDays: HEALTH_STALE_DAYS,
      note:
        "score = clamp(round(100 − 100·weightedOpen/saturation), 0, 100); weightedOpen = Σ severity weight (critical 8, high 4, medium 2, low 1) over open/in_progress/reopened findings; score is null (not 100) until the repository has at least one completed repo audit.",
    },
  };
}

/** Audits bound to this repository, newest-first, with per-audit item counts. */
export async function listRepoAudits(params: { workspaceId: string; repositoryId: string; limit?: number }) {
  const audits = (await Audit.find({ workspaceId: params.workspaceId, repositoryId: params.repositoryId })
    .sort({ createdAt: -1 })
    .limit(params.limit ?? 50)
    .select("title status priority branch commitSha createdAt userId")
    .lean()) as unknown as AuditDocument[];
  const ids = audits.map(a => a._id);
  const itemStats = ids.length
    ? await AuditItem.aggregate<{ _id: unknown; items: number; fingerprints: number }>([
        { $match: { auditId: { $in: ids } } },
        { $group: {
          _id: "$auditId",
          items: { $sum: 1 },
          fingerprints: { $sum: { $cond: [{ $ne: ["$fingerprint", null] }, 1, 0] } },
        } },
      ])
    : [];
  const statsById = new Map(itemStats.map(s => [String(s._id), s]));
  return audits.map(a => ({
    id: String(a._id),
    title: a.title,
    status: a.status,
    priority: a.priority,
    branch: a.branch,
    commitSha: a.commitSha ?? null,
    createdAt: a.createdAt,
    itemCount: statsById.get(String(a._id))?.items ?? 0,
    fingerprintCount: statsById.get(String(a._id))?.fingerprints ?? 0,
  }));
}

export interface AuditComparison {
  base: { id: string; title: string; createdAt: Date; branch: string; commitSha: string | null };
  target: { id: string; title: string; createdAt: Date; branch: string; commitSha: string | null };
  stillPresent: Array<Record<string, unknown>>;
  newInTarget: Array<Record<string, unknown>>;
  resolvedInTarget: Array<Record<string, unknown>>;
  counts: { stillPresent: number; newInTarget: number; resolvedInTarget: number };
}

const MAX_COMPARE_ITEMS = 100;

function comparisonItem(item: Record<string, unknown>): Record<string, unknown> {
  return {
    fingerprint: item.fingerprint,
    label: item.label,
    type: item.type,
    severity: item.severity,
    filePath: item.value ?? null,
    oldCode: item.old_code ?? null,
    findingId: item.findingId ? String(item.findingId) : null,
  };
}

/**
 * Audit-vs-audit diff over the items' fingerprint sets: what is still present,
 * what appeared, what disappeared (= candidate resolved).
 * Legacy audits carry no fingerprints → explicit 400, not a silent empty diff.
 */
export async function compareAudits(params: {
  workspaceId: string;
  repositoryId: string;
  baseAuditId: string;
  targetAuditId: string;
}): Promise<AuditComparison> {
  if (!idSchema.safeParse(params.baseAuditId).success || !idSchema.safeParse(params.targetAuditId).success) {
    throw AppError.badRequest("base and target audit ids are required");
  }
  const audits = (await Audit.find({
    _id: { $in: [params.baseAuditId, params.targetAuditId] },
    workspaceId: params.workspaceId,
    repositoryId: params.repositoryId,
  })
    .select("title createdAt branch commitSha")
    .lean()) as unknown as AuditDocument[];
  if (audits.length !== 2) {
    throw AppError.notFound("One or both audits were not found for this repository");
  }
  const byId = new Map(audits.map(a => [String(a._id), a]));
  const base = byId.get(params.baseAuditId)!;
  const target = byId.get(params.targetAuditId)!;

  const [baseItems, targetItems] = await Promise.all(
    [params.baseAuditId, params.targetAuditId].map(auditId =>
      AuditItem.find({ auditId, fingerprint: { $ne: null } })
        .select("fingerprint label type severity value old_code findingId")
        .lean(),
    ),
  );
  const baseSet = new Map<string, Record<string, unknown>>();
  for (const item of baseItems as unknown as Array<Record<string, unknown>>) {
    const fp = item.fingerprint as string;
    if (!baseSet.has(fp)) baseSet.set(fp, item);
  }
  const targetSet = new Map<string, Record<string, unknown>>();
  for (const item of targetItems as unknown as Array<Record<string, unknown>>) {
    const fp = item.fingerprint as string;
    if (!targetSet.has(fp)) targetSet.set(fp, item);
  }
  if (baseSet.size === 0 || targetSet.size === 0) {
    throw AppError.badRequest(
      "Comparison needs fingerprinted audits — this audit predates the findings lifecycle (legacy).",
    );
  }

  const stillPresent: Array<Record<string, unknown>> = [];
  const newInTarget: Array<Record<string, unknown>> = [];
  const resolvedInTarget: Array<Record<string, unknown>> = [];
  for (const [fp, item] of Array.from(targetSet)) {
    if (baseSet.has(fp)) stillPresent.push(comparisonItem(item));
    else newInTarget.push(comparisonItem(item));
  }
  for (const [fp, item] of Array.from(baseSet)) {
    if (!targetSet.has(fp)) resolvedInTarget.push(comparisonItem(item));
  }
  const cap = (list: Array<Record<string, unknown>>) => list.slice(0, MAX_COMPARE_ITEMS);
  return {
    base: auditMeta(base),
    target: auditMeta(target),
    stillPresent: cap(stillPresent),
    newInTarget: cap(newInTarget),
    resolvedInTarget: cap(resolvedInTarget),
    counts: {
      stillPresent: stillPresent.length,
      newInTarget: newInTarget.length,
      resolvedInTarget: resolvedInTarget.length,
    },
  };
}

function auditMeta(a: AuditDocument) {
  return { id: String(a._id), title: a.title, createdAt: a.createdAt, branch: a.branch, commitSha: a.commitSha ?? null };
}
