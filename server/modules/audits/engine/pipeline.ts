import { logger } from "../../../config/logger";
import { ENV } from "../../../config/env";
import type { SourceControlProvider } from "../../../integrations/source-control/types";
import { runTask, untrustedDataBlock } from "../../../integrations/ai/gateway";
import type { AuditStageRecord } from "../../../models/Audit";
import { computeFingerprint } from "../../findings/fingerprint";
import { toEngineFile, detectFrameworks, detectLanguages, MANIFEST_FILES } from "./classify";
import { planChunks } from "./chunker";
import {
  SECRET_RULES,
  STATIC_RULES,
  heuristicFindings,
  runContentRules,
  findingFromHit,
  redactSecrets,
} from "./scanners";
import { scanDependencies } from "./osv";
import type { EngineBudget, EngineOutcome, EngineFile, ScanFinding, ScanFile } from "./types";

/**
 * Staged audit pipeline (M6, audit-engine.md §3–§5).
 *
 * Replaces the legacy single-shot audit (dumb file dump → one AI call) with a
 * deterministic, budget-bounded engine:
 *   discovery → classify → dependencies(OSV) → secrets → static → heuristics
 *   → ai-chunks (triage + deep) → validation → fingerprinting
 * Every stage records an AuditStageRecord (status/timing/AI cost) so the SPA
 * can render real progress and the report can show where cost went.
 */

export interface StagedAuditInput {
  owner: string;
  repo: string;
  branch: string;
  provider: SourceControlProvider;
  userId: string;
  onProgress?: (p: { stage: "fetching" | "analyzing" | "verifying"; percent: number; message: string }) => Promise<void> | void;
}

export function engineBudget(): EngineBudget {
  return {
    maxTreeEntries: ENV.AUDIT_MAX_TREE_ENTRIES,
    maxFilesFetched: ENV.AUDIT_MAX_FILES_FETCHED,
    fileCharLimit: ENV.AUDIT_FILE_CHAR_LIMIT,
    triageCalls: ENV.AUDIT_TRIAGE_CALLS,
    deepCalls: ENV.AUDIT_DEEP_CALLS,
    osvMaxDeps: ENV.AUDIT_OSV_MAX_DEPS,
  };
}

/** Mutable per-run stage log + AI usage aggregation. */
class StageLog {
  records: AuditStageRecord[] = [];
  private current: AuditStageRecord | null = null;

  async run<T>(name: string, fn: () => Promise<T>, detail?: () => string): Promise<T | null> {
    const startedAt = new Date();
    this.current = { name, status: "ok", startedAt, finishedAt: startedAt };
    try {
      const result = await fn();
      this.current.finishedAt = new Date();
      if (detail) this.current.detail = detail();
      this.records.push(this.current);
      return result;
    } catch (err) {
      this.current.status = "failed";
      this.current.finishedAt = new Date();
      this.current.error = (err as Error).message.slice(0, 300);
      this.records.push(this.current);
      // Scanner stages never abort the audit — a failing OSV endpoint or a
      // regex surprise degrades that stage only (graceful by design).
      logger.warn({ stage: name, err: (err as Error).message }, "audit stage failed — degraded");
      return null;
    } finally {
      this.current = null;
    }
  }

  addAi(calls: number, wallTimeMs: number): void {
    // The in-flight stage lives in `this.current` until run() completes —
    // records[last] would attribute AI usage to the previous stage.
    const target = this.current ?? this.records[this.records.length - 1];
    if (!target) return;
    target.ai = target.ai ?? { calls: 0, wallTimeMs: 0 };
    target.ai.calls += calls;
    target.ai.wallTimeMs += wallTimeMs;
  }

  statusOf(name: string): "ok" | "skipped" | "failed" {
    return this.records.find(r => r.name === name)?.status ?? "skipped";
  }
}

const TRIAGE_PROMPT_VERSION = "triage:v1";
const DEEP_PROMPT_VERSION = "deep:v1";

const AUDIT_SYSTEM_PROMPT = `You are a security, performance and code-quality auditor. The scanner stages have already extracted deterministic issues; you investigate the provided files for issues scanners cannot see: injection flows that need reasoning, broken logic, data races, accessibility gaps, architecture problems. For EVERY issue you MUST output: (1) 'file' — the EXACT relative path copied VERBATIM from the '--- File: <path> ---' markers; never invent, shorten or placeholder it (NO 'Root'/'root'). (2) 'old_code' — a short verbatim excerpt (1–6 lines) copied EXACTLY as it appears in that file showing the problematic code. (3) 'new_code' — the corrected code, ONLY when a concrete fix is available. Also provide type (security, performance, quality, accessibility, architecture), severity (critical, high, medium, low), and description. Report at most 8 issues per response. Output valid JSON ONLY with an 'issues' array.`;

export async function runStagedAudit(input: StagedAuditInput): Promise<EngineOutcome> {
  const { owner, repo, branch, provider, userId, onProgress } = input;
  const budget = engineBudget();
  const log = new StageLog();

  const progress = async (
    stage: "fetching" | "analyzing" | "verifying",
    percent: number,
    message: string,
  ) => {
    await onProgress?.({ stage, percent, message });
  };

  // --- Stage 1: discovery (provider-agnostic recursive tree) ---------------
  await progress("fetching", 5, "Discovering repository structure…");
  let treeEntries: Array<{ path: string; type: "file" | "dir"; size: number | null }> = [];
  let treeTruncated = false;
  let headSha: string | null = null;
  await log.run(
    "discovery",
    async () => {
      const tree = await provider.listTree(owner, repo, branch, { maxEntries: budget.maxTreeEntries });
      treeEntries = tree.entries;
      treeTruncated = tree.truncated;
      headSha = tree.headSha;
      if (!headSha) {
        // Bitbucket src listing cannot report the head sha — resolve it via
        // the newest commit so audits stay commit-pinned on both providers.
        try {
          const [head] = await provider.listCommits(owner, repo, { perPage: 1 });
          headSha = head?.sha ?? null;
        } catch (err) {
          logger.warn({ owner, repo, err: (err as Error).message }, "head sha resolution failed");
        }
      }
      if (treeEntries.length === 0) {
        throw new Error("Tree listing returned zero entries — branch may not exist.");
      }
    },
    () => `${treeEntries.length} entries, truncated=${treeTruncated}`,
  );

  // --- Stage 2: classify ----------------------------------------------------
  const files: EngineFile[] = treeEntries
    .filter(e => e.type === "file")
    .map(e => toEngineFile(e.path, e.size));
  await log.run(
    "classify",
    async () => {
      if (files.length === 0) throw new Error("No files in tree — nothing to audit.");
    },
    () => `${files.length} files classified (${files.filter(f => f.classification === "source").length} source, ${files.filter(f => f.classification === "config").length} config)`,
  );

  // An audit cannot start without a tree or files — fail loudly instead of
  // persisting a misleading empty report. Later stages degrade gracefully.
  if (log.statusOf("discovery") !== "ok" || log.statusOf("classify") !== "ok") {
    const failed = log.records.filter(r => r.status === "failed");
    throw new Error(`Audit engine could not start: ${failed.map(f => `${f.name}: ${f.error}`).join("; ")}`);
  }

  const fileCache = new Map<string, ScanFile | null>();
  let fetchCount = 0;
  const fetchFile = async (path: string): Promise<ScanFile | null> => {
    if (fileCache.has(path)) return fileCache.get(path) ?? null;
    if (fetchCount >= budget.maxFilesFetched) return null;
    fetchCount += 1;
    let content: string | null = null;
    try {
      content = await provider.fetchFileContent(owner, repo, path, branch);
    } catch (err) {
      logger.warn({ path, err: (err as Error).message }, "unreadable file — skipped");
    }
    if (content === null) {
      fileCache.set(path, null);
      return null;
    }
    const truncated = content.length > budget.fileCharLimit;
    const scanFile: ScanFile = {
      path,
      content: truncated ? `${content.slice(0, budget.fileCharLimit)}\n... [truncated]` : content,
      truncated,
    };
    fileCache.set(path, scanFile);
    return scanFile;
  };

  const findings: ScanFinding[] = [];

  // --- Stage 3: dependencies (manifests → OSV) ------------------------------
  await progress("fetching", 20, "Scanning dependency manifests…");
  let dependencyStats = { parsed: 0, pinned: 0, skippedRanges: 0, queried: 0, osvFailures: 0 };
  await log.run(
    "dependencies",
    async () => {
      const manifestPaths = files
        .filter(f => MANIFEST_FILES.has(f.path.split("/").pop()?.toLowerCase() ?? f.path))
        .slice(0, 4)
        .map(f => f.path);
      const manifests: Array<{ path: string; content: string }> = [];
      for (const path of manifestPaths) {
        const sf = await fetchFile(path);
        if (sf) manifests.push({ path: sf.path, content: sf.content });
      }
      if (manifests.length === 0) return;
      const result = await scanDependencies(manifests, budget.osvMaxDeps);
      dependencyStats = { parsed: result.parsed.length, pinned: result.pinned, skippedRanges: result.skippedRanges, queried: result.queried, osvFailures: result.osvFailures };
      findings.push(...result.findings);
    },
    () => `deps parsed=${dependencyStats.parsed} pinned=${dependencyStats.pinned} rangesSkipped=${dependencyStats.skippedRanges} osvQueried=${dependencyStats.queried} osvFailed=${dependencyStats.osvFailures}`,
  );

  // --- Stages 4–6: content scans (secrets, static) --------------------------
  await progress("analyzing", 30, "Running deterministic scanners…");
  const scannable = files.filter(f => f.classification === "source" || f.classification === "config");
  const fetchedContents: ScanFile[] = [];
  await log.run(
    "secrets",
    async () => {
      for (const f of scannable.slice(0, budget.maxFilesFetched)) {
        const sf = await fetchFile(f.path);
        if (sf) fetchedContents.push(sf);
      }
      if (fetchedContents.length === 0) throw new Error("No file content could be fetched.");
      for (const sf of fetchedContents) {
        for (const hit of runContentRules(sf, SECRET_RULES)) {
          findings.push(findingFromHit(hit, sf.path, true));
        }
      }
    },
    () => `${fetchedContents.length} files scanned with ${SECRET_RULES.length} secret rules`,
  );

  await log.run(
    "static",
    async () => {
      for (const sf of fetchedContents) {
        for (const hit of runContentRules(sf, STATIC_RULES)) {
          findings.push(findingFromHit(hit, sf.path, false));
        }
      }
    },
    () => `${fetchedContents.length} files scanned with ${STATIC_RULES.length} static rules`,
  );

  // --- Stage 7: repo-level heuristics --------------------------------------
  await log.run(
    "heuristics",
    async () => {
      for (const hit of heuristicFindings(treeEntries)) {
        findings.push(findingFromHit(hit, ".repo", false));
      }
    },
    () => "repo-level configuration heuristics applied",
  );

  // --- Stage 8: AI chunks (triage breadth + deep risk) ----------------------
  const riskyPaths = new Set(
    findings
      .filter(f => f.source === "scanner" && (f.severity === "critical" || f.severity === "high"))
      .map(f => f.filePath)
      .filter(p => p !== ".repo"),
  );
  const chunks = planChunks(files, riskyPaths, budget);
  await progress("analyzing", 50, `AI analysis: ${chunks.length} bounded chunks…`);

  let aiCalls = 0;
  const aiChunksStart = Date.now();
  await log.run(
    "ai-chunks",
    async () => {
      for (const chunk of chunks) {
        const contents: ScanFile[] = [];
        for (const path of chunk.paths) {
          const sf = await fetchFile(path);
          if (sf) contents.push(sf);
        }
        if (contents.length === 0) continue;
        const repoContent = contents
          .map(sf => {
            // Secrets never reach the AI (pre-prompt redaction contract).
            const redacted = redactSecrets(sf.content);
            return `\n--- File: ${sf.path} ---\n${redacted.content}`;
          })
          .join("\n");
        const promptVersion = chunk.task === "repo-audit:deep" ? DEEP_PROMPT_VERSION : TRIAGE_PROMPT_VERSION;
        const { data } = await runTask<{ issues?: unknown }>(
          chunk.task,
          {
            system: AUDIT_SYSTEM_PROMPT,
            user: `REPOSITORY: ${owner}/${repo} @ ${branch} (${chunk.task === "repo-audit:deep" ? "deep risk" : "breadth triage"} chunk)\n\n${untrustedDataBlock(`FILES of ${owner}/${repo} @ ${branch}`, repoContent)}\n\nAnalyze the file data above and provide the audit issues in the requested JSON format.`,
          },
          { userId, stage: chunk.task },
        );
        aiCalls += 1;
        log.addAi(1, Date.now() - aiChunksStart);
        const issues = Array.isArray(data?.issues) ? (data.issues as unknown[]) : [];
        const scopedEvidence = new Map(contents.map(sf => [sf.path, sf.content] as const));
        for (const issue of issues.slice(0, 8)) {
          const finding = aiIssueToFinding(issue, scopedEvidence, promptVersion, chunk.task);
          if (finding) findings.push(finding);
        }
        const pct = 50 + Math.round((aiCalls / Math.max(chunks.length, 1)) * 25);
        await progress("analyzing", pct, `AI chunk ${aiCalls}/${chunks.length} complete`);
      }
    },
    () => `${aiCalls}/${chunks.length} planned AI chunks executed`,
  );

  // --- Stage 9: validation (anchor AI findings to the real tree) ------------
  await progress("verifying", 80, "Validating findings against the real tree…");
  const allPaths = new Set(files.map(f => f.path));
  let validated = 0;
  let dropped = 0;
  await log.run(
    "validation",
    async () => {
      for (const finding of findings) {
        if (finding.filePath === ".repo") continue; // repo-level heuristics need no anchor
        if (finding.source === "scanner") {
          validated += 1;
          continue; // scanners are already tree-grounded
        }
        const resolved = resolveAiPath(finding.filePath, allPaths);
        if (!resolved) {
          dropped += 1;
          finding.filePath = "__unanchored__";
          continue;
        }
        finding.filePath = resolved;
        validated += 1;
        const evidence = fileCache.get(resolved);
        if (evidence && finding.excerpt) {
          const line = lineOf(evidence.content, finding.excerpt);
          if (line !== null) finding.lineStart = line;
        }
      }
    },
    () => `validated=${validated} unanchoredDropped=${dropped}`,
  );

  // --- Stage 10: fingerprinting + dedupe ------------------------------------
  const fingerprints = new Map<string, ScanFinding>();
  await log.run(
    "fingerprinting",
    async () => {
      const finalFindings = findings.filter(f => f.filePath !== "__unanchored__");
      // Scanner findings win fingerprint collisions with AI findings.
      const ordered = [...finalFindings].sort((a, b) => (a.source === b.source ? 0 : a.source === "scanner" ? -1 : 1));
      for (const finding of ordered) {
        const key = fingerprintOf(finding);
        if (fingerprints.has(key)) continue;
        fingerprints.set(key, finding);
      }
    },
    () => `${fingerprints.size} unique findings`,
  );

  await progress("verifying", 90, "Composing audit report…");

  const finalFindings = Array.from(fingerprints.values());
  return {
    stages: log.records,
    findings: finalFindings,
    files,
    languages: detectLanguages(files),
    frameworks: detectFrameworks(treeEntries.map(e => e.path)),
    headSha,
    scanSummary: {
      filesDiscovered: treeEntries.length,
      filesClassified: files.length,
      filesAnalyzed: fetchCount,
      truncatedTree: treeTruncated,
      headTruncated: false,
      scannerFindings: finalFindings.filter(f => f.source === "scanner").length,
      aiFindings: finalFindings.filter(f => f.source === "ai").length,
    },
  };
}

// --- Helpers ----------------------------------------------------------------

function fingerprintOf(f: ScanFinding): string {
  return computeFingerprint({
    filePath: f.filePath,
    issueType: f.category,
    code: f.excerpt ?? null,
    description: f.description,
  });
}

/** Whitespace-flexible line lookup — mirrors locateCode's exact-first strategy. */
function lineOf(content: string, excerpt: string): number | null {
  if (!excerpt.trim()) return null;
  const exactIdx = content.indexOf(excerpt);
  if (exactIdx >= 0) return content.slice(0, exactIdx).split("\n").length;
  return null; // imprecise positions are not persisted (same policy as legacy)
}

/**
 * AI file hints are fuzzy ("Root/src/app.ts", missing dirs). Resolve against
 * the real tree by exact match, then suffix match, then unique basename.
 */
export function resolveAiPath(hint: string, allPaths: Set<string>): string | null {
  const h = hint.trim().replace(/^\.\//, "").replace(/^Root\/?/i, "").replace(/\\/g, "/");
  if (!h) return null;
  if (allPaths.has(h)) return h;
  const suffix = Array.from(allPaths).filter(p => p.endsWith(h) || p.endsWith(`/${h}`));
  if (suffix.length === 1) return suffix[0];
  const base = h.split("/").pop();
  if (base) {
    const byBase = Array.from(allPaths).filter(p => p.split("/").pop() === base);
    if (byBase.length === 1) return byBase[0];
  }
  return null;
}

interface AiIssue {
  type?: unknown;
  severity?: unknown;
  file?: unknown;
  file_path?: unknown;
  path?: unknown;
  description?: unknown;
  fix?: { old_code?: unknown; new_code?: unknown };
  old_code?: unknown;
  new_code?: unknown;
}

const SEVERITY_RANK: Record<string, ScanFinding["severity"]> = {
  critical: "critical", high: "high", medium: "medium", low: "low",
  moderate: "medium", info: "low", warning: "medium",
};

const CATEGORY_ALIASES: Record<string, ScanFinding["category"]> = {
  security: "security", performance: "performance", quality: "quality",
  accessibility: "accessibility", architecture: "architecture",
  dependency: "dependency", configuration: "configuration",
};

function aiIssueToFinding(
  issue: unknown,
  evidence: Map<string, string>,
  promptVersion: string,
  task: "repo-audit:triage" | "repo-audit:deep",
): ScanFinding | null {
  const i = issue as AiIssue;
  const description = typeof i.description === "string" && i.description.trim() ? i.description.trim() : null;
  const fileHint =
    (typeof i.file === "string" && i.file) ||
    (typeof i.file_path === "string" && i.file_path) ||
    (typeof i.path === "string" && i.path) ||
    "";
  if (!description || !fileHint) return null;

  // Anchor to evidence actually sent in THIS chunk (not the whole repo).
  const resolvedFile = resolveAiPath(fileHint, new Set(evidence.keys()));
  if (!resolvedFile) return null; // never persist a finding the engine can't locate
  const content = evidence.get(resolvedFile);
  const oldCode = (typeof i.fix?.old_code === "string" && i.fix.old_code) || (typeof i.old_code === "string" ? i.old_code : "") || null;
  const newCode = (typeof i.fix?.new_code === "string" && i.fix.new_code) || (typeof i.new_code === "string" ? i.new_code : null);
  let lineStart: number | null = null;
  if (content && oldCode) {
    const exactIdx = content.indexOf(oldCode);
    if (exactIdx >= 0) lineStart = content.slice(0, exactIdx).split("\n").length;
  }
  const severity = SEVERITY_RANK[String(i.severity ?? "").toLowerCase()] ?? "medium";
  const category = CATEGORY_ALIASES[String(i.type ?? "").toLowerCase()] ?? "quality";
  return {
    category,
    severity,
    filePath: resolvedFile,
    lineStart,
    lineEnd: lineStart,
    excerpt: oldCode ? oldCode.split("\n").slice(0, 3).join("\n") : null,
    description,
    recommendation: newCode,
    ruleId: `ai:${task === "repo-audit:deep" ? DEEP_PROMPT_VERSION : promptVersion}`,
    confidence: lineStart !== null ? 0.6 : 0.4,
    source: "ai",
  };
}
