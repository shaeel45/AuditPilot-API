import type { AuditStageRecord } from "../../../models/Audit";

/**
 * Staged audit engine (M6, audit-engine.md §3). Every stage is a pure-ish,
 * typed function over a bounded engine context; the pipeline orchestrates them
 * and records the full stage log onto the audit record.
 */

export type EngineStageName =
  | "discovery"
  | "classify"
  | "dependencies"
  | "secrets"
  | "static"
  | "heuristics"
  | "architecture"
  | "ai-chunks"
  | "validation"
  | "fingerprinting"
  | "reports";

export type FileClassification = "source" | "config" | "generated" | "binary" | "docs" | "other";

export interface EngineFile {
  path: string;
  size: number | null;
  classification: FileClassification;
  language: string | null;
}

/** The scan-unit finding shape produced by every stage (superset of RawFinding). */
export interface ScanFinding {
  category:
    | "security"
    | "performance"
    | "quality"
    | "dependency"
    | "configuration"
    | "accessibility"
    | "architecture";
  severity: "critical" | "high" | "medium" | "low";
  filePath: string;
  lineStart: number | null;
  lineEnd: number | null;
  /** Matched source line / manifest line — the finding's evidence. */
  excerpt: string | null;
  description: string;
  recommendation: string | null;
  /** `secret.<id>` | `static.<id>` | `osv.<id>` | `heuristics.<id>` | `ai:<promptVersion>` */
  ruleId: string;
  /** Scanners: 0.9–1.0 (deterministic). AI: 0.3–0.7 (anchor quality). */
  confidence: number;
  source: "scanner" | "ai";
}

/** File content actually fetched for scanning (per-file char capped). */
export interface ScanFile {
  path: string;
  content: string;
  truncated: boolean;
}

export interface EngineBudget {
  maxTreeEntries: number;
  maxFilesFetched: number;
  fileCharLimit: number;
  triageCalls: number;
  deepCalls: number;
  osvMaxDeps: number;
}

export interface EngineOutcome {
  stages: AuditStageRecord[];
  findings: ScanFinding[];
  files: EngineFile[];
  languages: string[];
  frameworks: string[];
  headSha: string | null;
  scanSummary: {
    filesDiscovered: number;
    filesClassified: number;
    filesAnalyzed: number;
    truncatedTree: boolean;
    headTruncated: boolean;
    scannerFindings: number;
    aiFindings: number;
  };
}
