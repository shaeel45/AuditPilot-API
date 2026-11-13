import type { EngineBudget, EngineFile } from "./types";

/**
 * Chunk planner (stage 8, audit-engine.md §5): turns the classified tree into
 * a bounded set of AI calls — triage chunks for breadth, deep chunks for
 * files the deterministic scanners flagged as risky. Pure and deterministic;
 * the pipeline fetches chunk file content lazily right before each call.
 */

export interface PlannedChunk {
  task: "repo-audit:triage" | "repo-audit:deep";
  /** Paths to fetch + send for this chunk. */
  paths: string[];
}

const DEEP_FILES_PER_CALL = 3;
const TRIAGE_FILES_PER_CALL = 6;

export function planChunks(
  files: EngineFile[],
  riskyPaths: Set<string>,
  budget: EngineBudget,
): PlannedChunk[] {
  const sourceFiles = files.filter(
    f => (f.classification === "source" || f.classification === "config") && !riskyPaths.has(f.path),
  );
  const deepFiles = files
    .filter(f => riskyPaths.has(f.path) && f.classification === "source")
    .sort((a, b) => a.path.localeCompare(b.path))
    .slice(0, budget.deepCalls * DEEP_FILES_PER_CALL);

  // Breadth: biggest sources first (complexity proxy), path asc as tie-break.
  const triageFiles = sourceFiles
    .slice()
    .sort((a, b) => (b.size ?? 0) - (a.size ?? 0) || a.path.localeCompare(b.path))
    .slice(0, budget.triageCalls * TRIAGE_FILES_PER_CALL);

  const chunks: PlannedChunk[] = [];
  for (let i = 0; i < deepFiles.length; i += DEEP_FILES_PER_CALL) {
    chunks.push({ task: "repo-audit:deep", paths: deepFiles.slice(i, i + DEEP_FILES_PER_CALL).map(f => f.path) });
  }
  for (let i = 0; i < triageFiles.length; i += TRIAGE_FILES_PER_CALL) {
    chunks.push({ task: "repo-audit:triage", paths: triageFiles.slice(i, i + TRIAGE_FILES_PER_CALL).map(f => f.path) });
  }
  return chunks;
}
