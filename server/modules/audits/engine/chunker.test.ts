import { describe, it, expect } from "vitest";
import { planChunks } from "./chunker";
import type { EngineBudget, EngineFile } from "./types";

const budget: EngineBudget = {
  maxTreeEntries: 1000,
  maxFilesFetched: 40,
  fileCharLimit: 3000,
  triageCalls: 2,
  deepCalls: 1,
  osvMaxDeps: 10,
};

function ef(path: string, size: number, classification: EngineFile["classification"] = "source"): EngineFile {
  return { path, size, classification, language: "typescript" };
}

describe("planChunks", () => {
  it("sends risky files to deep chunks first", () => {
    const files = [ef("src/a.ts", 100), ef("src/b.ts", 200), ef("src/c.ts", 300), ef("src/d.ts", 400)];
    const chunks = planChunks(files, new Set(["src/a.ts", "src/b.ts"]), budget);
    const deep = chunks.filter(c => c.task === "repo-audit:deep");
    expect(deep).toHaveLength(1); // 1 call × 3 files cap
    expect(deep[0].paths).toEqual(["src/a.ts", "src/b.ts"]); // path-sorted
  });

  it("caps triage chunks by the budget and sorts by size desc", () => {
    const files = [ef("src/a.ts", 10), ef("src/b.ts", 50), ef("src/c.ts", 30), ef("src/d.ts", 99), ef("src/e.ts", 70)];
    const chunks = planChunks(files, new Set(), budget);
    const triage = chunks.filter(c => c.task === "repo-audit:triage");
    expect(triage).toHaveLength(1); // 2 calls × 6 files cap → all 5 fit in one
    expect(triage[0].paths).toEqual(["src/d.ts", "src/e.ts", "src/b.ts", "src/c.ts", "src/a.ts"]);
  });

  it("excludes risky files from the breadth pool", () => {
    const files = [ef("src/risky.ts", 500), ef("src/other.ts", 10)];
    const chunks = planChunks(files, new Set(["src/risky.ts"]), budget);
    expect(chunks.find(c => c.task === "repo-audit:triage")!.paths).toEqual(["src/other.ts"]);
  });

  it("never plans chunks for generated/binary files", () => {
    const files = [ef("dist/bundle.js", 9000, "generated"), ef("img/logo.png", 9000, "binary")];
    expect(planChunks(files, new Set(), budget)).toHaveLength(0);
  });

  it("produces deterministic plans for identical input", () => {
    const files = [ef("src/a.ts", 10), ef("src/b.ts", 20), ef("src/c.ts", 30)];
    expect(planChunks(files, new Set(), budget)).toEqual(planChunks(files, new Set(), budget));
  });
});
