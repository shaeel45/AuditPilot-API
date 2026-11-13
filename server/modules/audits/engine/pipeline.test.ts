import { describe, it, expect, vi, beforeAll, beforeEach, type MockedFunction } from "vitest";
import { runStagedAudit, resolveAiPath, engineBudget } from "./pipeline";
import { runTask } from "../../../integrations/ai/gateway";
import type { SourceControlProvider } from "../../../integrations/source-control/types";

/**
 * Staged engine pipeline (M6): deterministic stage log, scanner findings,
 * bounded AI chunks, anchor validation and fingerprint dedupe — all against
 * a fake SCM provider. The AI gateway is mocked (spread of the actual module);
 * the OSV endpoint is stubbed via global fetch.
 */

vi.mock("../../../integrations/ai/gateway", async importOriginal => {
  const actual = await importOriginal<typeof import("../../../integrations/ai/gateway")>();
  return {
    ...actual,
    runTask: vi.fn(async () => ({ data: { issues: [] }, attempts: 1, model: "m", promptVersion: "p" })),
  };
});

const runTaskMock = runTask as unknown as MockedFunction<typeof runTask>;

function runTaskIssues(issues: unknown[]) {
  runTaskMock.mockResolvedValue({ data: { issues }, attempts: 1, model: "m", promptVersion: "p" } as never);
}

interface FakeTree {
  entries: Array<{ path: string; type: "file" | "dir"; size: number | null; sha: string | null }>;
  truncated: boolean;
  headSha: string | null;
}

function fakeProvider(opts?: { contents?: Record<string, string>; tree?: FakeTree; commits?: Array<{ sha: string }> }): SourceControlProvider {
  const contents = opts?.contents ?? { "src/app.js": "const a = 1;\nconst b = 2;\n" };
  const tree: FakeTree = opts?.tree ?? {
    entries: [
      { path: "src/app.js", type: "file", size: 100, sha: "s1" },
      { path: "src/config.js", type: "file", size: 80, sha: "s2" },
      { path: "tests/app.test.js", type: "file", size: 20, sha: "s3" },
    ],
    truncated: false,
    headSha: "c0ffee1234567890c0ffee1234567890c0ffee123",
  };
  return {
    name: "github",
    capabilities: new Set(),
    listAccounts: vi.fn(async () => []),
    fetchRepository: vi.fn(async () => ({
      providerExternalId: "x", provider: "github", ownerAccount: "acme", fullName: "acme/one",
      name: "one", description: null, visibility: "public", archived: false, defaultBranch: "main", htmlUrl: null,
    })),
    listTree: vi.fn(async () => tree),
    fetchFileContent: vi.fn(async (_o: string, _r: string, path: string) => contents[path] ?? null),
    listCommits: vi.fn(async () => opts?.commits ?? []),
  } as unknown as SourceControlProvider;
}

beforeAll(() => {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ vulns: [] }), { status: 200 })));
});

// runTask call history is module-level — stale calls from earlier tests would
// otherwise satisfy or break per-test assertions.
beforeEach(() => {
  runTaskMock.mockClear();
});

describe("runStagedAudit", () => {
  it("records the full deterministic stage log in order", async () => {
    const outcome = await runStagedAudit({
      owner: "acme", repo: "one", branch: "main", provider: fakeProvider(), userId: "u1",
    });
    const names = outcome.stages.map(s => s.name);
    expect(names).toEqual([
      "discovery", "classify", "dependencies", "secrets", "static", "heuristics", "ai-chunks", "validation", "fingerprinting",
    ]);
    for (const stage of outcome.stages) {
      expect(stage.status).toBe("ok");
      expect(stage.finishedAt.getTime()).toBeGreaterThanOrEqual(stage.startedAt.getTime());
    }
    expect(outcome.scanSummary.filesDiscovered).toBe(3);
    expect(outcome.headSha).toBe("c0ffee1234567890c0ffee1234567890c0ffee123");
  });

  it("produces scanner findings with tree-grounded anchors and ruleIds", async () => {
    const outcome = await runStagedAudit({
      owner: "acme",
      repo: "one",
      branch: "main",
      provider: fakeProvider({
        contents: {
          "src/app.js": "const a = 1;\neval(input);\n",
          "src/config.js": "mongo://admin:sup3rs3cret@db:27017\n",
        },
      }),
      userId: "u1",
    });
    const rules = outcome.findings.map(f => f.ruleId);
    expect(rules).toContain("static.eval-usage");
    expect(rules).toContain("secret.connection-string");
    const evalFinding = outcome.findings.find(f => f.ruleId === "static.eval-usage")!;
    expect(evalFinding.filePath).toBe("src/app.js");
    expect(evalFinding.lineStart).toBe(2);
    expect(evalFinding.source).toBe("scanner");
    expect(outcome.scanSummary.scannerFindings).toBeGreaterThanOrEqual(2);
  });

  it("anchors AI findings to real files and drops unanchored hints", async () => {
    runTaskIssues([
      { type: "security", severity: "critical", description: "bad flow", file: "src/app.js", old_code: "const a = 1;" },
      { type: "quality", severity: "low", description: "hallucinated", file: "Root/nonexistent.js", old_code: "x = 1;" },
    ]);
    const outcome = await runStagedAudit({
      owner: "acme",
      repo: "one",
      branch: "main",
      provider: fakeProvider({ contents: { "src/app.js": "const a = 1;\nconst b = 2;\n" } }),
      userId: "u1",
    });
    const aiFindings = outcome.findings.filter(f => f.source === "ai");
    expect(aiFindings).toHaveLength(1);
    expect(aiFindings[0].filePath).toBe("src/app.js");
    expect(aiFindings[0].lineStart).toBe(1);
    expect(aiFindings[0].confidence).toBe(0.6);
    expect(aiFindings[0].ruleId).toMatch(/^ai:/);
    expect(outcome.scanSummary.aiFindings).toBe(1);
  });

  it("redacts secrets from AI chunk prompts (pre-prompt contract)", async () => {
    runTaskIssues([]);
    await runStagedAudit({
      owner: "acme",
      repo: "one",
      branch: "main",
      provider: fakeProvider({
        contents: { "src/app.js": "const token = 'ghp_abcdefghijklmnopqrstuvwxyz0123456789';\neval(x);\n" },
      }),
      userId: "u1",
    });
    const calls = runTaskMock.mock.calls;
    expect(calls.length).toBeGreaterThan(0);
    for (const [, messages] of calls) {
      if (messages.user.includes("--- File: src/app.js ---")) {
        expect(messages.user).toContain("…REDACTED");
        expect(messages.user).not.toContain("ghp_abcdefghijklmnopqrstuvwxyz0123456789");
      }
    }
  });

  it("routes chunk tasks through the tier system (triage/deep)", async () => {
    runTaskIssues([]);
    const outcome = await runStagedAudit({
      owner: "acme",
      repo: "one",
      branch: "main",
      provider: fakeProvider({
        contents: {
          "src/app.js": "eval(x);\n" + "a".repeat(400), // risky (eval) + large
          "src/config.js": "plain\n",
        },
      }),
      userId: "u1",
    });
    const tasks = runTaskMock.mock.calls.map(([task]) => task);
    expect(tasks).toContain("repo-audit:deep"); // app.js flagged critical/high by scanner
    expect(tasks.every(t => t === "repo-audit:triage" || t === "repo-audit:deep")).toBe(true);
    expect(outcome.stages.find(s => s.name === "ai-chunks")!.ai!.calls).toBe(tasks.length);
  });

  it("caps AI calls by the configured budget", async () => {
    runTaskIssues([]);
    const entries = Array.from({ length: 30 }, (_, i) => ({
      path: `src/f${i}.js`, type: "file" as const, size: 100 + i, sha: `s${i}`,
    }));
    const outcome = await runStagedAudit({
      owner: "acme",
      repo: "one",
      branch: "main",
      provider: fakeProvider({ tree: { entries, truncated: false, headSha: "h" }, contents: { "src/f0.js": "plain\n" } }),
      userId: "u1",
    });
    // default budget: 6 triage calls × 6 files = 30 files in pool → 5 chunks of 6
    expect(runTaskMock.mock.calls.length).toBeLessThanOrEqual(engineBudget().triageCalls);
    expect(outcome.scanSummary.filesClassified).toBe(30);
  });

  it("falls back to listCommits for headSha when the tree cannot report it", async () => {
    const outcome = await runStagedAudit({
      owner: "acme",
      repo: "one",
      branch: "main",
      provider: fakeProvider({
        tree: {
          entries: [{ path: "src/app.js", type: "file", size: 1, sha: null }],
          truncated: false,
          headSha: null, // Bitbucket src listing
        },
        commits: [{ sha: "bb123" }],
      }),
      userId: "u1",
    });
    expect(outcome.headSha).toBe("bb123");
  });

  it("throws when discovery finds nothing to audit", async () => {
    await expect(
      runStagedAudit({
        owner: "acme",
        repo: "one",
        branch: "missing",
        provider: fakeProvider({ tree: { entries: [], truncated: false, headSha: null } }),
        userId: "u1",
      }),
    ).rejects.toThrow(/could not start|zero entries/i);
  });

  it("degrades gracefully when the OSV endpoint is down", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => {
      throw new Error("network down");
    }));
    const outcome = await runStagedAudit({
      owner: "acme",
      repo: "one",
      branch: "main",
      provider: fakeProvider({
        contents: { "package.json": JSON.stringify({ dependencies: { express: "4.18.2" } }), "src/app.js": "ok\n" },
        tree: {
          entries: [
            { path: "package.json", type: "file", size: 50, sha: "m" },
            { path: "src/app.js", type: "file", size: 10, sha: "s" },
          ],
          truncated: false,
          headSha: "h",
        },
      }),
      userId: "u1",
    });
    const depsStage = outcome.stages.find(s => s.name === "dependencies")!;
    expect(depsStage.status).toBe("ok");
    expect(depsStage.detail).toContain("osvFailed=1");
    expect(outcome.stages.find(s => s.name === "secrets")!.status).toBe("ok");
  });
});

describe("resolveAiPath", () => {
  const paths = new Set(["src/app/main.ts", "src/lib/util.ts"]);
  it("resolves exact and suffix matches", () => {
    expect(resolveAiPath("src/lib/util.ts", paths)).toBe("src/lib/util.ts");
    expect(resolveAiPath("Root/src/app/main.ts", paths)).toBe("src/app/main.ts");
  });
  it("resolves a unique basename", () => {
    expect(resolveAiPath("util.ts", paths)).toBe("src/lib/util.ts");
  });
  it("returns null for ambiguous or bogus hints", () => {
    expect(resolveAiPath("src", paths)).toBeNull();
    expect(resolveAiPath("nope.ts", paths)).toBeNull();
    expect(resolveAiPath("", paths)).toBeNull();
  });
});
