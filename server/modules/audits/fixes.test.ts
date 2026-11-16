import { describe, expect, it } from "vitest";
import { AppError } from "../../middleware/errorHandler";
import { GitHubApiError } from "../../integrations/github/client";
import {
  applyFixesAndCreatePR,
  locateCode,
  parseAuditorRule,
  type ApplyFixInput,
} from "./service";

// --- locateCode -------------------------------------------------------------

describe("locateCode", () => {
  it("returns the exact first occurrence with its 1-based line", () => {
    const content = "line1\n  const x = 1;\nline3";
    const loc = locateCode(content, "const x = 1;");
    expect(loc).toEqual({ line: 2, exact: true });
  });

  it("matches with whitespace flexibility when the exact snippet drifted", () => {
    const content = "foo();\r\nif (a) {\r\n    bar();\r\n}";
    // AI quoted LF + different indentation
    const loc = locateCode(content, "if (a) {\n  bar();\n}");
    expect(loc).toBeTruthy();
    expect(loc!.exact).toBe(false);
    expect(loc!.line).toBe(2);
  });

  it("returns null when the snippet cannot be anchored", () => {
    expect(locateCode("dtimp functionally different", "export function gone() {}")).toBeNull();
    expect(locateCode("something", "  ")).toBeNull(); // blank snippet
  });
});

// --- parseAuditorRule (M7 verification source of truth) ----------------------

describe("parseAuditorRule", () => {
  it("parses the M6 auditor-notes stamp", () => {
    expect(parseAuditorRule("Rule: secret.aws-access-key (source: scanner, confidence: 0.95)")).toEqual({
      ruleId: "secret.aws-access-key",
      source: "scanner",
    });
    expect(parseAuditorRule("Rule: static.eval-usage (source: scanner, confidence: 0.95)")).toEqual({
      ruleId: "static.eval-usage",
      source: "scanner",
    });
  });

  it("returns null for non-rule notes", () => {
    expect(parseAuditorRule(null)).toBeNull();
    expect(parseAuditorRule("checked manually")).toBeNull();
    expect(parseAuditorRule("Rule: osv.GHSA-xxxx (source: osv, confidence: 1.00)")).toEqual({
      ruleId: "osv.GHSA-xxxx",
      source: "osv",
    });
  });
});

// --- applyFixesAndCreatePR ---------------------------------------------------

/**
 * M7 hostile-simulation fake: protection endpoint behavior is configurable
 * (`protection: 200 | 403 | 404`) and any GET/POST/PUT may be forced to fail.
 */
function fakeGh(
  files: Record<string, string>,
  opts: {
    failPutsFor?: string[];
    failPutStatus?: number;
    failRefsWith403?: boolean;
    failPullsWith403?: boolean;
    protection?: 200 | 403 | 404;
    headSha?: string;
  } = {},
) {
  const baseSha = opts.headSha ?? "base123";
  const calls: {
    puts: Array<{ path: string; content: string }>;
    prs: Array<{ head: string; body?: string }>;
  } = { puts: [], prs: [] };
  const gh = {
    get: async (url: string) => {
      if (url.includes("/branches/") && url.endsWith("/protection")) {
        if (opts.protection === 200) return {};
        throw new GitHubApiError(opts.protection === 403 ? 403 : 404, "protection endpoint");
      }
      if (url.includes("/git/ref/heads/")) return { object: { sha: baseSha } };
      const rest = url.split("/contents/")[1] ?? "";
      const p = decodeURIComponent(rest.split("?ref=")[0]);
      if (!(p in files)) throw new GitHubApiError(404, `not found: ${p}`);
      return { content: Buffer.from(files[p]).toString("base64"), sha: `sha-${p}` };
    },
    put: async (url: string, body: { content: string }) => {
      const p = decodeURIComponent(url.split("/contents/")[1]);
      if (opts.failPutsFor?.includes(p)) {
        if (opts.failPutStatus === 403) throw new GitHubApiError(403, "protected branch / ruleset");
        throw new Error("push error");
      }
      calls.puts.push({ path: p, content: Buffer.from(body.content, "base64").toString("utf-8") });
      return {};
    },
    post: async (url: string, body: { ref?: string; head?: string; body?: string }) => {
      if (opts.failRefsWith403 && url.endsWith("/git/refs")) {
        throw new GitHubApiError(403, "Must have admin rights — ruleset matches this branch name");
      }
      if (url.endsWith("/git/refs")) return {};
      if (opts.failPullsWith403) throw new GitHubApiError(403, "pull request creation denied");
      calls.prs.push({ head: body.head ?? "", body: body.body });
      return { html_url: "https://github.com/o/r/pull/7", number: 7 };
    },
  };
  return { gh, calls };
}

function fixInput(gh: unknown, issues: Record<string, unknown>[], extra: Partial<ApplyFixInput> = {}): ApplyFixInput {
  return {
    owner: "o",
    repo: "r",
    targetBranch: "main",
    issues: issues as never[],
    gh: gh as ApplyFixInput["gh"],
    ...extra,
  };
}

describe("applyFixesAndCreatePR", () => {
  it("batches multiple fixes in the same file into ONE commit per file", async () => {
    const { gh, calls } = fakeGh({ "src/x.ts": "alpha\nmiddle\nomega" });

    const result = await applyFixesAndCreatePR(fixInput(gh, [
      { file: "src/x.ts", old_code: "alpha", new_code: "BRAVO" },
      { file_path: "src/x.ts", old_code: "omega", new_code: "ZULU" },
    ]));

    expect(calls.puts).toHaveLength(1); // one file → one commit
    expect(calls.puts[0].content).toBe("BRAVO\nmiddle\nZULU");
    expect(calls.prs[0].head.startsWith("auditpilot-fix-")).toBe(true);
    expect(result.prNumber).toBe(7);
    expect(result.appliedIssues).toBe(2);
    expect(result.modifiedFiles).toBe(1);
    expect(result.skipped).toEqual([]);
  });

  it("still creates the PR for partial success and reports skipped reasons", async () => {
    const { gh, calls } = fakeGh({ "src/x.ts": "current code" });

    const result = await applyFixesAndCreatePR(fixInput(gh, [
      { file: "src/x.ts", old_code: "current", new_code: "changed" },
      { file: "src/x.ts", old_code: "long gone from the file", new_code: "whatever" },
      { file_path: "", old_code: "a", new_code: "b" }, // missing path
    ]));

    expect(result.appliedIssues).toBe(1);
    expect(result.skipped).toHaveLength(2);
    expect(result.skipped[0].reason).toContain("no longer matches");
    expect(result.skipped[1].reason).toContain("incomplete fix data");
    // PR was still created
    expect(calls.prs).toHaveLength(1);
    // A-25: partial results are never sold as full success
    expect(result.partial).toBe(true);
  });

  it("fails with 400 + per-file reasons when NOTHING applies", async () => {
    const { gh, calls } = fakeGh({ "src/x.ts": "current code" });

    await expect(
      applyFixesAndCreatePR(fixInput(gh, [
        { file: "src/x.ts", old_code: "no such snippet", new_code: "x" },
      ])),
    ).rejects.toSatisfy(err => err instanceof AppError && err.status === 400);
    // no PR, no commits
    expect(calls.prs).toHaveLength(0);
    expect(calls.puts).toHaveLength(0);
  });

  // --- M7: stale headSha detection -----------------------------------------

  it("flags stale when the audited commit is no longer the branch head", async () => {
    const { gh } = fakeGh({ "src/x.ts": "code" }, { headSha: "currenthead" });

    const result = await applyFixesAndCreatePR(fixInput(
      gh,
      [{ file: "src/x.ts", old_code: "code", new_code: "fixed" }],
      { auditedCommitSha: "thecommittheauditranon" },
    ));

    expect(result.headSha).toEqual({
      audited: "thecommittheauditranon",
      current: "currenthead",
      stale: true,
    });
  });

  it("reports no staleness when the branch head still matches the audit", async () => {
    const { gh } = fakeGh({ "src/x.ts": "code" }, { headSha: "base123" });

    const result = await applyFixesAndCreatePR(fixInput(
      gh,
      [{ file: "src/x.ts", old_code: "code", new_code: "fixed" }],
      { auditedCommitSha: "base123" },
    ));

    expect(result.headSha).toEqual({ audited: "base123", current: "base123", stale: false });
  });

  // --- M7: protected-branch respect ----------------------------------------

  it("reports a protected target branch and still uses the PR write path", async () => {
    const { gh, calls } = fakeGh({ "src/x.ts": "code" }, { protection: 200 });

    const result = await applyFixesAndCreatePR(fixInput(
      gh,
      [{ file: "src/x.ts", old_code: "code", new_code: "fixed" }],
    ));

    expect(result.targetBranchProtection).toBe("protected");
    // PR (not a direct push) remains the only write path
    expect(calls.prs).toHaveLength(1);
    expect(calls.prs[0].body).toContain("protected");
  });

  it("treats 404 on the protection endpoint as unprotected", async () => {
    const { gh } = fakeGh({ "src/x.ts": "code" }, { protection: 404 });

    const result = await applyFixesAndCreatePR(fixInput(
      gh,
      [{ file: "src/x.ts", old_code: "code", new_code: "fixed" }],
    ));

    expect(result.targetBranchProtection).toBe("unprotected");
  });

  it("gives an explicit protection denial when GitHub refuses the fix branch", async () => {
    const { gh, calls } = fakeGh({ "src/x.ts": "code" }, { failRefsWith403: true });

    await expect(
      applyFixesAndCreatePR(fixInput(gh, [{ file: "src/x.ts", old_code: "code", new_code: "fixed" }])),
    ).rejects.toSatisfy(
      err =>
        err instanceof AppError &&
        err.status === 400 &&
        /branch protection|repository rules/i.test(err.message),
    );
    expect(calls.puts).toHaveLength(0);
    expect(calls.prs).toHaveLength(0);
  });

  it("gives an explicit protection denial when a commit is refused", async () => {
    const { gh, calls } = fakeGh({ "src/a.ts": "one", "src/b.ts": "two" }, {
      failPutsFor: ["src/b.ts"],
      failPutStatus: 403,
    });

    await expect(
      applyFixesAndCreatePR(fixInput(gh, [
        { file: "src/a.ts", old_code: "one", new_code: "ONE!" },
        { file: "src/b.ts", old_code: "two", new_code: "TWO!" },
      ])),
    ).rejects.toSatisfy(err => err instanceof AppError && err.status === 400 && /Denied by branch protection/.test(err.message));
    expect(calls.prs).toHaveLength(0);
  });

  // --- M7: verification step ------------------------------------------------

  it("verifies an applied scanner fix no longer trips its rule", async () => {
    const { gh } = fakeGh({
      "src/app.ts": 'const key = "AKIAABCDEFGHIJKLMNOP";',
    });

    const result = await applyFixesAndCreatePR(fixInput(gh, [
      {
        file: "src/app.ts",
        old_code: 'const key = "AKIAABCDEFGHIJKLMNOP";',
        new_code: "const key = process.env.AWS_KEY;",
        auditorNotes: "Rule: secret.aws-access-key (source: scanner, confidence: 0.95)",
      },
    ]));

    expect(result.verification.status).toBe("verified");
    expect(result.verification.checked).toBe(1);
    expect(result.verification.confirmed).toBe(1);
    expect(result.verification.rows[0].status).toBe("verified");
    expect(result.partial).toBe(false);
  });

  it("reports still-present instead of success when the pattern survives", async () => {
    const { gh } = fakeGh({
      "src/app.ts": 'const a = "AKIAABCDEFGHIJKLMNOP";\nconst b = "AKIAQRSTUVWXYZ123456";',
    });

    const result = await applyFixesAndCreatePR(fixInput(gh, [
      {
        file: "src/app.ts",
        old_code: 'const a = "AKIAABCDEFGHIJKLMNOP";',
        new_code: "const a = process.env.AWS_KEY_A;",
        auditorNotes: "Rule: secret.aws-access-key (source: scanner, confidence: 0.95)",
      },
    ]));

    expect(result.verification.status).toBe("partial");
    expect(result.verification.rows[0].status).toBe("still-present");
    // Verification leftovers make the run partial even with zero skips
    expect(result.skipped).toEqual([]);
    expect(result.partial).toBe(true);
    // …and the PR body carries the warning
    expect(result.prUrl).toBeTruthy();
  });

  it("marks AI findings manual — never a fabricated pass", async () => {
    const { gh } = fakeGh({ "src/app.ts": "computeRisk()" });

    const result = await applyFixesAndCreatePR(fixInput(gh, [
      {
        file: "src/app.ts",
        old_code: "computeRisk()",
        new_code: "computeRisk(userInput)",
        auditorNotes: "Rule: ai.recommendation (source: ai, confidence: 0.80)",
      },
    ]));

    expect(result.verification.status).toBe("manual");
    expect(result.verification.rows[0].status).toBe("manual");
  });

  // --- M7/A-25: per-file failures are partial, not silent --------------------

  it("surfaces a one-file commit failure as partial success (A-25)", async () => {
    const { gh, calls } = fakeGh({ "src/a.ts": "one", "src/b.ts": "two" }, {
      failPutsFor: ["src/b.ts"],
      failPutStatus: 500,
    });

    const result = await applyFixesAndCreatePR(fixInput(gh, [
      { file: "src/a.ts", old_code: "one", new_code: "ONE!" },
      { file: "src/b.ts", old_code: "two", new_code: "TWO!" },
    ]));

    expect(result.modifiedFiles).toBe(1);
    expect(result.appliedIssues).toBe(1);
    expect(result.skipped).toHaveLength(1);
    expect(result.skipped[0].file).toBe("src/b.ts");
    expect(result.skipped[0].reason).toContain("commit failed");
    expect(result.partial).toBe(true);
    expect(calls.prs).toHaveLength(1); // partial PR still created — honestly labeled
  });

  // --- M7: file changed between preview and commit → skip + report ----------

  it("hard-fails when every anchor drifted after the preview — reasons attached (A-25)", async () => {
    // Preview fetched "old body"; by apply time the file reads differently.
    const { gh, calls } = fakeGh({ "src/x.ts": "the file was edited by someone else meanwhile" });

    const rejection = await applyFixesAndCreatePR(fixInput(gh, [
      { file: "src/x.ts", old_code: "old body", new_code: "new body" },
    ])).catch(err => err);

    expect(rejection).toBeInstanceOf(AppError);
    expect(rejection.status).toBe(400);
    const details = rejection.details as Array<{ file: string; reason: string }>;
    expect(details[0].file).toBe("src/x.ts");
    expect(details[0].reason).toContain("no longer matches");
    // nothing applied → no PR, no silent success
    expect(calls.prs).toHaveLength(0);
    expect(calls.puts).toHaveLength(0);
  });
});
