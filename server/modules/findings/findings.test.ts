import { describe, it, expect, beforeAll, afterAll, vi, type MockedFunction } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import mongoose from "mongoose";
import type { Express } from "express";
import { startTestDb, stopTestDb } from "../../test/helpers/db";
import { ENV } from "../../config/env";
import { User, type UserDocument } from "../../models/User";
import { Workspace } from "../../models/Workspace";
import { WorkspaceMember } from "../../models/WorkspaceMember";
import { ProviderConnection } from "../../models/ProviderConnection";
import { Repository } from "../../models/Repository";
import { Finding } from "../../models/Finding";
import { Audit } from "../../models/Audit";
import { AuditItem } from "../../models/AuditItem";
import { app, registerTerminalHandlers } from "../../app";
import { computeFingerprint } from "./fingerprint";
import { recordFindingsForAudit, getRepoHealth, compareAudits, HEALTH_SATURATION } from "./service";
import { runRepoAudit, type RepoAuditResult } from "../audits/service";
import { runTask } from "../../integrations/ai/gateway";
import type { SourceControlProvider } from "../../integrations/source-control/types";

/**
 * Findings lifecycle (M4): fingerprints, dedupe-on-insert, reopen/regression,
 * health score and audit comparison — against the real models. The AI gateway
 * is mocked (spread of the actual module); the SCM provider is a stub so the
 * repo-audit wiring test exercises the full staged-engine path.
 */

vi.mock("../../integrations/ai/gateway", async importOriginal => {
  const actual = await importOriginal<typeof import("../../integrations/ai/gateway")>();
  return {
    ...actual,
    runTask: vi.fn(async () => ({
      data: {
        issues: [
          {
            type: "security",
            severity: "critical",
            description: "eval used on untrusted input in menuBtn",
            file: "src/app.js",
            old_code: "const a = eval(input);",
          },
        ],
      },
    })),
  };
});

const evalIssue = {
  type: "security",
  severity: "critical",
  description: "eval used on untrusted input in menuBtn",
  file: "src/app.js",
  old_code: "const a = eval(input);",
};

const secIssue = {
  type: "security",
  severity: "high",
  description: "hardcoded api key in config",
  file: "src/config.js",
  old_code: "const KEY = 'sk-1234567890abcdef';",
};

function runTaskResponse(issues: Array<Record<string, unknown>>) {
  (runTask as MockedFunction<typeof runTask>).mockResolvedValue({ data: { issues } } as never);
}

/**
 * Minimal SCM provider stub for the staged audit engine. File contents are
 * deliberately scanner-clean (no eval() calls, no credential-shaped strings)
 * so the integration tests exercise the AI chunk path deterministically.
 */
function fakeProvider(): SourceControlProvider {
  return {
    name: "github",
    capabilities: new Set(),
    fetchRepository: vi.fn(async () => ({
      providerExternalId: "R_find_a", provider: "github", ownerAccount: "acme",
      fullName: "acme/one", name: "one", description: null, visibility: "public",
      archived: false, defaultBranch: "main", htmlUrl: null,
    })),
    listTree: vi.fn(async () => ({
      entries: [
        { path: "src/app.js", type: "file" as const, size: 100, sha: "s1" },
        { path: "src/config.js", type: "file" as const, size: 80, sha: "s2" },
        // A test file keeps the engine's no-tests heuristic quiet — repo-level
        // findings would otherwise shift every lifecycle count below.
        { path: "tests/app.test.js", type: "file" as const, size: 20, sha: "s3" },
      ],
      truncated: false,
      headSha: "c0ffee1234567890c0ffee1234567890c0ffee123",
    })),
    fetchFileContent: vi.fn(async (_owner: string, _repo: string, path: string) =>
      path === "src/app.js"
        ? "function menuBtn(){ const a = safeEval(input); }\n"
        : "const KEY = 'aaaaaaaaaaaaaaaaaaaaaaaa';\n",
    ),
    listCommits: vi.fn(async () => []),
  } as unknown as SourceControlProvider;
}

let userA: UserDocument; // workspace owner — runs the audits
let userE: UserDocument; // outsider

let wsA: { id: string };
let repoA: { id: string }; // audited via runRepoAudit integration tests
let repoB: { id: string }; // never audited — HTTP health/unaudited checks

beforeAll(async () => {
  await startTestDb("findings-test");
  await Promise.all([
    Workspace.syncIndexes(),
    WorkspaceMember.syncIndexes(),
    ProviderConnection.syncIndexes(),
    Repository.syncIndexes(),
    Finding.syncIndexes(),
    Audit.syncIndexes(),
    AuditItem.syncIndexes(),
  ]);
  registerTerminalHandlers(app as Express);

  userA = (await User.create({ githubId: "400001", username: "audit-owner" })) as unknown as UserDocument;
  userE = (await User.create({ githubId: "400005", username: "outsider-e" })) as unknown as UserDocument;

  const ws = await Workspace.create({ name: "Findings", slug: "findings-ws", owner: userA._id, type: "team" });
  wsA = { id: String(ws._id) };
  await WorkspaceMember.create({ workspaceId: ws._id, userId: userA._id, role: "owner", status: "active" });

  const connection = await ProviderConnection.create({
    workspaceId: ws._id,
    provider: "github",
    kind: "oauth-user",
    status: "connected",
    providerAccountId: "gh-1",
    providerAccountLogin: "audit-owner",
    scopes: ["repo"],
    credentialsEncrypted: "enc-test",
  });

  const repo = await Repository.create({
    workspaceId: ws._id,
    providerConnectionId: connection._id,
    provider: "github",
    providerExternalId: "R_find_a",
    ownerLabels: { account: "acme", fullName: "acme/one" },
    name: "one",
    defaultBranch: "main",
    syncState: "active",
  });
  repoA = { id: String(repo._id) };

  const repo2 = await Repository.create({
    workspaceId: ws._id,
    providerConnectionId: connection._id,
    provider: "github",
    providerExternalId: "R_find_b",
    ownerLabels: { account: "acme", fullName: "acme/two" },
    name: "two",
    defaultBranch: "main",
    syncState: "active",
  });
  repoB = { id: String(repo2._id) };
}, 180_000);

afterAll(async () => {
  await stopTestDb();
}, 60_000);

describe("computeFingerprint", () => {
  it("is deterministic for identical inputs", () => {
    const a = computeFingerprint({ filePath: "src/app.js", issueType: "security", code: "eval(input)", description: "x" });
    const b = computeFingerprint({ filePath: "src/app.js", issueType: "security", code: "eval(input)", description: "x" });
    expect(a).toBe(b);
  });

  it("carries the v1 version prefix", () => {
    expect(computeFingerprint({ filePath: "a.js", issueType: "security", code: "x", description: "y" })).toMatch(/^v1:[0-9a-f]{32}$/);
  });

  it("survives whitespace and case churn in the excerpt", () => {
    const a = computeFingerprint({ filePath: "src/App.js", issueType: "security", code: "const  a = eval(input);", description: "d" });
    const b = computeFingerprint({ filePath: "src\\app.js", issueType: "security", code: "const a =  eval(input);", description: "d" });
    expect(a).toBe(b);
  });

  it("changes with path, issue class or anchor", () => {
    const base = computeFingerprint({ filePath: "src/app.js", issueType: "security", code: "eval(input)", description: "d" });
    expect(computeFingerprint({ filePath: "src/other.js", issueType: "security", code: "eval(input)", description: "d" })).not.toBe(base);
    expect(computeFingerprint({ filePath: "src/app.js", issueType: "performance", code: "eval(input)", description: "d" })).not.toBe(base);
    expect(computeFingerprint({ filePath: "src/app.js", issueType: "security", code: "other(input)", description: "d" })).not.toBe(base);
  });
});

describe("recordFindingsForAudit lifecycle", () => {
  it("creates then updates the SAME row on re-detection (dedupe spine)", async () => {
    const run1 = await recordFindingsForAudit({
      workspaceId: wsA.id,
      repositoryId: repoA.id,
      auditId: new mongoose.Types.ObjectId().toString(),
      findings: [
        {
          category: "security",
          severity: "critical",
          filePath: "src/app.js",
          excerpt: "const a = eval(input);",
          description: "eval used on untrusted input in menuBtn",
        },
      ],
    });
    expect(run1.created).toBe(1);
    expect(run1.total).toBe(1);

    const before = await Finding.findOne({ repositoryId: repoA.id });
    const firstSeen = before!.lastDetectedAt.getTime();

    await new Promise(r => setTimeout(r, 5));
    const run2 = await recordFindingsForAudit({
      workspaceId: wsA.id,
      repositoryId: repoA.id,
      auditId: new mongoose.Types.ObjectId().toString(),
      findings: [
        {
          category: "security",
          severity: "critical",
          filePath: "src/app.js",
          excerpt: "const a = eval(input);",
          description: "eval used on untrusted input in menuBtn",
        },
      ],
    });
    expect(run2.created).toBe(0);
    expect(run2.updated).toBe(1);

    const rows = await Finding.find({ repositoryId: repoA.id });
    expect(rows).toHaveLength(1);
    expect(rows[0].status).toBe("open");
    expect(rows[0].lastDetectedAt.getTime()).toBeGreaterThan(firstSeen);
    expect(firstSeen).toBe(rows[0].firstDetectedAt.getTime());
  });

  it("collapses duplicate fingerprints inside one run", async () => {
    const dup = {
      category: "quality" as const,
      severity: "low" as const,
      filePath: "src/dup.js",
      excerpt: "same line;",
      description: "same description",
    };
    const result = await recordFindingsForAudit({
      workspaceId: wsA.id,
      repositoryId: repoA.id,
      auditId: new mongoose.Types.ObjectId().toString(),
      findings: [dup, { ...dup }],
    });
    expect(result.created).toBe(1);
    expect(await Finding.countDocuments({ "evidence.excerpt": "same line;" })).toBe(1);
  });

  it("reopens a fixed finding and sets the regression flag", async () => {
    // Fresh fingerprint, created open, then manually fixed (as the fix flow would)
    const seeded = await recordFindingsForAudit({
      workspaceId: wsA.id,
      repositoryId: repoA.id,
      auditId: new mongoose.Types.ObjectId().toString(),
      findings: [
        {
          category: "performance",
          severity: "medium",
          filePath: "src/perf.js",
          excerpt: "for (let i = 0; i < n; i++) {}",
          description: "unused loop",
        },
      ],
    });
    expect(seeded.created).toBe(1);
    await Finding.updateOne({ repositoryId: repoA.id, filePath: "src/perf.js" }, { status: "fixed", resolvedAt: new Date() });

    const rerun = await recordFindingsForAudit({
      workspaceId: wsA.id,
      repositoryId: repoA.id,
      auditId: new mongoose.Types.ObjectId().toString(),
      findings: [
        {
          category: "performance",
          severity: "medium",
          filePath: "src/perf.js",
          excerpt: "for (let i = 0; i < n; i++) {}",
          description: "unused loop",
        },
      ],
    });
    expect(rerun.reopened).toBe(1);
    const row = await Finding.findOne({ repositoryId: repoA.id, filePath: "src/perf.js" });
    expect(row!.status).toBe("reopened");
    expect(row!.regression).toBe(true);
    expect(row!.regressionCount).toBe(1);
    expect(row!.resolvedAt).toBeNull();
  });

  it("keeps in_progress and ignored decisions untouched", async () => {
    await recordFindingsForAudit({
      workspaceId: wsA.id,
      repositoryId: repoA.id,
      auditId: new mongoose.Types.ObjectId().toString(),
      findings: [
        { category: "quality", severity: "low", filePath: "src/wip.js", excerpt: "todo wip;", description: "work in progress" },
        { category: "quality", severity: "low", filePath: "src/gone.js", excerpt: "ignored thing;", description: "pre-ignored" },
      ],
    });
    await Finding.updateOne({ repositoryId: repoA.id, filePath: "src/wip.js" }, { status: "in_progress" });
    await Finding.updateOne({ repositoryId: repoA.id, filePath: "src/gone.js" }, { status: "ignored" });

    const result = await recordFindingsForAudit({
      workspaceId: wsA.id,
      repositoryId: repoA.id,
      auditId: new mongoose.Types.ObjectId().toString(),
      findings: [
        { category: "quality", severity: "low", filePath: "src/wip.js", excerpt: "todo wip;", description: "work in progress" },
        { category: "quality", severity: "low", filePath: "src/gone.js", excerpt: "ignored thing;", description: "pre-ignored" },
      ],
    });
    expect(result.updated).toBe(1);
    expect(result.suppressed).toBe(1);
    expect(result.reopened).toBe(0);

    expect((await Finding.findOne({ repositoryId: repoA.id, filePath: "src/wip.js" }))!.status).toBe("in_progress");
    expect((await Finding.findOne({ repositoryId: repoA.id, filePath: "src/gone.js" }))!.status).toBe("ignored");
  });
});

describe("repo audit wiring (integration through runRepoAudit)", () => {
  it("binds the audit to the repository and feeds the findings lifecycle", async () => {
    runTaskResponse([evalIssue]);
    const done = (await runRepoAudit({
      owner: "acme",
      repo: "one",
      provider: fakeProvider(),
      userId: String(userA._id),
    })) as unknown as RepoAuditResult;
    expect(done.findings).not.toBeNull();
    // The eval finding may already exist from the lifecycle suite — what this
    // test proves is that the audit FED the lifecycle for its repository.
    expect(done.findings!.total).toBeGreaterThanOrEqual(1);
    expect(done.findings!.created + done.findings!.updated).toBeGreaterThanOrEqual(1);

    const audit = await Audit.findById(done.auditId);
    expect(audit!.workspaceId?.toString()).toBe(wsA.id);
    expect(audit!.repositoryId?.toString()).toBe(repoA.id);
    expect(audit!.provider).toBe("github");
    expect(audit!.auditType).toBe("repo_full");
    expect(audit!.commitSha).toBe("c0ffee1234567890c0ffee1234567890c0ffee123");

    const item = await AuditItem.findOne({ auditId: done.auditId, label: /eval used on untrusted input/ });
    expect(item).not.toBeNull();
    expect(item!.findingId).not.toBeNull();
    const finding = await Finding.findById(item!.findingId);
    expect(finding!.filePath).toBe("src/app.js");
  });

  it("re-detection across two audit RUNS updates one row and catches regressions", async () => {
    // second run: same eval issue + a new one
    runTaskResponse([evalIssue, secIssue]);
    const run2 = (await runRepoAudit({
      owner: "acme",
      repo: "one",
      provider: fakeProvider(),
      userId: String(userA._id),
    })) as unknown as RepoAuditResult;
    expect(run2.findings!.updated).toBeGreaterThanOrEqual(1); // eval re-detected (repo-level heuristics may also update)
    expect(run2.findings!.created).toBe(1); // the new sec finding

    const evalFinding = await Finding.findOne({ repositoryId: repoA.id, filePath: "src/app.js" });
    const evalCount = await Finding.countDocuments({ repositoryId: repoA.id, filePath: "src/app.js" });
    expect(evalCount).toBe(1);
    expect(evalFinding!.status).toBe("open");

    // fix it, then run a third audit with the same issue → reopened
    await Finding.updateOne({ _id: evalFinding!._id }, { status: "fixed", resolvedAt: new Date() });
    runTaskResponse([evalIssue]);
    const run3 = (await runRepoAudit({
      owner: "acme",
      repo: "one",
      provider: fakeProvider(),
      userId: String(userA._id),
    })) as unknown as RepoAuditResult;
    expect(run3.findings!.reopened).toBe(1);
    expect((await Finding.findById(evalFinding!._id))!.status).toBe("reopened");
  });
});

describe("repo health", () => {
  it("is unaudited (null score) before any audit exists", async () => {
    const health = await getRepoHealth({ workspaceId: wsA.id, repositoryId: repoB.id });
    expect(health.score).toBeNull();
    expect(health.status).toBe("unaudited");
  });

  it("computes the published weighted formula and reflects staleness", async () => {
    // repoA open load: eval critical reopened (8) + sec high open (4)
    // + perf medium reopened (2) + wip low in_progress (1) + dup low open (1)
    const health = await getRepoHealth({ workspaceId: wsA.id, repositoryId: repoA.id });
    const expected = Math.max(0, Math.round(100 - (health.weightedOpen / HEALTH_SATURATION) * 100));
    expect(health.weightedOpen).toBe(16);
    expect(health.score).toBe(expected);
    expect(health.status).toBe("current");
    expect(health.regressions).toBe(2);
  });

  it("flags audits older than the stale window without hiding the score", async () => {
    const old = new Date(Date.now() - 45 * 86_400_000);
    // Mongoose timestamps drop explicit createdAt on update — bypass via the
    // raw collection so the audit genuinely ages 45 days.
    await Audit.collection.updateMany(
      { repositoryId: new mongoose.Types.ObjectId(repoA.id) },
      { $set: { createdAt: old } },
    );
    const health = await getRepoHealth({ workspaceId: wsA.id, repositoryId: repoA.id });
    expect(health.status).toBe("stale");
    expect(health.score).not.toBeNull();
    await Audit.collection.updateMany(
      { repositoryId: new mongoose.Types.ObjectId(repoA.id) },
      { $set: { createdAt: new Date() } },
    );
  });
});

describe("audit comparison", () => {
  let baseAuditId: string;
  let targetAuditId: string;

  beforeAll(async () => {
    const base = await Audit.create({
      userId: userA._id,
      title: "Base run",
      status: "completed",
      branch: "main",
      workspaceId: wsA.id,
      repositoryId: repoA.id,
      auditType: "repo_full",
    });
    baseAuditId = String(base._id);
    const target = await Audit.create({
      userId: userA._id,
      title: "Target run",
      status: "completed",
      branch: "main",
      workspaceId: wsA.id,
      repositoryId: repoA.id,
      auditType: "repo_full",
    });
    targetAuditId = String(target._id);

    const mk = (auditId: string, fingerprint: string, label: string) =>
      AuditItem.create({
        userId: userA._id,
        auditId,
        label,
        type: "security",
        value: "src/app.js",
        severity: "medium",
        complianceStatus: "non_compliant",
        fingerprint,
      });

    // base: A, B, C — target: A, B, D  → still A/B, new D, resolved C
    await Promise.all([
      mk(baseAuditId, "v1:aaa", "issue A"),
      mk(baseAuditId, "v1:bbb", "issue B"),
      mk(baseAuditId, "v1:ccc", "issue C"),
      mk(targetAuditId, "v1:aaa", "issue A"),
      mk(targetAuditId, "v1:bbb", "issue B"),
      mk(targetAuditId, "v1:ddd", "issue D"),
    ]);
  });

  it("diffs two fingerprinted audits", async () => {
    const cmp = await compareAudits({
      workspaceId: wsA.id,
      repositoryId: repoA.id,
      baseAuditId,
      targetAuditId,
    });
    expect(cmp.counts).toEqual({ stillPresent: 2, newInTarget: 1, resolvedInTarget: 1 });
    expect(cmp.stillPresent.map(i => i.fingerprint).sort()).toEqual(["v1:aaa", "v1:bbb"]);
    expect(cmp.newInTarget.map(i => i.fingerprint)).toEqual(["v1:ddd"]);
    expect(cmp.resolvedInTarget.map(i => i.fingerprint)).toEqual(["v1:ccc"]);
  });

  it("rejects legacy audits without fingerprints", async () => {
    const legacy = await Audit.create({
      userId: userA._id,
      title: "Legacy run",
      status: "completed",
      branch: "main",
      workspaceId: wsA.id,
      repositoryId: repoA.id,
    });
    await AuditItem.create({
      userId: userA._id,
      auditId: legacy._id,
      label: "legacy item",
      type: "security",
      value: "src/app.js",
      severity: "low",
      complianceStatus: "non_compliant",
    });
    await expect(
      compareAudits({ workspaceId: wsA.id, repositoryId: repoA.id, baseAuditId, targetAuditId: String(legacy._id) }),
    ).rejects.toMatchObject({ status: 400 });
  });

  it("404s audits from another repository", async () => {
    await expect(
      compareAudits({ workspaceId: wsA.id, repositoryId: repoB.id, baseAuditId, targetAuditId }),
    ).rejects.toMatchObject({ status: 404 });
  });
});

describe("findings HTTP endpoints", () => {
  function authCookie(user: UserDocument): string {
    const token = jwt.sign({ userId: String(user._id) }, ENV.JWT_SECRET as string, { expiresIn: "1h" });
    return `audit_token=${token}`;
  }

  it("lists findings with counts for members", async () => {
    const res = await request(app)
      .get(`/api/workspaces/${wsA.id}/repositories/${repoA.id}/findings`)
      .set("cookie", authCookie(userA));
    expect(res.status).toBe(200);
    expect(res.body.repository.fullName).toBe("acme/one");
    expect(res.body.findings.length).toBeGreaterThan(0);
    expect(res.body.counts.all).toBeGreaterThan(0);
    // severity-first ordering: the first row is the critical one
    expect(res.body.findings[0].severity).toBe("critical");
  });

  it("answers 404 for non-members (workspace is not enumerable)", async () => {
    const res = await request(app)
      .get(`/api/workspaces/${wsA.id}/repositories/${repoA.id}/findings`)
      .set("cookie", authCookie(userE));
    expect(res.status).toBe(404);
  });

  it("exposes health with the published formula note", async () => {
    const res = await request(app)
      .get(`/api/workspaces/${wsA.id}/repositories/${repoB.id}/health`)
      .set("cookie", authCookie(userA));
    expect(res.status).toBe(200);
    expect(res.body.score).toBeNull();
    expect(res.body.status).toBe("unaudited");
    expect(res.body.formula.saturation).toBe(HEALTH_SATURATION);
  });

  it("lists repository-bound audits and serves comparisons over HTTP", async () => {
    const auditsRes = await request(app)
      .get(`/api/workspaces/${wsA.id}/repositories/${repoA.id}/audits`)
      .set("cookie", authCookie(userA));
    expect(auditsRes.status).toBe(200);
    expect(auditsRes.body.audits.length).toBeGreaterThanOrEqual(4);
    expect(auditsRes.body.audits[0]).toHaveProperty("itemCount");

    const res = await request(app)
      .get(
        `/api/workspaces/${wsA.id}/repositories/${repoA.id}/audits/compare?base=000000000000000000000000&target=000000000000000000000001`,
      )
      .set("cookie", authCookie(userA));
    expect(res.status).toBe(404);

    const noParams = await request(app)
      .get(`/api/workspaces/${wsA.id}/repositories/${repoA.id}/audits/compare`)
      .set("cookie", authCookie(userA));
    expect(noParams.status).toBe(400);
  });
});
