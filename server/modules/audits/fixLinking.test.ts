import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { startTestDb, stopTestDb } from "../../test/helpers/db";
import { Workspace } from "../../models/Workspace";
import { ProviderConnection } from "../../models/ProviderConnection";
import { Repository } from "../../models/Repository";
import { Finding } from "../../models/Finding";
import { PullRequest } from "../../models/PullRequest";
import { AuditItem } from "../../models/AuditItem";
import { Audit } from "../../models/Audit";
import { User } from "../../models/User";
import { applyFixesAndCreatePR, linkFixPrToFindings, type ApplyFixInput } from "./service";
import { computeFingerprint } from "../findings/fingerprint";

/**
 * M7 finding linkage: a created fix PR must (1) exist as a PullRequest mirror
 * row, (2) flip its matched Findings open→in_progress (never downgrading a
 * human's fixed/ignored/accepted_risk call), and (3) land in
 * relatedPullRequests. Runs against the real models — the GitHub client is a
 * stub like fixes.test.ts, but with per-test PR numbers so the unique
 * (repositoryId, provider, number) index never collides.
 */

const evalFingerprint = computeFingerprint({
  filePath: "src/app.js",
  issueType: "security",
  code: "const a = eval(input);",
  description: "eval used on untrusted input in menuBtn",
});

const corsFingerprint = computeFingerprint({
  filePath: "src/server.js",
  issueType: "security",
  code: "Access-Control-Allow-Origin: *",
  description: "permissive CORS policy",
});

let mirrorRepoId: string;

function fakeGh() {
  let nextPrNumber = 101;
  return {
    get: async (url: string) => {
      if (url.includes("/branches/") && url.endsWith("/protection")) {
        throw Object.assign(new Error("protection endpoint"), { status: 404, name: "GitHubApiError" });
      }
      if (url.includes("/git/ref/heads/")) return { object: { sha: "base123" } };
      const rest = url.split("/contents/")[1] ?? "";
      const p = decodeURIComponent(rest.split("?ref=")[0]);
      if (p === "src/app.js") {
        return { content: Buffer.from("const a = eval(input);").toString("base64"), sha: "sha-app" };
      }
      throw Object.assign(new Error(`404 ${p}`), { status: 404, name: "GitHubApiError" });
    },
    put: async () => ({}),
    post: async (url: string) => {
      if (url.endsWith("/git/refs")) return {};
      const number = nextPrNumber++;
      return { html_url: `https://github.com/acme/one/pull/${number}`, number };
    },
  };
}

function fixInput(gh: unknown, issues: Array<Record<string, unknown>>): ApplyFixInput {
  return {
    owner: "acme",
    repo: "one",
    targetBranch: "main",
    issues: issues as never[],
    gh: gh as ApplyFixInput["gh"],
  };
}

beforeAll(async () => {
  await startTestDb("fix-linking-test");
  await Promise.all([
    Workspace.syncIndexes(),
    ProviderConnection.syncIndexes(),
    Repository.syncIndexes(),
    Finding.syncIndexes(),
    PullRequest.syncIndexes(),
    Audit.syncIndexes(),
    AuditItem.syncIndexes(),
  ]);

  const user = await User.create({ githubId: "500001", username: "fix-linker" });
  const ws = await Workspace.create({ name: "Linking", slug: "linking-ws", owner: user._id, type: "team" });
  const connection = await ProviderConnection.create({
    workspaceId: ws._id,
    provider: "github",
    kind: "oauth-user",
    status: "connected",
    providerAccountId: "gh-5",
    providerAccountLogin: "fix-linker",
    scopes: ["repo"],
    credentialsEncrypted: "enc-test",
  });
  const repo = await Repository.create({
    workspaceId: ws._id,
    providerConnectionId: connection._id,
    provider: "github",
    providerExternalId: "R_link_a",
    ownerLabels: { account: "acme", fullName: "acme/one" },
    name: "one",
    defaultBranch: "main",
    syncState: "active",
  });
  mirrorRepoId = String(repo._id);

  // Two open findings + one ignored (human's call must stand)
  await Finding.create({
    workspaceId: ws._id,
    repositoryId: repo._id,
    fingerprint: evalFingerprint,
    severity: "critical",
    category: "security",
    confidence: 0.95,
    filePath: "src/app.js",
    evidence: { excerpt: "const a = eval(input);" },
    description: "eval used on untrusted input in menuBtn",
    status: "open",
  });
  await Finding.create({
    workspaceId: ws._id,
    repositoryId: repo._id,
    fingerprint: corsFingerprint,
    severity: "high",
    category: "security",
    confidence: 0.95,
    filePath: "src/server.js",
    evidence: { excerpt: "Access-Control-Allow-Origin: *" },
    description: "permissive CORS policy",
    status: "ignored",
  });
}, 180_000);

afterAll(async () => {
  await stopTestDb();
}, 60_000);

describe("linkFixPrToFindings", () => {
  it("returns null when the payload carries no item identity", async () => {
    const out = await linkFixPrToFindings({
      owner: "acme",
      repo: "one",
      prNumber: 1,
      prUrl: "https://github.com/acme/one/pull/1",
      branch: "auditpilot-fix-x",
      baseBranch: "main",
      title: "t",
      identities: [{ file: "x" } as never],
    });
    expect(out).toBeNull();
    expect(await PullRequest.countDocuments()).toBe(0);
  });

  it("returns null when no repository mirror matches owner/repo", async () => {
    const out = await linkFixPrToFindings({
      owner: "acme",
      repo: "UNKNOWN-REPO",
      prNumber: 2,
      prUrl: "https://github.com/acme/UNKNOWN-REPO/pull/2",
      branch: "auditpilot-fix-x",
      baseBranch: "main",
      title: "t",
      identities: [{ fingerprint: evalFingerprint }],
    });
    expect(out).toBeNull();
  });

  it("upserts the PR row and links matched findings", async () => {
    const out = await linkFixPrToFindings({
      owner: "acme",
      repo: "one",
      prNumber: 77,
      prUrl: "https://github.com/acme/one/pull/77",
      branch: "auditpilot-fix-anchor-revalidation",
      baseBranch: "main",
      title: "AuditPilot: fix eval",
      identities: [{ fingerprint: evalFingerprint }, { fingerprint: corsFingerprint }],
    });

    expect(out).toEqual({ attempted: 2, linked: 2, repositoryId: mirrorRepoId });

    const prRow = await PullRequest.findOne({ number: 77 });
    expect(prRow).toBeTruthy();
    expect(prRow!.provider).toBe("github");
    expect(prRow!.sourceBranch).toBe("auditpilot-fix-anchor-revalidation");
    expect(prRow!.destinationBranch).toBe("main");
    expect(prRow!.author.login).toBe("auditpilot");

    const evalRow = await Finding.findOne({ fingerprint: evalFingerprint });
    expect(evalRow!.status).toBe("in_progress"); // open → fix under review
    expect(evalRow!.relatedPullRequests.map(String)).toContain(String(prRow!._id));

    const corsRow = await Finding.findOne({ fingerprint: corsFingerprint });
    expect(corsRow!.status).toBe("ignored"); // the human's call stands
    expect(corsRow!.relatedPullRequests.map(String)).toContain(String(prRow!._id));
  });

  it("never downgrades an already-linked lifecycle on replay", async () => {
    const before = await Finding.findOne({ fingerprint: evalFingerprint });

    const out = await linkFixPrToFindings({
      owner: "acme",
      repo: "one",
      prNumber: 77,
      prUrl: "https://github.com/acme/one/pull/77",
      branch: "auditpilot-fix-anchor-revalidation",
      baseBranch: "main",
      title: "AuditPilot: fix eval",
      identities: [{ fingerprint: evalFingerprint }],
    });

    expect(out!.linked).toBe(1); // $addToSet replay is idempotent
    const after = await Finding.findOne({ fingerprint: evalFingerprint });
    expect(after!.status).toBe("in_progress");
    expect(after!.relatedPullRequests).toHaveLength(before!.relatedPullRequests.length + 0);
  });
});

describe("applyFixesAndCreatePR → linkage end-to-end", () => {
  it("links findings by issue fingerprint during the real apply flow", async () => {
    const result = await applyFixesAndCreatePR(
      fixInput(fakeGh(), [
        {
          file: "src/app.js",
          old_code: "const a = eval(input);",
          new_code: "const a = safeEval(input);",
          fingerprint: evalFingerprint,
        },
      ]),
    );

    expect(result.findingsLinked).toBe(1);
    const prRow = await PullRequest.findOne({ number: result.prNumber });
    expect(prRow).toBeTruthy();

    const evalRow = await Finding.findOne({ fingerprint: evalFingerprint });
    expect(evalRow!.status).toBe("in_progress");
    expect(evalRow!.relatedPullRequests.map(String)).toContain(String(prRow!._id));
  });

  it("resolves identity through AuditItem when only itemId is sent", async () => {
    const finding = await Finding.findOne({ fingerprint: evalFingerprint });
    const audit = await Audit.create({ userId: finding!.workspaceId, title: "t", status: "completed" });
    const item = await AuditItem.create({
      auditId: audit._id,
      label: "eval used on untrusted input in menuBtn",
      type: "security",
      value: "src/app.js",
      old_code: "const a = eval(input);",
      fingerprint: evalFingerprint,
      findingId: finding!._id,
    });

    const result = await applyFixesAndCreatePR(
      fixInput(fakeGh(), [
        {
          file: "src/app.js",
          old_code: "const a = eval(input);",
          new_code: "const a = sandbox(input);",
          itemId: String(item._id),
        },
      ]),
    );

    expect(result.findingsLinked).toBe(1);
  });

  it("stays DB-free (findingsLinked null) for legacy payloads without identity", async () => {
    const result = await applyFixesAndCreatePR(
      fixInput(fakeGh(), [
        { file: "src/app.js", old_code: "const a = eval(input);", new_code: "const a = parse(input);" },
      ]),
    );
    expect(result.findingsLinked).toBeNull();
  });
});
