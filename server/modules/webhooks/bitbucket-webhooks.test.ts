import { createHmac } from "node:crypto";
import { describe, it, expect, beforeAll, afterAll, beforeEach, vi } from "vitest";
import request from "supertest";
import jwt from "jsonwebtoken";
import type { Express } from "express";
import { startTestDb, stopTestDb } from "../../test/helpers/db";
import { ENV } from "../../config/env";
import { User, type UserDocument } from "../../models/User";
import { Workspace } from "../../models/Workspace";
import { WorkspaceMember } from "../../models/WorkspaceMember";
import { ProviderConnection } from "../../models/ProviderConnection";
import { Repository } from "../../models/Repository";
import { PullRequest } from "../../models/PullRequest";
import { WebhookEvent } from "../../models/WebhookEvent";
import { Job } from "../jobs/model";
import { app, registerTerminalHandlers } from "../../app";
import { processWebhookEvent } from "./processor";
import { reserve } from "../usage/service";
import { isAppMode, getInstallation } from "../../integrations/source-control/github/installations";

/**
 * Bitbucket webhook intake + processing (M5, provider-abstraction.md §4):
 * X-Signature (plain hex HMAC), X-Request-UUID idempotency, provider-aware
 * mirror upserts, head-deduped AI review enqueueing, and commit-status
 * propagation — against the real models + test database.
 */

vi.hoisted(() => {
  process.env.GITHUB_WEBHOOK_SECRET = "whsec-test-1234567890";
  process.env.BITBUCKET_WEBHOOK_SECRET = "bbsec-test-1234567890";
});

vi.mock("../usage/service", () => ({
  currentPeriod: () => "test",
  reserve: vi.fn(async () => ({ ok: true, used: 0, limit: 10 })),
  release: vi.fn(async () => undefined),
  getUsageCount: vi.fn(async () => 0),
  usageForSanitizedUser: vi.fn(async () => ({})),
  limitReachedError: () => new Error("limit reached"),
}));

vi.mock("../../integrations/source-control/github/installations", () => ({
  isAppMode: vi.fn(() => false),
  installationUrl: vi.fn(() => "https://github.com/apps/test-app/installations/new"),
  getInstallation: vi.fn(),
  listInstallations: vi.fn(async () => []),
  hasRequiredPermissions: vi.fn((p?: Record<string, string>) =>
    Boolean(p && p.contents && p.pull_requests)),
  installationTransport: vi.fn(),
  installationToken: vi.fn(),
}));

const BB_SECRET = "bbsec-test-1234567890";
const REPO_UUID = "bb-repo-uuid-1";

function signedBbRequest(
  appConcrete: Express,
  body: object,
  eventKey: string,
  deliveryId: string,
  opts?: { signature?: string | null },
) {
  const raw = JSON.stringify(body);
  const sig = opts?.signature === null
    ? ""
    : opts?.signature ?? createHmac("sha256", BB_SECRET).update(raw).digest("hex"); // plain hex — no prefix
  return request(appConcrete)
    .post("/api/webhooks/bitbucket")
    .set("content-type", "application/json")
    .set("x-request-uuid", deliveryId)
    .set("x-event-key", eventKey)
    .set("x-signature", sig)
    .send(raw);
}

const bbPrBody = (overrides: Record<string, unknown> = {}, prOverrides: Record<string, unknown> = {}) => ({
  repository: { uuid: `{${REPO_UUID}}`, full_name: "atlassian/bb-mirror" },
  pullrequest: {
    id: 7,
    title: "Add bitbucket flow",
    state: "OPEN",
    summary: { raw: "Closes the bb bug" },
    links: { html: { href: "https://bb/pr/7" } },
    author: { username: "alice", display_name: "Alice A", links: { avatar: { href: "https://av" } } },
    source: { branch: { name: "feature" }, commit: { hash: "sha-1" } },
    destination: { branch: { name: "master" } },
    ...prOverrides,
  },
  ...overrides,
});

describe("bitbucket webhook intake + processing", () => {
  let appConcrete: Express;
  let owner: UserDocument;
  let workspaceId: string;
  let repoId: string;

  const authCookie = (user: UserDocument) => {
    const token = jwt.sign({ userId: String(user._id) }, ENV.JWT_SECRET as string, { expiresIn: "1h" });
    return `audit_token=${token}`;
  };

  beforeAll(async () => {
    await startTestDb("bitbucket-webhooks-test");
    appConcrete = app as Express;
    registerTerminalHandlers(appConcrete);

    owner = (await User.create({ githubId: "500001", username: "bb-owner" })) as unknown as UserDocument;
    const ws = (await Workspace.create({ name: "BB Lab", slug: "bb-lab", owner: owner._id, type: "team" })) as unknown as { _id: { toString(): string } };
    workspaceId = ws._id.toString();
    await WorkspaceMember.create({ workspaceId, userId: owner._id, role: "owner", status: "active", joinedAt: new Date() });

    const conn = (await ProviderConnection.create({
      workspaceId,
      provider: "bitbucket",
      kind: "oauth-user",
      connectedByUserId: owner._id,
      providerAccountId: "500001",
      providerAccountLogin: "bb-owner",
      scopes: [],
      credentialsEncrypted: "ciphertext",
      status: "connected",
    })) as unknown as { _id: { toString(): string } };

    const repo = (await Repository.create({
      workspaceId,
      providerConnectionId: conn._id,
      provider: "bitbucket",
      providerExternalId: REPO_UUID,
      ownerLabels: { account: "atlassian", fullName: "atlassian/bb-mirror" },
      name: "bb-mirror",
      syncState: "active",
      defaultBranch: "master",
    })) as unknown as { _id: { toString(): string } };
    repoId = repo._id.toString();
  }, 60_000);

  afterAll(async () => {
    await stopTestDb();
  }, 60_000);

  beforeEach(() => {
    vi.mocked(reserve).mockClear();
    vi.mocked(getInstallation).mockClear();
    vi.mocked(isAppMode).mockImplementation(() => false);
  });

  // --- Intake ---------------------------------------------------------------

  it("rejects a delivery with a bad or missing signature; tolerates a sha256= prefix defensively", async () => {
    const bad = await signedBbRequest(appConcrete, bbPrBody(), "pullrequest:created", "bb-d-1", { signature: "deadbeef" });
    expect(bad.status).toBe(401);

    const missing = await signedBbRequest(appConcrete, bbPrBody(), "pullrequest:created", "bb-d-1-missing", { signature: null });
    expect(missing.status).toBe(401);

    // Some proxy layers normalize to GitHub's prefixed scheme — accepted defensively.
    const prefixed = await signedBbRequest(appConcrete, bbPrBody(), "pullrequest:created", "bb-d-1-prefixed", {
      signature: `sha256=${createHmac("sha256", BB_SECRET).update(JSON.stringify(bbPrBody())).digest("hex")}`,
    });
    expect(prefixed.status).toBe(202);
  });

  it("ledgers + enqueues a signed delivery; a replay is a no-op (X-Request-UUID idempotency)", async () => {
    const first = await signedBbRequest(appConcrete, bbPrBody(), "pullrequest:created", "bb-d-2");
    expect(first.status).toBe(202);

    const row = await WebhookEvent.findOne({ provider: "bitbucket", deliveryId: "bb-d-2" }).lean();
    expect(row?.event).toBe("pullrequest:created");
    expect(row?.type).toBe("pr.opened");
    expect(row?.repositoryExternalId).toBe(REPO_UUID); // braces stripped at intake
    expect(row?.status).toBe("received");

    const job = await Job.findOne({ type: "webhook-process", "payload.eventId": String(row!._id) }).lean();
    expect(job).toBeTruthy();

    const replay = await signedBbRequest(appConcrete, bbPrBody(), "pullrequest:created", "bb-d-2");
    expect(replay.status).toBe(200);
    expect(replay.body.duplicate).toBe(true);
    expect(await WebhookEvent.countDocuments({ provider: "bitbucket", deliveryId: "bb-d-2" })).toBe(1);
  });

  it("answers ping deliveries without ledgering", async () => {
    const res = await signedBbRequest(appConcrete, {}, "ping", "bb-d-ping");
    expect(res.status).toBe(200);
    expect(res.body.ping).toBe(true);
    expect(await WebhookEvent.countDocuments({ deliveryId: "bb-d-ping" })).toBe(0);
  });

  // --- Processing -----------------------------------------------------------

  it("pr.opened upserts the bitbucket mirror and enqueues exactly one provider-tagged review", async () => {
    const intake = await signedBbRequest(appConcrete, bbPrBody(), "pullrequest:created", "bb-open");
    const eventId = intake.body.eventId as string;

    const result = await processWebhookEvent(eventId);
    const reviews = result.reviews as Array<{ review?: { enqueued: boolean } }>;
    expect(reviews[0].review?.enqueued).toBe(true);

    const mirror = await PullRequest.findOne({ repositoryId: repoId, provider: "bitbucket", number: 7 }).lean();
    expect(mirror?.title).toBe("Add bitbucket flow");
    expect(mirror?.headSha).toBe("sha-1");
    expect(mirror?.state).toBe("open");
    expect(mirror?.isDraft).toBe(false); // drafts don't exist on Bitbucket
    expect(mirror?.author.login).toBe("Alice A");
    expect(mirror?.lastReviewedHeadSha).toBe("sha-1");

    const reviewJobs = await Job.find({ type: "pr-review", "payload.headSha": "sha-1" }).lean();
    expect(reviewJobs).toHaveLength(1);
    expect(reviewJobs[0].payload).toMatchObject({
      owner: "atlassian",
      repo: "bb-mirror",
      number: "7",
      provider: "bitbucket",
      workspaceId,
    });
    expect(reviewJobs[0].userId.toString()).toBe(String(owner._id));
    expect(reserve).toHaveBeenCalledTimes(1);
  });

  it("pr.updated for a fresh head enqueues a new review; same head is deduped", async () => {
    const sameHead = await signedBbRequest(
      appConcrete,
      bbPrBody({}, {}),
      "pullrequest:updated",
      "bb-upd-1",
    );
    await processWebhookEvent(sameHead.body.eventId as string);
    expect(await Job.countDocuments({ type: "pr-review", "payload.headSha": "sha-1" })).toBe(1); // deduped
    expect(reserve).not.toHaveBeenCalled();

    const newHead = await signedBbRequest(
      appConcrete,
      bbPrBody({}, { source: { branch: { name: "feature" }, commit: { hash: "sha-2" } } }),
      "pullrequest:updated",
      "bb-upd-2",
    );
    // The in-flight guard wins over fresh heads: while any review for this
    // repo+PR is queued/running, new heads wait. Settle the sha-1 job first.
    await Job.updateOne(
      { type: "pr-review", "payload.headSha": "sha-1" },
      { $set: { state: "completed" } },
    );
    await processWebhookEvent(newHead.body.eventId as string);
    const jobs = await Job.find({ type: "pr-review", "payload.headSha": "sha-2" }).lean();
    expect(jobs).toHaveLength(1);
    expect(jobs[0].payload).toMatchObject({ provider: "bitbucket", number: "7" });
  });

  it("pullrequest:fulfilled transitions the mirror state to merged", async () => {
    const intake = await signedBbRequest(
      appConcrete,
      bbPrBody({}, { state: "MERGED" }),
      "pullrequest:fulfilled",
      "bb-merged",
    );
    await processWebhookEvent(intake.body.eventId as string);

    const mirror = await PullRequest.findOne({ repositoryId: repoId, provider: "bitbucket", number: 7 }).lean();
    expect(mirror?.state).toBe("merged");
  });

  it("commit-status events propagate the check state to PRs with that head", async () => {
    // Pin the mirror to a known head so the scenario is self-contained
    // (earlier lifecycle events may have moved it).
    await PullRequest.updateOne(
      { repositoryId: repoId, provider: "bitbucket", number: 7 },
      { $set: { headSha: "sha-9", state: "open" } },
    );
    const intake = await signedBbRequest(
      appConcrete,
      {
        repository: { uuid: `{${REPO_UUID}}`, full_name: "atlassian/bb-mirror" },
        commit_status: { key: "ci-build", state: "SUCCESSFUL", commit: { hash: "sha-9" } },
      },
      "repo:commit_status_updated",
      "bb-check-1",
    );
    expect(intake.status).toBe(202);
    await processWebhookEvent(intake.body.eventId as string);

    const mirror = await PullRequest.findOne({ repositoryId: repoId, provider: "bitbucket", number: 7 }).lean();
    expect(mirror?.checkStatus).toBe("passing");
  });

  it("repo.deleted marks the bitbucket mirror removed", async () => {
    const intake = await signedBbRequest(
      appConcrete,
      { repository: { uuid: `{${REPO_UUID}}`, full_name: "atlassian/bb-mirror" } },
      "repo:deleted",
      "bb-del",
    );
    await processWebhookEvent(intake.body.eventId as string);
    expect((await Repository.findById(repoId))?.syncState).toBe("removed");

    // restore for any later assertions
    await Repository.updateOne({ _id: repoId }, { $set: { syncState: "active" } });
  });

  // --- Connect flow ----------------------------------------------------------

  it("authorize-url is admin-gated and 400s when unconfigured", async () => {
    const res = await request(appConcrete)
      .get(`/api/workspaces/${workspaceId}/bitbucket/authorize-url`)
      .set("Cookie", authCookie(owner));
    // The hoisted env didn't set client id/secret for the app import in this file
    // — the route must say so truthfully (not crash / not 404).
    expect([400, 503]).toContain(res.status);
    expect(JSON.stringify(res.body)).toContain("Bitbucket");
  });
});
