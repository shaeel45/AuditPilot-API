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
 * Webhook intake + normalized processing (M3, target-architecture §4).
 * Network boundary is mocked (GitHub App API, usage reservation); signature
 * verification, the ledger, mirror upserts, and dedupe semantics run for
 * real against the test database.
 */

vi.hoisted(() => {
  process.env.GITHUB_WEBHOOK_SECRET = "whsec-test-1234567890";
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

const SECRET = "whsec-test-1234567890";

function signedRequest(
  appConcrete: Express,
  body: object,
  event: string,
  deliveryId: string,
  opts?: { signature?: string | null },
) {
  // superagent JSON-stringifies Buffer bodies — send the raw string so the
  // server sees the exact bytes this signature was computed over.
  const raw = JSON.stringify(body);
  const sig = opts?.signature === null
    ? ""
    : opts?.signature ?? `sha256=${createHmac("sha256", SECRET).update(raw).digest("hex")}`;
  return request(appConcrete)
    .post("/api/webhooks/github")
    .set("content-type", "application/json")
    .set("x-github-delivery", deliveryId)
    .set("x-github-event", event)
    .set("x-hub-signature-256", sig)
    .send(raw);
}

const prBody = (overrides: Record<string, unknown> = {}) => ({
  action: "opened",
  repository: {
    id: 111,
    node_id: "R_repo",
    full_name: "octocat/synced-repo",
    default_branch: "main",
  },
  pull_request: {
    id: 501,
    node_id: "PR_501",
    number: 1,
    title: "Add webhook flow",
    state: "open",
    draft: false,
    merged_at: null,
    html_url: "https://x/1",
    additions: 12,
    deletions: 3,
    head: { ref: "feature", sha: "sha-1" },
    base: { ref: "main" },
    user: { login: "alice", avatar_url: null },
  },
  ...overrides,
});

describe("webhook intake + processing", () => {
  let appConcrete: Express;
  let owner: UserDocument;
  let workspaceId: string;
  let repoId: string;
  let connId: string;

  const authCookie = (user: UserDocument) => {
    const token = jwt.sign({ userId: String(user._id) }, ENV.JWT_SECRET as string, { expiresIn: "1h" });
    return `audit_token=${token}`;
  };

  beforeAll(async () => {
    await startTestDb("webhooks-test");
    appConcrete = app as Express;
    registerTerminalHandlers(appConcrete);

    owner = (await User.create({ githubId: "400001", username: "wh-owner" })) as unknown as UserDocument;
    const ws = (await Workspace.create({ name: "WH Lab", slug: "wh-lab", owner: owner._id, type: "team" })) as unknown as { _id: { toString(): string } };
    workspaceId = ws._id.toString();
    await WorkspaceMember.create({ workspaceId, userId: owner._id, role: "owner", status: "active", joinedAt: new Date() });

    const conn = (await ProviderConnection.create({
      workspaceId,
      provider: "github",
      kind: "oauth-user",
      connectedByUserId: owner._id,
      providerAccountId: "400001",
      providerAccountLogin: "wh-owner",
      scopes: [],
      credentialsEncrypted: "ciphertext",
      status: "connected",
    })) as unknown as { _id: { toString(): string } };
    connId = conn._id.toString();

    const repo = (await Repository.create({
      workspaceId,
      providerConnectionId: conn._id,
      provider: "github",
      providerExternalId: "R_repo",
      ownerLabels: { account: "octocat", fullName: "octocat/synced-repo" },
      name: "synced-repo",
      syncState: "active",
      defaultBranch: "main",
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

  it("rejects a delivery with a bad or missing signature", async () => {
    const bad = await signedRequest(appConcrete, prBody(), "pull_request", "d-1", { signature: "sha256=deadbeef" });
    expect(bad.status).toBe(401);

    const missing = await signedRequest(appConcrete, prBody(), "pull_request", "d-1", { signature: null });
    expect(missing.status).toBe(401);
  });

  it("ledgers + enqueues a signed delivery; a replay is a no-op (idempotency)", async () => {
    const first = await signedRequest(appConcrete, prBody(), "pull_request", "d-2");
    expect(first.status).toBe(202);

    const row = await WebhookEvent.findOne({ deliveryId: "d-2" }).lean();
    expect(row?.event).toBe("pull_request");
    expect(row?.type).toBe("pr.opened");
    expect(row?.repositoryExternalId).toBe("R_repo");
    expect(row?.status).toBe("received");

    const job = await Job.findOne({ type: "webhook-process", "payload.eventId": String(row!._id) }).lean();
    expect(job).toBeTruthy();

    const replay = await signedRequest(appConcrete, prBody(), "pull_request", "d-2");
    expect(replay.status).toBe(200);
    expect(replay.body.duplicate).toBe(true);

    const rowCount = await WebhookEvent.countDocuments({ deliveryId: "d-2" });
    expect(rowCount).toBe(1);
    const jobCount = await Job.countDocuments({ type: "webhook-process", "payload.eventId": String(row!._id) });
    expect(jobCount).toBe(1);
  });

  it("answers ping deliveries without ledgering", async () => {
    const res = await signedRequest(appConcrete, { zen: "keep it simple" }, "ping", "d-ping");
    expect(res.status).toBe(200);
    expect(res.body.ping).toBe(true);
    expect(await WebhookEvent.countDocuments({ deliveryId: "d-ping" })).toBe(0);
  });

  // --- Processing -----------------------------------------------------------

  it("pr.opened upserts the mirror and enqueues exactly one AI review per head", async () => {
    const intake = await signedRequest(appConcrete, prBody(), "pull_request", "d-open");
    const eventId = intake.body.eventId as string;

    const result = await processWebhookEvent(eventId);
    const reviews = result.reviews as Array<{ review?: { enqueued: boolean } }>;
    expect(reviews[0].review?.enqueued).toBe(true);

    const mirror = await PullRequest.findOne({ repositoryId: repoId, number: 1 }).lean();
    expect(mirror?.title).toBe("Add webhook flow");
    expect(mirror?.headSha).toBe("sha-1");
    expect(mirror?.author.login).toBe("alice");
    expect(mirror?.lastReviewedHeadSha).toBe("sha-1");

    const reviewJobs = await Job.find({ type: "pr-review", "payload.headSha": "sha-1" }).lean();
    expect(reviewJobs).toHaveLength(1);
    expect(reviewJobs[0].payload).toMatchObject({ owner: "octocat", repo: "synced-repo", number: "1" });
    expect(reviewJobs[0].userId.toString()).toBe(String(owner._id));
    expect(reserve).toHaveBeenCalledTimes(1);
  });

  it("a synchronize delivery for an already-reviewed head enqueues no second review", async () => {
    const intake = await signedRequest(
      appConcrete,
      prBody({ action: "synchronize" }),
      "pull_request",
      "d-sync-1",
    );
    await processWebhookEvent(intake.body.eventId as string);

    const reviewJobs = await Job.find({ type: "pr-review", "payload.headSha": "sha-1" }).lean();
    expect(reviewJobs).toHaveLength(1); // the one from the opened event
    expect(reserve).not.toHaveBeenCalled();
  });

  it("an in-flight review suppresses re-enqueueing before the head dedupe", async () => {
    await PullRequest.updateOne({ repositoryId: repoId, number: 1 }, { $set: { lastReviewedHeadSha: null } });
    await Job.create({
      type: "pr-review",
      userId: owner._id,
      state: "queued",
      payload: { owner: "octocat", repo: "synced-repo", number: "1", repositoryId: repoId },
    });
    const reserveCallsBefore = vi.mocked(reserve).mock.calls.length;

    const intake = await signedRequest(
      appConcrete,
      prBody({ action: "synchronize" }),
      "pull_request",
      "d-sync-2",
    );
    await processWebhookEvent(intake.body.eventId as string);

    const reviewJobs = await Job.find({ type: "pr-review", "payload.headSha": "sha-1" }).lean();
    expect(reviewJobs).toHaveLength(1);
    expect(vi.mocked(reserve).mock.calls.length).toBe(reserveCallsBefore);
  });

  it("pr.closed with merged_at transitions the mirror state to merged", async () => {
    const base = prBody();
    const intake = await signedRequest(
      appConcrete,
      {
        ...base,
        action: "closed",
        pull_request: {
          ...(base.pull_request as Record<string, unknown>),
          state: "closed",
          merged_at: new Date().toISOString(),
        },
      },
      "pull_request",
      "d-closed",
    );
    await processWebhookEvent(intake.body.eventId as string);

    const mirror = await PullRequest.findOne({ repositoryId: repoId, number: 1 }).lean();
    expect(mirror?.state).toBe("merged");
  });

  it("installation.deleted revokes every connection for that installation", async () => {
    await ProviderConnection.create({
      workspaceId,
      provider: "github",
      kind: "github-app",
      connectedByUserId: owner._id,
      providerAccountId: "778899",
      providerAccountLogin: "octo-org",
      scopes: ["contents", "pull_requests"],
      credentialsEncrypted: "github-app",
      status: "connected",
    });

    const intake = await signedRequest(
      appConcrete,
      { action: "deleted", installation: { id: 778899 } },
      "installation",
      "d-inst-del",
    );
    await processWebhookEvent(intake.body.eventId as string);

    const revoked = await ProviderConnection.findById(connId).lean();
    expect(revoked?.status).toBe("connected"); // the oauth-user connection is untouched
    const appConn = await ProviderConnection.findOne({ providerAccountId: "778899", kind: "github-app" }).lean();
    expect(appConn?.status).toBe("revoked");
  });

  it("installation.changed refreshes scopes and status", async () => {
    await ProviderConnection.create({
      workspaceId,
      provider: "github",
      kind: "github-app",
      connectedByUserId: owner._id,
      providerAccountId: "445566",
      providerAccountLogin: "octo-org",
      scopes: [],
      credentialsEncrypted: "github-app",
      status: "error",
    });

    const intake = await signedRequest(
      appConcrete,
      { action: "new_permissions_accepted", installation: { id: 445566, permissions: { pull_requests: "write", contents: "read", metadata: "read" } } },
      "installation",
      "d-inst-chg",
    );
    await processWebhookEvent(intake.body.eventId as string);

    const conn = await ProviderConnection.findOne({ providerAccountId: "445566", kind: "github-app" }).lean();
    expect(conn?.status).toBe("connected");
    expect(conn?.scopes).toEqual(["contents", "metadata", "pull_requests"]);
  });

  it("repo.deleted marks the mirror removed; repo.push heals the default branch", async () => {
    const del = await signedRequest(
      appConcrete,
      { action: "deleted", repository: { id: 111, node_id: "R_repo", full_name: "octocat/synced-repo" } },
      "repository",
      "d-repo-del",
    );
    await processWebhookEvent(del.body.eventId as string);
    expect((await Repository.findById(repoId))?.syncState).toBe("removed");

    await Repository.updateOne({ _id: repoId }, { $set: { syncState: "active" } });
    const push = await signedRequest(
      appConcrete,
      { repository: { id: 111, node_id: "R_repo", default_branch: "trunk" } },
      "push",
      "d-push",
    );
    await processWebhookEvent(push.body.eventId as string);
    expect((await Repository.findById(repoId))?.defaultBranch).toBe("trunk");
  });

  // --- GitHub App install flow ---------------------------------------------

  it("refuses the install handshake when app mode is off", async () => {
    const res = await request(appConcrete)
      .post(`/api/workspaces/${workspaceId}/github-app/complete`)
      .set("Cookie", authCookie(owner))
      .send({ installationId: "123" });
    expect(res.status).toBe(400);
    expect(res.body.message ?? JSON.stringify(res.body)).toContain("not configured");
  });

  it("completes the install handshake with a verified installation", async () => {
    vi.mocked(isAppMode).mockImplementation(() => true);
    vi.mocked(getInstallation).mockResolvedValue({
      id: 990011,
      account: { login: "octo-org" },
      permissions: { contents: "read", pull_requests: "write", metadata: "read" },
    } as never);

    const res = await request(appConcrete)
      .post(`/api/workspaces/${workspaceId}/github-app/complete`)
      .set("Cookie", authCookie(owner))
      .send({ installationId: "990011" });
    expect(res.status).toBe(200);
    expect(res.body.connection).toMatchObject({ kind: "github-app", status: "connected", providerAccountId: "990011" });
    expect(res.body.connection.scopes).toEqual(["contents", "metadata", "pull_requests"]);
  });

  // --- Operator ledger endpoints -------------------------------------------

  it("lists ledger events for authenticated users and supports retry", async () => {
    const list = await request(appConcrete).get("/api/webhooks/events").set("Cookie", authCookie(owner));
    expect(list.status).toBe(200);
    expect(list.body.events.length).toBeGreaterThan(0);
    expect(list.body.events[0]).not.toHaveProperty("payload");

    // Fail a row, then retry it.
    const row = await WebhookEvent.findOne({ status: "processed" }).lean();
    await WebhookEvent.updateOne({ _id: row!._id }, { $set: { status: "dead" } });
    const retry = await request(appConcrete)
      .post(`/api/webhooks/events/${String(row!._id)}/retry`)
      .set("Cookie", authCookie(owner));
    expect(retry.status).toBe(202);
    expect((await WebhookEvent.findById(row!._id))?.status).toBe("received");

    const job = await Job.findOne({ type: "webhook-process", "payload.eventId": String(row!._id) })
      .sort({ createdAt: -1 })
      .lean();
    expect(job).toBeTruthy();
  });

  it("requires authentication for ledger access", async () => {
    const res = await request(appConcrete).get("/api/webhooks/events");
    expect(res.status).toBe(401);
  });
});
