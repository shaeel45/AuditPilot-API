import { Types } from "mongoose";
import { WebhookEvent, type WebhookEventDocument, type WebhookEventStatus } from "../../models/WebhookEvent";
import { Repository } from "../../models/Repository";
import { PullRequest } from "../../models/PullRequest";
import { ProviderConnection } from "../../models/ProviderConnection";
import { User } from "../../models/User";
import { Workspace } from "../../models/Workspace";
import { Job } from "../jobs/model";
import { enqueue } from "../jobs/queue";
import { reserve, release } from "../usage/service";
import { logger } from "../../config/logger";
import { AppError } from "../../middleware/errorHandler";
import { parseBitbucketPullPayload } from "../../integrations/source-control/bitbucket/webhooks";

/**
 * Normalized webhook processor (M3/M5, target-architecture §4).
 *
 * One job per ledger event for BOTH providers: push / pr.opened / pr.updated /
 * pr.closed / pr.merged / review.submitted / check.completed / repo.* /
 * installation.*. The processor works off the persisted raw payload — never an
 * extra provider call — and AI review enqueueing is deduped per head SHA.
 * Provider-specific payload parsing happens once per provider at the top of
 * each handler (raw → normalized fields); everything downstream is generic.
 */

// === Raw payload shapes (subset needed; never leaves this module) =============

interface GhEventPull {
  id?: number;
  node_id?: string;
  number?: number;
  title?: string;
  body?: string | null;
  state?: string;
  draft?: boolean;
  merged_at?: string | null;
  html_url?: string | null;
  additions?: number | null;
  deletions?: number | null;
  head?: { ref?: string; sha?: string };
  base?: { ref?: string; repo?: { node_id?: string; name?: string; default_branch?: string } };
  user?: { login?: string; avatar_url?: string | null } | null;
}

interface GhEventPayload {
  action?: string;
  repository?: {
    id?: number;
    node_id?: string;
    full_name?: string;
    default_branch?: string;
    archived?: boolean;
  };
  pull_request?: GhEventPull;
  check_suite?: { head_sha?: string; status?: string; conclusion?: string | null };
  check_run?: { head_sha?: string; status?: string; conclusion?: string | null };
  installation?: {
    id?: number;
    account?: { login?: string; type?: string };
    permissions?: Record<string, string>;
    suspended_at?: string | null;
  };
}

// === Ledger bookkeeping =======================================================

export async function markWebhookProcessing(eventId: string): Promise<void> {
  await WebhookEvent.updateOne(
    { _id: eventId, status: { $in: ["received", "failed"] as WebhookEventStatus[] } },
    { $set: { status: "processing" }, $inc: { attempts: 1 } },
  );
}

export async function markWebhookProcessed(eventId: string, result: unknown): Promise<void> {
  await WebhookEvent.updateOne(
    { _id: eventId },
    { $set: { status: "processed" as WebhookEventStatus, processedAt: new Date(), lastError: null } },
  );
  void result;
}

export async function markWebhookFailed(eventId: string, message: string): Promise<void> {
  const event = await WebhookEvent.findById(eventId, null, { lean: true });
  if (!event) return;
  const dead = event.attempts >= event.maxAttempts;
  await WebhookEvent.updateOne(
    { _id: eventId, status: { $ne: "processed" as WebhookEventStatus } },
    { $set: { status: (dead ? "dead" : "failed") as WebhookEventStatus, lastError: { message } } },
  );
}

// === Repository resolution ====================================================

async function repositoriesForExternalId(provider: string, repositoryExternalId: string | null) {
  if (!repositoryExternalId) return [];
  return Repository.find({
    provider,
    providerExternalId: repositoryExternalId,
    syncState: { $ne: "removed" },
  }).lean() as unknown as Array<{
    _id: Types.ObjectId;
    workspaceId: Types.ObjectId;
    ownerLabels: { account: string; fullName: string };
    name: string;
    defaultBranch?: string | null;
  }>;
}

// === PR mirror upsert (payload-only — no provider call) =======================

/** Normalized PR fields — identical across providers after payload parsing. */
interface NormalizedPrFields {
  number: number;
  title: string;
  state: "open" | "closed" | "merged";
  isDraft: boolean;
  sourceBranch: string;
  destinationBranch: string;
  url: string | null;
  headSha: string | null;
  authorLogin: string | null;
  authorAvatarUrl: string | null;
  additions?: number | null;
  deletions?: number | null;
}

function prMirrorUpdate(pr: NormalizedPrFields, provider: string, repoDefaultBranch: string | null | undefined) {
  const now = new Date();
  return {
    $set: {
      title: pr.title,
      state: pr.state,
      isDraft: pr.isDraft,
      sourceBranch: pr.sourceBranch,
      destinationBranch: pr.destinationBranch || repoDefaultBranch || "",
      url: pr.url ?? "",
      headSha: pr.headSha,
      lastSeenAt: now,
      ...(pr.additions != null ? { additions: pr.additions } : {}),
      ...(pr.deletions != null ? { deletions: pr.deletions } : {}),
    },
    $setOnInsert: {
      provider: provider as "github" | "bitbucket",
      number: pr.number,
      author: { login: pr.authorLogin ?? "ghost", avatarUrl: pr.authorAvatarUrl },
      firstSeenAt: now,
    },
  };
}

/**
 * Enqueues an AI review for a PR head exactly once (dedupe key
 * `pr-review:{repoId}:{headSha}` — target-architecture §4). Returns the
 * jobId or a reason the review was skipped. The job payload carries the
 * provider + workspace so the worker resolves credentials via the
 * workspace connection (webhook-triggered work has no session).
 */
export async function enqueueAiReviewForHead(
  workspaceId: Types.ObjectId,
  repositoryId: Types.ObjectId,
  ownerAccount: string,
  repoName: string,
  number: number,
  headSha: string,
  provider: string = "github",
): Promise<{ enqueued: boolean; reason?: string; jobId?: string }> {
  const mirror = await PullRequest.findOne({ repositoryId, provider, number }).lean() as unknown as {
    _id: Types.ObjectId;
    lastReviewedHeadSha?: string | null;
    isDraft?: boolean;
  } | null;
  if (mirror?.lastReviewedHeadSha === headSha) {
    return { enqueued: false, reason: "already-reviewed-head" };
  }

  // Replay-race guard: a queued/running review for the same repo+PR wins.
  const inFlight = await Job.findOne({
    type: "pr-review",
    state: { $in: ["queued", "running"] },
    "payload.repositoryId": String(repositoryId),
    "payload.number": String(number),
  }).lean();
  if (inFlight) {
    return { enqueued: false, reason: "review-already-in-flight" };
  }

  // Quota owner: the workspace owner (webhook-triggered work has no session user).
  const workspaceOwner = await getWorkspaceOwnerId(workspaceId);
  if (!workspaceOwner) {
    return { enqueued: false, reason: "no-quota-owner" };
  }
  const user = await User.findById(workspaceOwner).select("plan").lean() as unknown as { plan?: string } | null;
  if (!user) {
    return { enqueued: false, reason: "no-quota-owner" };
  }
  const reservation = await reserve(workspaceOwner, "pr-review", user);
  if (!reservation.ok) {
    logger.info({ workspaceId, repositoryId, number }, "webhook AI review skipped — plan limit reached");
    return { enqueued: false, reason: "plan-limit-reached" };
  }

  try {
    const job = await enqueue({
      type: "pr-review",
      userId: workspaceOwner,
      payload: {
        owner: ownerAccount,
        repo: repoName,
        number: String(number),
        headSha,
        repositoryId: String(repositoryId),
        workspaceId: String(workspaceId),
        provider,
      },
    });
    await PullRequest.updateOne(
      { repositoryId, provider, number },
      { $set: { lastReviewedHeadSha: headSha } },
    );
    return { enqueued: true, jobId: String(job._id) };
  } catch (err) {
    // Release the reservation — the job was never enqueued.
    await release(workspaceOwner, "pr-review");
    throw err;
  }
}

async function getWorkspaceOwnerId(workspaceId: Types.ObjectId): Promise<Types.ObjectId | null> {
  const ws = await Workspace.findById(workspaceId).select("owner").lean() as unknown as { owner: Types.ObjectId } | null;
  return ws?.owner ?? null;
}

// === Event handlers ===========================================================

/** GitHub payload → normalized PR fields. */
function parseGithubPrFields(payload: GhEventPayload): NormalizedPrFields {
  const pr = payload.pull_request;
  if (!pr?.number) throw AppError.badRequest("pull_request webhook payload missing pull_request");
  return {
    number: pr.number,
    title: pr.title ?? "(untitled)",
    state:
      pr.state === "closed" && pr.merged_at ? "merged" : pr.state === "closed" ? "closed" : "open",
    isDraft: Boolean(pr.draft),
    sourceBranch: pr.head?.ref ?? "",
    destinationBranch: pr.base?.ref ?? "",
    url: pr.html_url ?? null,
    headSha: pr.head?.sha ?? null,
    authorLogin: pr.user?.login ?? null,
    authorAvatarUrl: pr.user?.avatar_url ?? null,
    additions: pr.additions ?? null,
    deletions: pr.deletions ?? null,
  };
}

async function handlePullRequestEvent(event: WebhookEventDocument): Promise<Record<string, unknown>> {
  const payload = event.payload as GhEventPayload;
  const pr =
    event.provider === "bitbucket"
      ? (() => {
          const fields = parseBitbucketPullPayload(payload);
          if (!fields.number) throw AppError.badRequest("bitbucket pullrequest payload missing id");
          return fields;
        })()
      : parseGithubPrFields(payload);

  const repos = await repositoriesForExternalId(event.provider, event.repositoryExternalId);
  const results: Array<{ repositoryId: string; review?: { enqueued: boolean; reason?: string } }> = [];

  for (const repo of repos) {
    const update = prMirrorUpdate(pr, event.provider, repo.defaultBranch);
    await PullRequest.findOneAndUpdate(
      { repositoryId: repo._id, provider: event.provider, number: pr.number },
      { ...update, $setOnInsert: { ...update.$setOnInsert, workspaceId: repo.workspaceId, repositoryId: repo._id } },
      { upsert: true },
    );

    // AI review only for fresh open heads (opened / new synchronize).
    const actionable =
      event.type === "pr.opened" ||
      (event.type === "pr.updated" && event.action === "synchronize");
    let review: { enqueued: boolean; reason?: string } | undefined;
    if (actionable && pr.state === "open" && !pr.isDraft && pr.headSha) {
      review = await enqueueAiReviewForHead(
        repo.workspaceId,
        repo._id,
        repo.ownerLabels.account,
        repo.name,
        pr.number,
        pr.headSha,
        event.provider,
      );
    }
    results.push({ repositoryId: String(repo._id), review });
  }

  return { repositoriesTouched: results.length, reviews: results };
}

function checkStatusFromConclusion(conclusion: string | null | undefined, status: string | undefined): "none" | "pending" | "passing" | "failing" {
  if (status && status !== "completed") return "pending";
  switch (conclusion) {
    case "success":
      return "passing";
    case "failure":
    case "timed_out":
    case "action_required":
    case "startup_failure":
    case "cancelled":
      return "failing";
    default:
      // neutral/skipped/no conclusion → nothing modeled
      return "none";
  }
}

function bitbucketStatusState(state: string | undefined): "none" | "pending" | "passing" | "failing" {
  switch (state) {
    case "SUCCESSFUL":
      return "passing";
    case "FAILED":
      return "failing";
    case "INPROGRESS":
      return "pending";
    default:
      return "none";
  }
}

async function handleCheckEvent(event: WebhookEventDocument): Promise<Record<string, unknown>> {
  const payload = event.payload as GhEventPayload;
  const suite = payload.check_suite ?? payload.check_run;
  const bbStatus = (event.payload as { commit_status?: { commit?: { hash?: string }; state?: string } }).commit_status;
  // Bitbucket commit-status events carry the sha under commit_status.commit.hash
  // — the normalized `externalId` from intake normalization is used as fallback.
  const headSha =
    suite?.head_sha ??
    bbStatus?.commit?.hash ??
    event.externalId;
  if (!headSha) throw AppError.badRequest("check webhook payload missing head sha");
  const nextStatus = event.provider === "bitbucket"
    ? bitbucketStatusState(bbStatus?.state)
    : checkStatusFromConclusion(suite?.conclusion, suite?.status);

  const repos = await repositoriesForExternalId(event.provider, event.repositoryExternalId);
  let touched = 0;
  for (const repo of repos) {
    const res = await PullRequest.updateMany(
      { repositoryId: repo._id, headSha },
      { $set: { checkStatus: nextStatus } },
    );
    touched += res.modifiedCount ?? 0;
  }
  return { checkStatus: nextStatus, pullRequestsUpdated: touched };
}

async function handleInstallationEvent(event: WebhookEventDocument): Promise<Record<string, unknown>> {
  const payload = event.payload as GhEventPayload;
  const installation = payload.installation;
  const installationId = event.externalId ?? (installation?.id != null ? String(installation.id) : null);
  if (!installationId) throw AppError.badRequest("installation webhook payload missing installation id");

  if (event.type === "installation.deleted") {
    const res = await ProviderConnection.updateMany(
      { provider: "github", kind: "github-app", providerAccountId: installationId },
      { $set: { status: "revoked" } },
    );
    return { revoked: res.modifiedCount ?? 0 };
  }

  // installation.changed — refresh permission/status bookkeeping.
  const suspended = Boolean(installation?.suspended_at);
  const permissions = installation?.permissions;
  const granted = permissions ? Object.keys(permissions).sort() : [];
  const sufficient = Boolean(
    permissions &&
      (permissions.contents === "read" || permissions.contents === "write") &&
      (permissions.pull_requests === "read" || permissions.pull_requests === "write"),
  );

  const res = await ProviderConnection.updateMany(
    { provider: "github", kind: "github-app", providerAccountId: installationId },
    {
      $set: {
        scopes: granted,
        status: suspended ? "revoked" : sufficient ? "connected" : "error",
      },
    },
  );
  return { updated: res.modifiedCount ?? 0, suspended, permissionsSufficient: sufficient };
}

async function handleRepositoryEvent(event: WebhookEventDocument): Promise<Record<string, unknown>> {
  const payload = event.payload as GhEventPayload;

  if (event.type === "repo.deleted") {
    const repos = await Repository.find({
      provider: event.provider,
      providerExternalId: event.repositoryExternalId,
    });
    for (const repo of repos) {
      repo.syncState = "removed";
      repo.removedAt = new Date();
      await repo.save();
    }
    return { removed: repos.length };
  }

  if (event.type === "repo.push") {
    // default-branch drift heals cheaply from the payload; full re-sync is
    // reconciliation's job.
    if (payload.repository?.default_branch) {
      await Repository.updateMany(
        { provider: event.provider, providerExternalId: event.repositoryExternalId, syncState: { $ne: "removed" } },
        { $set: { defaultBranch: payload.repository.default_branch } },
      );
    }
    return { defaultBranch: payload.repository?.default_branch ?? null };
  }

  // repo.renamed — full names heal on the next reconciliation sync.
  return { deferred: "reconciliation" };
}

// === Dispatcher ===============================================================

/**
 * Processes one ledger row. Throws on transient errors — the queue re-runs
 * the job with backoff and the ledger reflects attempts (failed → dead).
 */
export async function processWebhookEvent(eventId: string): Promise<Record<string, unknown>> {
  const event = await WebhookEvent.findById(eventId);
  if (!event) throw AppError.notFound("webhook event not found");
  if (event.status === "processed") return { alreadyProcessed: true };

  await markWebhookProcessing(eventId);

  let result: Record<string, unknown>;
  switch (event.type) {
    case "pr.opened":
    case "pr.updated":
    case "pr.closed":
    case "pr.merged":
    case "pr.assigned":
    case "pr.labeled":
    case "pr.unassigned":
    case "pr.unlabeled":
      result = await handlePullRequestEvent(event);
      break;
    case "check.completed":
      result = await handleCheckEvent(event);
      break;
    case "review.submitted":
      result = { note: "review recorded on the mirror's lastSeenAt only (activity feed is M8)" };
      break;
    case "repo.push":
    case "repo.renamed":
    case "repo.deleted":
      result = await handleRepositoryEvent(event);
      break;
    case "installation.changed":
    case "installation.deleted":
      result = await handleInstallationEvent(event);
      break;
    default:
      result = { note: `no processor for ${event.type}` };
      break;
  }

  await markWebhookProcessed(eventId, result);
  return result;
}
