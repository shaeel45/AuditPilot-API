import { runRepoAudit } from "../audits/service";
import { reviewPullRequest } from "../reviews/service";
import { generateInsightsReport } from "../reports/service";
import { providerForUser, providerForWorkspace } from "../workspaces/provider-resolution";
import type { SourceControlProvider } from "../../integrations/source-control/types";
import { syncRepositoryRecord, syncRepositoryPullRequests } from "../workspaces/sync";
import {
  processWebhookEvent,
  markWebhookFailed,
} from "../webhooks/processor";
import { WebhookEvent } from "../../models/WebhookEvent";
import { ProviderConnection } from "../../models/ProviderConnection";
import { Repository } from "../../models/Repository";
import { AppError } from "../../middleware/errorHandler";
import { logger } from "../../config/logger";
import { release, type UsageAction } from "../usage/service";
import { enqueue, mongoQueue, type JobQueueAdapter } from "./queue";
import { Job, type JobDocument, type JobType } from "./model";

/**
 * Background workers for the Mongo-backed queue.
 *
 * One in-process poll loop claims jobs through the ATOMIC queue.claimNext()
 * (safe against concurrent processes), dispatches to the per-type handler,
 * streams progress into the queue, and applies the retry policy on failure.
 *
 * Deploy notes:
 * - WEB + worker in one process is the default (small deployments).
 * - DISABLE_WORKERS=1 → API-only process (dedicated worker process).
 * - WORKER_ONLY=1 is honored by index.ts (no HTTP listener; workers only).
 * In-memory crash recovery: a claimed job leases for LEASE_MS; if the worker
 * dies mid-run the expired lease makes the job claimable again on another
 * process. (See queue.ts for exact semantics.)
 */

const POLL_MS = 1000;

interface ClaimableJob {
  _id: JobDocument["_id"];
  type: JobType;
  userId: JobDocument["userId"];
  payload: JobDocument["payload"];
  attempts: number;
}

type Handler = (job: ClaimableJob, deps: WorkerDeps) => Promise<unknown>;

interface WorkerDeps {
  queue: JobQueueAdapter;
}

function payloadAs<T extends Record<string, unknown>>(payload: Record<string, unknown>): T {
  return payload as T;
}

/** Which usage reservation each job type consumed (null = not counted). */
const USAGE_ACTION_BY_JOB: Record<JobType, UsageAction | null> = {
  "repo-audit": "audit",
  "pr-review": "pr-review",
  "report-insights": null,
  "webhook-process": null,
  "webhook-reconcile": null,
};

// NOTE: usage is RESERVED at route/enqueue time (server/modules/usage) — the
// workers never increment. Their only finance duty is the REFUND below:
// a job that permanently fails releases its reservation.
const HANDLERS: Record<JobType, Handler> = {
  "repo-audit": async (job, deps) => {
    const { owner, repo, requestedBranch } = payloadAs<{ owner: string; repo: string; requestedBranch?: string }>(job.payload);
    const userId = String(job.userId);
    await deps.queue.setProgress(job._id, {
      stage: "fetching",
      percent: 5,
      message: "Starting repository audit…",
    });
    // Provider-aware credential sourcing (M6): when the repository is
    // mirrored in one of the owner's workspaces, the audit runs on that
    // workspace's connection (Bitbucket included); legacy/unbound repos keep
    // the user's GitHub token via the migration safety net.
    const repoRow = await Repository.findOne({
      "ownerLabels.account": owner,
      name: repo,
      syncState: { $ne: "removed" },
    })
      .sort({ createdAt: 1 })
      .lean() as { provider: "github" | "bitbucket"; workspaceId?: unknown } | null;
    let resolvedProvider: SourceControlProvider;
    if (repoRow?.workspaceId) {
      try {
        resolvedProvider = await providerForWorkspace(String(repoRow.workspaceId), repoRow.provider);
      } catch {
        resolvedProvider = await providerForUser(userId);
      }
    } else {
      resolvedProvider = await providerForUser(userId);
    }

    const result = await runRepoAudit({
      owner,
      repo,
      requestedBranch,
      provider: resolvedProvider,
      userId,
      onProgress: snapshot => deps.queue.setProgress(job._id, snapshot),
    });

    return {
      auditId: result.auditId,
      branch: result.branch,
      issuesCount: result.issues.length,
      findings: result.findings
        ? {
            created: result.findings.created,
            updated: result.findings.updated,
            reopened: result.findings.reopened,
          }
        : null,
    };
  },

  "pr-review": async (job, deps) => {
    const { owner, repo, number, workspaceId, provider } = payloadAs<{
      owner: string; repo: string; number: string; workspaceId?: string; provider?: string;
    }>(job.payload);
    const userId = String(job.userId);
    await deps.queue.setProgress(job._id, {
      stage: "analyzing",
      percent: 40,
      message: `Reviewing changes for PR #${number}…`,
    });
    // Provider-aware credential sourcing (M5): webhook-triggered jobs carry
    // the workspace so the workspace connection is used. Legacy jobs (M2-era
    // manual trigger, or workspaces still on user tokens) keep the
    // user-token fallback.
    let resolvedProvider: SourceControlProvider;
    if (provider === "bitbucket") {
      resolvedProvider = await providerForWorkspace(workspaceId ?? "", "bitbucket");
    } else if (workspaceId) {
      try {
        resolvedProvider = await providerForWorkspace(workspaceId, "github");
      } catch {
        resolvedProvider = await providerForUser(userId);
      }
    } else {
      resolvedProvider = await providerForUser(userId);
    }

    const issues = await reviewPullRequest({
      owner,
      repo,
      number: Number(number),
      provider: resolvedProvider,
      userId,
      jobId: String(job._id),
    });

    return { issues, count: issues.length };
  },

  "report-insights": async (job, deps) => {
    const { auditId } = payloadAs<{ auditId?: string }>(job.payload);
    const userId = String(job.userId);
    await deps.queue.setProgress(job._id, {
      stage: "analyzing",
      percent: 40,
      message: "Generating AI insights…",
    });
    if (!auditId) {
      throw AppError.badRequest("report-insights job missing auditId payload");
    }
    const report = await generateInsightsReport({ auditId, userId });
    return {
      reportId: String(report._id),
      riskScore: report.riskScore ?? null,
    };
  },

  "webhook-process": async (job, deps) => {
    const { eventId } = payloadAs<{ eventId?: string }>(job.payload);
    if (!eventId) {
      throw AppError.badRequest("webhook-process job missing eventId payload");
    }
    await deps.queue.setProgress(job._id, {
      stage: "processing",
      percent: 30,
      message: "Applying webhook event…",
    });
    return processWebhookEvent(eventId);
  },

  "webhook-reconcile": async (job, deps) => {
    const { workspaceId, repositoryId } = payloadAs<{ workspaceId?: string; repositoryId?: string }>(job.payload);
    if (!workspaceId || !repositoryId) {
      throw AppError.badRequest("webhook-reconcile job missing workspaceId/repositoryId payload");
    }
    await deps.queue.setProgress(job._id, {
      stage: "syncing",
      percent: 30,
      message: "Reconciling repository mirror…",
    });
    // Missed-webhook healing (target-architecture §4): the full provider
    // sync heals drift regardless of what was missed.
    const repository = await Repository.findById(repositoryId);
    if (!repository || repository.syncState === "removed") {
      return { skipped: true, reason: "repository-missing-or-removed" };
    }
    const provider = await providerForWorkspace(workspaceId, repository.provider);
    const updated = await syncRepositoryRecord(repository, provider);
    const { synced } = await syncRepositoryPullRequests(updated, provider);
    return { repositoryId, synced };
  },
};

let workerRunning = false;

/**
 * Starts the single in-process worker loop. Returns null when one is already
 * running in this process; the handle allows stop() in tests / shutdown.
 */
export function startWorkers(deps: WorkerDeps = { queue: mongoQueue }) {
  if (workerRunning) {
    logger.warn("worker loop already running in this process — ignored");
    return null;
  }
  workerRunning = true;
  let stopped = false;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let reconcileTimer: ReturnType<typeof setInterval> | null = null;

  const tick = async (): Promise<void> => {
    if (stopped) return;
    try {
      const job = await deps.queue.claimNext();
      if (job) {
        const claimable = job as unknown as ClaimableJob;
        logger.info(
          { jobId: String(claimable._id), type: claimable.type, attempts: claimable.attempts },
          "job claimed",
        );
        await processJob(claimable, deps);
        // Drain the queue immediately if more work is waiting.
        timer = setTimeout(() => void tick(), 0);
        return;
      }
    } catch (err) {
      logger.error(
        { err: err instanceof Error ? err.message : String(err) },
        "worker loop error",
      );
    }
    timer = setTimeout(() => void tick(), POLL_MS);
  };

  const reconcileLoop = async (): Promise<void> => {
    if (stopped) return;
    try {
      await runReconciliationOnce();
    } catch (err) {
      logger.error(
        { err: err instanceof Error ? err.message : String(err) },
        "reconciliation pass error",
      );
    }
  };

  void tick();
  // Reconciliation runs alongside the poll loop — first pass after a short
  // settle delay, then every RECONCILE_MS.
  setTimeout(() => void reconcileLoop(), 30 * 1000);
  reconcileTimer = setInterval(() => void reconcileLoop(), RECONCILE_MS);
  logger.info("job workers started");

  return {
    stop() {
      stopped = true;
      if (timer) clearTimeout(timer);
      if (reconcileTimer) clearInterval(reconcileTimer);
      workerRunning = false;
      logger.info("job workers stopped");
    },
  };
}

async function processJob(job: ClaimableJob, deps: WorkerDeps): Promise<void> {
  const handler = HANDLERS[job.type];
  if (!handler) {
    await deps.queue.fail(job._id, `No handler for job type ${job.type}`, 0 /* permanently fail */);
    return;
  }
  try {
    const result = await handler(job, deps);
    await deps.queue.complete(job._id, result);
    logger.info({ jobId: String(job._id), type: job.type }, "job completed");
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    const updated = await deps.queue.fail(job._id, message);
    if (updated && updated.state === "failed") {
      logger.error({ jobId: String(job._id), type: job.type, err: message }, "job permanently failed");
      // Refund the reservation — permanently failed work never consumes quota.
      const action = USAGE_ACTION_BY_JOB[job.type];
      if (action) {
        await release(job.userId, action);
      }
      // Mirror the permanent failure onto the webhook ledger row.
      if (job.type === "webhook-process") {
        const eventId = payloadAs<{ eventId?: string }>(job.payload).eventId;
        if (eventId) await markWebhookFailed(eventId, message);
      }
    } else {
      logger.warn(
        { jobId: String(job._id), type: job.type, err: message, attempt: job.attempts, retryAt: updated?.runAt },
        "job failed — requeued with backoff",
      );
      // Keep the ledger honest between retries.
      if (job.type === "webhook-process") {
        const eventId = payloadAs<{ eventId?: string }>(job.payload).eventId;
        if (eventId) await markWebhookFailed(eventId, message);
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Missed-webhook reconciliation (M3, target-architecture §4)
// ---------------------------------------------------------------------------

const RECONCILE_MS = 15 * 60 * 1000;
/** Repos untouched for this long are considered missed by webhooks. */
const STALE_REPO_MS = 30 * 60 * 1000;
/** Ledger rows stuck in processing past this are marked dead. */
const STUCK_LEDGER_MS = 60 * 60 * 1000;

/**
 * One reconciliation pass — exported for tests. Enqueues webhook-reconcile
 * jobs for stale mirrors of workspaces connected through the GitHub App or a
 * Bitbucket connection (M5) and reaps ledger rows stuck in `processing`.
 */
export async function runReconciliationOnce(): Promise<{ enqueued: number; reaped: number }> {
  // 1. Workspace ids with an active provider connection (App install or Bitbucket).
  const appConnections = await ProviderConnection.find({
    provider: "github",
    kind: "github-app",
    status: "connected",
  })
    .select("workspaceId")
    .lean() as unknown as Array<{ workspaceId: unknown }>;
  const bbConnections = await ProviderConnection.find({
    provider: "bitbucket",
    status: "connected",
  })
    .select("workspaceId")
    .lean() as unknown as Array<{ workspaceId: unknown }>;
  const workspaceIds = Array.from(new Set([
    ...appConnections.map(c => String(c.workspaceId)),
    ...bbConnections.map(c => String(c.workspaceId)),
  ]));

  // 2. Stale mirrors in those workspaces.
  const cutoff = new Date(Date.now() - STALE_REPO_MS);
  let enqueued = 0;
  for (const wsId of workspaceIds) {
    const staleRepos = await Repository.find({
      workspaceId: wsId,
      syncState: { $ne: "removed" },
      $or: [{ lastSyncedAt: null }, { lastSyncedAt: { $lt: cutoff } }],
    })
      .select("_id")
      .lean() as unknown as Array<{ _id: unknown }>;

    for (const repo of staleRepos) {
      // Dedupe: a queued/running reconcile for the same repository wins.
      const inFlight = await Job.findOne({
        type: "webhook-reconcile",
        state: { $in: ["queued", "running"] },
        "payload.repositoryId": String(repo._id),
      }).lean();
      if (inFlight) continue;

      try {
        await enqueue({
          type: "webhook-reconcile",
          userId: "000000000000000000000000",
          payload: { workspaceId: wsId, repositoryId: String(repo._id) },
        });
        enqueued++;
      } catch (err) {
        logger.error({ err, workspaceId: wsId, repositoryId: String(repo._id) }, "reconciliation enqueue failed");
      }
    }
  }

  // 3. Ledger hygiene: rows stuck in `processing` (worker died mid-run) go dead.
  const stuck = await WebhookEvent.updateMany(
    { status: "processing", receivedAt: { $lt: new Date(Date.now() - STUCK_LEDGER_MS) } },
    { $set: { status: "dead", lastError: { message: "reconciliation reaped stuck processing row" } } },
  );
  const reaped = stuck.modifiedCount ?? 0;

  if (enqueued > 0 || reaped > 0) {
    logger.info({ enqueued, reaped }, "webhook reconciliation pass");
  }
  return { enqueued, reaped };
}
