import { Router, type Request, type Response } from "express";
import { z } from "zod";
import { requireAuth } from "../../middleware/auth";
import { AppError } from "../../middleware/errorHandler";
import { resolveWorkspaceMember, requireRole } from "../../middleware/workspace";
import { ENV } from "../../config/env";
import { logger } from "../../config/logger";
import { WebhookEvent } from "../../models/WebhookEvent";
import { ProviderConnection } from "../../models/ProviderConnection";
import { paramOf } from "../../lib/params";
import { enqueue } from "../jobs/queue";
import {
  isAppMode,
  getInstallation,
  installationUrl,
  hasRequiredPermissions,
} from "../../integrations/source-control/github/installations";
import {
  normalizeGithubEvent,
  verifyGithubSignature,
} from "../../integrations/source-control/github/webhooks";

/**
 * GitHub webhook intake + event-ledger endpoints (M3, target-architecture §4).
 * The intake route is the only unauthenticated endpoint by design — GitHub
 * cannot carry our session cookie — so it is signature-verified on the raw
 * body and rate-shielded by the global limiter.
 */

export const webhooksRouter = Router();

const wsId = (req: Request) => paramOf(req, "workspaceId");
const idSchema = z.string().regex(/^[a-f0-9]{24}$/i, "Invalid id");

/** Queue rows need an owner for attribution only — the zero ObjectId is the system principal. */
const SYSTEM_JOB_USER_ID = "000000000000000000000000";

// ---------------------------------------------------------------------------
// GitHub App install flow (workspace admin)
// ---------------------------------------------------------------------------

webhooksRouter.get(
  "/workspaces/:workspaceId/github-app/install-url",
  requireAuth,
  resolveWorkspaceMember,
  requireRole("admin"),
  async (req: Request, res: Response) => {
    if (!isAppMode()) {
      throw AppError.badRequest(
        "GitHub App mode is not configured (set GITHUB_APP_ID / GITHUB_APP_PRIVATE_KEY_BASE64)",
      );
    }
    return res.json({ installUrl: installationUrl() });
  },
);

/**
 * Completes the install handshake: GitHub redirects back with the
 * installation id; we verify it via the App API and persist the workspace
 * connection (kind "github-app" — no stored user token).
 */
webhooksRouter.post(
  "/workspaces/:workspaceId/github-app/complete",
  requireAuth,
  resolveWorkspaceMember,
  requireRole("admin"),
  async (req: Request, res: Response) => {
    const body = (() => {
      const parsed = z.object({ installationId: z.string().min(1).max(64) }).safeParse(req.body);
      if (!parsed.success) throw AppError.badRequest("installationId is required", parsed.error.flatten());
      return parsed.data;
    })();

    if (!isAppMode()) {
      throw AppError.badRequest("GitHub App mode is not configured");
    }
    const installation = await getInstallation(body.installationId);
    const permissions = installation.permissions ?? {};
    if (!hasRequiredPermissions(permissions)) {
      throw AppError.badRequest(
        "Installation is missing required permissions (contents, pull_requests)",
        { permissions },
      );
    }

    const scopes = Object.keys(permissions).sort();
    const connection = await ProviderConnection.findOneAndUpdate(
      {
        workspaceId: wsId(req),
        provider: "github",
        kind: "github-app",
        providerAccountId: body.installationId,
      },
      {
        $set: {
          connectedByUserId: req.user!._id,
          providerAccountLogin: installation.account?.login ?? null,
          scopes,
          status: "connected",
          // Required field; github-app connections carry no stored secret —
          // resolution goes through installation-token minting instead.
          credentialsEncrypted: "github-app",
        },
      },
      { upsert: true, new: true, setDefaultsOnInsert: true },
    );

    return res.status(200).json({
      connection: {
        id: String(connection._id),
        provider: connection.provider,
        kind: connection.kind,
        providerAccountId: connection.providerAccountId,
        providerAccountLogin: connection.providerAccountLogin,
        status: connection.status,
        scopes: connection.scopes,
      },
      installation: {
        id: String(installation.id ?? body.installationId),
        accountLogin: installation.account?.login ?? null,
        permissions,
      },
    });
  },
);

// ---------------------------------------------------------------------------
// Webhook intake
// ---------------------------------------------------------------------------

/** Express 5 may deliver string|Buffer[] bodies — normalize to a Buffer. */
function rawBodyOf(req: Request): Buffer {
  const raw = (req as { rawBody?: Buffer | undefined }).rawBody;
  if (raw && Buffer.isBuffer(raw)) return raw;
  if (typeof req.body === "string") return Buffer.from(req.body, "utf8");
  return Buffer.from(JSON.stringify(req.body ?? {}), "utf8");
}

webhooksRouter.post("/webhooks/github", async (req: Request, res: Response) => {
  const secret = ENV.GITHUB_WEBHOOK_SECRET;
  const rawBody = rawBodyOf(req);
  const deliveryId = String(req.headers["x-github-delivery"] ?? "");
  const event = String(req.headers["x-github-event"] ?? "");

  if (!secret) {
    logger.warn({ event }, "webhook received but GITHUB_WEBHOOK_SECRET is not configured");
    return res.status(503).json({ error: "webhook intake not configured" });
  }
  if (!verifyGithubSignature(rawBody, String(req.headers["x-hub-signature-256"] ?? ""), secret)) {
    logger.warn({ event, deliveryId }, "webhook signature verification failed");
    return res.status(401).json({ error: "invalid signature" });
  }

  let payload: unknown;
  try {
    payload = JSON.parse(rawBody.toString("utf8"));
  } catch {
    return res.status(400).json({ error: "payload is not valid JSON" });
  }

  // GitHub sends `action` inside the JSON body (there is no header for it).
  const rawAction = (payload as { action?: unknown } | null)?.action;
  const actionStr = typeof rawAction === "string" ? rawAction : null;

  const normalized = normalizeGithubEvent(event, actionStr, payload);
  if (!normalized) {
    // Ledgered-only events (ping etc.) still get a receipt — GitHub expects 2xx.
    if (event === "ping") return res.status(200).json({ ok: true, ping: true });
    return res.status(200).json({ ok: true, ignored: true });
  }

  const existing = await WebhookEvent.findOne({ provider: "github", deliveryId }, null, { lean: true });
  if (existing) {
    // Replay guard: the ledger is the dedupe key (provider:event:deliveryId).
    return res.status(200).json({ ok: true, duplicate: true, eventId: String(existing._id) });
  }

  const ledgerRow = await WebhookEvent.create({
    provider: "github",
    deliveryId,
    event,
    action: actionStr,
    type: normalized.type,
    repositoryExternalId: normalized.repositoryExternalId,
    externalId: normalized.externalId,
    payload,
  });

  try {
    await enqueue({
      type: "webhook-process",
      // Queue rows require an owner for attribution only; the real quota
      // owner (workspace owner) is resolved inside the processor at run time.
      userId: SYSTEM_JOB_USER_ID,
      payload: { eventId: String(ledgerRow._id) },
    });
  } catch (err) {
    // Keep the delivery ledgered even if enqueueing fails — reconciliation
    // + the retry endpoint can still process it.
    logger.error({ err, eventId: String(ledgerRow._id) }, "webhook enqueue failed — ledger row retained");
  }

  return res.status(202).json({ ok: true, eventId: String(ledgerRow._id) });
});

// ---------------------------------------------------------------------------
// Event ledger (operator tooling)
// ---------------------------------------------------------------------------

webhooksRouter.get("/webhooks/events", requireAuth, async (req: Request, res: Response) => {
  const query = z.object({
    status: z.enum(["received", "processing", "processed", "failed", "dead"]).optional(),
    limit: z.coerce.number().int().min(1).max(100).default(50),
  }).safeParse(req.query);
  if (!query.success) throw AppError.badRequest("Invalid query", query.error.flatten());

  const filter: Record<string, unknown> = query.data.status ? { status: query.data.status } : {};
  const rows = await WebhookEvent.find(filter)
    .sort({ receivedAt: -1 })
    .limit(query.data.limit)
    .select("-payload")
    .lean();

  return res.json({
    events: rows.map(r => ({
      id: String(r._id),
      provider: r.provider,
      deliveryId: r.deliveryId,
      event: r.event,
      action: r.action,
      type: r.type,
      repositoryExternalId: r.repositoryExternalId,
      status: r.status,
      attempts: r.attempts,
      maxAttempts: r.maxAttempts,
      lastError: r.lastError,
      receivedAt: r.receivedAt,
      processedAt: r.processedAt,
    })),
  });
});

/** Operator retry: re-enqueue a failed/dead delivery. */
webhooksRouter.post("/webhooks/events/:eventId/retry", requireAuth, async (req: Request, res: Response) => {
  const eventId = paramOf(req, "eventId");
  if (!idSchema.safeParse(eventId).success) throw AppError.badRequest("Invalid event id");

  const row = await WebhookEvent.findById(eventId);
  if (!row) throw AppError.notFound("webhook event not found");
  if (row.status === "processed") {
    return res.status(200).json({ event: { id: eventId, status: "processed" }, note: "already processed" });
  }

  row.status = "received";
  row.lastError = null;
  await row.save();
  await enqueue({ type: "webhook-process", userId: SYSTEM_JOB_USER_ID, payload: { eventId: String(row._id) } });

  return res.status(202).json({ event: { id: eventId, status: "received" } });
});
