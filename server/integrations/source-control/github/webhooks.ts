import { createHmac, timingSafeEqual } from "node:crypto";

/**
 * GitHub webhook intake helpers (M3, provider-abstraction.md §2).
 * - Signature verification on req.rawBody (X-Hub-Signature-256).
 * - Event/action → normalized ScmWebhookEvent.type mapping.
 * Unmapped events are still ledgered (forensics) but marked unprocessable.
 */

/** Constant-time HMAC-SHA256 check of the raw request body. */
export function verifyGithubSignature(
  rawBody: Buffer,
  signature256: string | undefined,
  secret: string,
): boolean {
  if (!signature256 || !signature256.startsWith("sha256=")) return false;
  const expected = createHmac("sha256", secret).update(rawBody).digest("hex");
  const provided = signature256.slice("sha256=".length);
  if (expected.length !== provided.length) return false;
  return timingSafeEqual(Buffer.from(expected, "utf8"), Buffer.from(provided, "utf8"));
}

export interface NormalizedEvent {
  /** Normalized per provider-abstraction.md §3 (ScmWebhookEvent.type). */
  type: string;
  repositoryExternalId: string | null;
  /** Event-specific id (PR id, check suite id…). */
  externalId: string | null;
}

interface GhWebhookRepo {
  id?: number;
  node_id?: string;
  full_name?: string;
  default_branch?: string;
}

interface GhWebhookPull {
  id?: number;
  node_id?: string;
  number?: number;
  state?: string;
  draft?: boolean;
  merged_at?: string | null;
}

interface GhWebhookPayload {
  action?: string;
  repository?: GhWebhookRepo;
  pull_request?: GhWebhookPull;
  check_suite?: { id?: number; head_sha?: string; conclusion?: string; status?: string };
  check_run?: { id?: number; head_sha?: string; conclusion?: string; status?: string };
  review?: { id?: number };
  installation?: { id?: number };
  sender?: { login?: string };
}

/**
 * Maps a raw (event, action, payload) triple to the normalized type list.
 * Returns null for events we ledger but don't process (e.g. "ping").
 */
export function normalizeGithubEvent(event: string, action: string | null, payload: unknown): NormalizedEvent | null {
  const p = (payload ?? {}) as GhWebhookPayload;
  // Repository.providerExternalId keys on the node id — prefer it; the
  // numeric id is the fallback for older payloads.
  const repoExternalId = p.repository?.node_id
    ? p.repository.node_id
    : (p.repository?.id != null ? String(p.repository.id) : null);

  switch (event) {
    case "ping":
      return null;
    case "push":
      return { type: "repo.push", repositoryExternalId: repoExternalId, externalId: null };
    case "pull_request": {
      const externalId = p.pull_request?.node_id
        ? String(p.pull_request.node_id)
        : (p.pull_request?.id != null ? String(p.pull_request.id) : null);
      switch (action) {
        case "opened":
          return { type: "pr.opened", repositoryExternalId: repoExternalId, externalId };
        case "synchronize":
        case "reopened":
        case "edited":
        case "ready_for_review":
          return { type: "pr.updated", repositoryExternalId: repoExternalId, externalId };
        case "closed": {
          // merged_at distinguishes merge from plain close on the same action.
          const type = p.pull_request?.merged_at ? "pr.merged" : "pr.closed";
          return { type, repositoryExternalId: repoExternalId, externalId };
        }
        default:
          return { type: `pr.${action ?? "unknown"}`, repositoryExternalId: repoExternalId, externalId };
      }
    }
    case "pull_request_review":
      if (action === "submitted") {
        return {
          type: "review.submitted",
          repositoryExternalId: repoExternalId,
          externalId: p.review?.id != null ? String(p.review.id) : null,
        };
      }
      return null;
    case "check_suite":
    case "check_run":
      if (action === "completed") {
        return {
          type: "check.completed",
          repositoryExternalId: repoExternalId,
          externalId:
            p.check_suite?.id != null ? String(p.check_suite.id)
            : (p.check_run?.id != null ? String(p.check_run.id) : null),
        };
      }
      return null;
    case "installation":
      switch (action) {
        case "created":
        case "new_permissions_accepted":
          return { type: "installation.changed", repositoryExternalId: null, externalId: p.installation?.id != null ? String(p.installation.id) : null };
        case "deleted":
          return { type: "installation.deleted", repositoryExternalId: null, externalId: p.installation?.id != null ? String(p.installation.id) : null };
        default:
          return null;
      }
    case "installation_target":
      if (action === "renamed") {
        return { type: "installation.changed", repositoryExternalId: null, externalId: p.installation?.id != null ? String(p.installation.id) : null };
      }
      return null;
    case "repository":
      switch (action) {
        case "renamed":
          return { type: "repo.renamed", repositoryExternalId: repoExternalId, externalId: null };
        case "deleted":
        case "archived":
          return { type: "repo.deleted", repositoryExternalId: repoExternalId, externalId: null };
        default:
          return null;
      }
    default:
      return null;
  }
}
