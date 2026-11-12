import { createHmac, timingSafeEqual } from "node:crypto";
import { stripBraces } from "./client";

/**
 * Bitbucket webhook intake helpers (M5, provider-abstraction.md §2):
 * - HMAC-SHA256 hex signature in the `X-Signature` header (no prefix);
 * - event keys ("repo:push", "pullrequest:created"…) → normalized
 *   ScmWebhookEvent.type list;
 * - a PR payload parser shared with the webhook processor.
 */

/** Constant-time HMAC-SHA256 check of the raw request body (plain hex digest). */
export function verifyBitbucketSignature(
  rawBody: Buffer,
  signature: string | undefined,
  secret: string,
): boolean {
  if (!signature) return false;
  const hex = signature.trim().toLowerCase();
  if (hex.startsWith("sha256=")) {
    return verifyBitbucketSignature(rawBody, hex.slice("sha256=".length), secret);
  }
  const expected = createHmac("sha256", secret).update(rawBody).digest("hex");
  if (expected.length !== hex.length) return false;
  return timingSafeEqual(Buffer.from(expected, "utf8"), Buffer.from(hex, "utf8"));
}

export interface NormalizedEvent {
  type: string;
  repositoryExternalId: string | null;
  externalId: string | null;
  /** Mirrors the GitHub webhook action semantics where the processor needs them. */
  action: string | null;
}

interface BbWebhookRepo {
  uuid?: string;
  full_name?: string;
  name?: string;
}

interface BbWebhookPayload {
  repository?: BbWebhookRepo;
  push?: { changes?: Array<{ new?: { target?: { hash?: string } | null } | null }> };
  pullrequest?: { id?: number; comment?: { id?: number } };
  commit_status?: { key?: string; commit?: { hash?: string } | null };
}

/** repo uuid → stable external id (braces stripped). */
function repoExternalId(p: BbWebhookPayload): string | null {
  return stripBraces(p.repository?.uuid);
}

/**
 * Maps a raw (eventKey, payload) pair to the normalized type list.
 * Returns null for events we ledger but don't process (e.g. "ping").
 */
export function normalizeBitbucketEvent(eventKey: string, payload: unknown): NormalizedEvent | null {
  const p = (payload ?? {}) as BbWebhookPayload;
  switch (eventKey) {
    case "ping":
      return null;
    case "repo:push": {
      const hash = p.push?.changes?.[0]?.new?.target?.hash ?? null;
      return { type: "repo.push", repositoryExternalId: repoExternalId(p), externalId: hash, action: null };
    }
    case "pullrequest:created":
      return { type: "pr.opened", repositoryExternalId: repoExternalId(p), externalId: idOf(p), action: null };
    case "pullrequest:updated":
      // Every new source commit (and any PR field edit) lands here. The
      // processor only acts on fresh head SHAs (dedupe), so "synchronize" is
      // the truthful action for review-triggering purposes.
      return { type: "pr.updated", repositoryExternalId: repoExternalId(p), externalId: idOf(p), action: "synchronize" };
    case "pullrequest:fulfilled":
      return { type: "pr.merged", repositoryExternalId: repoExternalId(p), externalId: idOf(p), action: null };
    case "pullrequest:rejected":
      return { type: "pr.closed", repositoryExternalId: repoExternalId(p), externalId: idOf(p), action: null };
    case "pullrequest:comment_created":
      return {
        type: "review.submitted",
        repositoryExternalId: repoExternalId(p),
        externalId: p.pullrequest?.comment?.id != null ? String(p.pullrequest.comment.id) : null,
        action: null,
      };
    case "repo:commit_status_created":
    case "repo:commit_status_updated":
      return {
        type: "check.completed",
        repositoryExternalId: repoExternalId(p),
        externalId: p.commit_status?.commit?.hash ?? p.commit_status?.key ?? null,
        action: null,
      };
    case "repo:updated":
      return { type: "repo.renamed", repositoryExternalId: repoExternalId(p), externalId: null, action: null };
    case "repo:deleted":
      return { type: "repo.deleted", repositoryExternalId: repoExternalId(p), externalId: null, action: null };
    default:
      return null;
  }
}

function idOf(p: BbWebhookPayload): string | null {
  return p.pullrequest?.id != null ? String(p.pullrequest.id) : null;
}

// === PR payload parser for the processor (raw → normalized mirror fields) ====

export interface BitbucketPrEventFields {
  number: number;
  title: string;
  state: "open" | "closed" | "merged";
  isDraft: boolean; // drafts don't exist — always false
  sourceBranch: string;
  destinationBranch: string;
  headSha: string | null;
  url: string | null;
  authorLogin: string | null;
  authorAvatarUrl: string | null;
  body: string | null;
}

interface BbPrPayloadPull {
  id?: number;
  title?: string;
  state?: "OPEN" | "MERGED" | "DECLINED" | string;
  summary?: { raw?: string | null } | null;
  links?: { html?: { href?: string } | null } | null;
  author?: BbWebhookPayload extends never ? never : BbUserLike | null;
  source?: { branch?: { name?: string } | null; commit?: { hash?: string } | null } | null;
  destination?: { branch?: { name?: string } | null; commit?: { hash?: string } | null } | null;
}

interface BbUserLike {
  username?: string;
  display_name?: string;
  links?: { avatar?: { href?: string } | null } | null;
}

interface BbPrPayload extends BbWebhookPayload {
  pullrequest?: BbPrPayloadPull;
}

/**
 * Normalizes the `pullrequest` object of a Bitbucket webhook payload into the
 * fields the PR mirror upsert needs. Throws when the payload lacks the PR.
 */
export function parseBitbucketPullPayload(payload: unknown): BitbucketPrEventFields {
  const p = (payload ?? {}) as BbPrPayload;
  const pr = p.pullrequest;
  if (!pr?.id) throw new Error("bitbucket pullrequest payload missing pullrequest");
  const state =
    pr.state === "MERGED" ? "merged"
    : pr.state === "DECLINED" ? "closed"
    : "open";
  return {
    number: pr.id,
    title: pr.title ?? "(untitled)",
    state,
    isDraft: false,
    sourceBranch: pr.source?.branch?.name ?? "",
    destinationBranch: pr.destination?.branch?.name ?? "",
    headSha: pr.source?.commit?.hash ?? null,
    url: pr.links?.html?.href ?? null,
    authorLogin: pr.author?.display_name || pr.author?.username || null,
    authorAvatarUrl: pr.author?.links?.avatar?.href ?? null,
    body: pr.summary?.raw ?? null,
  };
}
