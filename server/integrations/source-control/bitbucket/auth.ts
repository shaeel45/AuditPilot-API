import { createHmac, timingSafeEqual } from "node:crypto";
import { ENV } from "../../../config/env";
import { AppError } from "../../../middleware/errorHandler";
import { stripBraces } from "./client";

/**
 * Bitbucket Cloud OAuth2 consumer flow (M5, provider-abstraction.md §5):
 * - authorize URL + CSRF state (HMAC-signed workspace/user/expiry token);
 * - code exchange → access + refresh tokens (form-encoded, Basic auth);
 * - transparent refresh driven by `credentialExpiresAt` — resolved inside
 *   modules/workspaces/provider-resolution.ts;
 * - account lookup for the connection row (`/2.0/user`).
 *
 * All network functions accept an injectable fetch implementation for tests.
 */

const AUTHORIZE_URL = "https://bitbucket.org/site/oauth2/authorize";
const TOKEN_URL = "https://bitbucket.org/site/oauth2/access_token";

export function bitbucketConfigured(): boolean {
  return Boolean(ENV.BITBUCKET_CLIENT_ID && ENV.BITBUCKET_CLIENT_SECRET);
}

export function bitbucketAuthorizeUrl(state: string): string {
  if (!bitbucketConfigured()) {
    throw AppError.badRequest(
      "Bitbucket is not configured (set BITBUCKET_CLIENT_ID / BITBUCKET_CLIENT_SECRET)",
    );
  }
  const redirect = ENV.BITBUCKET_REDIRECT_URI;
  const params = new URLSearchParams({
    client_id: ENV.BITBUCKET_CLIENT_ID!,
    response_type: "code",
    state,
  });
  if (redirect) params.set("redirect_uri", redirect);
  return `${AUTHORIZE_URL}?${params.toString()}`;
}

export interface BitbucketTokenSet {
  accessToken: string;
  refreshToken: string | null;
  /** Seconds until the access token expires (Bitbucket default 7200). */
  expiresIn: number | null;
  scopes: string[];
}

interface BbTokenResponse {
  access_token?: string;
  refresh_token?: string;
  expires_in?: number;
  scopes?: string;
  error?: string;
  error_description?: string;
}

type FetchLike = (input: string, init: RequestInit) => Promise<Response>;

function tokenFetchImpl(): FetchLike {
  return globalThis.fetch;
}

async function postTokenForm(
  body: URLSearchParams,
  fetchImpl?: FetchLike,
): Promise<BitbucketTokenSet> {
  const fetcher = fetchImpl ?? tokenFetchImpl();
  if (!ENV.BITBUCKET_CLIENT_ID || !ENV.BITBUCKET_CLIENT_SECRET) {
    throw AppError.badRequest(
      "Bitbucket is not configured (set BITBUCKET_CLIENT_ID / BITBUCKET_CLIENT_SECRET)",
    );
  }
  const basic = Buffer.from(`${ENV.BITBUCKET_CLIENT_ID}:${ENV.BITBUCKET_CLIENT_SECRET}`).toString("base64");
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10_000);
  let res: Response;
  try {
    res = await fetcher(TOKEN_URL, {
      method: "POST",
      headers: {
        Authorization: `Basic ${basic}`,
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: body.toString(),
      signal: controller.signal,
    });
  } catch (err) {
    clearTimeout(timer);
    if ((err as Error).name === "AbortError") throw AppError.badRequest("Bitbucket token request timed out");
    throw err;
  }
  clearTimeout(timer);

  const data = (await res.json().catch(() => ({}))) as BbTokenResponse;
  if (!res.ok || !data.access_token) {
    throw AppError.badRequest(
      data.error_description || data.error || `Bitbucket token request failed (${res.status})`,
    );
  }
  return {
    accessToken: data.access_token,
    refreshToken: data.refresh_token ?? null,
    expiresIn: typeof data.expires_in === "number" ? data.expires_in : null,
    scopes: (data.scopes ?? "").split(/\s+/).filter(Boolean),
  };
}

export function exchangeBitbucketCode(code: string, fetchImpl?: FetchLike): Promise<BitbucketTokenSet> {
  return postTokenForm(
    new URLSearchParams({ grant_type: "authorization_code", code }),
    fetchImpl,
  );
}

export function refreshBitbucketToken(refreshToken: string, fetchImpl?: FetchLike): Promise<BitbucketTokenSet> {
  return postTokenForm(
    new URLSearchParams({ grant_type: "refresh_token", refresh_token: refreshToken }),
    fetchImpl,
  );
}

export interface BitbucketAccount {
  uuid: string | null;
  username: string;
  displayName: string | null;
  accountType: string | null;
  avatarUrl: string | null;
}

interface BbUser {
  uuid?: string;
  username?: string;
  display_name?: string;
  account_id?: string;
  type?: string;
  links?: { avatar?: { href?: string } };
}

export async function fetchBitbucketAccount(
  accessToken: string,
  fetchImpl?: FetchLike,
): Promise<BitbucketAccount> {
  const fetcher = fetchImpl ?? tokenFetchImpl();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10_000);
  let res: Response;
  try {
    res = await fetcher("https://api.bitbucket.org/2.0/user", {
      headers: { Authorization: `Bearer ${accessToken}`, Accept: "application/json" },
      signal: controller.signal,
    });
  } catch (err) {
    clearTimeout(timer);
    if ((err as Error).name === "AbortError") throw AppError.badRequest("Bitbucket account lookup timed out");
    throw err;
  }
  clearTimeout(timer);
  const user = (await res.json().catch(() => ({}))) as BbUser;
  if (!res.ok || !user.username) {
    throw AppError.badRequest("Failed to verify the Bitbucket account — re-authorize the connection");
  }
  return {
    // unbraced uuid — stable external id, matches Repository.providerExternalId
    uuid: stripBraces(user.uuid),
    username: user.username,
    displayName: user.display_name ?? null,
    accountType: user.type ?? null,
    avatarUrl: user.links?.avatar?.href ?? null,
  };
}

// === CSRF state (signed token: workspaceId.userId.expiry.HMAC) ===============

const STATE_TTL_MS = 10 * 60 * 1000;

function stateHmac(payload: string): string {
  return createHmac("sha256", ENV.JWT_SECRET as string).update(payload).digest("hex");
}

export function createBitbucketAuthState(workspaceId: string, userId: string, now = Date.now()): string {
  const expires = now + STATE_TTL_MS;
  const payload = `${workspaceId}.${userId}.${expires}`;
  return `${payload}.${stateHmac(payload)}`;
}

export function verifyBitbucketAuthState(
  state: string,
  workspaceId: string,
  userId: string,
  now = Date.now(),
): boolean {
  const parts = state.split(".");
  if (parts.length !== 4) return false;
  const [ws, uid, expires, mac] = parts;
  if (ws !== workspaceId || uid !== userId) return false;
  const exp = Number(expires);
  if (!Number.isFinite(exp) || exp < now) return false;
  const expected = stateHmac(`${ws}.${uid}.${expires}`);
  if (expected.length !== mac.length) return false;
  return timingSafeEqual(Buffer.from(expected, "utf8"), Buffer.from(mac, "utf8"));
}
