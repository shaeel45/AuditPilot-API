import jwt from "jsonwebtoken";
import { GitHubClient } from "../../github/client";
import { ENV } from "../../../config/env";
import { AppError } from "../../../middleware/errorHandler";
import { logger } from "../../../config/logger";
import type { ScmTransport } from "./provider";

/**
 * GitHub App installation support (M3, provider-abstraction.md §2).
 *
 * - App JWT: RS256 signed with the app's private key, ≤10 min lifetime.
 * - Installation tokens: minted per installation, cached until ~5 min before
 *   expiry (GitHub tokens live 1h) — the transport re-mints transparently.
 * - Repository access + permission verification happens on the app-level
 *   endpoints (Bearer app JWT), never with an installation token.
 */

interface GhAppInstallation {
  id: number;
  app_id?: number;
  account?: { login?: string; type?: string };
  permissions?: Record<string, string>;
  repository_selection?: string;
  suspended_at?: string | null;
}

interface GhInstallationTokenResponse {
  token: string;
  expires_at: string;
  permissions?: Record<string, string>;
  repository_selection?: string;
}

export interface AppCredentials {
  appId: string;
  privateKey: string;
  appName: string;
}

export function appCredentials(): AppCredentials | null {
  const appId = ENV.GITHUB_APP_ID;
  const rawKey = ENV.GITHUB_APP_PRIVATE_KEY_BASE64;
  const appName = ENV.GITHUB_APP_NAME;
  if (!appId || !rawKey) return null;
  try {
    const privateKey = Buffer.from(rawKey, "base64").toString("utf8");
    if (!privateKey.includes("BEGIN")) {
      logger.warn("GITHUB_APP_PRIVATE_KEY_BASE64 is not PEM-encoded after base64 decode");
      return null;
    }
    return { appId, privateKey, appName: appName ?? "" };
  } catch {
    logger.warn("failed to decode GITHUB_APP_PRIVATE_KEY_BASE64");
    return null;
  }
}

export function isAppMode(): boolean {
  return ENV.GITHUB_AUTH_MODE === "app" && appCredentials() !== null;
}

/** App JWT for app-level API calls (iss=appId, alg=RS256, ≤10 min). */
export function appJwt(): string {
  const creds = appCredentials();
  if (!creds) {
    throw AppError.badRequest("GitHub App is not configured (GITHUB_APP_ID / GITHUB_APP_PRIVATE_KEY_BASE64)");
  }
  return jwt.sign({ iss: creds.appId }, creds.privateKey, {
    algorithm: "RS256",
    expiresIn: "9m",
  });
}

/** Install URL for the workspace connect flow (M3). */
export function installationUrl(): string {
  const creds = appCredentials();
  if (!creds || !creds.appName) {
    throw AppError.badRequest("GitHub App is not configured (GITHUB_APP_NAME)");
  }
  return `https://github.com/apps/${creds.appName}/installations/new`;
}

// --- Installation token cache ----------------------------------------------

interface CachedToken {
  token: string;
  expiresAt: number;
  permissions?: Record<string, string>;
}

const tokenCache = new Map<string, CachedToken>();
/** Re-mint when less than 5 minutes of life remain. */
const TOKEN_REFRESH_MARGIN_MS = 5 * 60 * 1000;

export function clearTokenCache(): void {
  tokenCache.clear();
}

async function fetchInstallationToken(installationId: string): Promise<CachedToken> {
  const client = new GitHubClient(appJwt());
  const data = await client.request<GhInstallationTokenResponse>(
    `/app/installations/${installationId}/access_tokens`,
    { method: "POST", body: {}, authScheme: "bearer" },
  );
  return {
    token: data.token,
    expiresAt: new Date(data.expires_at).getTime(),
    permissions: data.permissions,
  };
}

/** Minted-and-cached installation token (transparent renewal). */
export async function installationToken(installationId: string): Promise<string> {
  const cached = tokenCache.get(installationId);
  if (cached && cached.expiresAt - TOKEN_REFRESH_MARGIN_MS > Date.now()) {
    return cached.token;
  }
  const fresh = await fetchInstallationToken(installationId);
  tokenCache.set(installationId, fresh);
  return fresh.token;
}

/** App-level installation lookup — used for permission verification. */
export async function getInstallation(installationId: string): Promise<GhAppInstallation> {
  const client = new GitHubClient(appJwt());
  return client.request<GhAppInstallation>(`/app/installations/${installationId}`, { authScheme: "bearer" });
}

export async function listInstallations(): Promise<GhAppInstallation[]> {
  const client = new GitHubClient(appJwt());
  const data = await client.request<GhAppInstallation[]>("/app/installations", { authScheme: "bearer" });
  return Array.isArray(data) ? data : [];
}

/**
 * Transport backed by installation tokens — satisfies the ScmTransport
 * interface GitHubProvider consumes; re-mints the token when the cache
 * entry approaches expiry.
 */
export function installationTransport(installationId: string): ScmTransport {
  const build = async (): Promise<GitHubClient> =>
    new GitHubClient(await installationToken(installationId));

  const run = async <T>(fn: (client: GitHubClient) => Promise<T>): Promise<T> => {
    let client = await build();
    try {
      return await fn(client);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      // A revoked/expired cached token surfaces as 401 — refresh once and retry.
      if (/\b401\b|bad credentials/i.test(message)) {
        tokenCache.delete(installationId);
        client = await build();
        return fn(client);
      }
      throw err;
    }
  };

  return {
    get: (path, opts) => run(c => c.get(path, opts)),
    post: (path, body) => run(c => c.post(path, body)),
    put: (path, body) => run(c => c.put(path, body)),
    patch: (path, body) => run(c => c.patch(path, body)),
    del: path => run(c => c.del(path)),
    raw: path => run(c => c.raw(path)),
  };
}

// --- Permission verification -------------------------------------------------

/** Capabilities AuditPilot requires of an installation (least-privilege baseline). */
export const REQUIRED_INSTALLATION_PERMISSIONS: string[] = ["contents", "pull_requests"];

export function installationPermissions(installation: GhAppInstallation): string[] {
  return Object.keys(installation.permissions ?? {}).sort();
}

/**
 * True when the installation grants everything REQUIRED. `write` implies
 * `read` for the same permission family.
 */
export function hasRequiredPermissions(permissions: Record<string, string> | undefined): boolean {
  if (!permissions) return false;
  return REQUIRED_INSTALLATION_PERMISSIONS.every(required => {
    const granted = permissions[required];
    return granted === "read" || granted === "write";
  });
}
