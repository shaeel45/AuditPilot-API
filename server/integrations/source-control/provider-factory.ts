import { AppError } from "../../middleware/errorHandler";
import { decryptSecret } from "../../lib/crypto";
import type { ProviderConnectionDocument } from "../../models/ProviderConnection";
import { GitHubClient } from "../github/client";
import { installationTransport } from "./github/installations";
import { GitHubProvider } from "./github/provider";
import { BitbucketClient } from "./bitbucket/client";
import { BitbucketProvider } from "./bitbucket/provider";
import type {
  CapabilityKey, ProviderName, ScmTransport, SourceControlProvider,
} from "./types";

/**
 * Resolves a ready SourceControlProvider from a connection or explicit token.
 * Credential-sourcing policy lives HERE — handlers never construct clients from
 * request tokens after the M2 rewiring (provider-abstraction.md §2).
 *
 * DB lookups stay with callers; the factory is pure and transport-injectable.
 */

export function providerFromTransport(provider: ProviderName, transport: ScmTransport): SourceControlProvider {
  switch (provider) {
    case "github":
      return new GitHubProvider(transport);
    case "bitbucket":
      return new BitbucketProvider(transport);
  }
}

export function providerFromToken(provider: ProviderName, token: string): SourceControlProvider {
  if (!token) throw AppError.badRequest("no valid provider token available");
  switch (provider) {
    case "github":
      return new GitHubProvider(new GitHubClient(token));
    case "bitbucket":
      return new BitbucketProvider(new BitbucketClient(token));
  }
}

export interface ConnectionCredentials {
  token: string;
  /** Bitbucket OAuth refresh token (M5 transparent refresh). */
  refreshToken?: string;
}

export function parseConnectionCredentials(providerName: string, credentialsEncrypted: string): ConnectionCredentials {
  let parsed: unknown;
  try {
    parsed = JSON.parse(decryptSecret(credentialsEncrypted));
  } catch {
    throw AppError.badRequest("stored provider credentials could not be decrypted — reconnect the provider");
  }
  const envelope = parsed as { token?: unknown; refreshToken?: unknown };
  const token = envelope?.token;
  if (typeof token !== "string" || !token) {
    throw AppError.badRequest(`stored ${providerName} credentials are incomplete — reconnect the provider`);
  }
  return {
    token,
    refreshToken: typeof envelope.refreshToken === "string" && envelope.refreshToken ? envelope.refreshToken : undefined,
  };
}

export function providerFromConnection(connection: ProviderConnectionDocument): SourceControlProvider {
  if (connection.status === "revoked") {
    throw AppError.badRequest("provider connection has been revoked — reconnect the provider");
  }
  const { token } = parseConnectionCredentials(connection.provider, connection.credentialsEncrypted);
  return providerFromToken(connection.provider, token);
}

/**
 * GitHub App installation provider (M3): the transport mints + caches
 * short-lived installation tokens from the app JWT — no stored user token.
 */
export function providerFromInstallation(installationId: string): SourceControlProvider {
  if (!installationId) throw AppError.badRequest("installation id is required");
  return new GitHubProvider(installationTransport(installationId));
}

/** Capability gate helper for business logic. */
export function hasCapability(provider: SourceControlProvider, key: CapabilityKey): boolean {
  return provider.capabilities.has(key);
}
