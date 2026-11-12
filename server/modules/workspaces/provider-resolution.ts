import { AppError } from "../../middleware/errorHandler";
import { decryptSecret, encryptSecret } from "../../lib/crypto";
import { logger } from "../../config/logger";
import { ProviderConnection } from "../../models/ProviderConnection";
import { User } from "../../models/User";
import { Workspace } from "../../models/Workspace";
import {
  providerFromConnection, providerFromInstallation, providerFromToken,
} from "../../integrations/source-control/provider-factory";
import { refreshBitbucketToken } from "../../integrations/source-control/bitbucket/auth";
import type { ProviderConnectionDocument } from "../../models/ProviderConnection";
import type { ProviderName, SourceControlProvider } from "../../integrations/source-control/types";

/**
 * Credential-sourcing policy (provider-abstraction.md §2/§5): resolve the
 * workspace's connected provider — GitHub App installation first (M3), then
 * the OAuth-user connection (with transparent refresh for Bitbucket, M5),
 * then (legacy transition only) the user's token.
 * Handlers never build clients from request tokens.
 */

/** Refresh margin — treat tokens expiring within 2 minutes as expired. */
const REFRESH_MARGIN_MS = 2 * 60 * 1000;

export async function providerForWorkspace(
  workspaceId: string,
  provider: ProviderName = "github",
): Promise<SourceControlProvider> {
  if (provider === "github") {
    const appConnection = await ProviderConnection.findOne({
      workspaceId,
      provider,
      kind: "github-app",
      status: "connected",
    });
    if (appConnection) {
      return providerFromInstallation(appConnection.providerAccountId);
    }
  }

  if (provider === "bitbucket") {
    const connection = (await ProviderConnection.findOne({
      workspaceId,
      provider,
      status: { $ne: "revoked" },
    }).select("+credentialsEncrypted +refreshEncrypted")) as ProviderConnectionDocument | null;
    if (!connection) {
      throw AppError.badRequest(
        "No connected bitbucket connection in this workspace. Connect the provider first.",
      );
    }
    return bitbucketProviderFromConnection(connection);
  }

  const connection = await ProviderConnection.findOne({
    workspaceId,
    provider,
    status: { $ne: "revoked" },
  });
  if (!connection) {
    throw AppError.badRequest(
      `No connected ${provider} connection in this workspace. Connect the provider first.`,
    );
  }
  return providerFromConnection(connection);
}

/**
 * Bitbucket OAuth refresh (M5): when the access token is (about to be)
 * expired, exchange the stored refresh token transparently and persist the
 * rotated credentials. Users never see a token lifecycle error unless the
 * refresh itself fails (→ re-authorize).
 */
async function bitbucketProviderFromConnection(
  connection: ProviderConnectionDocument,
): Promise<SourceControlProvider> {
  const expiresAt = connection.credentialExpiresAt ? new Date(connection.credentialExpiresAt) : null;
  const needsRefresh = expiresAt !== null && expiresAt.getTime() - REFRESH_MARGIN_MS <= Date.now();
  if (!needsRefresh) {
    return providerFromConnection(connection);
  }

  const refreshToken = connection.refreshEncrypted ? decryptSecret(connection.refreshEncrypted) : null;
  if (!refreshToken) {
    throw AppError.badRequest(
      "Bitbucket access token expired and no refresh token is stored — reconnect Bitbucket",
    );
  }
  try {
    const refreshed = await refreshBitbucketToken(refreshToken);
    const credentialsEncrypted = encryptSecret(JSON.stringify({
      token: refreshed.accessToken,
      refreshToken: refreshed.refreshToken ?? refreshToken,
    }));
    await ProviderConnection.updateOne(
      { _id: connection._id },
      {
        $set: {
          credentialsEncrypted,
          refreshEncrypted: encryptSecret(refreshed.refreshToken ?? refreshToken),
          credentialExpiresAt: refreshed.expiresIn !== null ? new Date(Date.now() + refreshed.expiresIn * 1000) : null,
          status: "connected",
        },
      },
    );
    logger.info({ connectionId: String(connection._id) }, "bitbucket access token transparently refreshed");
    return providerFromToken("bitbucket", refreshed.accessToken);
  } catch (err) {
    await ProviderConnection.updateOne(
      { _id: connection._id, status: { $ne: "revoked" } },
      { $set: { status: "error" } },
    );
    logger.warn(
      { err: (err as Error).message, connectionId: String(connection._id) },
      "bitbucket refresh failed — connection marked error",
    );
    throw AppError.badRequest("Bitbucket connection needs re-authorization — reconnect the provider");
  }
}

export async function providerForUser(
  userId: string,
  provider: ProviderName = "github",
): Promise<SourceControlProvider> {
  const personal = await Workspace.findOne({ owner: userId, type: "personal" });
  if (personal) {
    const connection = await ProviderConnection.findOne({
      workspaceId: personal._id,
      provider,
      status: { $ne: "revoked" },
    });
    if (connection) return providerFromConnection(connection);
  }

  // Migration safety net: the M1 migration clones the OAuth session token into
  // the personal workspace's connection. Users who skipped it re-authenticate.
  const user = await User.findById(userId).select("accessTokenEncrypted");
  if (user?.accessTokenEncrypted) {
    logger.warn({ userId }, "[deprecated] resolved provider token from legacy User.accessTokenEncrypted — run migrate-workspaces");
    return providerFromToken(provider, decryptSecret(user.accessTokenEncrypted));
  }

  throw AppError.badRequest("GitHub connection not found. Re-authenticate or run the workspace migration.");
}
