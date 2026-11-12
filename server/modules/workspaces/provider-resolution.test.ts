import { describe, it, expect, beforeAll, afterAll, vi } from "vitest";
import { startTestDb, stopTestDb } from "../../test/helpers/db";
import { ProviderConnection } from "../../models/ProviderConnection";
import { Workspace, type WorkspaceDocument } from "../../models/Workspace";
import { User } from "../../models/User";
import { WorkspaceMember } from "../../models/WorkspaceMember";
import { encryptSecret, decryptSecret } from "../../lib/crypto";
import { AppError } from "../../middleware/errorHandler";
import { providerForWorkspace } from "./provider-resolution";
import type { BitbucketTokenSet } from "../../integrations/source-control/bitbucket/auth";

/**
 * Bitbucket transparent refresh (M5, provider-abstraction.md §5): expired
 * access tokens are exchanged silently via the stored refresh token and the
 * connection row is rotated; a failed refresh marks the connection error and
 * surfaces a truthful re-authorization error.
 */

const refreshSpy = vi.hoisted(() => vi.fn());

vi.mock("../../integrations/source-control/bitbucket/auth", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../integrations/source-control/bitbucket/auth")>();
  return {
    ...actual,
    refreshBitbucketToken: (...args: unknown[]) => refreshSpy(...args) as Promise<BitbucketTokenSet>,
  };
});

const refreshedTokens = (): BitbucketTokenSet => ({
  accessToken: "new-access-token",
  refreshToken: "new-refresh-token",
  expiresIn: 7200,
  scopes: [],
});

describe("providerForWorkspace: bitbucket transparent refresh", () => {
  // One workspace per scenario — resolution picks "the" workspace connection,
  // so shared workspaces would make selection ambiguous.
  let wsExpired: WorkspaceDocument;
  let wsNoRefresh: WorkspaceDocument;
  let wsFresh: WorkspaceDocument;
  let wsRefreshFail: WorkspaceDocument;

  beforeAll(async () => {
    await startTestDb("provider-resolution-test");

    const owner = await User.create({ githubId: "600001", username: "resolution-owner" });
    const createWs = async (name: string): Promise<WorkspaceDocument> => {
      const ws = (await Workspace.create({
        name, slug: `slug-${name}`, owner: owner._id, type: "team",
      })) as unknown as WorkspaceDocument;
      await WorkspaceMember.create({
        workspaceId: ws._id, userId: owner._id, role: "owner", status: "active", joinedAt: new Date(),
      });
      return ws;
    };

    wsExpired = await createWs("expired-with-refresh");
    await ProviderConnection.create({
      workspaceId: wsExpired._id,
      provider: "bitbucket",
      kind: "oauth-user",
      connectedByUserId: owner._id,
      providerAccountId: "uuid-expired",
      providerAccountLogin: "bb-owner",
      scopes: [],
      credentialsEncrypted: encryptSecret(JSON.stringify({ token: "old-access-token" })),
      refreshEncrypted: encryptSecret("old-refresh-token"),
      credentialExpiresAt: new Date(Date.now() - 60_000),
      status: "connected",
    });

    wsNoRefresh = await createWs("expired-no-refresh");
    await ProviderConnection.create({
      workspaceId: wsNoRefresh._id,
      provider: "bitbucket",
      kind: "oauth-user",
      connectedByUserId: owner._id,
      providerAccountId: "uuid-no-refresh",
      providerAccountLogin: "bb-no-refresh",
      scopes: [],
      credentialsEncrypted: encryptSecret(JSON.stringify({ token: "old-access-token" })),
      credentialExpiresAt: new Date(Date.now() - 60_000),
      status: "connected",
    });

    wsFresh = await createWs("fresh-token");
    await ProviderConnection.create({
      workspaceId: wsFresh._id,
      provider: "bitbucket",
      kind: "oauth-user",
      connectedByUserId: owner._id,
      providerAccountId: "uuid-fresh",
      providerAccountLogin: "bb-fresh",
      scopes: [],
      credentialsEncrypted: encryptSecret(JSON.stringify({ token: "fresh-token" })),
      credentialExpiresAt: new Date(Date.now() + 60 * 60_000),
      status: "connected",
    });

    wsRefreshFail = await createWs("refresh-fails");
    await ProviderConnection.create({
      workspaceId: wsRefreshFail._id,
      provider: "bitbucket",
      kind: "oauth-user",
      connectedByUserId: owner._id,
      providerAccountId: "uuid-refresh-fail",
      providerAccountLogin: "bb-fail",
      scopes: [],
      credentialsEncrypted: encryptSecret(JSON.stringify({ token: "old-access-token" })),
      refreshEncrypted: encryptSecret("dead-refresh-token"),
      credentialExpiresAt: new Date(Date.now() - 60_000),
      status: "connected",
    });
  }, 60_000);

  afterAll(async () => {
    await stopTestDb();
  }, 60_000);

  it("expired token + refresh token → silent exchange, rotated row, usable provider", async () => {
    refreshSpy.mockResolvedValueOnce(refreshedTokens());
    const provider = await providerForWorkspace(String(wsExpired._id), "bitbucket");
    expect(provider.name).toBe("bitbucket");
    expect(provider.capabilities.has("checks.status")).toBe(true);

    expect(refreshSpy).toHaveBeenCalledWith("old-refresh-token");

    const row = (await ProviderConnection.findOne({ providerAccountId: "uuid-expired" }).select("+credentialsEncrypted +refreshEncrypted")) as unknown as {
      credentialsEncrypted: string;
      refreshEncrypted: string;
      credentialExpiresAt: Date | null;
      status: string;
    };
    const creds = JSON.parse(decryptSecret(row.credentialsEncrypted)) as { token: string; refreshToken: string };
    expect(creds.token).toBe("new-access-token");
    expect(creds.refreshToken).toBe("new-refresh-token");
    expect(decryptSecret(row.refreshEncrypted)).toBe("new-refresh-token");
    expect(row.status).toBe("connected");
    expect(row.credentialExpiresAt!.getTime()).toBeGreaterThan(Date.now() + 60 * 60_000);
  });

  it("expired token without a refresh token → truthful re-authorization error (no refresh attempt)", async () => {
    refreshSpy.mockClear();
    await expect(providerForWorkspace(String(wsNoRefresh._id), "bitbucket")).rejects.toMatchObject({
      status: 400,
      message: expect.stringContaining("reconnect"),
    });
    expect(refreshSpy).not.toHaveBeenCalled();
  });

  it("fresh token → resolves without touching the refresh path", async () => {
    refreshSpy.mockClear();
    const provider = await providerForWorkspace(String(wsFresh._id), "bitbucket");
    expect(provider.name).toBe("bitbucket");
    expect(refreshSpy).not.toHaveBeenCalled();
  });

  it("failed refresh → connection marked error + truthful message", async () => {
    refreshSpy.mockRejectedValueOnce(new Error("invalid_grant"));
    await expect(providerForWorkspace(String(wsRefreshFail._id), "bitbucket")).rejects.toBeInstanceOf(AppError);
    const row = (await ProviderConnection.findOne({ providerAccountId: "uuid-refresh-fail" })) as unknown as { status: string };
    expect(row.status).toBe("error");
  });

  it("github branch: no connection in the workspace → truthful 400", async () => {
    await expect(providerForWorkspace(String(wsFresh._id), "github")).rejects.toMatchObject({ status: 400 });
  });
});
