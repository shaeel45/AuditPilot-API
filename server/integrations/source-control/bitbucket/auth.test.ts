import { describe, it, expect, vi } from "vitest";
import { createHmac } from "node:crypto";
import {
  bitbucketAuthorizeUrl,
  createBitbucketAuthState,
  exchangeBitbucketCode,
  refreshBitbucketToken,
  fetchBitbucketAccount,
  verifyBitbucketAuthState,
} from "./auth";
import {
  normalizeBitbucketEvent,
  parseBitbucketPullPayload,
  verifyBitbucketSignature,
} from "./webhooks";

// ENV is a validated snapshot built at import time — hoist before any import
// below the vi.hoisted call can evaluate the env module.
vi.hoisted(() => {
  process.env.BITBUCKET_CLIENT_ID = "test-client";
  process.env.BITBUCKET_CLIENT_SECRET = "test-secret";
});

describe("bitbucket auth state", () => {
  it("authorize URL carries client id + state (+ redirect when configured)", () => {
    const url = bitbucketAuthorizeUrl("state-xyz");
    expect(url).toContain("https://bitbucket.org/site/oauth2/authorize?");
    expect(url).toContain("client_id=test-client");
    expect(url).toContain("state=state-xyz");
    expect(url).not.toContain("redirect_uri");
  });

  it("state roundtrip: valid for the right workspace+user, rejects wrong or expired", () => {
    const state = createBitbucketAuthState("ws1", "user1");
    expect(verifyBitbucketAuthState(state, "ws1", "user1")).toBe(true);
    expect(verifyBitbucketAuthState(state, "ws2", "user1")).toBe(false);
    expect(verifyBitbucketAuthState(state, "ws1", "user2")).toBe(false);
    expect(verifyBitbucketAuthState("garbage", "ws1", "user1")).toBe(false);
    const stale = createBitbucketAuthState("ws1", "user1", Date.now() - 11 * 60 * 1000);
    expect(verifyBitbucketAuthState(stale, "ws1", "user1")).toBe(false);
  });
});

describe("bitbucket token exchange (injected fetch)", () => {
  it("exchange: form POST with Basic auth → normalized token set", async () => {
    let captured: { url: string; init: RequestInit } | null = null;
    const fetchImpl = (async (url: string, init: RequestInit) => {
      captured = { url, init };
      return new Response(
        JSON.stringify({ access_token: "at", refresh_token: "rt", expires_in: 7200, scopes: "repo webhook" }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }) as typeof fetch;
    const tokens = await exchangeBitbucketCode("code-1", fetchImpl);
    expect(tokens).toEqual({ accessToken: "at", refreshToken: "rt", expiresIn: 7200, scopes: ["repo", "webhook"] });
    expect(captured!.url).toContain("https://bitbucket.org/site/oauth2/access_token");
    expect(String(captured!.init.body)).toContain("grant_type=authorization_code");
    expect(String(captured!.init.body)).toContain("code=code-1");
  });

  it("refresh: grant_type=refresh_token; provider errors surface as AppError", async () => {
    const okFetch = (async () =>
      new Response(JSON.stringify({ access_token: "at2", refresh_token: "rt2", expires_in: 3600 }), { status: 200 })) as typeof fetch;
    const refreshed = await refreshBitbucketToken("rt1", okFetch);
    expect(refreshed.accessToken).toBe("at2");

    const badFetch = (async () =>
      new Response(JSON.stringify({ error_description: "invalid refresh token" }), { status: 400 })) as typeof fetch;
    await expect(refreshBitbucketToken("rt1", badFetch)).rejects.toMatchObject({ status: 400 });
  });

  it("account: /2.0/user → { uuid (unbraced), username, displayName }", async () => {
    const fetchImpl = (async () =>
      new Response(
        JSON.stringify({
          uuid: "{6c3f8a1e-1111}",
          username: "alice",
          display_name: "Alice A",
        }),
        { status: 200 },
      )) as typeof fetch;
    const account = await fetchBitbucketAccount("at", fetchImpl);
    expect(account).toEqual({
      uuid: "6c3f8a1e-1111",
      username: "alice",
      displayName: "Alice A",
      accountType: null,
      avatarUrl: null,
    });
  });
});

describe("bitbucket webhook signature (X-Signature = plain hex HMAC-SHA256)", () => {
  const secret = "hook-secret";
  const body = Buffer.from('{"repository":{"uuid":"{u1}"}}');

  it("accepts a valid hex signature", () => {
    const sig = createHmac("sha256", secret).update(body).digest("hex");
    expect(verifyBitbucketSignature(body, sig, secret)).toBe(true);
  });

  it("accepts (defensively) a sha256= prefixed signature", () => {
    const sig = "sha256=" + createHmac("sha256", secret).update(body).digest("hex");
    expect(verifyBitbucketSignature(body, sig, secret)).toBe(true);
  });

  it("rejects tampered bodies, wrong secrets and missing signatures", () => {
    const sig = createHmac("sha256", secret).update(body).digest("hex");
    expect(verifyBitbucketSignature(Buffer.from('{"repository":{"uuid":"{u2}"}}'), sig, secret)).toBe(false);
    expect(verifyBitbucketSignature(body, sig, "other-secret")).toBe(false);
    expect(verifyBitbucketSignature(body, undefined, secret)).toBe(false);
  });
});

describe("bitbucket event normalization", () => {
  const repo = { uuid: "{repo-uuid}", full_name: "ws/repo" };

  it("maps repo push / PR lifecycle / comments / commit statuses", () => {
    const push = normalizeBitbucketEvent("repo:push", { repository: repo, push: { changes: [{ new: { target: { hash: "h1" } } }] } });
    expect(push).toMatchObject({ type: "repo.push", repositoryExternalId: "repo-uuid", externalId: "h1" });

    const created = normalizeBitbucketEvent("pullrequest:created", { repository: repo, pullrequest: { id: 7 } });
    expect(created).toMatchObject({ type: "pr.opened", externalId: "7", action: null });

    const updated = normalizeBitbucketEvent("pullrequest:updated", { repository: repo, pullrequest: { id: 7 } });
    expect(updated).toMatchObject({ type: "pr.updated", externalId: "7", action: "synchronize" });

    const fulfilled = normalizeBitbucketEvent("pullrequest:fulfilled", { repository: repo, pullrequest: { id: 7 } });
    expect(fulfilled).toMatchObject({ type: "pr.merged", externalId: "7" });

    const rejected = normalizeBitbucketEvent("pullrequest:rejected", { repository: repo, pullrequest: { id: 7 } });
    expect(rejected).toMatchObject({ type: "pr.closed", externalId: "7" });

    const comment = normalizeBitbucketEvent("pullrequest:comment_created", { repository: repo, pullrequest: { id: 7, comment: { id: 42 } } });
    expect(comment).toMatchObject({ type: "review.submitted", externalId: "42" });

    const status = normalizeBitbucketEvent("repo:commit_status_updated", {
      repository: repo,
      commit_status: { key: "k1", state: "SUCCESSFUL", commit: { hash: "h9" } },
    });
    expect(status).toMatchObject({ type: "check.completed", externalId: "h9" });

    const deleted = normalizeBitbucketEvent("repo:deleted", { repository: repo });
    expect(deleted).toMatchObject({ type: "repo.deleted" });
  });

  it("unknown / ping events → null (ledgered-only receipt)", () => {
    expect(normalizeBitbucketEvent("ping", {})).toBeNull();
    expect(normalizeBitbucketEvent("issue:created", { repository: repo })).toBeNull();
  });
});

describe("bitbucket PR payload parser", () => {
  it("normalizes the pullrequest object for the mirror upsert", () => {
    const fields = parseBitbucketPullPayload({
      repository: { uuid: "{repo-uuid}" },
      pullrequest: {
        id: 7,
        title: "Fix the login flow",
        state: "OPEN",
        summary: { raw: "Closes the login bug" },
        links: { html: { href: "https://pr/7" } },
        author: { username: "alice", display_name: "Alice A", links: { avatar: { href: "https://av" } } },
        source: { branch: { name: "fix/login" }, commit: { hash: "abc123" } },
        destination: { branch: { name: "master" } },
      },
    });
    expect(fields).toEqual({
      number: 7,
      title: "Fix the login flow",
      state: "open",
      isDraft: false,
      sourceBranch: "fix/login",
      destinationBranch: "master",
      headSha: "abc123",
      url: "https://pr/7",
      authorLogin: "Alice A",
      authorAvatarUrl: "https://av",
      body: "Closes the login bug",
    });
  });

  it("DERIVED states: MERGED → merged, DECLINED → closed; missing PR throws", () => {
    expect(parseBitbucketPullPayload({ pullrequest: { id: 1, state: "MERGED" } }).state).toBe("merged");
    expect(parseBitbucketPullPayload({ pullrequest: { id: 1, state: "DECLINED" } }).state).toBe("closed");
    expect(() => parseBitbucketPullPayload({})).toThrow();
  });
});
