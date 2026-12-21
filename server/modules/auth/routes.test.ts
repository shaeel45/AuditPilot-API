import cookieParser from "cookie-parser";
import express from "express";
import request from "supertest";
import type { Request } from "express";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  createSessionToken: vi.fn(),
  exchangeOAuthCode: vi.fn(),
  fetchGitHubProfile: vi.fn(),
  githubOAuthUrl: vi.fn(),
  sanitizeUser: vi.fn(),
  syncUser: vi.fn(),
  recordAuditLog: vi.fn(),
  loggerError: vi.fn(),
}));

vi.mock("./service", () => mocks);
vi.mock("../../models/User", () => ({ User: { findById: vi.fn() } }));
vi.mock("../../middleware/auditLog", () => ({
  recordAuditLog: mocks.recordAuditLog,
}));
vi.mock("../../config/logger", () => ({
  logger: { error: mocks.loggerError },
}));

const savedEnv = { ...process.env };
const baseEnv: Record<string, string | undefined> = {
  NODE_ENV: "test",
  JWT_SECRET: "s".repeat(48),
  ENCRYPTION_KEY: "a".repeat(64),
  GITHUB_AUTH_MODE: "oauth",
  GITHUB_CLIENT_ID: "github-client",
  GITHUB_CLIENT_SECRET: "github-secret",
  GITHUB_REDIRECT_URI: "https://api.example.com/api/auth/github/callback",
  APP_URL: "https://app.example.com",
  CLIENT_ORIGIN: "http://localhost:5000,http://localhost:5173",
  COOKIE_SAMESITE: "lax",
};

function configureEnv(overrides: Record<string, string | undefined> = {}): void {
  const keys = Object.keys(baseEnv);
  for (const key of keys) {
    delete process.env[key];
  }
  for (const [key, value] of Object.entries({ ...baseEnv, ...overrides })) {
    if (value === undefined) {
      delete process.env[key];
    } else {
      process.env[key] = value;
    }
  }
}

async function createAuthApp() {
  vi.resetModules();
  const { authRouter } = await import("./routes");
  const app = express();
  app.use(cookieParser());
  app.use(authRouter);
  return app;
}

function requestWithHost(protocol: string, host: string): Request {
  return {
    protocol,
    get: (name: string) => name.toLowerCase() === "host" ? host : undefined,
  } as Request;
}

function responseCookies(response: {
  headers: Record<string, string | string[] | undefined>;
}): string[] {
  const setCookies = response.headers["set-cookie"];
  return Array.isArray(setCookies) ? setCookies : setCookies ? [setCookies] : [];
}

beforeEach(() => {
  configureEnv();
  vi.clearAllMocks();
  mocks.createSessionToken.mockReturnValue("test-jwt");
  mocks.exchangeOAuthCode.mockResolvedValue("access-token");
  mocks.fetchGitHubProfile.mockResolvedValue({
    id: 123,
    login: "alice",
    avatar_url: "https://avatars.example.com/alice",
  });
  mocks.githubOAuthUrl.mockImplementation((redirectUri: string, state: string) => {
    const url = new URL("https://github.com/login/oauth/authorize");
    url.searchParams.set("redirect_uri", redirectUri);
    url.searchParams.set("state", state);
    return url.toString();
  });
  mocks.syncUser.mockResolvedValue({ _id: "user-1" });
});

afterEach(() => {
  process.env = { ...savedEnv };
  vi.resetModules();
});

describe("GitHub OAuth routes", () => {
  it("uses the configured callback in a Docker deployment on port 8080", async () => {
    configureEnv({
      NODE_ENV: "production",
      GITHUB_REDIRECT_URI:
        "https://api.example.com/api/auth/github/callback",
      APP_URL: "https://app.example.com",
    });

    const app = await createAuthApp();
    const response = await request(app)
      .get("/auth/github")
      .set("Host", "localhost:8080");

    expect(response.status).toBe(302);
    expect(mocks.githubOAuthUrl).toHaveBeenCalledWith(
      "https://api.example.com/api/auth/github/callback",
      expect.any(String),
    );
  });

  it("sets a Secure authentication cookie with SameSite=None", async () => {
    configureEnv({
      NODE_ENV: "production",
      COOKIE_SAMESITE: "none",
    });

    const app = await createAuthApp();
    const authorization = await request(app).get("/auth/github");
    const state = mocks.githubOAuthUrl.mock.calls[0][1] as string;

    const callback = await request(app)
      .get("/auth/github/callback")
      .query({ code: "authorization-code", state })
      .set("Cookie", `gh_oauth_state=${state}`);

    expect(authorization.status).toBe(302);
    expect(callback.status).toBe(302);
    expect(callback.headers.location).toBe("https://app.example.com/app");
    expect(mocks.exchangeOAuthCode).toHaveBeenCalledOnce();
    expect(mocks.fetchGitHubProfile).toHaveBeenCalledWith("access-token");
    expect(mocks.syncUser).toHaveBeenCalledOnce();
    expect(mocks.createSessionToken).toHaveBeenCalledOnce();

    const authCookie = responseCookies(callback).find(cookie =>
      cookie.startsWith("audit_token="),
    ) ?? "";

    expect(authCookie).not.toBe("");
    expect(authCookie).toContain("HttpOnly");
    expect(authCookie).toContain("Secure");
    expect(authCookie).toContain("SameSite=None");
    expect(authCookie).toContain("Path=/");
  });

  it("returns a generic error when authorization URL configuration is invalid", async () => {
    configureEnv({
      NODE_ENV: "test",
      GITHUB_REDIRECT_URI: undefined,
    });
    const app = await createAuthApp();

    const response = await request(app)
      .get("/auth/github")
      .set("Host", "attacker.example");

    expect(response.status).toBe(500);
    expect(response.body.message).toBe("GitHub sign-in is unavailable.");
    expect(JSON.stringify(response.body)).not.toContain("GITHUB_REDIRECT_URI");
    expect(JSON.stringify(response.body)).not.toContain("configured outside development");
    expect(mocks.loggerError).toHaveBeenCalledWith(
      { errorType: "Error" },
      "github oauth authorization setup failed",
    );
    expect(JSON.stringify(mocks.loggerError.mock.calls)).not.toContain(
      "GITHUB_REDIRECT_URI",
    );
    expect(JSON.stringify(mocks.loggerError.mock.calls)).not.toContain(
      "configured outside development",
    );
  });

  it("uses the configured callback for authorization and token exchange", async () => {
    configureEnv({
      NODE_ENV: "production",
      GITHUB_REDIRECT_URI: "https://api.example.com/api/auth/github/callback",
      APP_URL: "https://app.example.com",
    });
    const app = await createAuthApp();

    const authorization = await request(app)
      .get("/auth/github")
      .set("Host", "attacker.example");

    expect(authorization.status).toBe(302);
    expect(mocks.githubOAuthUrl).toHaveBeenCalledWith(
      "https://api.example.com/api/auth/github/callback",
      expect.any(String),
    );
    const state = mocks.githubOAuthUrl.mock.calls[0][1] as string;

    const callback = await request(app)
      .get("/auth/github/callback")
      .query({ code: "authorization-code", state })
      .set("Cookie", `gh_oauth_state=${state}`);

    expect(callback.status).toBe(302);
    expect(callback.headers.location).toBe("https://app.example.com/app");
    expect(mocks.exchangeOAuthCode).toHaveBeenCalledWith(
      "authorization-code",
      "https://api.example.com/api/auth/github/callback",
      expect.any(Object),
    );
    const setCookies = callback.headers["set-cookie"];
    const authCookie = (
      Array.isArray(setCookies) ? setCookies : setCookies ? [setCookies] : []
    ).find(cookie => cookie.startsWith("audit_token=")) ?? "";
    expect(authCookie).toContain("HttpOnly");
    expect(authCookie).toContain("Path=/");
    expect(authCookie).toContain("Secure");
    expect(authCookie).toContain("SameSite=Lax");
    expect(responseCookies(callback).some(cookie =>
      cookie.startsWith("gh_oauth_state=;") && cookie.includes("Expires="),
    )).toBe(true);
  });

  it("uses the request callback fallback only in development", async () => {
    configureEnv({
      NODE_ENV: "development",
      GITHUB_REDIRECT_URI: undefined,
    });
    const app = await createAuthApp();

    const response = await request(app)
      .get("/auth/github")
      .set("Host", "localhost:5002");

    expect(response.status).toBe(302);
    expect(mocks.githubOAuthUrl).toHaveBeenCalledWith(
      "http://localhost:5002/api/auth/github/callback",
      expect.any(String),
    );
  });

  it.each(["production", "test"])(
    "does not derive callback URLs from request headers in %s",
    async nodeEnv => {
      configureEnv({
        NODE_ENV: nodeEnv,
        GITHUB_CLIENT_ID: undefined,
        GITHUB_CLIENT_SECRET: undefined,
        GITHUB_REDIRECT_URI: undefined,
        APP_URL: undefined,
      });
      const { getGitHubRedirectUri } = await import("./routes");

      expect(() =>
        getGitHubRedirectUri(requestWithHost("https", "attacker.example")),
      ).toThrow("GITHUB_REDIRECT_URI");
    },
  );

  it("uses the allowlisted localhost frontend fallback in development", async () => {
    configureEnv({
      NODE_ENV: "development",
      APP_URL: undefined,
      CLIENT_ORIGIN: "http://localhost:5000,http://localhost:5173",
    });
    const { getGitHubFrontendRedirectUri } = await import("./routes");

    expect(getGitHubFrontendRedirectUri()).toBe("http://localhost:5000/app");
  });

  it("rejects development frontend fallback when localhost is not allowlisted", async () => {
    configureEnv({
      NODE_ENV: "development",
      APP_URL: undefined,
      CLIENT_ORIGIN: "http://localhost:5173",
    });
    const { getGitHubFrontendRedirectUri } = await import("./routes");

    expect(() => getGitHubFrontendRedirectUri()).toThrow("APP_URL");
  });

  it("does not use a frontend fallback outside development", async () => {
    configureEnv({
      NODE_ENV: "test",
      APP_URL: undefined,
      CLIENT_ORIGIN: "http://localhost:5000",
    });
    const { getGitHubFrontendRedirectUri } = await import("./routes");

    expect(() => getGitHubFrontendRedirectUri()).toThrow("APP_URL");
  });

  it.each([
    ["missing code", "/auth/github/callback?state=csrf-state"],
    ["empty code", "/auth/github/callback?code=&state=csrf-state"],
    ["array-valued code", "/auth/github/callback?code=one&code=two&state=csrf-state"],
    ["missing state", "/auth/github/callback?code=authorization-code"],
    ["empty state", "/auth/github/callback?code=authorization-code&state="],
    ["array-valued state", "/auth/github/callback?code=authorization-code&state=one&state=two"],
  ])("rejects %s before token exchange", async (_case, path) => {
    const app = await createAuthApp();
    const response = await request(app)
      .get(path)
      .set("Cookie", "gh_oauth_state=csrf-state");

    expect(response.status).toBe(400);
    expect(mocks.exchangeOAuthCode).not.toHaveBeenCalled();
    expect(mocks.syncUser).not.toHaveBeenCalled();
    expect(mocks.createSessionToken).not.toHaveBeenCalled();
  });

  it("rejects a state mismatch before token exchange", async () => {
    const app = await createAuthApp();
    const response = await request(app)
      .get("/auth/github/callback")
      .query({ code: "authorization-code", state: "wrong-state" })
      .set("Cookie", "gh_oauth_state=csrf-state");

    expect(response.status).toBe(403);
    expect(mocks.exchangeOAuthCode).not.toHaveBeenCalled();
    expect(mocks.syncUser).not.toHaveBeenCalled();
    expect(mocks.createSessionToken).not.toHaveBeenCalled();
    expect(responseCookies(response).some(cookie =>
      cookie.startsWith("gh_oauth_state=;"),
    )).toBe(false);
  });

  it("resolves frontend configuration before authentication side effects", async () => {
    configureEnv({
      NODE_ENV: "test",
      GITHUB_REDIRECT_URI: "https://api.example.com/api/auth/github/callback",
      APP_URL: undefined,
    });
    const app = await createAuthApp();
    const response = await request(app)
      .get("/auth/github/callback")
      .query({ code: "authorization-code", state: "csrf-state" })
      .set("Cookie", "gh_oauth_state=csrf-state");

    expect(response.status).toBe(500);
    expect(response.body.message).toBe("OAuth is not configured correctly.");
    expect(mocks.exchangeOAuthCode).not.toHaveBeenCalled();
    expect(mocks.fetchGitHubProfile).not.toHaveBeenCalled();
    expect(mocks.syncUser).not.toHaveBeenCalled();
    expect(mocks.createSessionToken).not.toHaveBeenCalled();
    expect(responseCookies(response).some(cookie =>
      cookie.startsWith("gh_oauth_state=;"),
    )).toBe(false);
    expect(responseCookies(response).some(cookie =>
      cookie.startsWith("audit_token="),
    )).toBe(false);
  });

  it.each([
    ["development", "lax", false],
    ["production", "lax", true],
    ["development", "none", true],
    ["production", "none", true],
  ])(
    "creates and clears matching state-cookie attributes in %s with SameSite=%s",
    async (nodeEnv, sameSite, secure) => {
      configureEnv({
        NODE_ENV: nodeEnv,
        COOKIE_SAMESITE: sameSite,
      });
      const app = await createAuthApp();

      const authorization = await request(app).get("/auth/github");
      expect(authorization.status).toBe(302);
      const stateCookie = responseCookies(authorization).find(cookie =>
        cookie.startsWith("gh_oauth_state="),
      ) ?? "";
      expect(stateCookie).not.toBe("");
      expect(stateCookie).toContain("HttpOnly");
      expect(stateCookie).toContain("Path=/");
      expect(stateCookie).toContain(
        `SameSite=${sameSite === "lax" ? "Lax" : "None"}`,
      );
      expect(stateCookie).toContain("Max-Age=600");
      if (secure) {
        expect(stateCookie).toContain("Secure");
      } else {
        expect(stateCookie).not.toContain("Secure");
      }

      const state = mocks.githubOAuthUrl.mock.calls[0][1] as string;
      const callback = await request(app)
        .get("/auth/github/callback")
        .query({ code: "authorization-code", state })
        .set("Cookie", `gh_oauth_state=${state}`);

      expect(callback.status).toBe(302);
      const clearedStateCookie = responseCookies(callback).find(cookie =>
        cookie.startsWith("gh_oauth_state=;"),
      );
      expect(clearedStateCookie).toBeDefined();
      expect(clearedStateCookie).toContain("HttpOnly");
      expect(clearedStateCookie).toContain("Path=/");
      expect(clearedStateCookie).toContain("Expires=");
      expect(clearedStateCookie).toContain(
        `SameSite=${sameSite === "lax" ? "Lax" : "None"}`,
      );
      if (secure) {
        expect(clearedStateCookie).toContain("Secure");
      } else {
        expect(clearedStateCookie).not.toContain("Secure");
      }
      expect(mocks.exchangeOAuthCode).toHaveBeenCalledOnce();
    },
  );
});
