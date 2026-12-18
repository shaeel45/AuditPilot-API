import { describe, expect, it } from "vitest";
import { parseEnv } from "./env";

const base: Record<string, string | undefined> = {
  NODE_ENV: "development",
};

describe("parseEnv", () => {
  it("applies defaults in development", () => {
    const r = parseEnv(base);
    expect(r.ok).toBe(true);
    expect(r.env!.PORT).toBe(5002);
    expect(r.env!.AI_INTEGRATIONS_OPENAI_BASE_URL).toBe("https://generativelanguage.googleapis.com/v1beta/openai/");
    expect(r.env!.CLIENT_ORIGIN).toBe("http://localhost:5000,http://localhost:5173");
    expect(r.env!.COOKIE_SAMESITE).toBe("lax"); // split deploys switch to "none"
  });

  it("COOKIE_SAMESITE accepts lax/none/strict and rejects other values", () => {
    for (const v of ["lax", "none", "strict"]) {
      const r = parseEnv({ ...base, COOKIE_SAMESITE: v });
      expect(r.ok).toBe(true);
      expect(r.env!.COOKIE_SAMESITE).toBe(v);
    }
    const bad = parseEnv({ ...base, COOKIE_SAMESITE: "stealth" });
    expect(bad.ok).toBe(false);
  });

  it("fails without JWT_SECRET in production", () => {
    const r = parseEnv({ ...base, NODE_ENV: "production", ENCRYPTION_KEY: "a".repeat(64) });
    expect(r.ok).toBe(false);
    const issue = r.errors!.issues.find(i => i.path.includes("JWT_SECRET"));
    expect(issue).toBeDefined();
    expect(issue!.message).toContain("required in production");
  });

  it("fails without ENCRYPTION_KEY in production", () => {
    const r = parseEnv({
      ...base,
      NODE_ENV: "production",
      JWT_SECRET: "s".repeat(48),
    });
    expect(r.ok).toBe(false);
    const issue = r.errors!.issues.find(i => i.path.includes("ENCRYPTION_KEY"));
    expect(issue).toBeDefined();
    expect(issue!.message).toContain("required in production");
  });

  it("passes production with all required secrets", () => {
    const r = parseEnv({
      ...base,
      NODE_ENV: "production",
      JWT_SECRET: "s".repeat(48),
      ENCRYPTION_KEY: "a".repeat(64),
      MONGODB_URI: "mongodb://user:pass@host:27017/db",
    });
    expect(r.ok).toBe(true);
    expect(r.warnings.some(w => w.field === "JWT_SECRET")).toBe(false);
  });

  it("requires explicit OAuth URLs in production when GitHub OAuth is configured", () => {
    const r = parseEnv({
      ...base,
      NODE_ENV: "production",
      JWT_SECRET: "s".repeat(48),
      ENCRYPTION_KEY: "a".repeat(64),
      GITHUB_CLIENT_ID: "github-client-id",
      GITHUB_CLIENT_SECRET: "github-client-secret",
    });

    expect(r.ok).toBe(false);

    const paths = r.errors!.issues.map(issue => issue.path.join("."));
    expect(paths).toContain("GITHUB_REDIRECT_URI");
    expect(paths).toContain("APP_URL");
  });

  it("accepts explicit HTTPS OAuth URLs in production", () => {
    const r = parseEnv({
      ...base,
      NODE_ENV: "production",
      JWT_SECRET: "s".repeat(48),
      ENCRYPTION_KEY: "a".repeat(64),
      GITHUB_CLIENT_ID: "github-client-id",
      GITHUB_CLIENT_SECRET: "github-client-secret",
      GITHUB_REDIRECT_URI: "https://api.example.com/api/auth/github/callback",
      APP_URL: "https://app.example.com",
    });

    expect(r.ok).toBe(true);
  });

  it("rejects an HTTP GitHub callback URL in production", () => {
    const r = parseEnv({
      ...base,
      NODE_ENV: "production",
      JWT_SECRET: "s".repeat(48),
      ENCRYPTION_KEY: "a".repeat(64),
      GITHUB_CLIENT_ID: "github-client-id",
      GITHUB_CLIENT_SECRET: "github-client-secret",
      GITHUB_REDIRECT_URI: "http://api.example.com/api/auth/github/callback",
      APP_URL: "https://app.example.com",
    });

    expect(r.ok).toBe(false);
    expect(r.errors!.issues).toContainEqual(
      expect.objectContaining({
        path: ["GITHUB_REDIRECT_URI"],
        message: expect.stringContaining("must use HTTPS"),
      }),
    );
  });

  it("rejects an HTTP frontend URL in production", () => {
    const r = parseEnv({
      ...base,
      NODE_ENV: "production",
      JWT_SECRET: "s".repeat(48),
      ENCRYPTION_KEY: "a".repeat(64),
      GITHUB_CLIENT_ID: "github-client-id",
      GITHUB_CLIENT_SECRET: "github-client-secret",
      GITHUB_REDIRECT_URI: "https://api.example.com/api/auth/github/callback",
      APP_URL: "http://app.example.com",
    });

    expect(r.ok).toBe(false);
    expect(r.errors!.issues).toContainEqual(
      expect.objectContaining({
        path: ["APP_URL"],
        message: expect.stringContaining("must use HTTPS"),
      }),
    );
  });

  it("continues to accept HTTP OAuth URLs in development", () => {
    const r = parseEnv({
      ...base,
      GITHUB_CLIENT_ID: "github-client-id",
      GITHUB_CLIENT_SECRET: "github-client-secret",
      GITHUB_REDIRECT_URI: "http://localhost:5002/api/auth/github/callback",
      APP_URL: "http://localhost:5000",
    });

    expect(r.ok).toBe(true);
  });

  it("does not enforce HTTPS for legacy OAuth URLs in GitHub App mode", () => {
    const r = parseEnv({
      ...base,
      NODE_ENV: "production",
      JWT_SECRET: "s".repeat(48),
      ENCRYPTION_KEY: "a".repeat(64),
      GITHUB_AUTH_MODE: "app",
      GITHUB_CLIENT_ID: "legacy-client-id",
      GITHUB_CLIENT_SECRET: "legacy-client-secret",
      GITHUB_REDIRECT_URI: "http://api.example.com/api/auth/github/callback",
      APP_URL: "http://app.example.com",
    });

    expect(r.ok).toBe(true);
  });

  it("accepts GitHub OAuth when both credentials are present", () => {
    const r = parseEnv({
      ...base,
      GITHUB_CLIENT_ID: "github-client-id",
      GITHUB_CLIENT_SECRET: "github-client-secret",
    });

    expect(r.ok).toBe(true);
  });

  it("requires the client secret when only the client ID is present", () => {
    const r = parseEnv({
      ...base,
      GITHUB_CLIENT_ID: "github-client-id",
    });

    expect(r.ok).toBe(false);
    expect(r.errors!.issues).toContainEqual(
      expect.objectContaining({
        path: ["GITHUB_CLIENT_SECRET"],
        message: expect.stringContaining("required"),
      }),
    );
  });

  it("requires the client ID when only the client secret is present", () => {
    const r = parseEnv({
      ...base,
      GITHUB_CLIENT_SECRET: "github-client-secret",
    });

    expect(r.ok).toBe(false);
    expect(r.errors!.issues).toContainEqual(
      expect.objectContaining({
        path: ["GITHUB_CLIENT_ID"],
        message: expect.stringContaining("required"),
      }),
    );
  });

  it("does not require GitHub OAuth credentials when neither is present", () => {
    const r = parseEnv(base);

    expect(r.ok).toBe(true);
  });

  it("does not require legacy credentials in GitHub App mode", () => {
    const r = parseEnv({
      ...base,
      GITHUB_AUTH_MODE: "app",
    });

    expect(r.ok).toBe(true);
  });

  it("does not require legacy OAuth URLs when GitHub OAuth is not configured", () => {
    const r = parseEnv({
      ...base,
      NODE_ENV: "production",
      JWT_SECRET: "s".repeat(48),
      ENCRYPTION_KEY: "a".repeat(64),
    });

    expect(r.ok).toBe(true);
  });

  it("does not require legacy OAuth URLs in GitHub App mode", () => {
    const r = parseEnv({
      ...base,
      NODE_ENV: "production",
      JWT_SECRET: "s".repeat(48),
      ENCRYPTION_KEY: "a".repeat(64),
      GITHUB_AUTH_MODE: "app",
    });

    expect(r.ok).toBe(true);
  });

  it("warns (not fails) on missing JWT_SECRET in development", () => {
    const r = parseEnv(base);
    expect(r.ok).toBe(true);
    expect(r.warnings.some(w => w.field === "JWT_SECRET")).toBe(true);
  });

  it("rejects a short ENCRYPTION_KEY", () => {
    const r = parseEnv({ ...base, ENCRYPTION_KEY: "abcd" });
    expect(r.ok).toBe(false);
  });

  it("parses WORKER_ONLY and DISABLE_WORKERS flags", () => {
    const r = parseEnv({ ...base, WORKER_ONLY: "1", DISABLE_WORKERS: "true" });
    expect(r.ok).toBe(true);
    expect(r.env!.WORKER_ONLY).toBe(true);
    expect(r.env!.DISABLE_WORKERS).toBe(true);
  });

  it("defaults SERVE_STATIC on and honors 0/false", () => {
    expect(parseEnv(base).env!.SERVE_STATIC).toBe(true);
    expect(parseEnv({ ...base, SERVE_STATIC: "0" }).env!.SERVE_STATIC).toBe(false);
    expect(parseEnv({ ...base, SERVE_STATIC: "false" }).env!.SERVE_STATIC).toBe(false);
    expect(parseEnv({ ...base, SERVE_STATIC: "1" }).env!.SERVE_STATIC).toBe(true);
  });

  it("treats empty optional values as unset (compose -e VAR= passthroughs)", () => {
    const r = parseEnv({
      ...base,
      GITHUB_CLIENT_ID: "",
      APP_URL: "",
      STRIPE_SECRET_KEY: "",
      AI_MODEL_TRIAGE: "",
      AI_INTEGRATIONS_OPENAI_API_KEY: "",
      CLIENT_ORIGIN: "",
    });
    expect(r.ok).toBe(true);
    expect(r.env!.GITHUB_CLIENT_ID).toBeUndefined();
    expect(r.env!.APP_URL).toBeUndefined();
    expect(r.env!.STRIPE_SECRET_KEY).toBeUndefined();
    expect(r.env!.AI_MODEL_TRIAGE).toBeUndefined();
    expect(r.env!.AI_INTEGRATIONS_OPENAI_API_KEY).toBeUndefined();
    // CLIENT_ORIGIN falls back to its default when blanked
    expect(r.env!.CLIENT_ORIGIN).toBe("http://localhost:5000,http://localhost:5173");
  });

  it("accepts valid GitHub auth modes only", () => {
    expect(parseEnv({ ...base, GITHUB_AUTH_MODE: "bogus" }).ok).toBe(false);
    expect(parseEnv({ ...base, GITHUB_AUTH_MODE: "app" }).ok).toBe(true);
  });
});
