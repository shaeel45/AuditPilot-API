import { afterEach, describe, expect, it, vi } from "vitest";

const savedEnv = { ...process.env };

afterEach(() => {
  process.env = { ...savedEnv };
  vi.resetModules();
});

describe("cookieOptions", () => {
  it.each([
    ["development", "lax", false],
    ["development", "strict", false],
    ["development", "none", true],
    ["production", "lax", true],
    ["production", "strict", true],
    ["production", "none", true],
  ])("%s with SameSite=%s configures Secure=%s", async (nodeEnv, sameSite, secure) => {
    process.env.NODE_ENV = nodeEnv;
    process.env.JWT_SECRET = "s".repeat(48);
    process.env.ENCRYPTION_KEY = "a".repeat(64);
    process.env.COOKIE_SAMESITE = sameSite;
    delete process.env.GITHUB_CLIENT_ID;
    delete process.env.GITHUB_CLIENT_SECRET;
    delete process.env.GITHUB_REDIRECT_URI;
    delete process.env.APP_URL;

    vi.resetModules();
    const { cookieOptions } = await import("./cookies");

    expect(cookieOptions()).toMatchObject({
      httpOnly: true,
      secure,
      sameSite,
      path: "/",
    });
  });
});
