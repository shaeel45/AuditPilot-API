import request from "supertest";
import type { Express } from "express";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

vi.mock("./config/mongo", () => ({
  connectDB: vi.fn().mockResolvedValue(undefined),
}));

const savedEnv = { ...process.env };
let app: Express;

beforeAll(async () => {
  process.env.NODE_ENV = "test";
  process.env.CLIENT_ORIGIN = "https://allowed.example";
  process.env.JWT_SECRET = "test-jwt-secret-".padEnd(48, "s");
  process.env.ENCRYPTION_KEY = "a".repeat(64);
  process.env.GITHUB_AUTH_MODE = "app";
  delete process.env.GITHUB_CLIENT_ID;
  delete process.env.GITHUB_CLIENT_SECRET;
  delete process.env.GITHUB_REDIRECT_URI;
  delete process.env.APP_URL;

  vi.resetModules();
  const { createApp } = await import("./app");
  app = createApp();
}, 15000);

afterAll(() => {
  process.env = { ...savedEnv };
  vi.resetModules();
});

describe("application CORS", () => {
  it("allows configured origins with credentials", async () => {
    const response = await request(app)
      .get("/api/health")
      .set("Origin", "https://allowed.example");

    expect(response.status).toBe(200);
    expect(response.headers["access-control-allow-origin"])
      .toBe("https://allowed.example");
    expect(response.headers["access-control-allow-credentials"]).toBe("true");
  });

  it("omits CORS headers for origins outside the allowlist", async () => {
    const response = await request(app)
      .get("/api/health")
      .set("Origin", "https://unapproved.example");

    expect(response.status).toBe(200);
    expect(response.headers["access-control-allow-origin"]).toBeUndefined();
    expect(response.headers["access-control-allow-credentials"]).toBeUndefined();
  });
});
