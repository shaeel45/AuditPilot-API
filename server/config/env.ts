import { z } from "zod";
import { createHash, randomBytes } from "node:crypto";

/**
 * Central environment validation.
 *
 * Rules of thumb:
 * - Production boots are FAILED on missing critical secrets (no silent fallbacks).
 * - Development gets loud warnings + safe ephemeral/dev conveniences so the app
 *   still boots with zero configuration.
 * - Secrets are never logged here.
 */

const hexRange = (min: number) =>
  z
    .string()
    .regex(
      new RegExp(`^[0-9a-fA-F]{${min},}$`),
      `must be at least ${min} hex characters`,
    );

/**
 * Treat an explicitly-empty env value ("VAR=") the same as unset â€”
 * compose / `docker run -e VAR=` / shell exports commonly inject empty
 * strings for unconfigured optional providers, and empty strings should
 * de-activate a feature rather than fail validation.
 */
const emptyAsUndefined = (value: unknown) => (value === "" ? undefined : value);
const pre = <T extends z.ZodType>(schema: T) =>
  z.preprocess(emptyAsUndefined, schema);

const envSchema = z.object({
  NODE_ENV: z
    .enum(["development", "test", "production"])
    .default("development"),
  PORT: z.coerce.number().int().positive().default(5002),
  LOG_LEVEL: z
    .enum(["fatal", "error", "warn", "info", "debug", "trace"])
    .default("info"),

  MONGODB_URI: z
    .string()
    .min(1)
    .default("mongodb://localhost:27017/auditpilot"),

  JWT_SECRET: pre(z.string().min(1).optional()),

  // 32-byte key for AES-256-GCM token encryption (added in the security step)
  ENCRYPTION_KEY: pre(hexRange(32).optional()),

  // GitHub OAuth App (legacy mode)
  GITHUB_CLIENT_ID: pre(z.string().min(1).optional()),
  GITHUB_CLIENT_SECRET: pre(z.string().min(1).optional()),
  GITHUB_REDIRECT_URI: pre(z.string().url().optional()),

  // GitHub App (new mode)
  GITHUB_APP_ID: pre(z.string().min(1).optional()),
  GITHUB_APP_PRIVATE_KEY_BASE64: pre(z.string().optional()),
  GITHUB_APP_NAME: pre(z.string().optional()),
  GITHUB_WEBHOOK_SECRET: pre(z.string().min(1).optional()),

  GITHUB_AUTH_MODE: z.enum(["oauth", "app"]).default("oauth"),

  // Bitbucket Cloud (M5) — OAuth consumer with refresh tokens
  BITBUCKET_CLIENT_ID: pre(z.string().min(1).optional()),
  BITBUCKET_CLIENT_SECRET: pre(z.string().min(1).optional()),
  BITBUCKET_REDIRECT_URI: pre(z.string().url().optional()),
  BITBUCKET_WEBHOOK_SECRET: pre(z.string().min(1).optional()),

  // Stripe
  STRIPE_SECRET_KEY: pre(z.string().min(1).optional()),
  STRIPE_WEBHOOK_SECRET: pre(z.string().min(1).optional()),
  STRIPE_PRO_PRICE_ID: pre(z.string().min(1).optional()),
  STRIPE_AGENCY_PRICE_ID: pre(z.string().min(1).optional()),

  // AI (OpenAI-compatible endpoint, OpenRouter by default)
  AI_INTEGRATIONS_OPENAI_API_KEY: pre(z.string().min(1).optional()),
  AI_INTEGRATIONS_OPENAI_BASE_URL: pre(
    z.string().url().default("https://generativelanguage.googleapis.com/v1beta/openai/"),
  ),
  AI_MODEL_TRIAGE: pre(z.string().min(1).optional()),
  AI_MODEL_DEEP: pre(z.string().min(1).optional()),

  // Comma-separated CORS allowlist for browser clients
  CLIENT_ORIGIN: pre(
    z.string().min(1).default("http://localhost:5000,http://localhost:5173"),
  ),

  // Cookie SameSite policy for auth cookies. "lax" (default) fits same-site
  // deployments, including HTTPS sibling subdomains; cross-origin does not
  // necessarily mean cross-site. Use "none" only for genuinely cross-site
  // contexts; browsers require Secure with SameSite=none.
  COOKIE_SAMESITE: z
    .enum(["lax", "none", "strict"])
    .default("lax"),

  APP_URL: pre(z.string().url().optional()),

  // Set to "0"/"false" on API-only deployments where the static SPA is
  // served elsewhere (nginx / CDN â€” see the standalone API Dockerfile).
  SERVE_STATIC: z
    .string()
    .optional()
    .transform(v => v !== "0" && v !== "false"),

  WORKER_ONLY: z
    .string()
    .optional()
    .transform(v => v === "1" || v === "true"),
  DISABLE_WORKERS: z
    .string()
    .optional()
    .transform(v => v === "1" || v === "true"),

  // M6 staged audit engine budgets (audit-engine.md §5) — bounded cost per run.
  AUDIT_MAX_TREE_ENTRIES: z.coerce.number().int().positive().default(10000),
  AUDIT_MAX_FILES_FETCHED: z.coerce.number().int().positive().default(40),
  AUDIT_FILE_CHAR_LIMIT: z.coerce.number().int().positive().default(3000),
  AUDIT_TRIAGE_CALLS: z.coerce.number().int().min(0).default(6),
  AUDIT_DEEP_CALLS: z.coerce.number().int().min(0).default(4),
  AUDIT_OSV_MAX_DEPS: z.coerce.number().int().min(0).default(30),
});

export type EnvSource = Record<string, string | undefined>;
export type AppEnv = z.infer<typeof envSchema>;

/** Pure parser â€” exported for testability (see env.test.ts). */
export function parseEnv(source: EnvSource): {
  ok: boolean;
  env?: AppEnv;
  errors?: z.ZodError;
  warnings: { field: string; message: string }[];
} {
  const warnings: { field: string; message: string }[] = [];
  const parsed = envSchema.safeParse(source);

  if (!parsed.success) {
    return { ok: false, warnings, errors: parsed.error };
  }

  const env = parsed.data;
  const isProd = env.NODE_ENV === "production";

  if (isProd && !env.JWT_SECRET) {
    return {
      ok: false,
      warnings,
      errors: new z.ZodError([
        {
          code: "custom",
          path: ["JWT_SECRET"],
          message:
            "JWT_SECRET is required in production. Generate with: node -e \"console.log(require('crypto').randomBytes(32).toString('hex'))\"",
        },
      ]),
    };
  }

  if (!env.JWT_SECRET) {
    warnings.push({
      field: "JWT_SECRET",
      message:
        "not set â€” an EPHEMERAL secret was generated for this boot only (dev convenience). Sessions reset on restart. Generate: node -e \"console.log(require('crypto').randomBytes(32).toString('hex'))\"",
    });
  } else if (env.JWT_SECRET.length < 32 && isProd) {
    warnings.push({
      field: "JWT_SECRET",
      message: "should be at least 32 characters in production",
    });
  }

  if (isProd && !env.ENCRYPTION_KEY) {
    return {
      ok: false,
      warnings,
      errors: new z.ZodError([
        {
          code: "custom",
          path: ["ENCRYPTION_KEY"],
          message:
            "ENCRYPTION_KEY is required in production (64 hex chars). Generate with: node -e \"console.log(require('crypto').randomBytes(32).toString('hex'))\"",
        },
      ]),
    };
  }

  // Legacy GitHub OAuth requires stable callback and frontend URLs in production.
  // Do not impose these requirements on GitHub App mode or deployments
  // that do not configure the legacy OAuth integration.
  const hasGitHubClientId = Boolean(env.GITHUB_CLIENT_ID);
  const hasGitHubClientSecret = Boolean(env.GITHUB_CLIENT_SECRET);
  const githubOAuthConfigured =
    env.GITHUB_AUTH_MODE === "oauth" &&
    (hasGitHubClientId || hasGitHubClientSecret);

  if (githubOAuthConfigured && hasGitHubClientId !== hasGitHubClientSecret) {
    const missingCredential = hasGitHubClientId
      ? "GITHUB_CLIENT_SECRET"
      : "GITHUB_CLIENT_ID";
    return {
      ok: false,
      warnings,
      errors: new z.ZodError([
        {
          code: "custom",
          path: [missingCredential],
          message: `${missingCredential} is required when GitHub OAuth is configured.`,
        },
      ]),
    };
  }

  if (isProd && githubOAuthConfigured) {
    const oauthUrlIssues: z.ZodIssue[] = [];

    if (!env.GITHUB_REDIRECT_URI) {
      oauthUrlIssues.push({
        code: "custom",
        path: ["GITHUB_REDIRECT_URI"],
        message:
          "GITHUB_REDIRECT_URI is required in production when GitHub OAuth is configured.",
      });
    } else if (new URL(env.GITHUB_REDIRECT_URI).protocol !== "https:") {
      oauthUrlIssues.push({
        code: "custom",
        path: ["GITHUB_REDIRECT_URI"],
        message:
          "GITHUB_REDIRECT_URI must use HTTPS in production when GitHub OAuth is configured.",
      });
    }

    if (!env.APP_URL) {
      oauthUrlIssues.push({
        code: "custom",
        path: ["APP_URL"],
        message:
          "APP_URL is required in production when GitHub OAuth is configured.",
      });
    } else if (new URL(env.APP_URL).protocol !== "https:") {
      oauthUrlIssues.push({
        code: "custom",
        path: ["APP_URL"],
        message:
          "APP_URL must use HTTPS in production when GitHub OAuth is configured.",
      });
    }

    if (oauthUrlIssues.length > 0) {
      return {
        ok: false,
        warnings,
        errors: new z.ZodError(oauthUrlIssues),
      };
    }
  }
  return { ok: true, env, warnings };
}

function ephemeralSecret(): string {
  // Generated at boot, never persisted, never logged.
  return randomBytes(32).toString("hex");
}

let cached: AppEnv | null = null;

/** Validates once at module load and freezes the result. */
export function env(): AppEnv {
  if (cached) {
    return cached;
  }

  const result = parseEnv(process.env);

  if (!result.ok) {
    const details = result.errors!.issues
      .map(i => `- ${i.path.join(".")}: ${i.message}`)
      .join("\n");
    console.error(`\n[config] Invalid environment:\n${details}\n`);
    process.exit(1);
  }

  for (const w of result.warnings) {
    console.warn(`[config] ${w.field}: ${w.message}`);
  }

  // Dev conveniences (safe fallbacks, no hardcoded secrets):
  const e = result.env!;
  if (!e.JWT_SECRET) {
    e.JWT_SECRET = ephemeralSecret();
  }
  if (!e.ENCRYPTION_KEY && e.JWT_SECRET) {
    // dev-only deterministic derivation so encrypted dev data keeps decrypting;
    // production requires an explicit ENCRYPTION_KEY.
    e.ENCRYPTION_KEY = createHash("sha256").update(`enc:${e.JWT_SECRET}`).digest("hex");
    console.warn(
      "[config] ENCRYPTION_KEY not set â€” derived from JWT_SECRET (dev convenience only).",
    );
  }

  cached = Object.freeze(e);
  return cached;
}

const parsed = env();
export const ENV = parsed;
export const isProd = parsed.NODE_ENV === "production";
export const isDev = parsed.NODE_ENV === "development";
export const isTest = parsed.NODE_ENV === "test";

/** Parsed CORS allowlist. */
export const CLIENT_ORIGINS: string[] = parsed.CLIENT_ORIGIN.split(",")
  .map(s => s.trim())
  .filter(Boolean);



