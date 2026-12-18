import { Router, type Request, Response } from "express";
import { randomBytes } from "node:crypto";
import { safeEqual } from "../../lib/crypto";
import jwt from "jsonwebtoken";
import { CLIENT_ORIGINS, ENV, isDev } from "../../config/env";
import { logger } from "../../config/logger";
import { User } from "../../models/User";
import { recordAuditLog } from "../../middleware/auditLog";
import { setAuthCookie, clearAuthCookie } from "../../middleware/auth";
import { cookieOptions, OAUTH_STATE_COOKIE_MAX_AGE_MS } from "../../lib/cookies";
import {
  createSessionToken,
  exchangeOAuthCode,
  fetchGitHubProfile,
  githubOAuthUrl,
  sanitizeUser,
  syncUser,
} from "./service";

const GH_STATE_COOKIE = "gh_oauth_state";

export function getGitHubRedirectUri(req: Request): string {
  if (ENV.GITHUB_REDIRECT_URI) {
    return ENV.GITHUB_REDIRECT_URI;
  }

  if (!isDev) {
    throw new Error(
      "GITHUB_REDIRECT_URI must be configured outside development.",
    );
  }

  return `${req.protocol}://${req.get("host")}/api/auth/github/callback`;
}

export function getGitHubFrontendRedirectUri(): string {
  if (ENV.APP_URL) {
    return new URL("/app", ENV.APP_URL).toString();
  }

  const localFrontend = "http://localhost:5000";
  if (isDev && CLIENT_ORIGINS.includes(localFrontend)) {
    return new URL("/app", localFrontend).toString();
  }

  throw new Error(
    "APP_URL must be configured, or localhost:5000 must be allowlisted in development.",
  );
}

export const authRouter = Router();

authRouter.get("/auth/github", (req: Request, res: Response) => {
  const clientId = ENV.GITHUB_CLIENT_ID;
  if (!clientId) {
    logger.error("github oauth authorization unavailable");
    return res.status(500).json({ message: "GitHub sign-in is unavailable." });
  }

  let redirectUri: string;
  try {
    redirectUri = getGitHubRedirectUri(req);
  } catch (err) {
    logger.error(
      { errorType: err instanceof Error ? err.name : "UnknownError" },
      "github oauth authorization setup failed",
    );
    return res.status(500).json({ message: "GitHub sign-in is unavailable." });
  }

  // OAuth state: CSRF protection; 10 min single-use cookie
  const state = randomBytes(16).toString("hex");
  res.cookie(GH_STATE_COOKIE, state, {
    ...cookieOptions(),
    maxAge: OAUTH_STATE_COOKIE_MAX_AGE_MS,
  });

  res.redirect(githubOAuthUrl(redirectUri, state));
});

authRouter.get("/auth/github/callback", async (req: Request, res: Response) => {
  const { code, state } = req.query;

  if (typeof code !== "string" || code.trim().length === 0) {
    return res.status(400).json({ message: "A valid OAuth code is required." });
  }
  if (typeof state !== "string" || state.trim().length === 0) {
    return res.status(400).json({ message: "A valid OAuth state is required." });
  }

  const cookieState = req.cookies?.[GH_STATE_COOKIE];
  if (
    typeof cookieState !== "string" ||
    cookieState.length === 0 ||
    !safeEqual(state, cookieState)
  ) {
    return res.status(403).send("OAuth state validation failed. Please restart sign-in.");
  }

  let redirectUri: string;
  let frontendRedirectUri: string;
  try {
    redirectUri = getGitHubRedirectUri(req);
    frontendRedirectUri = getGitHubFrontendRedirectUri();
  } catch (err) {
    logger.error(
      { errorType: err instanceof Error ? err.name : "UnknownError" },
      "github oauth configuration invalid",
    );
    return res.status(500).json({ message: "OAuth is not configured correctly." });
  }

  res.clearCookie(GH_STATE_COOKIE, cookieOptions());

  try {
    const rawToken = await exchangeOAuthCode(
      code,
      redirectUri,
      (req as unknown as { env?: Record<string, string> }).env || (ENV as unknown as Record<string, string>)
    );

    const profile = await fetchGitHubProfile(rawToken);
    const user = await syncUser(profile, rawToken);

    // JWT delivered ONLY via httpOnly cookie
    const jwtToken = createSessionToken(user);
    setAuthCookie(res, jwtToken);

    recordAuditLog(req, {
      action: "auth.login",
      targetType: "user",
      targetId: String(user._id),
      meta: { provider: "github" },
    });

    return res.redirect(frontendRedirectUri);
  } catch (err) {
    logger.error(
      {
        errorType: err instanceof Error ? err.name : "UnknownError",
      },
      "github auth flow failed",
    );
    return res.status(500).json({ message: "Internal server error during auth" });
  }
});

authRouter.get("/auth/logout", (req: Request, res: Response) => {
  clearAuthCookie(res);
  res.json({ message: "Logged out successfully" });
});

/** Silent auth status check: cookie first, Bearer fallback; never 401s. */
authRouter.get("/auth/user", async (req: Request, res: Response) => {
  const bearer = req.headers.authorization?.startsWith("Bearer ")
    ? req.headers.authorization.split(" ")[1]
    : undefined;
  const tokenCandidate =
    bearer ||
    ((req as unknown as { cookies?: Record<string, string> }).cookies?.["audit_token"] as string | undefined);

  if (!tokenCandidate) {
    return res.json({ authenticated: false });
  }

  try {
    const decoded = jwt.verify(tokenCandidate, ENV.JWT_SECRET as string) as { userId?: string };
    if (!decoded.userId) {
      return res.json({ authenticated: false });
    }
    const user = await User.findById(decoded.userId);
    if (!user) {
      return res.json({ authenticated: false });
    }
    return res.json({
      authenticated: true,
      user: await sanitizeUser(user as unknown as Record<string, unknown>),
    });
  } catch {
    return res.json({ authenticated: false });
  }
});