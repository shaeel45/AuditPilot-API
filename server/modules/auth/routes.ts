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

export const authRouter = Router();

authRouter.get("/auth/github", (req: Request, res: Response) => {
  // FIX 1: process.env -> ENV object
  const clientId = ENV.GITHUB_CLIENT_ID;
  if (!clientId) {
    return res.status(500).json({ message: "GITHUB_CLIENT_ID is not configured" });
  }

  // FIX 2: process.env -> ENV object
  const redirectUri =
    ENV.GITHUB_REDIRECT_URI || `${req.protocol}://${req.get("host")}/api/auth/github/callback`;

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

  // 1. Verify state cookie vs param (CSRF)
  const cookieState = (req.cookies?.[GH_STATE_COOKIE] as string) || "";
  const paramState = typeof state === "string" ? state : "";
  logger.info(
    {
      hasCookieHeader: Boolean(req.headers.cookie),
      hasParsedCookie: Boolean(req.cookies),
      hasStateCookie: Boolean(cookieState),
      hasQueryState: Boolean(paramState),
      cookieStateLength: cookieState.length,
      queryStateLength: paramState.length,
      stateMatches: Boolean(
        paramState && cookieState && safeEqual(paramState, cookieState)
      ),
    },
    "github oauth state diagnostics"
  );

  if (!paramState || !cookieState || !safeEqual(paramState, cookieState)) {
    return res.status(403).send("OAuth state validation failed. Please restart sign-in.");
  }
  res.clearCookie(GH_STATE_COOKIE, cookieOptions());

  try {
    // FIX 3: process.env -> ENV object
    const redirectUri =
      ENV.GITHUB_REDIRECT_URI || `${req.protocol}://${req.get("host")}/api/auth/github/callback`;

    console.info("[GITHUB OAUTH] Stage 1: Starting token exchange");

    // Pass ENV object as 3rd parameter to service function
    const rawToken = await exchangeOAuthCode(
      String(code),
      redirectUri,
      (req as unknown as { env?: Record<string, string> }).env || (ENV as unknown as Record<string, string>)
    );

    console.info("[GITHUB OAUTH] Stage 2: Token exchange successful");
    const profile = await fetchGitHubProfile(rawToken);
    console.info("[GITHUB OAUTH] Stage 3: GitHub profile fetched");

    const user = await syncUser(profile, rawToken);
    console.info("[GITHUB OAUTH] Stage 4: MongoDB user sync successful");

    // JWT delivered ONLY via httpOnly cookie
    const jwtToken = createSessionToken(user);
    console.info("[GITHUB OAUTH] Stage 5: JWT generated");

    setAuthCookie(res, jwtToken);
    console.info("[GITHUB OAUTH] Stage 6: Auth cookie set");

    recordAuditLog(req, {
      action: "auth.login",
      targetType: "user",
      targetId: String(user._id),
      meta: { provider: "github" },
    });

    console.info("[GITHUB OAUTH] Stage 7: Audit log submitted");
    const localFrontend = "http://localhost:5000";
    const frontendUrl =
      ENV.APP_URL ||
      (isDev && CLIENT_ORIGINS.includes(localFrontend)
        ? localFrontend
        : CLIENT_ORIGINS[0]);

    return res.redirect(new URL("/app", frontendUrl).toString());
  } catch (err) {
    const errorDetails = err instanceof Error ? { message: err.message, stack: err.stack } : err;
    logger.error({ err: errorDetails }, "github auth flow failed");
    console.error("OAUTH CALLBACK CRASH", errorDetails);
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