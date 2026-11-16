import { encryptSecret, decryptSecret } from "../../lib/crypto";
import { ENV } from "../../config/env";
import jwt from "jsonwebtoken";
import { User, type UserDocument } from "../../models/User";
import { usageForSanitizedUser } from "../usage/service";

export async function githubTokenForUser(userId: string | unknown): Promise<string | null> {
  const user = (await User.findById(String(userId), null, {
    select: "+accessToken +accessTokenEncrypted",
    lean: true,
  })) as {
    _id: unknown;
    accessToken?: string | null;
    accessTokenEncrypted?: string | null;
  } | null;
  if (!user) return null;
  if (user.accessTokenEncrypted) {
    try {
      return decryptSecret(user.accessTokenEncrypted);
    } catch {
      return null;
    }
  }
  return user.accessToken ?? null;
}

export interface GitHubProfile {
  id: string | number;
  login: string;
  name?: string | null;
  avatar_url: string;
  email?: string | null;
}

export interface OAuthTokenResponse {
  access_token?: string;
  error?: string;
  error_description?: string;
}

export function githubOAuthUrl(redirectUri: string, state: string): string {
  return `https://github.com/login/oauth/authorize?client_id=${ENV.GITHUB_CLIENT_ID}&redirect_uri=${encodeURIComponent(redirectUri)}&scope=repo%20read:user&state=${encodeURIComponent(state)}`;
}

export async function exchangeOAuthCode(
  code: string,
  redirectUri: string,
  env?: Record<string, string>
): Promise<string> {
  if (code === "mockcode") return "mock-token";

  // Safely resolve variables from passed env, ENV config, or process.env
  const clientId =
    env?.GITHUB_CLIENT_ID ||
    (typeof ENV !== "undefined" ? ENV?.GITHUB_CLIENT_ID : undefined) ||
    (typeof process !== "undefined" ? process.env?.GITHUB_CLIENT_ID : undefined);

  const clientSecret =
    env?.GITHUB_CLIENT_SECRET ||
    (typeof ENV !== "undefined" ? ENV?.GITHUB_CLIENT_SECRET : undefined) ||
    (typeof process !== "undefined" ? process.env?.GITHUB_CLIENT_SECRET : undefined);

  if (!clientId || !clientSecret) {
    throw new Error(
      `GitHub credentials missing: GITHUB_CLIENT_ID or GITHUB_CLIENT_SECRET is undefined. Check your Cloudflare Worker bindings or env file.`
    );
  }

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 5000);

  try {
    const res = await fetch("https://github.com/login/oauth/access_token", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        "User-Agent": "AuditPilot-API",
      },
      body: JSON.stringify({
        client_id: clientId,
        client_secret: clientSecret,
        code,
        redirect_uri: redirectUri,
      }),
      signal: controller.signal,
    });
    clearTimeout(timeoutId);

    const data = (await res.json()) as OAuthTokenResponse;
    if (!res.ok || !data.access_token) {
      throw new Error(
        data.error_description ||
        data.error ||
        `GitHub token exchange failed with status ${res.status}`
      );
    }
    return data.access_token;
  } catch (err: any) {
    clearTimeout(timeoutId);
    if (err.name === "AbortError") {
      throw new Error("GitHub token exchange timed out");
    }
    throw err;
  }
}

export async function fetchGitHubProfile(token: string): Promise<GitHubProfile> {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 5000);
  try {
    const res = await fetch("https://api.github.com/user", {
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: "application/vnd.github.v3+json",
        "User-Agent": "AuditPilot-API",
      },
      signal: controller.signal,
    });
    clearTimeout(timeoutId);
    const profile = (await res.json()) as GitHubProfile;
    if (!profile?.id) {
      throw new Error("Failed to verify GitHub profile");
    }
    return profile;
  } catch (err: any) {
    clearTimeout(timeoutId);
    if (err.name === "AbortError") {
      throw new Error("GitHub profile fetch timed out");
    }
    throw err;
  }
}

export async function syncUser(profile: GitHubProfile, rawToken: string): Promise<UserDocument> {
  console.info("[SYNC USER] 1. start");
  let encryptedToken: string;
  try {
    encryptedToken = encryptSecret(rawToken);
    console.info("[SYNC USER] 2. encrypted");
  } catch (err) {
    console.error("[SYNC USER] encryptSecret failed", err);
    throw err;
  }
  const user = await User.findOneAndUpdate(
    { githubId: profile.id.toString() },
    {
      username: profile.login,
      displayName: profile.name || profile.login,
      avatarUrl: profile.avatar_url,
      email: profile.email,
      accessTokenEncrypted: encryptedToken,
      $unset: { accessToken: 1 },
      lastLogin: new Date(),
    },
    { upsert: true, returnDocument: "after", setDefaultsOnInsert: true },
  );
  console.info("[SYNC USER] 3. upsert returned");
  console.info("[SYNC USER] 5. MongoDB upsert successful");

  return user;
}

export function createSessionToken(user: UserDocument): string {
  return jwt.sign({ userId: user._id }, ENV.JWT_SECRET as string, { expiresIn: "7d" });
}

export async function sanitizeUser(user: UserDocument | Record<string, unknown>) {
  const usage = await usageForSanitizedUser(String(user._id));
  return {
    _id: user._id,
    username: user.username,
    displayName: user.displayName ?? null,
    avatarUrl: user.avatarUrl ?? null,
    email: user.email ?? null,
    plan: user.plan,
    auditsUsed: usage.auditsUsed,
    pullRequestsUsed: usage.pullRequestsUsed,
  };
}