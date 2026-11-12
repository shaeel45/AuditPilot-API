import { AppError } from "../../../middleware/errorHandler";
import type { ScmTransport } from "../types";

/**
 * Bitbucket Cloud REST v2 transport (M5, provider-abstraction.md §1/§2).
 * Mirrors the GitHubClient guarantees: timeouts, retry-with-backoff,
 * rate-limit respect — adapted to Bitbucket's headers:
 * - Bearer auth (OAuth access token);
 * - 429 with `Retry-After` seconds (no secondary-rate-limit jargon);
 * - POSTs retry ONLY on 429 — the src upload endpoint is not idempotent,
 *   so a blind 5xx retry could create duplicate commits.
 */

export class BitbucketApiError extends Error {
  constructor(
    public readonly status: number,
    message: string,
    public readonly details?: unknown,
  ) {
    super(message);
    this.name = "BitbucketApiError";
  }
}

const BASE = "https://api.bitbucket.org/2.0";
const TIMEOUT_MS = 20_000;
const MAX_ATTEMPTS = 3;

/** Fetch shape the client (and auth helpers) accept for injection in tests. */
export type FetchLike = typeof fetch;

export class BitbucketClient implements ScmTransport {
  constructor(
    private readonly token: string,
    private readonly fetchImpl: FetchLike = fetch,
  ) {}

  private async request<T>(
    method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE",
    path: string,
    body?: unknown,
    opts?: { raw?: boolean; accept?: string },
  ): Promise<T> {
    const url = path.startsWith("http") ? path : `${BASE}${path}`;
    let attempt = 0;
    for (;;) {
      attempt++;
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
      let res: Response;
      try {
        const headers: Record<string, string> = {
          Authorization: `Bearer ${this.token}`,
          Accept: opts?.raw ? "text/plain" : (opts?.accept ?? "application/json"),
        };
        const isForm = body instanceof FormData;
        if (body !== undefined && !isForm) {
          headers["Content-Type"] = "application/json";
        }
        res = await this.fetchImpl(url, {
          method,
          headers,
          body:
            method === "GET" || method === "DELETE" || body === undefined
              ? undefined
              : isForm
                ? body
                : JSON.stringify(body),
          signal: controller.signal,
        });
      } catch (err) {
        clearTimeout(timer);
        if ((err as Error).name === "AbortError") {
          throw new BitbucketApiError(504, "Bitbucket request timed out");
        }
        throw err;
      }
      clearTimeout(timer);

      if (res.status === 429 && attempt < MAX_ATTEMPTS) {
        const retryAfter = Number(res.headers.get("retry-after") ?? "1");
        await new Promise(r => setTimeout(r, Math.min(Math.max(retryAfter, 1), 30) * 1000));
        continue;
      }
      if (res.status >= 500 && attempt < MAX_ATTEMPTS && method !== "POST") {
        await new Promise(r => setTimeout(r, 500 * attempt));
        continue;
      }

      if (!res.ok) {
        let details: unknown;
        try {
          details = await res.json();
        } catch {
          details = undefined;
        }
        throw new BitbucketApiError(res.status, `Bitbucket API ${method} ${path} failed (${res.status})`, details);
      }
      if (opts?.raw) return (await res.text()) as T;
      if (res.status === 204) return undefined as T;
      const text = await res.text();
      if (!text) return undefined as T;
      try {
        return JSON.parse(text) as T;
      } catch {
        return text as unknown as T;
      }
    }
  }

  get<T = unknown>(path: string, opts?: { raw?: boolean; accept?: string }): Promise<T> {
    return this.request<T>("GET", path, undefined, opts);
  }
  post<T = unknown>(path: string, body: unknown): Promise<T> {
    return this.request<T>("POST", path, body);
  }
  put<T = unknown>(path: string, body?: unknown): Promise<T> {
    return this.request<T>("PUT", path, body);
  }
  patch<T = string>(path: string, body: unknown): Promise<T> {
    return this.request<T>("PATCH", path, body);
  }
  del<T = unknown>(path: string): Promise<T> {
    return this.request<T>("DELETE", path);
  }
  raw(path: string): Promise<string> {
    return this.request<string>("GET", path, undefined, { raw: true });
  }
}

/** Segment helper shared by the bitbucket adapter pieces. */
export function seg(value: string, label: string): string {
  const trimmed = value.trim();
  if (!trimmed) throw AppError.badRequest(`${label} is required`);
  return encodeURIComponent(trimmed);
}

/** Bitbucket uuids arrive brace-wrapped ("{6c3f…}") — strip for stable ids. */
export function stripBraces(uuid: string | null | undefined): string | null {
  if (!uuid) return null;
  const trimmed = uuid.trim();
  return trimmed.startsWith("{") && trimmed.endsWith("}")
    ? trimmed.slice(1, -1)
    : trimmed;
}
