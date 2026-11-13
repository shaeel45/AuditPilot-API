import type { CapabilityKey, ProviderName } from "./types";

/**
 * Per-provider capability maps. Business logic gates provider-specific behavior
 * via `provider.capabilities.has(KEY)` — scattered provider-conditionals are forbidden
 * (provider-abstraction.md §2).
 */

export const GITHUB_CAPABILITIES: ReadonlySet<CapabilityKey> = new Set<CapabilityKey>([
  "listPullRequests.allAuthors",
  "listPullRequests.stateMerged",
  "pullRequests.draft",
  "pullRequests.comments",
  "pullRequests.reviews",
  "pullRequests.merge",
  "checks.status",
  "webhooks",
  "diff.unified",
  "fileContent.rawAtRef",
  "branch.create",
  "commit.multiFile",
  "repos.listPaginated",
  "tree.listRecursive",
]);

/**
 * Bitbucket Cloud (M5, provider-abstraction.md §6). Finalized:
 * - draft PRs don't exist on Bitbucket Cloud → `pullRequests.draft` absent,
 *   adapters map draft state to `false` and drop the filter/field;
 * - `checks.status` uses the commit statuses (build) endpoint
 *   `/2.0/repositories/{w}/{r}/commit/{sha}/statuses`;
 * - `tree.listRecursive` uses the src browsing endpoint with
 *   `?max_depth=N&pagelen=100` (555 on excessive depth → BFS fallback).
 */
export const BITBUCKET_CAPABILITIES: ReadonlySet<CapabilityKey> = new Set<CapabilityKey>([
  "listPullRequests.allAuthors",
  "listPullRequests.stateMerged",
  "pullRequests.comments",
  "pullRequests.reviews",
  "pullRequests.merge",
  "checks.status",
  "webhooks",
  "diff.unified",
  "fileContent.rawAtRef",
  "branch.create",
  "commit.multiFile",
  "repos.listPaginated",
  "tree.listRecursive",
]);

export function capabilitiesFor(provider: ProviderName): ReadonlySet<CapabilityKey> {
  switch (provider) {
    case "github":
      return GITHUB_CAPABILITIES;
    case "bitbucket":
      return BITBUCKET_CAPABILITIES;
  }
}
