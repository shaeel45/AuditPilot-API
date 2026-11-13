import { BITBUCKET_CAPABILITIES } from "../capabilities";
import type {
  BranchSpec,
  CommitSpec,
  ListPullRequestsFilter,
  ProviderName,
  PullRequestSpec,
  ScmBranch,
  ScmCommit,
  ScmCommitCheck,
  ScmDiff,
  ScmPullRequestDetail,
  ScmPullRequestFile,
  ScmPullRequestSummary,
  ScmRepository,
  ScmReviewComment,
  ScmTree,
  ScmTreeEntry,
  SourceControlProvider,
  CapabilityKey,
  ScmTransport,
} from "../types";
import { AppError } from "../../../middleware/errorHandler";
import { BitbucketApiError, seg, stripBraces } from "./client";

/**
 * Bitbucket Cloud REST v2 adapter (M5, provider-abstraction.md §3–§6).
 * Payload mapping happens here — Bitbucket rawness never leaves this file:
 * - states OPEN/MERGED/DECLINED → open/merged/closed (drafts don't exist);
 * - uuid external ids are unbraced;
 * - PR file patches are never available from diffstat → explicit null.
 */

// === Bitbucket REST payload shapes (never leave this file) ===

interface BbRepo {
  uuid?: string;
  name?: string;
  full_name?: string;
  is_private?: boolean;
  archived?: boolean;
  description?: string | null;
  mainbranch?: { name?: string } | null;
  links?: { html?: { href?: string } | null } | null;
}

interface BbPaginated<T> {
  values?: T[];
  page?: number;
  pagelen?: number;
  size?: number;
  next?: string | null;
}

interface BbUserRef {
  uuid?: string;
  username?: string;
  display_name?: string;
  links?: { avatar?: { href?: string } | null } | null;
}

interface BbPull {
  id?: number;
  title?: string;
  state?: "OPEN" | "MERGED" | "DECLINED" | string;
  author?: BbUserRef | null;
  source?: { branch?: { name?: string } | null; commit?: { hash?: string } | null } | null;
  destination?: { branch?: { name?: string } | null; commit?: { hash?: string } | null } | null;
  summary?: { raw?: string | null } | null;
  links?: { html?: { href?: string } | null } | null;
  created_on?: string | null;
  updated_on?: string | null;
}

interface BbDiffstat {
  type?: string;
  status?: string;
  lines_removed?: number;
  lines_added?: number;
  old?: { path?: string } | null;
  new?: { path?: string } | null;
}

interface BbCommit {
  hash?: string;
  message?: string;
  date?: string | null;
  author?: { raw?: string; user?: BbUserRef | null } | null;
  links?: { html?: { href?: string } | null } | null;
}

interface BbBuildStatus {
  key?: string;
  name?: string;
  state?: "SUCCESSFUL" | "FAILED" | "INPROGRESS" | "STOPPED" | string;
  url?: string | null;
}

interface BbComment {
  id?: number;
  content?: { raw?: string } | null;
  user?: BbUserRef | null;
  inline?: { from?: number | null; to?: number | null; path?: string | null } | null;
  created_on?: string | null;
}

interface BbBranch {
  name?: string;
  target?: { hash?: string } | null;
}

function mapFileStatus(status: string | undefined): ScmPullRequestFile["status"] {
  switch (status) {
    case "added":
      return "added";
    case "removed":
    case "deleted":
      return "removed";
    case "renamed":
      return "renamed";
    case "modified":
    case "changed":
      return "modified";
    default:
      return "unknown";
  }
}

function mapCheckState(state: string | undefined): ScmCommitCheck["state"] {
  switch (state) {
    case "SUCCESSFUL":
      return "success";
    case "FAILED":
      return "failure";
    case "INPROGRESS":
      return "pending";
    case "STOPPED":
      return "skipped";
    default:
      return "pending";
  }
}

function pullStateOf(pr: BbPull): ScmPullRequestSummary["state"] {
  if (pr.state === "MERGED") return "merged";
  if (pr.state === "DECLINED") return "closed";
  return "open";
}

export class BitbucketProvider implements SourceControlProvider {
  readonly name: ProviderName = "bitbucket";
  readonly capabilities: ReadonlySet<CapabilityKey> = BITBUCKET_CAPABILITIES;

  private defaultBranchCache = new Map<string, string | null>();

  constructor(private readonly transport: ScmTransport) {}

  private repoPath(owner: string, repo: string): string {
    return `/repositories/${seg(owner, "owner")}/${seg(repo, "repo")}`;
  }

  // === Account/connection ===

  async listAccounts(): Promise<{ id: string; login: string; type: string }[]> {
    const user = await this.transport.get<BbUserRef & { account_id?: string }>("/user");
    return [
      {
        id: stripBraces(user.uuid) ?? user.account_id ?? "",
        login: user.username ?? "",
        type: "User",
      },
    ];
  }

  // === Repositories ===

  /**
   * Lists repositories the connected account can access. The permissions
   * endpoint is the user-scoped index (no workspace list required).
   */
  async *listRepositories(opts?: {
    page?: number;
    perPage?: number;
    affiliation?: "owner" | "collaborator" | "organization_member";
  }): AsyncGenerator<ScmRepository> {
    const perPage = opts?.perPage ?? 100;
    let page = opts?.page ?? 1;
    for (;;) {
      const qs = new URLSearchParams({ pagelen: String(perPage), page: String(page) });
      const data = await this.transport.get<BbPaginated<{ repository?: BbRepo; permission?: string }>>(
        `/user/permissions/repositories?${qs.toString()}`,
      );
      const values = data.values ?? [];
      for (const row of values) {
        if (row.repository) yield this.mapRepo(row.repository);
      }
      // Bitbucket pagination: `next` link or a partial page ends the walk.
      if (!data.next || values.length < perPage) return;
      page++;
    }
  }

  async fetchRepository(owner: string, repo: string): Promise<ScmRepository> {
    const data = await this.transport.get<BbRepo>(this.repoPath(owner, repo));
    return this.mapRepo(data);
  }

  private mapRepo(repo: BbRepo): ScmRepository {
    const fullName = repo.full_name ?? "";
    const ownerAccount = fullName.split("/")[0] ?? "";
    return {
      providerExternalId: stripBraces(repo.uuid) ?? fullName,
      provider: "bitbucket",
      ownerAccount,
      fullName,
      name: repo.name ?? "",
      description: repo.description ?? null,
      visibility: repo.is_private ? "private" : "public",
      // Cloud repos carry no archived flag in v2 — absent maps to false.
      archived: repo.archived ?? false,
      defaultBranch: repo.mainbranch?.name ?? null,
      htmlUrl: repo.links?.html?.href ?? null,
    };
  }

  // === Branches & content ===

  async *listBranches(owner: string, repo: string, opts?: { page?: number; perPage?: number }): AsyncGenerator<ScmBranch> {
    const perPage = opts?.perPage ?? 100;
    let page = opts?.page ?? 1;
    for (;;) {
      const qs = new URLSearchParams({ pagelen: String(perPage), page: String(page) });
      const data = await this.transport.get<BbPaginated<BbBranch>>(
        `${this.repoPath(owner, repo)}/refs/branches?${qs.toString()}`,
      );
      const defaultBranch = await this.defaultBranchOf(owner, repo);
      const values = data.values ?? [];
      for (const branch of values) {
        if (!branch.name) continue;
        yield {
          name: branch.name,
          commitSha: branch.target?.hash ?? null,
          isDefault: defaultBranch !== null && branch.name === defaultBranch,
        };
      }
      if (!data.next || values.length < perPage) return;
      page++;
    }
  }

  private async defaultBranchOf(owner: string, repo: string): Promise<string | null> {
    const key = `${owner}/${repo}`;
    if (this.defaultBranchCache.has(key)) return this.defaultBranchCache.get(key) ?? null;
    try {
      const repoData = await this.fetchRepository(owner, repo);
      this.defaultBranchCache.set(key, repoData.defaultBranch);
      return repoData.defaultBranch;
    } catch {
      this.defaultBranchCache.set(key, null);
      return null;
    }
  }

  async fetchFileContent(owner: string, repo: string, path: string, ref?: string): Promise<string | null> {
    const safePath = validateContentPath(path);
    const safeRef = validateRef(ref);
    const node = safeRef || (await this.defaultBranchOf(owner, repo));
    if (!node) throw AppError.badRequest("unable to resolve a ref for the file request");
    try {
      return await this.transport.raw(`${this.repoPath(owner, repo)}/src/${safeRef || encodeURIComponent(node)}/${safePath}`);
    } catch (err) {
      if (err instanceof BitbucketApiError && err.status === 404) return null;
      throw err;
    }
  }

  /**
   * Recursive tree listing (M6 discovery). Primary path is the src browsing
   * endpoint with `?max_depth=N&pagelen=100` (BFS, one request); Bitbucket
   * returns 555 when the depth is too large for huge repos, so we fall back
   * to walking directories one level at a time with the same entry budget.
   */
  async listTree(
    owner: string,
    repo: string,
    ref?: string,
    opts?: { maxEntries?: number },
  ): Promise<ScmTree> {
    const maxEntries = opts?.maxEntries ?? 100_000;
    const node = validateRef(ref) || (await this.defaultBranchOf(owner, repo));
    if (!node) throw AppError.badRequest("unable to resolve a ref for the tree request");
    const encodedNode = encodeURIComponent(node);

    try {
      return await this.listTreeRecursive(owner, repo, encodedNode, maxEntries);
    } catch {
      // fall through to the BFS walk below
    }
    return this.listTreeWalk(owner, repo, encodedNode, maxEntries);
  }

  /** One-shot `max_depth` listing; a thrown error (e.g. 555) falls back to BFS. */
  private async listTreeRecursive(
    owner: string,
    repo: string,
    encodedNode: string,
    maxEntries: number,
  ): Promise<ScmTree> {
    const entries: ScmTreeEntry[] = [];
    let truncated = false;
    let next = `${this.repoPath(owner, repo)}/src/${encodedNode}/?max_depth=10&pagelen=100`;
    while (next) {
      const data = await this.transport.get<{
        values?: Array<{ path?: string; type?: string; size?: number }>;
        next?: string;
      }>(next);
      for (const entry of data.values ?? []) {
        if (!entry.path) continue;
        if (entries.length >= maxEntries) {
          truncated = true;
          break;
        }
        entries.push({
          path: entry.path,
          type: entry.type === "commit_directory" ? "dir" : "file",
          size: typeof entry.size === "number" ? entry.size : null,
          sha: null,
        });
      }
      if (truncated) {
        next = "";
        break;
      }
      // The `next` link is an absolute URL — rewrite it to a relative path
      // for the transport while stripping the fixed host prefix.
      next = data.next
        ? data.next.replace(/^https?:\/\/[^/]+\/2\.0\//, "")
        : "";
    }
    return { entries, truncated, headSha: null };
  }

  /** BFS directory walk with per-level paged listings (budget-capped). */
  private async listTreeWalk(
    owner: string,
    repo: string,
    encodedNode: string,
    maxEntries: number,
  ): Promise<ScmTree> {
    const entries: ScmTreeEntry[] = [];
    let truncated = false;
    let headSha: string | null = null;
    const queue: string[] = [""];
    while (queue.length > 0) {
      const dir = queue.shift()!;
      let page = 1;
      for (;;) {
        const qs = new URLSearchParams({ pagelen: "100", page: String(page) });
        const pathPrefix = dir ? `${dir}/` : "";
        const data = await this.transport.get<{
          values?: Array<{ path?: string; type?: string; size?: number }>;
          next?: string;
        }>(`${this.repoPath(owner, repo)}/src/${encodedNode}/${pathPrefix}?${qs.toString()}`);
        for (const entry of data.values ?? []) {
          if (!entry.path) continue;
          if (entries.length >= maxEntries) {
            truncated = true;
            queue.length = 0;
            break;
          }
          const isDir = entry.type === "commit_directory";
          entries.push({
            path: entry.path,
            type: isDir ? "dir" : "file",
            size: typeof entry.size === "number" ? entry.size : null,
            sha: null,
          });
          if (isDir) queue.push(entry.path);
        }
        if (data.next) {
          page++;
          continue;
        }
        break;
      }
      if (truncated) break;
    }
    return { entries, truncated, headSha };
  }

  // === Pull requests ===

  async listPullRequests(
    owner: string,
    repo: string,
    filter: ListPullRequestsFilter,
  ): Promise<{ items: ScmPullRequestSummary[]; page: number; hasNext: boolean }> {
    const perPage = filter.perPage ?? 30;
    const page = filter.page ?? 1;
    const qs = new URLSearchParams({ pagelen: String(perPage), page: String(page) });
    // state=all → omit the filter (Bitbucket returns every state).
    if (filter.state && filter.state !== "all") {
      qs.set("state", filter.state === "closed" ? "DECLINED" : filter.state.toUpperCase());
    }
    qs.set("sort", `${(filter.direction ?? "desc") === "asc" ? "" : "-"}${filter.sort === "created" ? "created_on" : "updated_on"}`);
    // filter.draft is intentionally IGNORED — drafts don't exist on Bitbucket
    // (capability pullRequests.draft is absent; spec §6 "map to none").

    const data = await this.transport.get<BbPaginated<BbPull>>(
      `${this.repoPath(owner, repo)}/pullrequests?${qs.toString()}`,
    );
    return {
      items: (data.values ?? []).map(pr => this.mapPullSummary(pr)),
      page,
      hasNext: Boolean(data.next),
    };
  }

  async fetchPullRequest(owner: string, repo: string, number: number): Promise<ScmPullRequestDetail> {
    const pr = await this.transport.get<BbPull>(`${this.repoPath(owner, repo)}/pullrequests/${number}`);
    return {
      ...this.mapPullSummary(pr),
      body: pr.summary?.raw ?? null,
      createdAt: pr.created_on ?? null,
      updatedAt: pr.updated_on ?? null,
      mergedAt: pr.state === "MERGED" ? (pr.updated_on ?? null) : null,
    };
  }

  private mapPullSummary(pr: BbPull): ScmPullRequestSummary {
    return {
      providerExternalId: pr.id !== undefined ? String(pr.id) : null,
      number: pr.id ?? 0,
      title: pr.title ?? "",
      author: pr.author?.username
        ? {
            login: pr.author.display_name || pr.author.username,
            avatarUrl: pr.author.links?.avatar?.href ?? null,
          }
        : null,
      sourceBranch: pr.source?.branch?.name ?? "",
      destinationBranch: pr.destination?.branch?.name ?? "",
      state: pullStateOf(pr),
      isDraft: false, // drafts don't exist on Bitbucket Cloud — mapped to none
      url: pr.links?.html?.href ?? null,
      additions: null,
      deletions: null,
      headSha: pr.source?.commit?.hash ?? null,
    };
  }

  async *listPullRequestFiles(
    owner: string,
    repo: string,
    number: number,
    opts?: { perPage?: number; page?: number },
  ): AsyncGenerator<ScmPullRequestFile> {
    const perPage = opts?.perPage ?? 100;
    let page = opts?.page ?? 1;
    for (;;) {
      const qs = new URLSearchParams({ pagelen: String(perPage), page: String(page) });
      const data = await this.transport.get<BbPaginated<BbDiffstat>>(
        `${this.repoPath(owner, repo)}/pullrequests/${number}/diffstat?${qs.toString()}`,
      );
      const values = data.values ?? [];
      for (const stat of values) {
        const path = stat.new?.path ?? stat.old?.path ?? "";
        if (!path) continue;
        const renamed = stat.status === "renamed" && Boolean(stat.old?.path && stat.new?.path);
        yield {
          path,
          previousPath: renamed ? stat.old?.path : undefined,
          status: mapFileStatus(stat.status),
          additions: stat.lines_added ?? 0,
          deletions: stat.lines_removed ?? 0,
          // diffstat carries no hunks — the prompt layer renders
          // "patch omitted (file unchanged/too large)".
          patch: null,
        };
      }
      if (!data.next || values.length < perPage) return;
      page++;
    }
  }

  async fetchPullRequestDiff(owner: string, repo: string, number: number): Promise<ScmDiff> {
    const diff = await this.transport.get<string>(
      `${this.repoPath(owner, repo)}/pullrequests/${number}/diff`,
      { raw: true },
    );
    return { diff, truncated: false };
  }

  async updatePullRequest(
    owner: string,
    repo: string,
    number: number,
    patch: { title?: string; body?: string; state?: "open" | "closed"; base?: string },
  ): Promise<ScmPullRequestDetail> {
    if (patch.state === "open") {
      throw AppError.badRequest("reopening a declined pull request is not supported on Bitbucket Cloud");
    }
    if (patch.state === "closed") {
      await this.transport.post(`${this.repoPath(owner, repo)}/pullrequests/${number}/decline`, {});
    }
    const body: Record<string, unknown> = {};
    if (patch.title !== undefined) body.title = patch.title;
    if (patch.body !== undefined) body.description = patch.body;
    const pr = Object.keys(body).length
      ? await this.transport.put<BbPull>(`${this.repoPath(owner, repo)}/pullrequests/${number}`, body)
      : await this.transport.get<BbPull>(`${this.repoPath(owner, repo)}/pullrequests/${number}`);
    return {
      ...this.mapPullSummary(pr),
      body: pr.summary?.raw ?? null,
      createdAt: pr.created_on ?? null,
      updatedAt: pr.updated_on ?? null,
      mergedAt: pr.state === "MERGED" ? (pr.updated_on ?? null) : null,
    };
  }

  // === Commits & checks ===

  async listCommits(
    owner: string,
    repo: string,
    filter?: { sha?: string; path?: string; perPage?: number; page?: number },
  ): Promise<ScmCommit[]> {
    const qs = new URLSearchParams();
    if (filter?.sha) qs.set("include", filter.sha);
    if (filter?.path) qs.set("path", filter.path);
    qs.set("pagelen", String(filter?.perPage ?? 30));
    qs.set("page", String(filter?.page ?? 1));
    const data = await this.transport.get<BbPaginated<BbCommit>>(
      `${this.repoPath(owner, repo)}/commits?${qs.toString()}`,
    );
    return (data.values ?? []).map(c => ({
      sha: c.hash ?? "",
      message: c.message ?? "",
      author: c.author?.user?.display_name || c.author?.user?.username || c.author?.raw || null,
      date: c.date ?? null,
      url: c.links?.html?.href ?? null,
    }));
  }

  async fetchCombinedCheckStatus(
    owner: string,
    repo: string,
    sha: string,
  ): Promise<{ status: "pending" | "passing" | "failing" | "none"; checks: ScmCommitCheck[] } | null> {
    try {
      const data = await this.transport.get<BbPaginated<BbBuildStatus>>(
        `${this.repoPath(owner, repo)}/commit/${seg(sha, "sha")}/statuses?pagelen=100`,
      );
      const checks: ScmCommitCheck[] = (data.values ?? [])
        .filter(s => s.key || s.name)
        .map(s => ({
          name: s.name || s.key || "",
          state: mapCheckState(s.state),
          url: s.url ?? null,
        }));
      let status: "pending" | "passing" | "failing" | "none" = "none";
      if (checks.some(c => c.state === "failure")) status = "failing";
      else if (checks.some(c => c.state === "pending")) status = "pending";
      else if (checks.some(c => c.state === "success")) status = "passing";
      return { status, checks };
    } catch (err) {
      if (err instanceof BitbucketApiError && err.status === 404) return null;
      throw err;
    }
  }

  // === Comments/reviews ===

  async listPullRequestComments(owner: string, repo: string, number: number): Promise<ScmReviewComment[]> {
    const data = await this.transport.get<BbPaginated<BbComment>>(
      `${this.repoPath(owner, repo)}/pullrequests/${number}/comments?pagelen=100`,
    );
    return (data.values ?? []).map(c => ({
      id: String(c.id ?? ""),
      author: c.user?.display_name || c.user?.username || null,
      body: c.content?.raw ?? "",
      file: c.inline?.path ?? null,
      line: c.inline?.to ?? c.inline?.from ?? null,
      createdAt: c.created_on ?? null,
    }));
  }

  // === Write operations ===

  async createBranch(owner: string, repo: string, spec: BranchSpec): Promise<{ name: string; sha: string }> {
    let fromSha = spec.fromSha;
    if (!fromSha) {
      const defaultBranch = await this.defaultBranchOf(owner, repo);
      if (!defaultBranch) throw AppError.badRequest("unable to resolve default branch");
      const ref = await this.transport.get<BbBranch>(
        `${this.repoPath(owner, repo)}/refs/branches/${encodeURIComponent(defaultBranch)}`,
      );
      fromSha = ref.target?.hash;
      if (!fromSha) throw AppError.badRequest("unable to resolve source commit sha");
    }
    await this.transport.post(`${this.repoPath(owner, repo)}/refs/branches`, {
      name: spec.name,
      target: { hash: fromSha },
    });
    return { name: spec.name, sha: fromSha };
  }

  /**
   * Multi-file commit via the src upload endpoint: one multipart POST with a
   * form field per file ("/{path}") creates a single commit on the branch.
   */
  async createCommit(owner: string, repo: string, spec: CommitSpec): Promise<{ sha: string; url: string }> {
    if (spec.files.length === 0) throw AppError.badRequest("no files to commit");
    const form = new FormData();
    form.append("message", spec.message);
    for (const file of spec.files) {
      form.append(`/${file.path.replace(/^\/+/, "")}`, new Blob([file.content]));
    }
    const commit = await this.transport.post<{ hash?: string; links?: { html?: { href?: string } } }>(
      `${this.repoPath(owner, repo)}/src/${encodeURIComponent(spec.branch)}`,
      form,
    );
    const sha = commit.hash ?? "";
    if (!sha) throw AppError.badRequest("Bitbucket src upload returned no commit hash");
    return { sha, url: commit.links?.html?.href ?? "" };
  }

  async createPullRequest(owner: string, repo: string, spec: PullRequestSpec): Promise<ScmPullRequestSummary> {
    const pr = await this.transport.post<BbPull>(`${this.repoPath(owner, repo)}/pullrequests`, {
      title: spec.title,
      description: spec.body,
      source: { branch: { name: spec.sourceBranch } },
      destination: { branch: { name: spec.destinationBranch } },
      // spec.draft intentionally dropped — no draft PRs on Bitbucket Cloud.
      close_source_branch: false,
    });
    return this.mapPullSummary(pr);
  }

  async mergePullRequest(
    owner: string,
    repo: string,
    number: number,
    opts: { method: "squash" | "merge" | "rebase"; sha?: string },
  ): Promise<{ merged: boolean; sha: string }> {
    const repoPath = this.repoPath(owner, repo);

    let headBranch = "";
    try {
      const pr = await this.transport.get<BbPull>(`${repoPath}/pullrequests/${number}`);
      headBranch = pr.source?.branch?.name ?? "";
    } catch {
      // proceed without branch info (merge can still happen)
    }

    const strategy =
      opts.method === "squash" ? "squash"
      : opts.method === "rebase" ? "rebase"
      : "merge_commit";
    const result = await this.transport.post<{ hash?: string; id?: number }>(
      `${repoPath}/pullrequests/${number}/merge`,
      { merge_strategy: strategy, close_source_branch: true },
    );

    // Temp fix-branch cleanup (mirrors the GitHub adapter behavior)
    if (headBranch && (headBranch.startsWith("audit-") || headBranch.startsWith("auditpilot-fix-"))) {
      await this.transport.del(`${repoPath}/refs/branches/${encodeURIComponent(headBranch)}`);
    }

    return { merged: true, sha: result.hash ?? "" };
  }

  // === Webhooks (intake lives in modules/webhooks; this registers the hook) ===

  async registerWebhook(owner: string, repo: string, events: string[], url: string, _secret: string): Promise<{ id: string }> {
    // Bitbucket signs repo-webhook deliveries with the secret configured on the
    // workspace's webhook secret env (verified at intake); the REST hook
    // registration itself takes no secret field.
    const hook = await this.transport.post<{ uuid?: string }>(
      `${this.repoPath(owner, repo)}/hooks`,
      {
        description: "AuditPilot webhook",
        url,
        active: true,
        events,
      },
    );
    return { id: stripBraces(hook.uuid) ?? "" };
  }
}

function validateContentPath(path: string): string {
  const trimmed = path.trim();
  if (!trimmed || trimmed.startsWith("/") || trimmed.endsWith("/")) {
    throw AppError.badRequest("invalid file path");
  }
  const parts = trimmed.split("/");
  if (parts.some(p => p === ".." || p.length === 0)) {
    throw AppError.badRequest("invalid file path");
  }
  return parts.map(encodeURIComponent).join("/");
}

function validateRef(ref: string | undefined): string {
  if (ref === undefined) return "";
  const trimmed = ref.trim();
  if (!trimmed || /[\s\u0000-\u001f]/.test(trimmed) || trimmed.startsWith("-")) {
    throw AppError.badRequest("invalid ref");
  }
  return encodeURIComponent(trimmed);
}
