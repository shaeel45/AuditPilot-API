import { describe, it, expect } from "vitest";
import { BitbucketProvider } from "./provider";
import type { ScmTransport } from "../types";
import { BitbucketApiError } from "./client";

/**
 * Contract tests over recorded-shape fixtures (provider-abstraction.md §7.1):
 * the adapter must map Bitbucket REST v2 payloads into normalized models —
 * including the DECLINED/MERGED derivation, braced uuids, and null patches —
 * so no provider rawness leaks into business logic.
 */

interface Call {
  method: string;
  path: string;
  body?: unknown;
  opts?: { raw?: boolean; accept?: string };
}

type Responder = (call: Call) => unknown | never;

function fakeTransport(respond: Responder): { transport: ScmTransport; calls: Call[] } {
  const calls: Call[] = [];
  const transport: ScmTransport = {
    async get(path, opts) {
      calls.push({ method: "GET", path, opts });
      return respond({ method: "GET", path, opts }) as never;
    },
    async post(path, body) {
      calls.push({ method: "POST", path, body });
      return respond({ method: "POST", path, body }) as never;
    },
    async put(path, body) {
      calls.push({ method: "PUT", path, body });
      return respond({ method: "PUT", path, body }) as never;
    },
    async patch(path, body) {
      calls.push({ method: "PATCH", path, body });
      return respond({ method: "PATCH", path, body }) as never;
    },
    async del(path) {
      calls.push({ method: "DELETE", path });
      return respond({ method: "DELETE", path }) as never;
    },
    async raw(path) {
      calls.push({ method: "GET", path, opts: { raw: true } });
      return respond({ method: "GET", path, opts: { raw: true } }) as string;
    },
  };
  return { transport, calls };
}

async function drain<T>(gen: AsyncGenerator<T>): Promise<T[]> {
  const out: T[] = [];
  for await (const item of gen) out.push(item);
  return out;
}

const REPO_FIXTURE = {
  uuid: "{6c3f8a1e-1111-2222-3333-444455556666}",
  name: "hello-world",
  full_name: "atlassian/hello-world",
  is_private: true,
  description: "My first repository",
  mainbranch: { name: "master" },
  links: { html: { href: "https://bitbucket.org/atlassian/hello-world" } },
};

const PULL_FIXTURE = {
  id: 7,
  title: "Fix the login flow",
  state: "OPEN",
  author: { username: "alice", display_name: "Alice A", links: { avatar: { href: "https://avatars/alice.png" } } },
  source: { branch: { name: "fix/login" }, commit: { hash: "abc123" } },
  destination: { branch: { name: "master" } },
  summary: { raw: "Closes the login bug" },
  links: { html: { href: "https://bitbucket.org/atlassian/hello-world/pull-requests/7" } },
  created_on: "2026-01-01T00:00:00Z",
  updated_on: "2026-01-02T00:00:00Z",
};

const WRAPPER_FIXTURE = (repository: unknown) => ({ values: [{ permission: "admin", repository }], next: null });

describe("BitbucketProvider contract", () => {
  it("listRepositories: user permissions index maps uuid (unbraced), visibility, owner", async () => {
    const { transport } = fakeTransport(({ path }) => {
      expect(path).toMatch(/^\/user\/permissions\/repositories\?/);
      return WRAPPER_FIXTURE(REPO_FIXTURE);
    });
    const provider = new BitbucketProvider(transport);
    const repos = await drain(provider.listRepositories({ perPage: 2 }));
    expect(repos).toHaveLength(1);
    expect(repos[0]).toMatchObject({
      providerExternalId: "6c3f8a1e-1111-2222-3333-444455556666",
      provider: "bitbucket",
      ownerAccount: "atlassian",
      fullName: "atlassian/hello-world",
      defaultBranch: "master",
      visibility: "private",
      archived: false,
    });
  });

  it("listRepositories: pages via the `next` link", async () => {
    let fetched = 0;
    const { transport, calls } = fakeTransport(() => {
      fetched++;
      return fetched === 1
        ? { values: [{ repository: REPO_FIXTURE }, { repository: REPO_FIXTURE }], next: "https://api.bitbucket.org/2.0/user/permissions/repositories?page=2" }
        : { values: [{ repository: REPO_FIXTURE }], next: null };
    });
    const provider = new BitbucketProvider(transport);
    const repos = await drain(provider.listRepositories({ perPage: 2 }));
    expect(repos).toHaveLength(3);
    expect(calls.filter(c => c.path.startsWith("/user/permissions")).length).toBe(2);
  });

  it("fetchRepository maps the normalized shape", async () => {
    const { transport } = fakeTransport(({ path }) => {
      expect(path).toBe("/repositories/atlassian/hello-world");
      return { ...REPO_FIXTURE, is_private: false };
    });
    const provider = new BitbucketProvider(transport);
    const repo = await provider.fetchRepository("atlassian", "hello-world");
    expect(repo.visibility).toBe("public");
    expect(repo.description).toBe("My first repository");
  });

  it("listPullRequests: state mapping (OPEN/MERGED/DECLINED), sort param, draft filter ignored", async () => {
    const { transport, calls } = fakeTransport(({ path }) => {
      expect(path).toMatch(/\/pullrequests\?/);
      return {
        values: [
          PULL_FIXTURE,
          { ...PULL_FIXTURE, id: 8, state: "MERGED" },
          { ...PULL_FIXTURE, id: 9, state: "DECLINED" },
        ],
        next: null,
      };
    });
    const provider = new BitbucketProvider(transport);
    const { items, page, hasNext } = await provider.listPullRequests("atlassian", "hello-world", {
      state: "all",
      draft: true, // capability-gated no-op — must not appear as a query param
      perPage: 30,
      page: 1,
    });
    expect(page).toBe(1);
    expect(hasNext).toBe(false);
    expect(items[0]).toMatchObject({
      providerExternalId: "7",
      number: 7,
      state: "open",
      isDraft: false, // drafts don't exist — always false
      sourceBranch: "fix/login",
      destinationBranch: "master",
      headSha: "abc123",
      author: { login: "Alice A", avatarUrl: "https://avatars/alice.png" },
    });
    expect(items[1].state).toBe("merged");
    expect(items[2].state).toBe("closed");
    expect(calls[0].path).toContain("pagelen=30");
    expect(calls[0].path).toContain("sort=-updated_on");
    expect(calls[0].path).not.toContain("draft");
  });

  it("listPullRequests: closed filter maps to DECLINED", async () => {
    const { transport, calls } = fakeTransport(() => ({ values: [], next: null }));
    const provider = new BitbucketProvider(transport);
    await provider.listPullRequests("atlassian", "hello-world", { state: "closed" });
    expect(calls[0].path).toContain("state=DECLINED");
  });

  it("fetchPullRequest: body from summary.raw; mergedAt derived from updated_on", async () => {
    const { transport } = fakeTransport(() => PULL_FIXTURE);
    const provider = new BitbucketProvider(transport);
    const pr = await provider.fetchPullRequest("atlassian", "hello-world", 7);
    expect(pr.body).toBe("Closes the login bug");
    expect(pr.createdAt).toBe("2026-01-01T00:00:00Z");
    expect(pr.state).toBe("open");
    expect(pr.mergedAt).toBeNull();

    const merged = new BitbucketProvider(fakeTransport(() => ({ ...PULL_FIXTURE, state: "MERGED" })).transport);
    expect((await merged.fetchPullRequest("atlassian", "hello-world", 7)).mergedAt).toBe("2026-01-02T00:00:00Z");
  });

  it("listPullRequestFiles: diffstat → normalized files; patch always null; renamed previousPath", async () => {
    const { transport } = fakeTransport(() => ({
      values: [
        { status: "modified", lines_added: 5, lines_removed: 1, old: { path: "src/a.ts" }, new: { path: "src/a.ts" } },
        { status: "modified", lines_added: 2, lines_removed: 0, old: { path: "bin/logo.png" }, new: { path: "bin/logo.png" } },
        { status: "renamed", lines_added: 2, lines_removed: 2, old: { path: "src/old.ts" }, new: { path: "src/b.ts" } },
      ],
      next: null,
    }));
    const provider = new BitbucketProvider(transport);
    const files = await drain(provider.listPullRequestFiles("atlassian", "hello-world", 7));
    expect(files).toHaveLength(3);
    expect(files[0]).toMatchObject({ path: "src/a.ts", status: "modified", additions: 5, deletions: 1 });
    // diffstat carries no hunks — the prompt layer renders the omission text
    expect(files[1].patch).toBeNull();
    expect(files[2]).toMatchObject({ path: "src/b.ts", previousPath: "src/old.ts", status: "renamed" });
  });

  it("fetchPullRequestDiff uses the raw diff endpoint", async () => {
    const { transport, calls } = fakeTransport(() => "diff --git a/src/a.ts b/src/a.ts");
    const provider = new BitbucketProvider(transport);
    const diff = await provider.fetchPullRequestDiff("atlassian", "hello-world", 7);
    expect(diff).toEqual({ diff: "diff --git a/src/a.ts b/src/a.ts", truncated: false });
    expect(calls[0].opts?.raw).toBe(true);
  });

  it("fetchFileContent: raw src at ref; 404 → null; traversal rejected", async () => {
    const { transport, calls } = fakeTransport(({ path }) => {
      if (path.includes("..")) throw new Error("must not reach transport");
      if (path.includes("missing.ts")) throw new BitbucketApiError(404, "Not Found");
      return "file contents";
    });
    const provider = new BitbucketProvider(transport);
    expect(await provider.fetchFileContent("atlassian", "hello-world", "src/a.ts", "master")).toBe("file contents");
    expect(await provider.fetchFileContent("atlassian", "hello-world", "missing.ts", "master")).toBeNull();
    await expect(provider.fetchFileContent("atlassian", "hello-world", "../secrets", "master")).rejects.toMatchObject({
      status: 400,
    });
    expect(calls.every(c => !c.path.includes(".."))).toBe(true);
  });

  it("fetchFileContent: refless request resolves the default branch first", async () => {
    const { transport, calls } = fakeTransport(({ path }) => {
      if (path === "/repositories/atlassian/hello-world") return REPO_FIXTURE;
      return "file contents";
    });
    const provider = new BitbucketProvider(transport);
    expect(await provider.fetchFileContent("atlassian", "hello-world", "README.md")).toBe("file contents");
    expect(calls.some(c => c.path.includes("/src/master/README.md"))).toBe(true);
  });

  it("listBranches: marks the default branch (resolved from the repo)", async () => {
    const { transport } = fakeTransport(({ path }) => {
      if (path === "/repositories/atlassian/hello-world") return REPO_FIXTURE;
      return { values: [{ name: "master", target: { hash: "s1" } }, { name: "feature", target: { hash: "s2" } }], next: null };
    });
    const provider = new BitbucketProvider(transport);
    const branches = await drain(provider.listBranches("atlassian", "hello-world"));
    expect(branches).toEqual([
      { name: "master", commitSha: "s1", isDefault: true },
      { name: "feature", commitSha: "s2", isDefault: false },
    ]);
  });

  it("listCommits and fetchCombinedCheckStatus map normalized shapes", async () => {
    const { transport, calls } = fakeTransport(({ path }) => {
      if (path.includes("/statuses")) {
        return {
          values: [
            { key: "ci-build", name: "Build", state: "SUCCESSFUL", url: "https://ci/1" },
            { key: "ci-test", name: "Test", state: "FAILED", url: null },
          ],
          next: null,
        };
      }
      return {
        values: [{ hash: "deadbeef", message: "fix", author: { user: { display_name: "Alice" } }, date: "2026-01-01", links: { html: { href: "u" } } }],
        next: null,
      };
    });
    const provider = new BitbucketProvider(transport);
    const commits = await provider.listCommits("atlassian", "hello-world", { sha: "master" });
    expect(commits[0]).toMatchObject({ sha: "deadbeef", message: "fix", author: "Alice" });
    expect(calls.find(c => c.path.includes("/commits"))?.path).toContain("include=master");
    const status = await provider.fetchCombinedCheckStatus("atlassian", "hello-world", "abc");
    expect(status?.status).toBe("failing");
    expect(status?.checks[0]).toEqual({ name: "Build", state: "success", url: "https://ci/1" });
    expect(status?.checks[1]).toEqual({ name: "Test", state: "failure", url: null });
  });

  it("fetchCombinedCheckStatus: passing beats pending; unknown/404 → null", async () => {
    const onlyPending = fakeTransport(() => ({ values: [{ key: "k", state: "INPROGRESS" }], next: null }));
    expect((await new BitbucketProvider(onlyPending.transport).fetchCombinedCheckStatus("a", "b", "c"))?.status).toBe("pending");

    const notFound = fakeTransport(() => {
      throw new BitbucketApiError(404, "Not Found");
    });
    expect(await new BitbucketProvider(notFound.transport).fetchCombinedCheckStatus("a", "b", "c")).toBeNull();
  });

  it("createCommit: single multipart src upload", async () => {
    const { transport, calls } = fakeTransport(({ path, body }) => {
      expect(path).toBe("/repositories/atlassian/hello-world/src/fix");
      expect(body).toBeInstanceOf(FormData);
      const form = body as FormData;
      expect(form.get("message")).toBe("apply fix");
      const fileField = form.get("/src/a.ts");
      expect(fileField).toBeInstanceOf(Blob);
      return { hash: "c2", links: { html: { href: "https://c2" } } };
    });
    const provider = new BitbucketProvider(transport);
    const result = await provider.createCommit("atlassian", "hello-world", {
      branch: "fix",
      files: [{ path: "src/a.ts", content: "export {}" }],
      message: "apply fix",
    });
    expect(result).toEqual({ sha: "c2", url: "https://c2" });
    expect(calls).toHaveLength(1);
  });

  it("createPullRequest maps the summary and drops the draft field entirely", async () => {
    const { transport } = fakeTransport(({ body }) => {
      expect(body).toMatchObject({
        title: "Fix",
        source: { branch: { name: "fix/login" } },
        destination: { branch: { name: "master" } },
        close_source_branch: false,
      });
      expect("draft" in (body as object)).toBe(false);
      return PULL_FIXTURE;
    });
    const provider = new BitbucketProvider(transport);
    const pr = await provider.createPullRequest("atlassian", "hello-world", {
      sourceBranch: "fix/login",
      destinationBranch: "master",
      title: "Fix",
      draft: true, // capability pullRequests.draft absent → dropped
    });
    expect(pr.number).toBe(7);
    expect(pr.isDraft).toBe(false);
  });

  it("updatePullRequest: PATCH title/body via PUT; decline posts; reopen → truthful 400", async () => {
    const putCase = fakeTransport(({ method, path, body }) => {
      if (method === "PUT") {
        expect(path).toBe("/repositories/atlassian/hello-world/pullrequests/7");
        expect(body).toMatchObject({ title: "Renamed", description: "New body" });
        return PULL_FIXTURE;
      }
      throw new Error(`unexpected ${method} ${path}`);
    });
    const provider = new BitbucketProvider(putCase.transport);
    const pr = await provider.updatePullRequest("atlassian", "hello-world", 7, { title: "Renamed", body: "New body" });
    expect(pr.number).toBe(7);

    const declineCase = fakeTransport(({ method, path }) => {
      if (method === "POST" && path.endsWith("/decline")) return { id: 7, state: "DECLINED" };
      if (method === "GET") return { ...PULL_FIXTURE, state: "DECLINED" };
      throw new Error(`unexpected ${method} ${path}`);
    });
    const declineProvider = new BitbucketProvider(declineCase.transport);
    await declineProvider.updatePullRequest("atlassian", "hello-world", 7, { state: "closed" });
    expect(declineCase.calls.some(c => c.method === "POST" && c.path.endsWith("/decline"))).toBe(true);

    const reopenProvider = new BitbucketProvider(declineCase.transport);
    await expect(reopenProvider.updatePullRequest("atlassian", "hello-world", 7, { state: "open" })).rejects.toMatchObject({
      status: 400,
    });
  });

  it("mergePullRequest: strategy mapping + audit-branch cleanup, feature branches kept", async () => {
    const mergeCase = (headBranch: string) => {
      const { transport, calls } = fakeTransport(({ path, method }) => {
        if (path.endsWith("/pullrequests/7") && method === "GET") return { ...PULL_FIXTURE, source: { branch: { name: headBranch } } };
        if (path.endsWith("/merge")) return { hash: "m1" };
        if (method === "DELETE") return {};
        throw new Error(`unexpected ${method} ${path}`);
      });
      return { transport, calls };
    };

    const temp = mergeCase("auditpilot-fix-1");
    const tempProvider = new BitbucketProvider(temp.transport);
    const res = await tempProvider.mergePullRequest("atlassian", "hello-world", 7, { method: "squash" });
    expect(res).toEqual({ merged: true, sha: "m1" });
    const mergeCall = temp.calls.find(c => c.path.endsWith("/merge"));
    expect(mergeCall?.body).toMatchObject({ merge_strategy: "squash", close_source_branch: true });
    expect(temp.calls.some(c => c.method === "DELETE" && c.path.includes("auditpilot-fix-1"))).toBe(true);

    const mergeStrategy = mergeCase("auditpilot-fix-2");
    const mergeProvider = new BitbucketProvider(mergeStrategy.transport);
    await mergeProvider.mergePullRequest("atlassian", "hello-world", 7, { method: "merge" });
    expect(mergeStrategy.calls.find(c => c.path.endsWith("/merge"))?.body).toMatchObject({ merge_strategy: "merge_commit" });

    const feature = mergeCase("feature/xyz");
    await new BitbucketProvider(feature.transport).mergePullRequest("atlassian", "hello-world", 7, { method: "rebase" });
    expect(feature.calls.some(c => c.method === "DELETE")).toBe(false);
  });

  it("createBranch: explicit sha skips the default-branch resolution", async () => {
    const { transport, calls } = fakeTransport(({ path, body }) => {
      expect(path).toBe("/repositories/atlassian/hello-world/refs/branches");
      expect(body).toMatchObject({ name: "auditpilot-fix-1", target: { hash: "base1" } });
      return { name: "auditpilot-fix-1", target: { hash: "base1" } };
    });
    const provider = new BitbucketProvider(transport);
    const branch = await provider.createBranch("atlassian", "hello-world", { name: "auditpilot-fix-1", fromSha: "base1" });
    expect(branch).toEqual({ name: "auditpilot-fix-1", sha: "base1" });
    expect(calls.every(c => !c.path.includes("/refs/branches/"))).toBe(true);
  });

  it("registerWebhook posts the hook and returns the unbraced uuid", async () => {
    const { transport } = fakeTransport(({ path, body }) => {
      expect(path).toBe("/repositories/atlassian/hello-world/hooks");
      expect(body).toMatchObject({ url: "https://api.example.com/api/webhooks/bitbucket", active: true, events: ["repo:push", "pullrequest:created"] });
      return { uuid: "{abcd-1234}" };
    });
    const provider = new BitbucketProvider(transport);
    const hook = await provider.registerWebhook("atlassian", "hello-world", ["repo:push", "pullrequest:created"], "https://api.example.com/api/webhooks/bitbucket", "s");
    expect(hook.id).toBe("abcd-1234");
  });

  it("capability set matches the Bitbucket column of the capability matrix", () => {
    const provider = new BitbucketProvider(fakeTransport(() => ({})).transport);
    expect(provider.capabilities.has("listPullRequests.allAuthors")).toBe(true);
    expect(provider.capabilities.has("listPullRequests.stateMerged")).toBe(true);
    expect(provider.capabilities.has("checks.status")).toBe(true);
    expect(provider.capabilities.has("commit.multiFile")).toBe(true);
    expect(provider.capabilities.has("tree.listRecursive")).toBe(true);
    // Drafts don't exist on Bitbucket Cloud — the capability is absent.
    expect(provider.capabilities.has("pullRequests.draft")).toBe(false);
  });

  it("listTree: recursive max_depth listing with paged `next` links", async () => {
    const { transport, calls } = fakeTransport(call => {
      if (call.path.endsWith("?max_depth=10&pagelen=100")) {
        return {
          values: [
            { path: "src", type: "commit_directory" },
            { path: "src/index.ts", type: "commit_file", size: 1024 },
            { path: "README.md", type: "commit_file", size: 80 },
          ],
          next: "https://api.bitbucket.org/2.0/repositories/atlassian/hello-world/src/{ref}/?max_depth=10&pagelen=100&page=2",
        };
      }
      return {
        values: [{ path: "docs/guide.md", type: "commit_file", size: 40 }],
        next: undefined,
      };
    });
    const provider = new BitbucketProvider(transport);
    const tree = await provider.listTree("atlassian", "hello-world", "main");
    expect(tree.truncated).toBe(false);
    expect(tree.entries).toHaveLength(4);
    expect(tree.entries[0]).toMatchObject({ path: "src", type: "dir", sha: null });
    expect(tree.entries[1]).toMatchObject({ path: "src/index.ts", type: "file", size: 1024 });
    // The `next` link was rewritten from an absolute URL to a relative path.
    expect(calls.some(c => c.path.includes("/src/{ref}/?max_depth=10&pagelen=100&page=2"))).toBe(true);
  });

  it("listTree: max_depth rejection (555) falls back to a BFS directory walk", async () => {
    let listTreeCalls = 0;
    const { transport } = fakeTransport(call => {
      if (call.path.includes("?max_depth=10")) {
        listTreeCalls++;
        throw new Error("555 tree too large");
      }
      if (call.path === "/repositories/atlassian/hello-world/src/main/?pagelen=100&page=1") {
        return {
          values: [
            { path: "src", type: "commit_directory" },
            { path: "README.md", type: "commit_file", size: 80 },
          ],
        };
      }
      if (call.path === "/repositories/atlassian/hello-world/src/main/src/?pagelen=100&page=1") {
        return { values: [{ path: "src/index.ts", type: "commit_file", size: 1024 }] };
      }
      throw new Error(`unexpected call: ${call.path}`);
    });
    const provider = new BitbucketProvider(transport);
    const tree = await provider.listTree("atlassian", "hello-world", "main");
    expect(listTreeCalls).toBe(1);
    expect(tree.truncated).toBe(false);
    expect(tree.entries.map(e => e.path).sort()).toEqual([
      "README.md", "src", "src/index.ts",
    ]);
    expect(tree.entries.find(e => e.path === "src")?.type).toBe("dir");
  });

  it("listTree: maxEntries budget flags truncation", async () => {
    const { transport } = fakeTransport(() => ({
      values: Array.from({ length: 5 }, (_, i) => ({ path: `f${i}.ts`, type: "commit_file" })),
    }));
    const provider = new BitbucketProvider(transport);
    const tree = await provider.listTree("atlassian", "hello-world", "main", { maxEntries: 3 });
    expect(tree.entries).toHaveLength(3);
    expect(tree.truncated).toBe(true);
  });
});
