import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { queryOsv, scanDependencies, parseManifests, osvSeverity } from "./osv";

const OSV_VULN = {
  id: "GHSA-xxxx-yyyy",
  summary: "SQL injection in widget",
  database_specific: { severity: "HIGH" },
};

beforeEach(() => {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ vulns: [OSV_VULN] }), { status: 200 })));
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("queryOsv", () => {
  it("queries pinned dependencies only", async () => {
    const vulns = await queryOsv({ name: "left-pad", ecosystem: "npm", version: "1.2.3", specifier: "1.2.3", manifestPath: "package.json" });
    expect(vi.mocked(fetch)).toHaveBeenCalledOnce();
    expect(vi.mocked(fetch)).toHaveBeenCalledWith(
      "https://api.osv.dev/v1/query",
      expect.objectContaining({ method: "POST" }),
    );
    expect(vulns[0].id).toBe("GHSA-xxxx-yyyy");
    expect(vulns[0].severity).toBe("high");
  });

  it("never queries range specifiers (honest limitation)", async () => {
    const vulns = await queryOsv({ name: "left-pad", ecosystem: "npm", version: null, specifier: "^1.2.3", manifestPath: "package.json" });
    expect(vi.mocked(fetch)).not.toHaveBeenCalled();
    expect(vulns).toEqual([]);
  });

  it("throws on HTTP failure (caller records degradation)", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("boom", { status: 500 })));
    await expect(
      queryOsv({ name: "x", ecosystem: "npm", version: "1.0.0", specifier: "1.0.0", manifestPath: "package.json" }),
    ).rejects.toThrow(/HTTP 500/);
  });
});

describe("parseManifests", () => {
  it("parses package.json deps with pin detection", () => {
    const { dependencies } = parseManifests([
      { path: "package.json", content: JSON.stringify({ dependencies: { express: "4.18.2", lodash: "^4.17.0" } }) },
    ]);
    const express = dependencies.find(d => d.name === "express")!;
    expect(express.version).toBe("4.18.2");
    expect(express.ecosystem).toBe("npm");
    const lodash = dependencies.find(d => d.name === "lodash")!;
    expect(lodash.version).toBeNull();
  });

  it("parses requirements.txt pins", () => {
    const { dependencies } = parseManifests([{ path: "requirements.txt", content: "flask==2.3.1\nrequests>=2.0\n" }]);
    const flask = dependencies.find(d => d.name === "flask")!;
    expect(flask.version).toBe("2.3.1");
    expect(flask.ecosystem).toBe("PyPI");
    expect(dependencies.find(d => d.name === "requests")!.version).toBeNull();
  });

  it("parses go.mod block requires", () => {
    const { dependencies } = parseManifests([
      { path: "go.mod", content: "module example.com/app\n\nrequire (\n\tgithub.com/pkg/errors v0.9.1\n)\n" },
    ]);
    const dep = dependencies.find(d => d.name === "github.com/pkg/errors")!;
    expect(dep.version).toBe("0.9.1");
    expect(dep.ecosystem).toBe("Go");
  });

  it("ignores unknown files", () => {
    expect(parseManifests([{ path: "src/app.js", content: "x" }]).dependencies).toEqual([]);
  });
});

describe("osvSeverity", () => {
  it("prefers database_specific severity", () => {
    expect(osvSeverity({ id: "a", database_specific: { severity: "critical" } })).toBe("critical");
  });
  it("falls back to CVSS v3 scoring", () => {
    expect(osvSeverity({ id: "a", severity: [{ type: "CVSS_V3", score: "9.1" }] })).toBe("critical");
    expect(osvSeverity({ id: "a", severity: [{ type: "CVSS_V3", score: "7.2" }] })).toBe("high");
    expect(osvSeverity({ id: "a", severity: [{ type: "CVSS_V3", score: "5.0" }] })).toBe("medium");
  });
  it("defaults to medium when nothing is known", () => {
    expect(osvSeverity({ id: "a" })).toBe("medium");
  });
});

describe("scanDependencies", () => {
  it("emits OSV findings capped per dep and caches repeated names", async () => {
    const result = await scanDependencies(
      [
        { path: "package.json", content: JSON.stringify({ dependencies: { express: "4.18.2", lodash: "4.17.0" } }) },
        { path: "sub/package.json", content: JSON.stringify({ dependencies: { express: "4.18.2" } }) },
      ],
      30,
    );
    // express appears twice → OSV cached: one fetch per unique pinned dep
    expect(vi.mocked(fetch)).toHaveBeenCalledTimes(2);
    expect(result.queried).toBe(2);
    expect(result.pinned).toBe(3);
    expect(result.findings.length).toBeGreaterThanOrEqual(2);
    const finding = result.findings[0];
    expect(finding.ruleId).toBe("osv.GHSA-xxxx-yyyy");
    expect(finding.category).toBe("dependency");
    expect(finding.filePath).toBe("package.json");
  });

  it("counts range specifiers as skipped (never fabricated)", async () => {
    const result = await scanDependencies(
      [{ path: "package.json", content: JSON.stringify({ dependencies: { lodash: "^4.17.0" } }) }],
      30,
    );
    expect(vi.mocked(fetch)).not.toHaveBeenCalled();
    expect(result.skippedRanges).toBe(1);
    expect(result.findings).toEqual([]);
  });

  it("counts endpoint failures instead of fabricating clean results", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("boom", { status: 503 })));
    const result = await scanDependencies(
      [{ path: "package.json", content: JSON.stringify({ dependencies: { express: "4.18.2" } }) }],
      30,
    );
    expect(result.findings).toEqual([]);
    expect(result.queried).toBe(1);
    expect(result.osvFailures).toBe(1);
  });
});
