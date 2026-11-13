import { describe, it, expect } from "vitest";
import { runContentRules, redactSecrets, findingFromHit, heuristicFindings, SECRET_RULES, STATIC_RULES } from "./scanners";
import type { ScanFile } from "./types";

function file(path: string, content: string): ScanFile {
  return { path, content, truncated: false };
}

describe("secret rules", () => {
  it("flags AWS keys and github tokens", () => {
    const hits = runContentRules(file("src/aws.js", "const id = 'AKIAIOSFODNN7EXAMPLE';\nconst t = 'ghp_abcdefghijklmnopqrstuvwxyz0123456789';\n"), SECRET_RULES);
    const ids = hits.map(h => h.ruleId);
    expect(ids).toContain("secret.aws-access-key");
    expect(ids).toContain("secret.github-token");
  });

  it("flags private key blocks and connection strings", () => {
    const hits = runContentRules(
      file("secrets.txt", "-----BEGIN RSA PRIVATE KEY-----\nmongo://admin:s3cret@db.example.com:27017\n"),
      SECRET_RULES,
    );
    const ids = hits.map(h => h.ruleId);
    expect(ids).toContain("secret.private-key-block");
    expect(ids).toContain("secret.connection-string");
  });

  it("redacts secret material for prompt safety", () => {
    const { content, redacted } = redactSecrets("const t = 'ghp_abcdefghijklmnopqrstuvwxyz0123456789';");
    expect(redacted).toBe(true);
    expect(content).toContain("…REDACTED");
    expect(content).not.toContain("ghp_abcdefghijklmnopqrstuvwxyz0123456789");
  });

  it("findingFromHit redacts the excerpt line for secret findings", () => {
    const [hit] = runContentRules(file(".env", "AWS_KEY=AKIAIOSFODNN7EXAMPLE\n"), SECRET_RULES);
    const finding = findingFromHit(hit, ".env", true);
    expect(finding.source).toBe("scanner");
    expect(finding.excerpt).not.toContain("AKIAIOSFODNN7EXAMPLE");
    expect(finding.excerpt).toContain("AKIA…REDACTED");
  });
});

describe("static rules", () => {
  it("flags eval, innerHTML and TLS bypass", () => {
    const hits = runContentRules(
      file("src/danger.js", "eval(input); el.innerHTML = user; agent({ rejectUnauthorized: false });\n"),
      STATIC_RULES,
    );
    const ids = hits.map(h => h.ruleId);
    expect(ids).toContain("static.eval-usage");
    expect(ids).toContain("static.unsafe-html-sink");
    expect(ids).toContain("static.tls-verify-off");
  });

  it("language filters keep python rules out of js files", () => {
    const hits = runContentRules(file("a.js", "subprocess.run(x, shell=True)\n"), STATIC_RULES);
    expect(hits.some(h => h.ruleId === "static.subprocess-shell")).toBe(false);
    const pyHits = runContentRules(file("a.py", "subprocess.run(x, shell=True)\n"), STATIC_RULES);
    expect(pyHits.some(h => h.ruleId === "static.subprocess-shell")).toBe(true);
  });

  it("marks line numbers 1-based on the matched line", () => {
    const [hit] = runContentRules(file("src/x.js", "const a = 1;\nconst b = 2;\neval(input);\n"), STATIC_RULES);
    expect(hit.line).toBe(3);
    expect(hit.excerpt).toBe("eval(input);");
  });
});

describe("heuristic rules", () => {
  it("flags a committed .env and a missing lockfile", () => {
    const hits = heuristicFindings([
      { path: ".env", type: "file", size: 10 },
      { path: "package.json", type: "file", size: 10 },
      { path: "src/app.js", type: "file", size: 10 },
    ]);
    const ids = hits.map(h => h.ruleId);
    expect(ids).toContain("heuristics.env-committed");
    expect(ids).toContain("heuristics.no-lockfile");
  });

  it("flags the missing test suite once source exists", () => {
    const hits = heuristicFindings([{ path: "src/app.js", type: "file", size: 10 }]);
    expect(hits.map(h => h.ruleId)).toContain("heuristics.no-tests");
  });

  it("is quiet on a healthy tree", () => {
    const hits = heuristicFindings([
      { path: "package.json", type: "file", size: 10 },
      { path: "package-lock.json", type: "file", size: 10 },
      { path: ".env.example", type: "file", size: 10 },
      { path: "src/app.js", type: "file", size: 10 },
      { path: "src/app.test.js", type: "file", size: 10 },
    ]);
    expect(hits).toHaveLength(0);
  });
});
