import { describe, it, expect } from "vitest";
import { classifyFile, detectFrameworks, detectLanguages, MANIFEST_FILES } from "./classify";

describe("classifyFile", () => {
  it("classifies source by extension", () => {
    expect(classifyFile("src/app.ts", 100)).toEqual({ classification: "source", language: "typescript" });
    expect(classifyFile("server.py", 10)).toEqual({ classification: "source", language: "python" });
  });

  it("classifies config files and .env", () => {
    expect(classifyFile("package.json", 200).classification).toBe("config");
    expect(classifyFile(".env", 50).classification).toBe("config");
    expect(classifyFile("vite.config.ts", 900).classification).toBe("config");
  });

  it("classifies generated paths and lockfiles", () => {
    expect(classifyFile("node_modules/lib/index.js", 1).classification).toBe("generated");
    expect(classifyFile("dist/bundle.min.js", 9999).classification).toBe("generated");
    expect(classifyFile("package-lock.json", 50000).classification).toBe("generated");
  });

  it("classifies binaries and docs", () => {
    expect(classifyFile("assets/logo.png", 1000).classification).toBe("binary");
    expect(classifyFile("README.md", 500).classification).toBe("docs");
  });

  it("unknown extensions stay 'other'", () => {
    expect(classifyFile("weird.filexyz", 5).classification).toBe("other");
  });
});

describe("detectFrameworks", () => {
  it("detects react and next markers", () => {
    const paths = ["app/page.tsx", "next.config.js", "README.md"];
    expect(detectFrameworks(paths)).toContain("react");
    expect(detectFrameworks(paths)).toContain("next");
  });

  it("detects python and go projects", () => {
    expect(detectFrameworks(["manage.py", "app/models.py"])).toContain("django");
    expect(detectFrameworks(["go.mod", "main.go"])).toContain("go");
  });
});

describe("detectLanguages", () => {
  it("returns the top languages by file count", () => {
    const files = [
      { path: "a.ts", size: 1, classification: "source" as const, language: "typescript" },
      { path: "b.ts", size: 1, classification: "source" as const, language: "typescript" },
      { path: "c.py", size: 1, classification: "source" as const, language: "python" },
      { path: "logo.png", size: 1, classification: "binary" as const, language: null },
    ];
    expect(detectLanguages(files)).toEqual(["typescript", "python"]);
  });
});

describe("MANIFEST_FILES", () => {
  it("covers the parsed manifests only", () => {
    expect(MANIFEST_FILES.has("package.json")).toBe(true);
    expect(MANIFEST_FILES.has("go.mod")).toBe(true);
    expect(MANIFEST_FILES.has("requirements.txt")).toBe(true);
    expect(MANIFEST_FILES.has("composer.json")).toBe(true);
    expect(MANIFEST_FILES.has("Gemfile")).toBe(false); // no reliable pin parsing
  });
});
