import type { EngineFile, FileClassification } from "./types";

/**
 * Deterministic file classification + language/framework detection
 * (stages 2–3 of the pipeline, audit-engine.md §3). Pure functions over the
 * discovered tree — no I/O, fully testable.
 */

const LANG_BY_EXT: Record<string, string> = {
  js: "javascript", jsx: "javascript", mjs: "javascript", cjs: "javascript",
  ts: "typescript", tsx: "typescript", mts: "typescript",
  py: "python", rb: "ruby", go: "go", rs: "rust", java: "java",
  php: "php", cs: "csharp", cpp: "cpp", c: "c", h: "c",
  swift: "swift", kt: "kotlin", scala: "scala", sh: "shell", sql: "sql",
  yml: "yaml", yaml: "yaml", toml: "toml", json: "json",
  html: "html", css: "css", scss: "scss", vue: "vue", svelte: "svelte",
};

const BINARY_EXT = /\.(png|jpe?g|gif|webp|ico|pdf|zip|gz|tar|tgz|rar|7z|mp3|mp4|mov|avi|woff2?|ttf|eot|otf|so|dylib|dll|exe|jar|class|pyc|wasm|node)$/i;

const GENERATED_PATH = /(^|\/)(node_modules|dist|build|out|vendor|target|coverage|\.git|\.next|\.turbo|__pycache__|\.venv|venv)(\/|$)/i;
const GENERATED_SUFFIX = /\.min\.(js|css)$/i;
const GENERATED_NAMES = /^(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|cargo\.lock|poetry\.lock|composer\.lock|go\.sum|gemfile\.lock|\.DS_Store)$/i;

const CONFIG_FILES = new Set([
  "package.json", "tsconfig.json", "webpack.config.js", "vite.config.ts", "vite.config.js",
  "rollup.config.js", "dockerfile", "docker-compose.yml", "docker-compose.yaml",
  ".eslintrc", ".eslintrc.js", ".eslintrc.json", "eslint.config.js", "eslint.config.ts",
  "next.config.js", "next.config.ts", "nuxt.config.ts", "astro.config.mjs",
  "requirements.txt", "pyproject.toml", "setup.py", "go.mod", "gemfile",
  "composer.json", "pom.xml", "build.gradle", "cargo.toml", ".env", ".env.example",
  "nginx.conf", "vercel.json", "netlify.toml", "cloudbuild.yaml", "makefile",
  ".gitlab-ci.yml", ".github", "jest.config.js", "jest.config.ts", "vitest.config.ts",
  "playwright.config.ts", "tailwind.config.js", "tailwind.config.ts", "wrangler.toml", "wrangler.jsonc",
]);

const DOC_EXT = /\.(md|mdx|txt|rst|adoc)$/i;

/** Manifest files the dependency stage parses (stage 4). */
export const MANIFEST_FILES = new Set([
  "package.json", "go.mod", "requirements.txt", "gemfile", "composer.json", "pyproject.toml",
]);

export function classifyFile(path: string, _size: number | null): { classification: FileClassification; language: string | null } {
  const base = path.split("/").pop() ?? path;
  const lowerBase = base.toLowerCase();
  const ext = lowerBase.includes(".") ? lowerBase.split(".").pop()! : "";

  if (BINARY_EXT.test(lowerBase)) return { classification: "binary", language: null };
  if (GENERATED_PATH.test(path) || GENERATED_SUFFIX.test(lowerBase) || GENERATED_NAMES.test(lowerBase)) {
    return { classification: "generated", language: LANG_BY_EXT[ext] ?? null };
  }
  if (DOC_EXT.test(lowerBase)) return { classification: "docs", language: null };
  if (CONFIG_FILES.has(lowerBase) || lowerBase.endsWith(".config.js") || lowerBase.endsWith(".config.ts") || lowerBase.startsWith(".env")) {
    return { classification: "config", language: LANG_BY_EXT[ext] ?? null };
  }
  if (LANG_BY_EXT[ext]) return { classification: "source", language: LANG_BY_EXT[ext] };
  // Files without a recognized extension at depth ≥1 stay "other"; the tree
  // root (README, LICENSE…) is already handled by DOC_EXT.
  return { classification: "other", language: null };
}

export function toEngineFile(path: string, size: number | null): EngineFile {
  const { classification, language } = classifyFile(path, size);
  return { path, size, classification, language };
}

const FRAMEWORK_MARKERS: Array<{ framework: string; test: (paths: string[]) => boolean }> = [
  { framework: "react", test: ps => ps.some(p => /\.(jsx|tsx)$/i.test(p)) },
  { framework: "next", test: ps => ps.some(p => /(^|\/)next\.config\.(js|ts)$/i.test(p) || /(^|\/)\.next\//.test(p)) },
  { framework: "vue", test: ps => ps.some(p => /\.vue$/i.test(p)) },
  { framework: "svelte", test: ps => ps.some(p => /\.svelte$/i.test(p)) },
  { framework: "express", test: ps => ps.some(p => /(^|\/)(server|app)\.(js|ts)$/i.test(p)) && ps.some(p => /node_modules/.test(p)) },
  { framework: "django", test: ps => ps.some(p => /(^|\/)manage\.py$/.test(p)) },
  { framework: "rails", test: ps => ps.some(p => /(^|\/)(config\/routes\.rb|bin\/rails)$/.test(p)) },
  { framework: "go", test: ps => ps.some(p => /(^|\/)go\.mod$/.test(p)) },
  { framework: "cargo", test: ps => ps.some(p => /(^|\/)cargo\.toml$/.test(p)) },
];

export function detectFrameworks(paths: string[]): string[] {
  return FRAMEWORK_MARKERS.filter(m => m.test(paths)).map(m => m.framework);
}

export function detectLanguages(files: EngineFile[]): string[] {
  const counts = new Map<string, number>();
  for (const f of files) {
    if (f.language && (f.classification === "source" || f.classification === "config")) {
      counts.set(f.language, (counts.get(f.language) ?? 0) + 1);
    }
  }
  return Array.from(counts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5)
    .map(([lang]) => lang);
}
