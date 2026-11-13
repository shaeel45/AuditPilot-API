import { logger } from "../../../config/logger";

/**
 * Dependency stage (stage 4 of the pipeline, audit-engine.md §3).
 *
 * Parses manifests deterministically, then queries the free OSV REST API
 * (https://api.osv.dev/v1/query) per pinned dependency — the one *external*
 * source of truth the engine adopts, replacing heavyweight local advisories.
 * Honest limitation: OSV matches exact versions only, so range specifiers
 * (^1.2.3, >=2) are skipped and counted — resolving them would require
 * lockfile parsing beyond the bounded-cost engine (documented decision).
 */

export interface ParsedDependency {
  name: string;
  ecosystem: "npm" | "PyPI" | "Go" | "RubyGems" | "Packagist";
  /** Exact version when pinned; null when the specifier is a range. */
  version: string | null;
  specifier: string;
  manifestPath: string;
}

export interface OsvVuln {
  id: string;
  summary: string | null;
  severity: "critical" | "high" | "medium" | "low";
}

export interface ManifestParseResult {
  dependencies: ParsedDependency[];
  skippedFiles: string[];
}

// --- Manifest parsing ------------------------------------------------------

interface ManifestSpec {
  path: string;
  ecosystem: ParsedDependency["ecosystem"];
}

const MANIFEST_ECOSYSTEMS: ManifestSpec[] = [
  { path: "package.json", ecosystem: "npm" },
  { path: "go.mod", ecosystem: "Go" },
  { path: "requirements.txt", ecosystem: "PyPI" },
  { path: "composer.json", ecosystem: "Packagist" },
];

/** Bare exact version — no range operators (npm/PyPI/Go styles). */
const EXACT_VERSION = /^\d+(?:\.\d+)*(?:[-+][\w.]+)?$/;

function pinnedNpm(specifier: string): string | null {
  const s = specifier.trim();
  if (s.startsWith("workspace:")) return null;
  return EXACT_VERSION.test(s) ? s : null;
}

function parsePackageJson(content: string, manifestPath: string): ParsedDependency[] {
  const deps: ParsedDependency[] = [];
  try {
    const pkg = JSON.parse(content) as Record<string, unknown>;
    const sections = ["dependencies", "devDependencies", "optionalDependencies"] as const;
    for (const section of sections) {
      const raw = pkg[section];
      if (!raw || typeof raw !== "object") continue;
      for (const [name, spec] of Object.entries(raw as Record<string, unknown>)) {
        if (typeof spec !== "string") continue;
        deps.push({ name, ecosystem: "npm", version: pinnedNpm(spec), specifier: spec, manifestPath });
      }
    }
  } catch (err) {
    logger.warn({ manifestPath, err: (err as Error).message }, "unparseable package.json — dependency stage skipped file");
  }
  return deps;
}

function parseGoMod(content: string, manifestPath: string): ParsedDependency[] {
  const deps: ParsedDependency[] = [];
  // Single-line: require github.com/x/y v1.2.3
  const single = /^require\s+([^\s]+)\s+(v[\w.\-+]+)\s*$/gm;
  let m: RegExpExecArray | null;
  while ((m = single.exec(content)) !== null) {
    deps.push(makeGoDep(m[1], m[2], manifestPath));
  }
  // Block: require ( \n  mod v1.2.3 \n )
  const block = /require\s*\(([^)]*)\)/g;
  let b: RegExpExecArray | null;
  while ((b = block.exec(content)) !== null) {
    for (const line of b[1].split("\n")) {
      const inner = /^\s*([^\s/][^\s]*)\s+(v[\w.\-+]+)\s*(?:\/\/.*)?$/.exec(line);
      if (inner) deps.push(makeGoDep(inner[1], inner[2], manifestPath));
    }
  }
  return deps;
}

function makeGoDep(name: string, version: string, manifestPath: string): ParsedDependency {
  // Go versions are exact (v1.2.3); strip the leading "v" for OSV.
  return { name, ecosystem: "Go", version: version.replace(/^v/, ""), specifier: version, manifestPath };
}

function parseRequirementsTxt(content: string, manifestPath: string): ParsedDependency[] {
  const deps: ParsedDependency[] = [];
  for (const rawLine of content.split("\n")) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#") || line.startsWith("-")) continue;
    const m = /^([A-Za-z0-9._-]+)\s*(===|==|~=|>=|<=)\s*([\w.]+(?:\.\*)?)/.exec(line);
    if (!m) continue;
    const pinned = m[2] === "==" || m[2] === "===";
    deps.push({
      name: m[1],
      ecosystem: "PyPI",
      version: pinned ? m[3].replace(/\.\*$/, "") : null,
      specifier: `${m[2]}${m[3]}`,
      manifestPath,
    });
  }
  return deps;
}

function parseComposerJson(content: string, manifestPath: string): ParsedDependency[] {
  const deps: ParsedDependency[] = [];
  try {
    const pkg = JSON.parse(content) as Record<string, unknown>;
    for (const section of ["require", "require-dev"] as const) {
      const raw = pkg[section];
      if (!raw || typeof raw !== "object") continue;
      for (const [name, spec] of Object.entries(raw as Record<string, unknown>)) {
        if (typeof spec !== "string") continue;
        deps.push({
          name,
          ecosystem: "Packagist",
          version: EXACT_VERSION.test(spec.trim()) ? spec.trim() : null,
          specifier: spec,
          manifestPath,
        });
      }
    }
  } catch (err) {
    logger.warn({ manifestPath, err: (err as Error).message }, "unparseable composer.json — dependency stage skipped file");
  }
  return deps;
}

function parserFor(spec: ManifestSpec): ((content: string, path: string) => ParsedDependency[]) | null {
  switch (spec.ecosystem) {
    case "npm": return parsePackageJson;
    case "Go": return parseGoMod;
    case "PyPI": return parseRequirementsTxt;
    case "Packagist": return parseComposerJson;
    // Gemfile ranges cannot be pinned reliably — no RubyGems parser for now.
    case "RubyGems": return null;
  }
}

/** Parses every recognized manifest among the fetched files. */
export function parseManifests(files: Array<{ path: string; content: string }>): ManifestParseResult {
  const dependencies: ParsedDependency[] = [];
  const skippedFiles: string[] = [];
  for (const file of files) {
    const base = file.path.split("/").pop()?.toLowerCase() ?? file.path;
    const spec = MANIFEST_ECOSYSTEMS.find(s => s.path === base);
    if (!spec) continue;
    const parser = parserFor(spec);
    if (!parser) continue;
    const parsed = parser(file.content, file.path);
    if (parsed.length === 0) skippedFiles.push(file.path);
    dependencies.push(...parsed);
  }
  return { dependencies, skippedFiles };
}

// --- OSV REST client -------------------------------------------------------

const OSV_API = "https://api.osv.dev/v1/query";
const OSV_TIMEOUT_MS = 5000;

type ScanSev = "critical" | "high" | "medium" | "low";
/**
 * Maps an OSV vuln to a bounded severity. OSV carries multiple severity
 * schemes; we prefer database_specific.severity, then CVSS V3, then medium.
 */
export function osvSeverity(v: {
  id: string;
  summary?: string;
  database_specific?: { severity?: string };
  severity?: Array<{ type: string; score?: string }>;
}): ScanSev {
  const db = v.database_specific?.severity?.toLowerCase() as ScanSev | undefined;
  if (db && ["critical", "high", "medium", "low"].includes(db)) return db;
  const cvss = v.severity?.find(s => s.type?.startsWith("CVSS_V3"))?.score;
  if (cvss) {
    const base = Number.parseFloat(cvss.replace("CVSS:3.1/", ""));
    if (!Number.isNaN(base)) {
      if (base >= 9.0) return "critical";
      if (base >= 7.0) return "high";
      if (base >= 4.0) return "medium";
      return "low";
    }
  }
  return "medium";
}

/**
 * Queries OSV for one pinned dependency. Returns [] for range specifiers
 * (unresolvable without a lockfile). Throws on endpoint failure — the
 * caller counts failures so degradation stays visible in the stage log.
 */
export async function queryOsv(dep: ParsedDependency): Promise<OsvVuln[]> {
  if (!dep.version) return [];
  const body = {
    package: { name: dep.name, ecosystem: dep.ecosystem },
    version: dep.version,
  };
  const res = await fetch(OSV_API, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(OSV_TIMEOUT_MS),
  });
  if (!res.ok) {
    throw new Error(`OSV query failed for ${dep.name}: HTTP ${res.status}`);
  }
  const data = (await res.json()) as { vulns?: Array<{ id: string; summary?: string; database_specific?: { severity?: string }; severity?: Array<{ type: string; score?: string }> }> };
  return (data.vulns ?? []).slice(0, 3).map(v => ({
    id: v.id,
    summary: v.summary ?? null,
    severity: osvSeverity(v),
  }));
}

/**
 * Runs the dependency stage: parse manifests → query OSV per pinned dep
 * (capped by budget, with an in-run cache for repeated names).
 */
export async function scanDependencies(
  files: Array<{ path: string; content: string }>,
  maxDeps: number,
): Promise<{ findings: OsvDependencyFinding[]; parsed: ParsedDependency[]; pinned: number; skippedRanges: number; queried: number; osvFailures: number }> {
  const { dependencies, skippedFiles } = parseManifests(files);
  const pinnedDeps = dependencies.filter(d => d.version);
  const skippedRanges = dependencies.length - pinnedDeps.length;
  const cache = new Map<string, OsvVuln[]>();
  const findings: OsvDependencyFinding[] = [];
  let queried = 0;
  let osvFailures = 0;

  for (const dep of pinnedDeps) {
    if (findings.length >= maxDeps) break;
    const cacheKey = `${dep.ecosystem}:${dep.name}:${dep.version}`;
    let vulns = cache.get(cacheKey);
    if (!vulns) {
      try {
        vulns = await queryOsv(dep);
      } catch (err) {
        // A failed query is recorded, not fabricated: the stage completes
        // degraded and the summary shows how many deps went unchecked.
        logger.warn({ dep: dep.name, err: (err as Error).message }, "OSV query failed — dep unchecked");
        vulns = [];
        osvFailures += 1;
      }
      cache.set(cacheKey, vulns);
      queried += 1;
    }
    for (const vuln of vulns.slice(0, 2)) {
      findings.push({
        category: "dependency",
        severity: vuln.severity,
        filePath: dep.manifestPath,
        lineStart: null,
        lineEnd: null,
        excerpt: `${dep.name}@${dep.version} (${dep.specifier})`,
        description: vuln.summary
          ? `${dep.name}@${dep.version} matches known vulnerability ${vuln.id}: ${vuln.summary}`
          : `${dep.name}@${dep.version} matches known vulnerability ${vuln.id}.`,
        recommendation: `Upgrade ${dep.name} to a patched version (see ${vuln.id} on osv.dev).`,
        ruleId: `osv.${vuln.id}`,
        confidence: 0.99,
        source: "scanner",
      });
    }
  }
  if (skippedFiles.length > 0) {
    logger.debug({ skippedFiles }, "dependency stage: manifests parsed with zero deps");
  }
  return { findings, parsed: dependencies, pinned: pinnedDeps.length, skippedRanges, queried, osvFailures };
}

export interface OsvDependencyFinding {
  category: "dependency";
  severity: ScanSev;
  filePath: string;
  lineStart: number | null;
  lineEnd: number | null;
  excerpt: string;
  description: string;
  recommendation: string;
  ruleId: string;
  confidence: number;
  source: "scanner";
}
