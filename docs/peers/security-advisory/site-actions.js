/**
 * Local Read-Only Site Actions for AgenticMesh Security Advisory Peer.
 * Zero external dependencies — deterministic CVE advisory lookup, typosquatting detection,
 * and structured security posture summaries.
 */

import {
  KNOWN_ADVISORIES,
  KNOWN_TYPOSQUATS,
  evaluateSecurityAdvisories,
} from "../../js/public-catalog.mjs";

export const READ_ONLY_ACTIONS = Object.freeze([
  "lookup_public_advisories",
  "check_typosquat_indicators",
  "summarize_security_posture",
]);

const POPULAR_PACKAGES = Object.freeze([
  "lodash",
  "express",
  "cross-env",
  "colors",
  "chalk",
  "commander",
  "undici",
  "zod",
  "yaml",
  "axios",
  "react",
]);

function levenshtein(a, b) {
  const m = a.length;
  const n = b.length;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i += 1) dp[i][0] = i;
  for (let j = 0; j <= n; j += 1) dp[0][j] = j;
  for (let i = 1; i <= m; i += 1) {
    for (let j = 1; j <= n; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

function normalizeDependencies(rawDeps) {
  if (!Array.isArray(rawDeps)) {
    return [];
  }
  return rawDeps
    .filter((d) => d && typeof d === "object")
    .slice(0, 200)
    .map((d) => ({
      name: typeof d.name === "string" && d.name.trim() ? d.name.trim() : "",
      version: typeof d.version === "string" && d.version.trim() ? d.version.trim() : "",
    }))
    .filter((d) => d.name.length > 0);
}

export function lookup_public_advisories(params = {}) {
  if (!params || typeof params !== "object" || Array.isArray(params)) {
    return { ok: false, reason: "Parameters must be a JSON object." };
  }
  const dependencies = normalizeDependencies(params.dependencies);
  if (dependencies.length === 0) {
    const catalog = Object.entries(KNOWN_ADVISORIES).map(([pkg, adv]) => ({
      package: pkg,
      ...adv,
    }));
    return {
      ok: true,
      mode: "catalog",
      advisoryCount: catalog.length,
      advisories: catalog,
    };
  }
  const report = evaluateSecurityAdvisories(dependencies);
  return {
    ok: true,
    mode: "dependency-scan",
    scannedCount: report.scannedCount,
    advisoryCount: report.advisories.length,
    verdict: report.advisories.some((a) => a.severity === "CRITICAL" || a.severity === "HIGH")
      ? "FAIL"
      : "PASS",
    advisories: report.advisories,
  };
}

export function check_typosquat_indicators(params = {}) {
  if (!params || typeof params !== "object" || Array.isArray(params)) {
    return { ok: false, reason: "Parameters must be a JSON object." };
  }
  const rawNames = Array.isArray(params.packages)
    ? params.packages
    : Array.isArray(params.dependencies)
      ? params.dependencies.map((d) => (typeof d === "string" ? d : d?.name))
      : [];
  const names = rawNames
    .filter((n) => typeof n === "string" && n.trim())
    .map((n) => n.trim().toLowerCase())
    .slice(0, 200);

  if (names.length === 0) {
    return {
      ok: true,
      mode: "catalog",
      knownTyposquats: Object.entries(KNOWN_TYPOSQUATS).map(([pkg, info]) => ({
        package: pkg,
        ...info,
      })),
    };
  }

  const findings = [];
  for (const name of names) {
    if (KNOWN_TYPOSQUATS[name]) {
      findings.push({
        package: name,
        ...KNOWN_TYPOSQUATS[name],
      });
      continue;
    }
    if (!POPULAR_PACKAGES.includes(name)) {
      for (const pop of POPULAR_PACKAGES) {
        const dist = levenshtein(name, pop);
        if (dist === 1) {
          findings.push({
            package: name,
            target: pop,
            severity: "HIGH",
            reason: `Levenshtein distance 1 from popular package '${pop}'; verify package publisher.`,
          });
          break;
        }
      }
    }
  }

  return {
    ok: true,
    mode: "package-check",
    checkedCount: names.length,
    verdict: findings.length > 0 ? "FAIL" : "PASS",
    typosquats: findings,
  };
}

export function summarize_security_posture(params = {}) {
  if (!params || typeof params !== "object" || Array.isArray(params)) {
    return { ok: false, reason: "Parameters must be a JSON object." };
  }
  const dependencies = normalizeDependencies(params.dependencies);
  if (dependencies.length === 0) {
    return {
      ok: false,
      reason: "Provide a non-empty dependencies array of { name, version } objects.",
    };
  }
  const sec = evaluateSecurityAdvisories(dependencies);
  const typoCheck = check_typosquat_indicators({ dependencies });
  const mergedTyposquats = typoCheck.typosquats || sec.typosquats;
  const remediations = [];
  for (const adv of sec.advisories) {
    remediations.push(`Upgrade ${adv.package} to >= ${adv.fixedIn} (${adv.cve}, ${adv.severity}).`);
  }
  for (const ts of mergedTyposquats) {
    remediations.push(`Replace suspected typosquat '${ts.package}' with verified package '${ts.target}'.`);
  }
  const verdict = sec.verdict === "FAIL" || mergedTyposquats.length > 0 ? "FAIL" : "PASS";
  return {
    ok: true,
    verdict,
    scannedCount: dependencies.length,
    advisories: sec.advisories,
    typosquats: mergedTyposquats,
    remediations,
    summary:
      verdict === "FAIL"
        ? `FAIL: Found ${sec.advisories.length} known advisory(ies) and ${mergedTyposquats.length} typosquatting indicator(s).`
        : `PASS: No known critical/high advisories or typosquatting indicators matched across ${dependencies.length} package(s).`,
  };
}

const ACTION_MAP = Object.freeze({
  lookup_public_advisories,
  check_typosquat_indicators,
  summarize_security_posture,
  website_lookup_public_advisories: lookup_public_advisories,
  website_check_typosquat_indicators: check_typosquat_indicators,
  website_summarize_security_posture: summarize_security_posture,
});

export function invokeSiteAction(actionName, params = {}) {
  if (
    typeof actionName !== "string" ||
    !Object.prototype.hasOwnProperty.call(ACTION_MAP, actionName)
  ) {
    throw new Error(`Action not permitted or unknown: ${String(actionName)}`);
  }
  return ACTION_MAP[actionName](params);
}

export function registerActions(actions) {
  actions.register({
    name: "lookup_public_advisories",
    description: "Look up published CVE advisories, CVSS scores, and fixed versions for a dependency list (or list the public advisory catalog when dependencies are omitted). Changes nothing.",
    effect: "read",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        dependencies: {
          type: "array",
          maxItems: 200,
          description: "Optional list of { name, version } packages to check.",
          items: {
            type: "object",
            properties: {
              name: { type: "string", description: "Package name." },
              version: { type: "string", description: "Package version." },
            },
          },
        },
      },
    },
    execute: lookup_public_advisories,
  });

  actions.register({
    name: "check_typosquat_indicators",
    description: "Check package names against published typosquatting indicators and edit-distance heuristics. Changes nothing.",
    effect: "read",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        packages: {
          type: "array",
          maxItems: 200,
          description: "Optional list of package names to screen for typosquatting.",
          items: { type: "string" },
        },
      },
    },
    execute: check_typosquat_indicators,
  });

  actions.register({
    name: "summarize_security_posture",
    description: "Generate a structured security triage verdict (PASS/FAIL) combining CVE advisories, typosquatting indicators, and concrete upgrade remediations. Changes nothing.",
    effect: "read",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["dependencies"],
      properties: {
        dependencies: {
          type: "array",
          maxItems: 200,
          description: "Dependencies to triage.",
          items: {
            type: "object",
            properties: {
              name: { type: "string", description: "Package name." },
              version: { type: "string", description: "Package version." },
            },
          },
        },
      },
    },
    execute: summarize_security_posture,
  });
}
