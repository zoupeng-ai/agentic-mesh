/**
 * Pure Read-Only Public Catalog & Deterministic Evaluators for AgenticMesh.
 * Contains zero mutating/write handlers so bridge modules can safely import it.
 */

export const RELEASE_PRESETS = {
  "clean-mit": {
    release_id: "rel-2026.12.16-rc1",
    project: "open-telemetry-lite",
    version: "2.4.0-rc.1",
    targetLicense: "MIT",
    repository: "https://github.com/acme-oss/open-telemetry-lite",
    dependencies: [
      { name: "zod", version: "3.24.2", license: "MIT", integrity: "sha512-clean1" },
      { name: "undici", version: "7.3.0", license: "MIT", integrity: "sha512-clean2" },
      { name: "commander", version: "13.1.0", license: "MIT", integrity: "sha512-clean3" },
      { name: "chalk", version: "5.4.1", license: "MIT", integrity: "sha512-clean4" },
    ],
  },
  "copyleft-cve": {
    release_id: "rel-2026.12.16-rc2",
    project: "edge-gateway-sdk",
    version: "1.9.0-rc.2",
    targetLicense: "Apache-2.0",
    repository: "https://github.com/acme-oss/edge-gateway-sdk",
    dependencies: [
      { name: "lodash", version: "4.17.20", license: "MIT", integrity: "sha512-oldlodash" },
      { name: "express-jwt", version: "5.3.1", license: "MIT", integrity: "sha512-oldjwt" },
      { name: "fast-pdf-render", version: "3.2.0", license: "GPL-3.0-only", integrity: "sha512-gpl3" },
      { name: "protobufjs", version: "7.4.0", license: "BSD-3-Clause", integrity: "sha512-proto" },
      { name: "apache-arrow", version: "18.0.0", license: "Apache-2.0", integrity: "sha512-arrow" },
    ],
  },
  "typosquat-alert": {
    release_id: "rel-2026.12.16-rc3",
    project: "agent-cli-toolkit",
    version: "0.8.4-beta.1",
    targetLicense: "MIT",
    repository: "https://github.com/acme-oss/agent-cli-toolkit",
    dependencies: [
      { name: "crossenv", version: "7.0.1", license: "UNLICENSED", integrity: "sha512-suspect1" },
      { name: "lodash-es", version: "4.17.21", license: "MIT", integrity: "sha512-ok1" },
      { name: "coloors", version: "1.4.0", license: "MIT", integrity: "sha512-suspect2" },
      { name: "yaml", version: "2.7.0", license: "ISC", integrity: "sha512-ok2" },
    ],
  },
};

export const KNOWN_ADVISORIES = {
  "lodash@4.17.20": {
    cve: "CVE-2021-23337",
    severity: "HIGH",
    cvss: 7.2,
    summary: "Command injection via template() function in lodash < 4.17.21.",
    fixedIn: "4.17.21",
  },
  "express-jwt@5.3.1": {
    cve: "CVE-2020-15084",
    severity: "CRITICAL",
    cvss: 9.1,
    summary: "Authorization bypass when algorithms parameter is not explicitly enforced.",
    fixedIn: "6.0.0",
  },
};

export const KNOWN_TYPOSQUATS = {
  crossenv: {
    target: "cross-env",
    severity: "CRITICAL",
    reason: "Known malicious typosquat targeting environment variables during install scripts.",
  },
  coloors: {
    target: "colors",
    severity: "HIGH",
    reason: "Levenshtein distance 1 from popular package 'colors'; unverified maintainer.",
  },
};

export function analyzeBundleDependencies(bundle, { includeIntegrityCheck = true } = {}) {
  const deps = bundle?.dependencies || [];
  const licenseCounts = {};
  const missingIntegrity = [];
  for (const dep of deps) {
    const lic = dep.license || "UNLICENSED";
    licenseCounts[lic] = (licenseCounts[lic] || 0) + 1;
    if (includeIntegrityCheck !== false && !dep.integrity) {
      missingIntegrity.push(dep.name);
    }
  }
  return {
    ok: true,
    release_id: bundle.release_id,
    project: bundle.project,
    version: bundle.version,
    targetLicense: bundle.targetLicense,
    dependencyCount: deps.length,
    licenseCounts,
    missingIntegrity,
    packages: deps.map((d) => `${d.name}@${d.version} (${d.license || "UNLICENSED"})`),
  };
}

export function evaluateSpdxLicenses(targetLicense, dependencies) {
  const strongCopyleft = new Set(["GPL-2.0-only", "GPL-3.0-only", "GPL-3.0-or-later", "AGPL-3.0-only", "AGPL-3.0-or-later"]);
  const weakCopyleft = new Set(["LGPL-2.1-only", "LGPL-3.0-only", "MPL-2.0", "EPL-2.0"]);
  const permissive = new Set(["MIT", "ISC", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "0BSD", "Unlicense"]);
  const targetIsPermissive = permissive.has(targetLicense);

  const issues = [];
  const notices = [];
  for (const dep of dependencies) {
    const lic = dep.license || "UNLICENSED";
    if (lic === "UNLICENSED" || lic === "UNKNOWN") {
      issues.push({
        package: `${dep.name}@${dep.version}`,
        license: lic,
        severity: "FAIL",
        reason: "Unlicensed or unknown SPDX identifier cannot be safely redistributed.",
      });
    } else if (strongCopyleft.has(lic) && targetIsPermissive) {
      issues.push({
        package: `${dep.name}@${dep.version}`,
        license: lic,
        severity: "FAIL",
        reason: `Strong copyleft (${lic}) conflicts with permissive ${targetLicense} release policy.`,
      });
    } else if (weakCopyleft.has(lic)) {
      notices.push({
        package: `${dep.name}@${dep.version}`,
        license: lic,
        severity: "WARN",
        reason: `Weak copyleft (${lic}) requires dynamic linking or source-availability notice.`,
      });
    } else if (lic === "Apache-2.0") {
      notices.push({
        package: `${dep.name}@${dep.version}`,
        license: lic,
        severity: "INFO",
        reason: "Include upstream NOTICE attribution file when redistributing.",
      });
    }
  }
  const verdict = issues.length > 0 ? "FAIL" : notices.some((n) => n.severity === "WARN") ? "WARN" : "PASS";
  return { verdict, targetLicense, issues, notices, auditedCount: dependencies.length };
}

export function evaluateSecurityAdvisories(dependencies) {
  const advisories = [];
  const typosquats = [];
  for (const dep of dependencies) {
    const key = `${dep.name}@${dep.version}`;
    if (KNOWN_ADVISORIES[key]) {
      advisories.push({
        package: key,
        ...KNOWN_ADVISORIES[key],
      });
    }
    if (KNOWN_TYPOSQUATS[dep.name]) {
      typosquats.push({
        package: key,
        ...KNOWN_TYPOSQUATS[dep.name],
      });
    }
  }
  const hasBlocking =
    advisories.some((a) => a.severity === "CRITICAL" || a.severity === "HIGH") ||
    typosquats.length > 0;
  return {
    verdict: hasBlocking ? "FAIL" : "PASS",
    advisories,
    typosquats,
    scannedCount: dependencies.length,
  };
}
