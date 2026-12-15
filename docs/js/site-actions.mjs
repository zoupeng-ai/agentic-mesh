/**
 * Local Site Actions & Release Bundle Store for AgenticMesh
 * Conforms to Worldwide Agentic Web MVP Profile 0.3 Section 1.2 & Section 3.1:
 *   Each registered action declares: name, purpose, effect ("read"|"write"|"irreversible"),
 *   JSON Schema inputSchema, and handler.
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

/**
 * Simple JSON Schema argument validator for registered site actions (MVP §3.1).
 */
export function validateActionArgs(schema, args) {
  const errors = [];
  if (!schema || typeof schema !== "object") return { valid: true, errors };
  if (schema.type === "object") {
    if (!args || typeof args !== "object" || Array.isArray(args)) {
      return { valid: false, errors: ["Arguments must be a JSON object."] };
    }
    for (const req of Array.isArray(schema.required) ? schema.required : []) {
      if (args[req] === undefined || args[req] === null || args[req] === "") {
        errors.push(`Missing required parameter "${req}".`);
      }
    }
    const props = schema.properties || {};
    for (const [key, val] of Object.entries(args)) {
      const propSchema = props[key];
      if (!propSchema) continue;
      if (propSchema.type === "string" && typeof val !== "string") {
        errors.push(`Parameter "${key}" must be a string.`);
      }
      if (propSchema.type === "number" && (typeof val !== "number" || Number.isNaN(val))) {
        errors.push(`Parameter "${key}" must be a number.`);
      }
      if (propSchema.type === "boolean" && typeof val !== "boolean") {
        errors.push(`Parameter "${key}" must be a boolean.`);
      }
      if (Array.isArray(propSchema.enum) && !propSchema.enum.includes(val)) {
        errors.push(`Parameter "${key}" must be one of [${propSchema.enum.join(", ")}].`);
      }
    }
  }
  return { valid: errors.length === 0, errors };
}

/**
 * Create the local site state and registered actions catalog.
 */
export function createSiteActionCatalog(initialPreset = "copyleft-cve") {
  let activeBundle = structuredClone(RELEASE_PRESETS[initialPreset] || RELEASE_PRESETS["copyleft-cve"]);
  const decisionLog = [];

  const setPreset = (presetKey) => {
    if (RELEASE_PRESETS[presetKey]) {
      activeBundle = structuredClone(RELEASE_PRESETS[presetKey]);
    }
    return activeBundle;
  };

  const setCustomBundle = (customBundle) => {
    activeBundle = {
      release_id: customBundle.release_id || `rel-custom-${Date.now().toString(36)}`,
      project: customBundle.project || "custom-package",
      version: customBundle.version || "1.0.0",
      targetLicense: customBundle.targetLicense || "MIT",
      repository: customBundle.repository || "local://package.json",
      dependencies: Array.isArray(customBundle.dependencies) ? customBundle.dependencies : [],
    };
    return activeBundle;
  };

  const actions = {
    get_release_bundle: {
      name: "get_release_bundle",
      toolName: "website_get_release_bundle",
      purpose: "Read the active software release metadata, target license, and declared dependencies from the page.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        required: [],
      },
      handler: async () => ({
        ok: true,
        bundle: structuredClone(activeBundle),
        priorDecisions: decisionLog.slice(-5),
      }),
    },

    analyze_dependencies: {
      name: "analyze_dependencies",
      toolName: "website_analyze_dependencies",
      purpose: "Compute deterministic dependency statistics (package count, unique SPDX licenses, missing integrity hashes).",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {
          includeIntegrityCheck: {
            type: "boolean",
            description: "Whether to check SRI/integrity hashes for every package.",
          },
        },
        required: [],
      },
      handler: async (args = {}) => {
        const deps = activeBundle.dependencies || [];
        const licenseCounts = {};
        const missingIntegrity = [];
        for (const dep of deps) {
          const lic = dep.license || "UNLICENSED";
          licenseCounts[lic] = (licenseCounts[lic] || 0) + 1;
          if (args.includeIntegrityCheck !== false && !dep.integrity) {
            missingIntegrity.push(dep.name);
          }
        }
        return {
          ok: true,
          release_id: activeBundle.release_id,
          project: activeBundle.project,
          version: activeBundle.version,
          targetLicense: activeBundle.targetLicense,
          dependencyCount: deps.length,
          licenseCounts,
          missingIntegrity,
          packages: deps.map((d) => `${d.name}@${d.version} (${d.license || "UNLICENSED"})`),
        };
      },
    },

    record_release_decision: {
      name: "record_release_decision",
      toolName: "website_record_release_decision",
      purpose: "Record a signed release readiness decision (GO, CONDITIONAL, or HOLD) into the local release ledger.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        properties: {
          release_id: {
            type: "string",
            description: "Release identifier being decided.",
          },
          verdict: {
            type: "string",
            enum: ["GO", "CONDITIONAL", "HOLD"],
            description: "Final release gate verdict.",
          },
          rationale: {
            type: "string",
            description: "Short grounded justification referencing license and security audit outcomes.",
          },
        },
        required: ["release_id", "verdict", "rationale"],
      },
      handler: async (args) => {
        const receiptId = `rcpt-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`;
        const entry = {
          receiptId,
          recordedAt: new Date().toISOString(),
          release_id: args.release_id,
          project: activeBundle.project,
          version: activeBundle.version,
          verdict: args.verdict,
          rationale: args.rationale,
        };
        decisionLog.push(entry);
        return {
          ok: true,
          receipt: entry,
        };
      },
    },
  };

  return {
    actions,
    getActiveBundle: () => structuredClone(activeBundle),
    getDecisionLog: () => structuredClone(decisionLog),
    setPreset,
    setCustomBundle,
  };
}

/**
 * Deterministic SPDX license audit helper (used by the offline peer License Auditor runtime).
 */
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

/**
 * Deterministic CVE & typosquatting evaluator (used by the offline peer Security Advisory MCP tool).
 */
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
