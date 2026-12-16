/**
 * Local Read-Only Site Actions for AgenticMesh License Auditor Peer.
 * Zero external dependencies — deterministic SPDX license compatibility & attribution auditing.
 */

import { evaluateSpdxLicenses } from "../../js/public-catalog.mjs";

export const SPDX_POLICY_MATRIX = Object.freeze({
  permissive: ["MIT", "ISC", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "0BSD", "Unlicense"],
  weakCopyleft: ["LGPL-2.1-only", "LGPL-3.0-only", "MPL-2.0", "EPL-2.0"],
  strongCopyleft: ["GPL-2.0-only", "GPL-3.0-only", "GPL-3.0-or-later", "AGPL-3.0-only", "AGPL-3.0-or-later"],
  attributionNoticeLicenses: ["Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "MIT"],
  rules: {
    permissiveTargetVsStrongCopyleft: "FAIL — strong copyleft conflicts with MIT/Apache-2.0/BSD/ISC target distribution.",
    weakCopyleftObligation: "WARN — requires dynamic linking or source-availability notice.",
    apache20Notice: "INFO — include upstream NOTICE attribution file when redistributing.",
    unlicensedOrUnknown: "FAIL — UNLICENSED or UNKNOWN SPDX identifier cannot be safely redistributed.",
  },
});

export const READ_ONLY_ACTIONS = Object.freeze([
  "audit_license_compatibility",
  "list_spdx_policies",
  "summarize_attribution_obligations",
]);

function normalizeDependencies(rawDeps) {
  if (!Array.isArray(rawDeps)) {
    return [];
  }
  return rawDeps
    .filter((d) => d && typeof d === "object")
    .slice(0, 200)
    .map((d) => ({
      name: typeof d.name === "string" && d.name.trim() ? d.name.trim() : "unknown-package",
      version: typeof d.version === "string" && d.version.trim() ? d.version.trim() : "0.0.0",
      license: typeof d.license === "string" && d.license.trim() ? d.license.trim() : "UNLICENSED",
    }));
}

export function audit_license_compatibility(params = {}) {
  if (!params || typeof params !== "object" || Array.isArray(params)) {
    return { ok: false, reason: "Parameters must be a JSON object." };
  }
  const targetLicense =
    typeof params.targetLicense === "string" && params.targetLicense.trim()
      ? params.targetLicense.trim()
      : "MIT";
  const dependencies = normalizeDependencies(params.dependencies);
  if (dependencies.length === 0) {
    return {
      ok: false,
      reason: "Provide a non-empty dependencies array of { name, version, license } objects.",
    };
  }
  return {
    ok: true,
    ...evaluateSpdxLicenses(targetLicense, dependencies),
  };
}

export function list_spdx_policies() {
  return {
    ok: true,
    ...structuredClone(SPDX_POLICY_MATRIX),
  };
}

export function summarize_attribution_obligations(params = {}) {
  if (!params || typeof params !== "object" || Array.isArray(params)) {
    return { ok: false, reason: "Parameters must be a JSON object." };
  }
  const targetLicense =
    typeof params.targetLicense === "string" && params.targetLicense.trim()
      ? params.targetLicense.trim()
      : "MIT";
  const dependencies = normalizeDependencies(params.dependencies);
  if (dependencies.length === 0) {
    return {
      ok: false,
      reason: "Provide a non-empty dependencies array of { name, version, license } objects.",
    };
  }
  const audit = evaluateSpdxLicenses(targetLicense, dependencies);
  const noticeFilesRequired = dependencies
    .filter((d) => d.license === "Apache-2.0")
    .map((d) => `${d.name}@${d.version}`);
  const copyrightAttributionRequired = dependencies
    .filter((d) => SPDX_POLICY_MATRIX.attributionNoticeLicenses.includes(d.license))
    .map((d) => `${d.name}@${d.version} (${d.license})`);
  const sourceAvailabilityRequired = dependencies
    .filter((d) => SPDX_POLICY_MATRIX.weakCopyleft.includes(d.license))
    .map((d) => `${d.name}@${d.version} (${d.license})`);

  return {
    ok: true,
    targetLicense,
    verdict: audit.verdict,
    blockingConflicts: audit.issues,
    noticeFilesRequired,
    copyrightAttributionRequired,
    sourceAvailabilityRequired,
    summary:
      audit.issues.length > 0
        ? `FAIL: ${audit.issues.length} blocking license conflict(s) found for ${targetLicense} release.`
        : `PASS/WARN: ${copyrightAttributionRequired.length} attribution item(s) and ${noticeFilesRequired.length} NOTICE file(s) required.`,
  };
}

const ACTION_MAP = Object.freeze({
  audit_license_compatibility,
  list_spdx_policies,
  summarize_attribution_obligations,
  website_audit_license_compatibility: audit_license_compatibility,
  website_list_spdx_policies: list_spdx_policies,
  website_summarize_attribution_obligations: summarize_attribution_obligations,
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
    name: "audit_license_compatibility",
    description: "Audit a list of dependency SPDX licenses against a target release license (e.g. MIT or Apache-2.0) and return a structured PASS/WARN/FAIL compliance verdict. Changes nothing.",
    effect: "read",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["dependencies"],
      properties: {
        targetLicense: {
          type: "string",
          description: "Target release SPDX license identifier (defaults to MIT).",
        },
        dependencies: {
          type: "array",
          maxItems: 200,
          description: "Dependencies to audit.",
          items: {
            type: "object",
            properties: {
              name: { type: "string", description: "Package name." },
              version: { type: "string", description: "Package version." },
              license: { type: "string", description: "SPDX license identifier." },
            },
          },
        },
      },
    },
    execute: audit_license_compatibility,
  });

  actions.register({
    name: "list_spdx_policies",
    description: "Read the public SPDX license classification matrix (permissive, weak copyleft, strong copyleft) and compatibility rules used by License Auditor. Changes nothing.",
    effect: "read",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
    execute: list_spdx_policies,
  });

  actions.register({
    name: "summarize_attribution_obligations",
    description: "Generate a structured open-source attribution checklist (Apache-2.0 NOTICE files, copyright notices, weak-copyleft source availability, and blocking conflicts) for a dependency list. Changes nothing.",
    effect: "read",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["dependencies"],
      properties: {
        targetLicense: {
          type: "string",
          description: "Target release SPDX license identifier (defaults to MIT).",
        },
        dependencies: {
          type: "array",
          maxItems: 200,
          description: "Dependencies to summarize.",
          items: {
            type: "object",
            properties: {
              name: { type: "string", description: "Package name." },
              version: { type: "string", description: "Package version." },
              license: { type: "string", description: "SPDX license identifier." },
            },
          },
        },
      },
    },
    execute: summarize_attribution_obligations,
  });
}
