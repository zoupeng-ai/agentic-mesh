/**
 * Local Site Actions & Release Bundle Store for AgenticMesh
 * Conforms to Worldwide Agentic Web MVP Profile 0.3 Section 1.2 & Section 3.1:
 *   Each registered action declares: name, purpose, effect ("read"|"write"|"irreversible"),
 *   JSON Schema inputSchema, and handler.
 */

import {
  KNOWN_ADVISORIES,
  KNOWN_TYPOSQUATS,
  RELEASE_PRESETS,
  analyzeBundleDependencies,
  evaluateSecurityAdvisories,
  evaluateSpdxLicenses,
} from "./public-catalog.mjs";

export {
  KNOWN_ADVISORIES,
  KNOWN_TYPOSQUATS,
  RELEASE_PRESETS,
  analyzeBundleDependencies,
  evaluateSecurityAdvisories,
  evaluateSpdxLicenses,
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
