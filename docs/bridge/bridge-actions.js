// Shared read-only bridge actions for AgenticMesh Release Coordinator.
// Loaded by bridge/agent-manifest.json in the hidden action-bridge frame.
// Exposes ONLY public read-only capabilities with callerOrigins: ["*"].
// Irreversible/write actions (such as record_release_decision) are NEVER shared over the bridge.

import { RELEASE_PRESETS, analyzeBundleDependencies } from "../js/public-catalog.mjs";
import { SPEC_VERSION, validateBundle } from "../js/validator.mjs";

const PRESET_IDS = Object.freeze(Object.keys(RELEASE_PRESETS));

class BridgeActions {
  /**
   * Exact allowlisted partner origins for any restricted or non-public actions.
   */
  static CALLERS = [
    "https://zoupeng-ai.github.io",
  ];

  /**
   * Any agent site on the web, used strictly for public read-only actions that
   * return only facts already visible on the public page or pure stateless checks.
   */
  static EVERY_SITE = ["*"];

  static registerActions(actions) {
    actions.register(BridgeActions.getReleaseBundleAction());
    actions.register(BridgeActions.analyzeDependenciesAction());
    actions.register(BridgeActions.getComplianceSummaryAction());
    actions.register(BridgeActions.validateManifestSpecAction());
  }

  static getReleaseBundleAction() {
    return {
      name: "get_release_bundle",
      description: "Read a public sample software release bundle (project, version, target SPDX license, and declared dependencies) displayed on AgenticMesh. Changes nothing and exposes no private session data.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          preset: {
            type: "string",
            enum: [...PRESET_IDS],
            description: "Optional public preset ID (clean-mit, copyleft-cve, typosquat-alert). Defaults to copyleft-cve.",
          },
        },
      },
      execute: BridgeActions.getReleaseBundle,
    };
  }

  static async getReleaseBundle(args = {}) {
    const preset = typeof args?.preset === "string" && RELEASE_PRESETS[args.preset]
      ? args.preset
      : "copyleft-cve";
    return {
      ok: true,
      availablePresets: [...PRESET_IDS],
      bundle: structuredClone(RELEASE_PRESETS[preset]),
    };
  }

  static analyzeDependenciesAction() {
    return {
      name: "analyze_dependencies",
      description: "Compute deterministic dependency statistics (package count, unique SPDX license histogram, and missing integrity hashes) for a public AgenticMesh preset release bundle. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          preset: {
            type: "string",
            enum: [...PRESET_IDS],
            description: "Optional public preset ID. Defaults to copyleft-cve.",
          },
          includeIntegrityCheck: {
            type: "boolean",
            description: "Whether to report dependencies missing integrity hashes.",
          },
        },
      },
      execute: BridgeActions.analyzeDependencies,
    };
  }

  static async analyzeDependencies(args = {}) {
    const preset = typeof args?.preset === "string" && RELEASE_PRESETS[args.preset]
      ? args.preset
      : "copyleft-cve";
    return analyzeBundleDependencies(RELEASE_PRESETS[preset], {
      includeIntegrityCheck: args?.includeIntegrityCheck !== false,
    });
  }

  static getComplianceSummaryAction() {
    return {
      name: "get_compliance_summary",
      description: "Read AgenticMesh's published Open Agentic Web topology, spec version, peer URLs, and public read-only bridge action names. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {},
      },
      execute: BridgeActions.getComplianceSummary,
    };
  }

  static getComplianceSummary() {
    return {
      network: "release_coordinator",
      frontMan: "release_coordinator_front",
      specVersion: SPEC_VERSION,
      upstreamDirectoryPr: "https://github.com/cognizant-ai-labs/agentic-web/pull/237",
      complianceScore: 100,
      peers: [
        "https://zoupeng-ai.github.io/agentic-mesh/peers/license-auditor/license_auditor",
        "https://zoupeng-ai.github.io/agentic-mesh/peers/security-advisory/security_advisory",
        "https://zoupeng-ai.github.io/contractlens/contractlens",
      ],
      publicReadActions: [
        "get_release_bundle",
        "analyze_dependencies",
        "get_compliance_summary",
        "validate_manifest_spec",
      ],
    };
  }

  static validateManifestSpecAction() {
    return {
      name: "validate_manifest_spec",
      description: "Validate caller-supplied public Open Agentic Web manifest, network, and links JSON strings against MVP Profile 0.3 rules. Pure read-only check that changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          manifestJson: {
            type: "string",
            maxLength: 65536,
            description: "JSON-serialized agent-manifest.json string to validate.",
          },
          networkJson: {
            type: "string",
            maxLength: 65536,
            description: "JSON-serialized *.network.json string to validate.",
          },
          linksJson: {
            type: "string",
            maxLength: 65536,
            description: "Optional JSON-serialized links.json string to validate.",
          },
          baseUrl: {
            type: "string",
            maxLength: 2048,
            description: "Optional HTTPS base URL for relative link resolution.",
          },
        },
      },
      execute: BridgeActions.validateManifestSpec,
    };
  }

  static parseOptionalJson(raw, label) {
    if (raw && typeof raw === "object") return { ok: true, value: raw };
    if (typeof raw === "string" && raw.trim()) {
      try {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          return { ok: true, value: parsed };
        }
        return { ok: false, reason: `${label} must be a JSON object.` };
      } catch (err) {
        return { ok: false, reason: `Invalid ${label} JSON: ${err.message}` };
      }
    }
    return { ok: true, value: null };
  }

  static validateManifestSpec(args = {}) {
    const manifestParsed = BridgeActions.parseOptionalJson(args.manifestJson ?? args.manifest, "manifest");
    if (!manifestParsed.ok) return { ok: false, reason: manifestParsed.reason };
    const networkParsed = BridgeActions.parseOptionalJson(args.networkJson ?? args.network, "network");
    if (!networkParsed.ok) return { ok: false, reason: networkParsed.reason };
    const linksParsed = BridgeActions.parseOptionalJson(args.linksJson ?? args.links, "links");
    if (!linksParsed.ok) return { ok: false, reason: linksParsed.reason };

    const manifest = manifestParsed.value;
    const network = networkParsed.value;
    const links = linksParsed.value;
    const baseUrl = typeof args.baseUrl === "string" && args.baseUrl
      ? args.baseUrl
      : "https://zoupeng-ai.github.io/agentic-mesh";
    if (!manifest && !network) {
      return {
        ok: false,
        reason: "Provide manifestJson and/or networkJson to validate.",
      };
    }
    const report = validateBundle({ manifest, network, links, baseUrl });
    return {
      ok: true,
      valid: report.valid,
      specVersion: report.specVersion,
      score: report.summary.score,
      grade: report.summary.grade,
      errors: report.summary.errors,
      warnings: report.summary.warnings,
      frontMan: report.frontMan,
      agentCount: report.summary.agentCount,
      siteActionCount: report.summary.siteActionCount,
      peerCount: report.summary.peerCount,
      topFindings: report.findings.slice(0, 6),
    };
  }
}

export { BridgeActions };
export const registerActions = BridgeActions.registerActions;
