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
      description: "Validate caller-supplied public Open Agentic Web manifest, network, and links JSON against MVP Profile 0.3 rules. Pure read-only check that changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          manifest: {
            type: "object",
            description: "Parsed agent-manifest.json object to validate.",
          },
          network: {
            type: "object",
            description: "Parsed *.network.json object to validate.",
          },
          links: {
            type: "object",
            description: "Optional parsed links.json object to validate.",
          },
          baseUrl: {
            type: "string",
            description: "Optional HTTPS base URL for relative link resolution.",
          },
        },
      },
      execute: BridgeActions.validateManifestSpec,
    };
  }

  static validateManifestSpec(args = {}) {
    const manifest = args.manifest && typeof args.manifest === "object" ? args.manifest : null;
    const network = args.network && typeof args.network === "object" ? args.network : null;
    const links = args.links && typeof args.links === "object" ? args.links : null;
    const baseUrl = typeof args.baseUrl === "string" && args.baseUrl
      ? args.baseUrl
      : "https://zoupeng-ai.github.io/agentic-mesh";
    if (!manifest && !network) {
      return {
        ok: false,
        reason: "Provide manifest and/or network JSON to validate.",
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
