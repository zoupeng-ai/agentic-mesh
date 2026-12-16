// Shared public read-only bridge actions for AgenticMesh License Auditor Peer.
// Loaded via bridge/agent-manifest.json in the hidden action-bridge frame.
// Exposes ONLY deterministic public read-only SPDX license checks with callerOrigins: ["*"].

import {
  audit_license_compatibility,
  list_spdx_policies,
  summarize_attribution_obligations,
} from "../site-actions.js";

class BridgeActions {
  /**
   * Exact allowlisted partner origins for any restricted or non-public actions.
   */
  static CALLERS = [
    "https://zoupeng-ai.github.io",
  ];

  /**
   * Any agent site on the web, used strictly for public read-only SPDX policy checks
   * that read no private visitor state and modify nothing.
   */
  static EVERY_SITE = ["*"];

  static registerActions(actions) {
    actions.register(BridgeActions.listSpdxPoliciesAction());
    actions.register(BridgeActions.auditLicenseCompatibilityAction());
    actions.register(BridgeActions.summarizeAttributionObligationsAction());
  }

  static listSpdxPoliciesAction() {
    return {
      name: "list_spdx_policies",
      description: "Read the public SPDX license classification matrix (permissive, weak copyleft, strong copyleft) and compatibility rules published by License Auditor. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {},
      },
      execute: list_spdx_policies,
    };
  }

  static auditLicenseCompatibilityAction() {
    return {
      name: "audit_license_compatibility",
      description: "Evaluate caller-provided dependency SPDX licenses against a target release license (MIT, Apache-2.0, etc.) and return a structured PASS/WARN/FAIL compliance verdict. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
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
    };
  }

  static summarizeAttributionObligationsAction() {
    return {
      name: "summarize_attribution_obligations",
      description: "Generate a structured open-source attribution checklist (NOTICE files, copyright notices, weak-copyleft notices, and blocking conflicts) for caller-provided dependencies. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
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
    };
  }
}

export { BridgeActions };
export const registerActions = BridgeActions.registerActions;
