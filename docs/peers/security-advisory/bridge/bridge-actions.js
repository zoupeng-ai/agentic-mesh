// Shared public read-only bridge actions for AgenticMesh Security Advisory Peer.
// Loaded via bridge/agent-manifest.json in the hidden action-bridge frame.
// Exposes ONLY deterministic public read-only CVE & typosquatting checks with callerOrigins: ["*"].

import {
  check_typosquat_indicators,
  lookup_public_advisories,
  summarize_security_posture,
} from "../site-actions.js";

class BridgeActions {
  /**
   * Exact allowlisted partner origins for any restricted or non-public actions.
   */
  static CALLERS = [
    "https://zoupeng-ai.github.io",
  ];

  /**
   * Any agent site on the web, used strictly for public read-only advisory checks
   * that read no private visitor state and modify nothing.
   */
  static EVERY_SITE = ["*"];

  static registerActions(actions) {
    actions.register(BridgeActions.lookupPublicAdvisoriesAction());
    actions.register(BridgeActions.checkTyposquatIndicatorsAction());
    actions.register(BridgeActions.summarizeSecurityPostureAction());
  }

  static lookupPublicAdvisoriesAction() {
    return {
      name: "lookup_public_advisories",
      description: "Query published CVE advisories, CVSS scores, and patched versions for caller-provided dependencies (or read the public advisory catalog). Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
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
    };
  }

  static checkTyposquatIndicatorsAction() {
    return {
      name: "check_typosquat_indicators",
      description: "Screen caller-provided package names against published typosquatting indicators and edit-distance heuristics. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          packages: {
            type: "array",
            maxItems: 200,
            description: "Optional list of package names to screen.",
            items: { type: "string" },
          },
        },
      },
      execute: check_typosquat_indicators,
    };
  }

  static summarizeSecurityPostureAction() {
    return {
      name: "summarize_security_posture",
      description: "Produce a structured security triage summary (PASS/FAIL) with matched CVE advisories, typosquatting alerts, and upgrade steps for caller-provided dependencies. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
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
    };
  }
}

export { BridgeActions };
export const registerActions = BridgeActions.registerActions;
