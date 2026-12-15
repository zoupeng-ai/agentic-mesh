/**
 * Static origin-validated Read-Only Action Bridge for AgenticMesh
 * Conforms to Worldwide Agentic Web MVP Profile 0.3 Section 3.4 & Section 5.
 *
 * Exposes ONLY read-only, deterministic verification actions to allowlisted peer origins:
 *   - validate_manifest_spec: validates a caller's manifest/network/links JSON against MVP Profile 0.3
 *   - get_compliance_summary: returns AgenticMesh's published topology & compliance metadata
 *
 * Any write/irreversible action (e.g. record_release_decision), unknown action, untrusted origin,
 * or malformed envelope fails closed.
 */

import { SPEC_VERSION, validateBundle } from "./validator.mjs";

export const ALLOWED_BRIDGE_ORIGINS = Object.freeze([
  "https://zoupeng-ai.github.io",
]);

export const READ_ONLY_BRIDGE_ACTIONS = Object.freeze([
  "validate_manifest_spec",
  "get_compliance_summary",
]);

export function isOriginAllowed(origin, currentOrigin = "") {
  if (typeof origin !== "string" || !origin || origin === "null") return false;
  if (currentOrigin && origin === currentOrigin) return true;
  if (ALLOWED_BRIDGE_ORIGINS.includes(origin)) return true;
  return /^http:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?$/u.test(origin);
}

export function validateBridgeEnvelope(data) {
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    return { valid: false, error: "MALFORMED_ENVELOPE" };
  }
  if (typeof data.type !== "string" || !data.type) {
    return { valid: false, error: "MALFORMED_ENVELOPE" };
  }
  if (data.type === "nsdeploy-action-call") {
    if (typeof data.action !== "string" || !data.action.trim()) {
      return { valid: false, error: "MALFORMED_ENVELOPE" };
    }
    if (data.params !== undefined && (data.params === null || typeof data.params !== "object" || Array.isArray(data.params))) {
      return { valid: false, error: "MALFORMED_ENVELOPE" };
    }
  }
  return { valid: true };
}

export function invokeReadOnlyBridgeAction(action, params = {}) {
  if (action === "get_compliance_summary") {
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
      readOnlyBridgeActions: [...READ_ONLY_BRIDGE_ACTIONS],
    };
  }

  if (action === "validate_manifest_spec") {
    const manifest = params.manifest && typeof params.manifest === "object" ? params.manifest : null;
    const network = params.network && typeof params.network === "object" ? params.network : null;
    const links = params.links && typeof params.links === "object" ? params.links : null;
    const baseUrl = typeof params.baseUrl === "string" && params.baseUrl ? params.baseUrl : "https://zoupeng-ai.github.io/contractlens";
    if (!manifest && !network) {
      throw new Error("validate_manifest_spec requires manifest and/or network JSON.");
    }
    const report = validateBundle({ manifest, network, links, baseUrl });
    return {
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

  throw new Error(`Unsupported read-only bridge action: ${action}`);
}

export function handleBridgeMessage(data, origin, currentOrigin = "") {
  const envCheck = validateBridgeEnvelope(data);
  if (!envCheck.valid) {
    if (data && typeof data === "object" && data.type === "nsdeploy-action-call") {
      return {
        type: "nsdeploy-action-result",
        requestId: data.requestId ?? null,
        ok: false,
        error: envCheck.error,
      };
    }
    return null;
  }

  if (data.type === "nsdeploy-action-ping") {
    return {
      type: "nsdeploy-action-pong",
      network: "release_coordinator",
      readOnlyOnly: true,
      sharedActions: [...READ_ONLY_BRIDGE_ACTIONS],
    };
  }

  if (data.type === "nsdeploy-action-call") {
    const requestId = data.requestId ?? null;
    if (!isOriginAllowed(origin, currentOrigin)) {
      return {
        type: "nsdeploy-action-result",
        requestId,
        ok: false,
        error: "ORIGIN_NOT_ALLOWED",
      };
    }
    if (!READ_ONLY_BRIDGE_ACTIONS.includes(data.action)) {
      return {
        type: "nsdeploy-action-result",
        requestId,
        ok: false,
        error: "ACTION_NOT_PERMITTED",
      };
    }
    try {
      const result = invokeReadOnlyBridgeAction(data.action, data.params ?? {});
      return {
        type: "nsdeploy-action-result",
        requestId,
        ok: true,
        action: data.action,
        result,
      };
    } catch (err) {
      return {
        type: "nsdeploy-action-result",
        requestId,
        ok: false,
        action: data.action,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  return null;
}

if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
  window.addEventListener("message", (event) => {
    const response = handleBridgeMessage(
      event.data,
      event.origin,
      window.location?.origin ?? ""
    );
    if (response && event.source && typeof event.source.postMessage === "function") {
      const targetOrigin =
        event.origin && event.origin !== "null" ? event.origin : "*";
      event.source.postMessage(response, targetOrigin);
    }
  });
}
