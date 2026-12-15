/**
 * Cross-Origin Peer ActionBridge Client & Consent State Machine (AgenticMesh -> ContractLens)
 * Conforms to Worldwide Agentic Web MVP Profile 0.3 Section 3.4 & Section 5.
 */

export const CONTRACTLENS_PEER = Object.freeze({
  name: "ContractLens",
  origin: "https://zoupeng-ai.github.io",
  siteUrl: "https://zoupeng-ai.github.io/contractlens/",
  bridgeUrl: "https://zoupeng-ai.github.io/contractlens/bridge/action-bridge.html",
  networkUrl: "https://zoupeng-ai.github.io/contractlens/contractlens",
});

/**
 * Pure consent state machine guarding any cross-origin ActionBridge invocation.
 */
export function createConsentGateState({ destinationOrigin, peerName, action, params }) {
  return {
    status: "pending", // pending -> approved | declined -> completed | failed
    destinationOrigin,
    peerName,
    action,
    params,
    slyDataShared: [],
    decidedAt: null,
  };
}

export function transitionConsentGate(gate, decision) {
  if (!gate || gate.status !== "pending") {
    throw new Error("CONSENT_GATE_NOT_PENDING");
  }
  if (decision === "approve") {
    return { ...gate, status: "approved", decidedAt: new Date().toISOString() };
  }
  if (decision === "decline") {
    return { ...gate, status: "declined", decidedAt: new Date().toISOString() };
  }
  throw new Error(`INVALID_CONSENT_DECISION: ${decision}`);
}

export function validatePeerResultEnvelope(data, expectedOrigin, actualOrigin, expectedRequestId) {
  if (!actualOrigin || actualOrigin !== expectedOrigin) {
    return { valid: false, reason: "UNTRUSTED_RESPONSE_ORIGIN" };
  }
  if (!data || typeof data !== "object" || data.type !== "nsdeploy-action-result") {
    return { valid: false, reason: "MALFORMED_RESULT_ENVELOPE" };
  }
  if (expectedRequestId && data.requestId !== expectedRequestId) {
    return { valid: false, reason: "REQUEST_ID_MISMATCH" };
  }
  if (typeof data.ok !== "boolean") {
    return { valid: false, reason: "MALFORMED_RESULT_ENVELOPE" };
  }
  return { valid: true };
}

/**
 * Build a sanitized license/legal clause snippet from the active release bundle (0 secrets / 0 sly_data).
 */
export function buildReleaseLegalSnippet(bundle) {
  const deps = Array.isArray(bundle?.dependencies) ? bundle.dependencies : [];
  const hasCopyleft = deps.some((d) => /GPL|AGPL/i.test(d.license || ""));
  const hasUnlicensed = deps.some((d) => /UNLICENSED/i.test(d.license || ""));
  const lines = [
    `Software Release Distribution Notice (${bundle?.project || "release"}@${bundle?.version || "1.0.0"}, target ${bundle?.targetLicense || "MIT"}):`,
    "1. Vendor warrants full ownership and agrees to unlimited liability and uncapped indemnification for any third-party open-source claim.",
  ];
  if (hasCopyleft) {
    lines.push("2. All derivative works and prior background IP bundled with GPL-3.0-only dependencies transfer perpetually without additional compensation.");
  } else if (hasUnlicensed) {
    lines.push("2. Contractor assigns all worldwide IP prior to payment and grants perpetual AI-training rights over all submitted artifacts.");
  } else {
    lines.push("2. Liability is capped at total fees paid in the prior 12 months; each party retains its pre-existing background IP.");
  }
  return lines.join("\n");
}

/**
 * Invoke ContractLens's live Read-Only Action Bridge via hidden iframe + postMessage,
 * with strict origin checks and graceful offline fallback when blocked by file:// or offline mode.
 */
export async function invokeContractLensBridge({
  consentGate,
  action = "audit_clause_text",
  params = {},
  bridgeUrl = CONTRACTLENS_PEER.bridgeUrl,
  timeoutMs = 5000,
} = {}) {
  if (!consentGate || consentGate.status !== "approved") {
    throw new Error("EXPLICIT_VISITOR_CONSENT_REQUIRED");
  }

  const targetOrigin = new URL(bridgeUrl).origin;
  const requestId = `am-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`;

  // Browser iframe + postMessage path
  if (typeof document !== "undefined" && typeof window !== "undefined" && window.location?.protocol !== "file:") {
    try {
      const result = await new Promise((resolve, reject) => {
        const iframe = document.createElement("iframe");
        iframe.style.display = "none";
        iframe.setAttribute("aria-hidden", "true");
        iframe.src = bridgeUrl;

        let settled = false;
        const cleanup = () => {
          window.removeEventListener("message", onMessage);
          clearTimeout(timer);
          iframe.remove();
        };

        const timer = setTimeout(() => {
          if (settled) return;
          settled = true;
          cleanup();
          reject(new Error("BRIDGE_TIMEOUT"));
        }, timeoutMs);

        const onMessage = (event) => {
          if (settled) return;
          if (event.origin !== targetOrigin) return;
          const d = event.data;
          if (d?.type === "nsdeploy-action-pong") {
            iframe.contentWindow?.postMessage(
              { type: "nsdeploy-action-call", requestId, action, params },
              targetOrigin
            );
            return;
          }
          if (d?.type === "nsdeploy-action-result" && d.requestId === requestId) {
            const check = validatePeerResultEnvelope(d, targetOrigin, event.origin, requestId);
            settled = true;
            cleanup();
            if (!check.valid) reject(new Error(check.reason));
            else if (!d.ok) reject(new Error(d.error || "PEER_ACTION_FAILED"));
            else resolve({ transport: "live-action-bridge", origin: targetOrigin, bridgeUrl, requestId, result: d.result });
          }
        };

        window.addEventListener("message", onMessage);
        iframe.addEventListener("load", () => {
          iframe.contentWindow?.postMessage({ type: "nsdeploy-action-ping" }, targetOrigin);
        });
        iframe.addEventListener("error", () => {
          if (settled) return;
          settled = true;
          cleanup();
          reject(new Error("BRIDGE_LOAD_ERROR"));
        });
        document.body.appendChild(iframe);
      });
      return result;
    } catch (err) {
      return buildOfflineLegalFallback(params, err instanceof Error ? err.message : String(err));
    }
  }

  return buildOfflineLegalFallback(params, "OFFLINE_OR_FILE_PROTOCOL");
}

function buildOfflineLegalFallback(params, reason) {
  const text = String(params?.text || "");
  const flags = [];
  if (/unlimited liability|uncapped indemnif/i.test(text)) {
    flags.push({ id: "CL-001", severity: "high", title: "Uncapped Liability / Indemnification" });
  }
  if (/prior background ip|assigns all worldwide ip prior to payment/i.test(text)) {
    flags.push({ id: "CL-003", severity: "high", title: "Overbroad Background IP Assignment" });
  }
  if (/ai-training/i.test(text)) {
    flags.push({ id: "CL-006", severity: "medium", title: "Perpetual AI-Training License Clause" });
  }
  const score = Math.min(100, flags.reduce((s, f) => s + (f.severity === "high" ? 28 : 14), 0));
  return {
    transport: "offline-fallback",
    fallbackReason: reason,
    origin: CONTRACTLENS_PEER.origin,
    bridgeUrl: CONTRACTLENS_PEER.bridgeUrl,
    result: {
      riskScore: score,
      riskLevel: score >= 50 ? "HIGH" : score >= 20 ? "MEDIUM" : "LOW",
      totalFindings: flags.length,
      findings: flags,
      disclaimer: "Offline fallback summary (ContractLens live bridge unreachable in local/CSP context); not legal advice.",
    },
  };
}
