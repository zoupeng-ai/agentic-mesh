import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  READ_ONLY_BRIDGE_ACTIONS,
  handleBridgeMessage,
  isOriginAllowed,
  validateBridgeEnvelope,
} from "../docs/js/action-bridge.mjs";
import {
  CONTRACTLENS_PEER,
  buildReleaseLegalSnippet,
  createConsentGateState,
  invokeContractLensBridge,
  transitionConsentGate,
  validatePeerResultEnvelope,
} from "../docs/js/federation-bridge.mjs";

const ROOT = path.resolve(fileURLToPath(new URL("../", import.meta.url)));

test("AgenticMesh ActionBridge exposes read-only actions on ping and rejects untrusted origins, write actions, and malformed envelopes", () => {
  const pong = handleBridgeMessage({ type: "nsdeploy-action-ping" }, "https://zoupeng-ai.github.io");
  assert.equal(pong.type, "nsdeploy-action-pong");
  assert.equal(pong.readOnlyOnly, true);
  assert.deepEqual(pong.sharedActions, [...READ_ONLY_BRIDGE_ACTIONS]);

  // Untrusted origin fails closed
  const badOrigin = handleBridgeMessage(
    { type: "nsdeploy-action-call", requestId: "r1", action: "get_compliance_summary", params: {} },
    "https://evil.example"
  );
  assert.equal(badOrigin.ok, false);
  assert.equal(badOrigin.error, "ORIGIN_NOT_ALLOWED");
  assert.equal(isOriginAllowed("null"), false);
  assert.equal(isOriginAllowed("https://zoupeng-ai.github.io"), true);

  // Write / irreversible action fails closed
  const writeAttempt = handleBridgeMessage(
    { type: "nsdeploy-action-call", requestId: "r2", action: "record_release_decision", params: {} },
    "https://zoupeng-ai.github.io"
  );
  assert.equal(writeAttempt.ok, false);
  assert.equal(writeAttempt.error, "ACTION_NOT_PERMITTED");

  // Malformed envelope fails closed
  assert.equal(validateBridgeEnvelope(null).valid, false);
  const badParams = handleBridgeMessage(
    { type: "nsdeploy-action-call", requestId: "r3", action: "get_compliance_summary", params: "not-an-object" },
    "https://zoupeng-ai.github.io"
  );
  assert.equal(badParams.ok, false);
  assert.equal(badParams.error, "MALFORMED_ENVELOPE");
});

test("AgenticMesh ActionBridge executes validate_manifest_spec and get_compliance_summary for trusted peers", async () => {
  const summaryRes = handleBridgeMessage(
    { type: "nsdeploy-action-call", requestId: "r4", action: "get_compliance_summary", params: {} },
    "https://zoupeng-ai.github.io"
  );
  assert.equal(summaryRes.ok, true);
  assert.equal(summaryRes.result.network, "release_coordinator");
  assert.equal(summaryRes.result.complianceScore, 100);

  const manifest = JSON.parse(await readFile(path.join(ROOT, "docs/agent-manifest.json"), "utf8"));
  const network = JSON.parse(await readFile(path.join(ROOT, "docs/release_coordinator.network.json"), "utf8"));
  const valRes = handleBridgeMessage(
    {
      type: "nsdeploy-action-call",
      requestId: "r5",
      action: "validate_manifest_spec",
      params: { manifest, network },
    },
    "https://zoupeng-ai.github.io"
  );
  assert.equal(valRes.ok, true);
  assert.equal(valRes.result.valid, true);
  assert.equal(valRes.result.score, 100);
});

test("Consent-gate state machine enforces explicit approval and validates peer result envelopes", async () => {
  const pending = createConsentGateState({
    destinationOrigin: CONTRACTLENS_PEER.siteUrl,
    peerName: CONTRACTLENS_PEER.name,
    action: "audit_clause_text",
    params: { text: "sample" },
  });
  assert.equal(pending.status, "pending");
  assert.deepEqual(pending.slyDataShared, []);

  // Unapproved gate fails closed
  await assert.rejects(
    () => invokeContractLensBridge({ consentGate: pending, action: "audit_clause_text", params: {} }),
    /EXPLICIT_VISITOR_CONSENT_REQUIRED/
  );

  const declined = transitionConsentGate(pending, "decline");
  assert.equal(declined.status, "declined");
  assert.throws(() => transitionConsentGate(declined, "approve"), /CONSENT_GATE_NOT_PENDING/);

  const approved = transitionConsentGate(pending, "approve");
  assert.equal(approved.status, "approved");

  // Offline/Node fallback returns clean structured legal audit result when approved
  const snippet = buildReleaseLegalSnippet({
    project: "edge-sdk",
    version: "1.9.0",
    targetLicense: "Apache-2.0",
    dependencies: [{ name: "fast-pdf", license: "GPL-3.0-only" }],
  });
  const res = await invokeContractLensBridge({
    consentGate: approved,
    action: "audit_clause_text",
    params: { text: snippet, lang: "en" },
  });
  assert.equal(res.transport, "offline-fallback");
  assert.ok(res.result.riskScore >= 50);
  assert.ok(res.result.findings.length >= 2);

  // Result envelope validation catches untrusted origins & requestId mismatches
  assert.equal(
    validatePeerResultEnvelope(
      { type: "nsdeploy-action-result", requestId: "req-1", ok: true },
      "https://zoupeng-ai.github.io",
      "https://attacker.example",
      "req-1"
    ).reason,
    "UNTRUSTED_RESPONSE_ORIGIN"
  );
  assert.equal(
    validatePeerResultEnvelope(
      { type: "nsdeploy-action-result", requestId: "req-2", ok: true },
      "https://zoupeng-ai.github.io",
      "https://zoupeng-ai.github.io",
      "req-1"
    ).reason,
    "REQUEST_ID_MISMATCH"
  );
  assert.equal(
    validatePeerResultEnvelope(
      { type: "nsdeploy-action-result", requestId: "req-1", ok: true },
      "https://zoupeng-ai.github.io",
      "https://zoupeng-ai.github.io",
      "req-1"
    ).valid,
    true
  );
});
