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

import { registerActions as registerRootBridgeActions } from "../docs/bridge/bridge-actions.js";
import {
  invokeSiteAction as invokeLicenseSiteAction,
  registerActions as registerLicenseSiteActions,
} from "../docs/peers/license-auditor/site-actions.js";
import { registerActions as registerLicenseBridgeActions } from "../docs/peers/license-auditor/bridge/bridge-actions.js";
import {
  invokeSiteAction as invokeSecuritySiteAction,
  registerActions as registerSecuritySiteActions,
} from "../docs/peers/security-advisory/site-actions.js";
import { registerActions as registerSecurityBridgeActions } from "../docs/peers/security-advisory/bridge/bridge-actions.js";

function collectRegisteredActions(registerFn) {
  const registered = [];
  registerFn({ register: (def) => registered.push(def) });
  return registered;
}

test("Root bridge/bridge-actions.js exposes public read-only actions with wildcard callerOrigins and never exposes writes", async () => {
  const defs = collectRegisteredActions(registerRootBridgeActions);
  assert.deepEqual(
    defs.map((d) => d.name),
    ["get_release_bundle", "analyze_dependencies", "get_compliance_summary", "validate_manifest_spec"]
  );
  for (const def of defs) {
    assert.equal(def.effect, "read");
    assert.equal(def.availability, "bridge");
    assert.deepEqual(def.callerOrigins, ["*"]);
  }
  assert.equal(defs.some((d) => d.name === "record_release_decision"), false);

  const bundleRes = await defs[0].execute({ preset: "clean-mit" });
  assert.equal(bundleRes.ok, true);
  assert.equal(bundleRes.bundle.targetLicense, "MIT");

  const depsRes = await defs[1].execute({ preset: "copyleft-cve" });
  assert.equal(depsRes.ok, true);
  assert.equal(depsRes.licenseCounts["GPL-3.0-only"], 1);

  const summaryRes = defs[2].execute();
  assert.equal(summaryRes.complianceScore, 100);

  const manifest = JSON.parse(await readFile(path.join(ROOT, "docs/agent-manifest.json"), "utf8"));
  const network = JSON.parse(await readFile(path.join(ROOT, "docs/release_coordinator.network.json"), "utf8"));
  const valRes = defs[3].execute({ manifest, network });
  assert.equal(valRes.ok, true);
  assert.equal(valRes.valid, true);
  assert.equal(valRes.score, 100);
});

test("License Auditor peer exposes executable site actions and public read-only bridge actions", () => {
  const siteDefs = collectRegisteredActions(registerLicenseSiteActions);
  const bridgeDefs = collectRegisteredActions(registerLicenseBridgeActions);
  assert.equal(siteDefs.length, 3);
  assert.equal(bridgeDefs.length, 3);
  for (const def of bridgeDefs) {
    assert.equal(def.effect, "read");
    assert.equal(def.availability, "bridge");
    assert.deepEqual(def.callerOrigins, ["*"]);
  }

  const policies = invokeLicenseSiteAction("list_spdx_policies");
  assert.equal(policies.ok, true);
  assert.ok(policies.strongCopyleft.includes("GPL-3.0-only"));

  const failAudit = invokeLicenseSiteAction("audit_license_compatibility", {
    targetLicense: "MIT",
    dependencies: [
      { name: "zod", version: "3.24.2", license: "MIT" },
      { name: "fast-pdf-render", version: "3.2.0", license: "GPL-3.0-only" },
    ],
  });
  assert.equal(failAudit.ok, true);
  assert.equal(failAudit.verdict, "FAIL");
  assert.equal(failAudit.issues.length, 1);

  const attr = invokeLicenseSiteAction("summarize_attribution_obligations", {
    targetLicense: "MIT",
    dependencies: [
      { name: "apache-arrow", version: "18.0.0", license: "Apache-2.0" },
      { name: "zod", version: "3.24.2", license: "MIT" },
    ],
  });
  assert.equal(attr.ok, true);
  assert.equal(attr.verdict, "PASS");
  assert.deepEqual(attr.noticeFilesRequired, ["apache-arrow@18.0.0"]);
  assert.throws(() => invokeLicenseSiteAction("delete_license_file", {}), /not permitted/i);
});

test("Security Advisory peer exposes executable site actions and public read-only bridge actions", () => {
  const siteDefs = collectRegisteredActions(registerSecuritySiteActions);
  const bridgeDefs = collectRegisteredActions(registerSecurityBridgeActions);
  assert.equal(siteDefs.length, 3);
  assert.equal(bridgeDefs.length, 3);
  for (const def of bridgeDefs) {
    assert.equal(def.effect, "read");
    assert.equal(def.availability, "bridge");
    assert.deepEqual(def.callerOrigins, ["*"]);
  }

  const catalog = invokeSecuritySiteAction("lookup_public_advisories", {});
  assert.equal(catalog.ok, true);
  assert.ok(catalog.advisoryCount >= 2);

  const scan = invokeSecuritySiteAction("lookup_public_advisories", {
    dependencies: [{ name: "lodash", version: "4.17.20" }],
  });
  assert.equal(scan.verdict, "FAIL");
  assert.equal(scan.advisories[0].cve, "CVE-2021-23337");

  const typo = invokeSecuritySiteAction("check_typosquat_indicators", {
    packages: ["crossenv", "lodassh", "zod"],
  });
  assert.equal(typo.verdict, "FAIL");
  assert.equal(typo.typosquats.length, 2);

  const posture = invokeSecuritySiteAction("summarize_security_posture", {
    dependencies: [
      { name: "express-jwt", version: "5.3.1" },
      { name: "coloors", version: "1.4.0" },
    ],
  });
  assert.equal(posture.ok, true);
  assert.equal(posture.verdict, "FAIL");
  assert.equal(posture.remediations.length, 2);
  assert.throws(() => invokeSecuritySiteAction("patch_repo", {}), /not permitted/i);
});

test("All three AgenticMesh networks declare explicit honest limits in grounding_rules", async () => {
  for (const rel of [
    "docs/release_coordinator.network.json",
    "docs/peers/license-auditor/license_auditor.network.json",
    "docs/peers/security-advisory/security_advisory.network.json",
  ]) {
    const net = JSON.parse(await readFile(path.join(ROOT, rel), "utf8"));
    const rules = net.commondefs?.replacement_strings?.grounding_rules ?? "";
    assert.match(rules, /\bcannot\b/i, `${rel} missing honest limits 'cannot' statement`);
    assert.match(rules, /\bdoes not\b/i, `${rel} missing honest limits 'does not' statement`);
  }
});
