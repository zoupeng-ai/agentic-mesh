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

test("All three endpoints serve standard action-bridge.html + runtime/action-bridge.js and complete nsdeploy-actions-v1 handshake", async () => {
  const { registerHooks } = await import("node:module");
  const { pathToFileURL } = await import("node:url");
  const { ActionRegistry } = await import("../docs/runtime/actions.js");
  const { serveActionBridge } = await import("../docs/runtime/action-transport.js");

  const endpoints = [
    {
      dir: "docs",
      urlPrefix: "https://zoupeng-ai.github.io/agentic-mesh/",
      expectedActions: ["get_release_bundle", "analyze_dependencies", "get_compliance_summary", "validate_manifest_spec"],
      sampleCall: { name: "get_compliance_summary", args: {} },
      checkResult: (val) => assert.equal(val.complianceScore, 100),
    },
    {
      dir: "docs/peers/license-auditor",
      urlPrefix: "https://zoupeng-ai.github.io/agentic-mesh/peers/license-auditor/",
      expectedActions: ["list_spdx_policies", "audit_license_compatibility", "summarize_attribution_obligations"],
      sampleCall: { name: "list_spdx_policies", args: {} },
      checkResult: (val) => assert.equal(val.ok, true),
    },
    {
      dir: "docs/peers/security-advisory",
      urlPrefix: "https://zoupeng-ai.github.io/agentic-mesh/peers/security-advisory/",
      expectedActions: ["lookup_public_advisories", "check_typosquat_indicators", "summarize_security_posture"],
      sampleCall: { name: "lookup_public_advisories", args: {} },
      checkResult: (val) => assert.equal(val.ok, true),
    },
  ];

  const docsRoot = path.join(ROOT, "docs");
  const baseOriginPrefix = "https://zoupeng-ai.github.io/agentic-mesh/";
  const hooks =
    typeof registerHooks === "function"
      ? registerHooks({
          resolve(specifier, context, nextResolve) {
            if (specifier.startsWith(baseOriginPrefix)) {
              const rel = specifier.slice(baseOriginPrefix.length);
              return { url: pathToFileURL(path.join(docsRoot, rel)).href, shortCircuit: true };
            }
            return nextResolve(specifier, context);
          },
        })
      : null;

  try {
    for (const ep of endpoints) {
      const html = await readFile(path.join(ROOT, ep.dir, "bridge/action-bridge.html"), "utf8");
      assert.match(html, /<script\s+type="module"\s+src="\.\.\/runtime\/action-bridge\.js"><\/script>/);

      const bridgeEntry = await readFile(path.join(ROOT, ep.dir, "runtime/action-bridge.js"), "utf8");
      assert.match(bridgeEntry, /serveActionBridge/);

      const manifestRaw = await readFile(path.join(ROOT, ep.dir, "bridge/agent-manifest.json"), "utf8");
      const manifest = JSON.parse(manifestRaw);

      // Verify strict upstream ActionRegistry schema validation passes for every action
      const mod = await import(pathToFileURL(path.join(ROOT, ep.dir, "bridge/bridge-actions.js")).href);
      const registry = new ActionRegistry();
      const scope = { base: `${ep.urlPrefix}bridge`, network: manifest.networks[0].name };
      await mod.registerActions({ register: (def) => registry.register(scope, def) });
      const registeredNames = [...registry.entries.values()].map((e) => e.name);
      assert.deepEqual(registeredNames, ep.expectedActions);

      // Verify real serveActionBridge() emits nsdeploy-actions-v1 ready, accepts connect, serves catalog & execute
      const listeners = new Map();
      const readyMessages = [];
      const mockParent = {
        postMessage(msg, targetOrigin) {
          readyMessages.push({ msg, targetOrigin });
        },
      };
      const mockWindow = {
        opener: null,
        parent: mockParent,
        top: mockParent,
        addEventListener(type, fn) {
          if (!listeners.has(type)) listeners.set(type, []);
          listeners.get(type).push(fn);
        },
        removeEventListener(type, fn) {
          const list = listeners.get(type);
          if (!list) return;
          const idx = list.indexOf(fn);
          if (idx >= 0) list.splice(idx, 1);
        },
      };

      const prevWindow = globalThis.window;
      const prevLocation = globalThis.location;
      const prevFetch = globalThis.fetch;
      const prevDocument = globalThis.document;
      const channel = new MessageChannel();

      try {
        globalThis.window = mockWindow;
        globalThis.location = new URL(`${ep.urlPrefix}bridge/action-bridge.html`);
        globalThis.document = { body: { append() {}, textContent: "" } };
        globalThis.fetch = async (url) => {
          assert.equal(String(url), `${ep.urlPrefix}bridge/agent-manifest.json`);
          const body = hooks ? manifestRaw : JSON.stringify({ networks: manifest.networks, actions: { version: 1 } });
          return { ok: true, status: 200, json: async () => JSON.parse(body) };
        };

        await serveActionBridge();
        assert.ok(readyMessages.length >= 1, `${ep.dir} must emit ready message immediately`);
        assert.deepEqual(readyMessages[0].msg, { protocol: "nsdeploy-actions-v1", type: "ready" });
        assert.equal(readyMessages[0].targetOrigin, "*");

        // Simulate external caller connecting via MessageChannel
        for (const fn of listeners.get("message") || []) {
          fn({
            source: mockParent,
            origin: "https://rayo-caller.example",
            data: { protocol: "nsdeploy-actions-v1", type: "connect" },
            ports: [channel.port2],
          });
        }

        const callBridge = (payload) =>
          new Promise((resolve, reject) => {
            const onMsg = ({ data }) => {
              if (data?.id !== payload.id) return;
              channel.port1.removeEventListener("message", onMsg);
              resolve(data);
            };
            channel.port1.addEventListener("message", onMsg);
            channel.port1.start();
            channel.port1.postMessage(payload);
            setTimeout(() => reject(new Error("bridge port timeout")), 2000).unref();
          });

        const catalogRes = await callBridge({ id: 1, type: "catalog" });
        assert.equal(catalogRes.ok, true);
        if (hooks) {
          assert.deepEqual(
            catalogRes.value.map((a) => a.name),
            ep.expectedActions
          );
          const execRes = await callBridge({
            id: 2,
            type: "execute",
            name: ep.sampleCall.name,
            args: ep.sampleCall.args,
            requestId: `req-${ep.dir}-1`,
            slyData: {},
          });
          assert.equal(execRes.ok, true);
          ep.checkResult(execRes.value);
        }
      } finally {
        for (const fn of listeners.get("pagehide") || []) fn();
        channel.port1.close();
        channel.port2.close();
        globalThis.window = prevWindow;
        globalThis.location = prevLocation;
        globalThis.fetch = prevFetch;
        globalThis.document = prevDocument;
      }
    }
  } finally {
    hooks?.deregister();
  }
});
