import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  AgenticMeshRuntime,
  RemoteRegistry,
  filterSlyData,
  redactSlyData,
  runMvp6InteropSelfTest,
} from "../src/runtime.mjs";
import { createSiteActionCatalog } from "../docs/js/site-actions.mjs";

const ROOT = path.resolve(fileURLToPath(new URL("../", import.meta.url)));
const CANONICAL_BASE = "https://zoupeng-ai.github.io/agentic-mesh";

async function loadJson(rel) {
  return JSON.parse(await readFile(path.join(ROOT, rel), "utf8"));
}

async function createLocalDiskFetch() {
  const files = {
    [`${CANONICAL_BASE}/agent-manifest.json`]: await loadJson("docs/agent-manifest.json"),
    [`${CANONICAL_BASE}/release_coordinator.network.json`]: await loadJson("docs/release_coordinator.network.json"),
    [`${CANONICAL_BASE}/peers/license-auditor/agent-manifest.json`]: await loadJson("docs/peers/license-auditor/agent-manifest.json"),
    [`${CANONICAL_BASE}/peers/license-auditor/license_auditor.network.json`]: await loadJson("docs/peers/license-auditor/license_auditor.network.json"),
    [`${CANONICAL_BASE}/peers/security-advisory/agent-manifest.json`]: await loadJson("docs/peers/security-advisory/agent-manifest.json"),
    [`${CANONICAL_BASE}/peers/security-advisory/security_advisory.network.json`]: await loadJson("docs/peers/security-advisory/security_advisory.network.json"),
  };
  return async (url) => {
    if (files[url]) {
      return {
        ok: true,
        status: 200,
        headers: new Headers({ "access-control-allow-origin": "*" }),
        json: async () => structuredClone(files[url]),
      };
    }
    return {
      ok: false,
      status: 404,
      headers: new Headers(),
      json: async () => ({}),
      text: async () => "Not Found",
    };
  };
}

test("All 7 official MVP Section 6 interoperability checks pass end-to-end", async () => {
  const manifest = await loadJson("docs/agent-manifest.json");
  const network = await loadJson("docs/release_coordinator.network.json");
  const fetchImpl = await createLocalDiskFetch();
  const siteCatalog = createSiteActionCatalog("copyleft-cve");

  const result = await runMvp6InteropSelfTest({
    manifest,
    network,
    baseUrl: CANONICAL_BASE,
    siteCatalog,
    fetchImpl,
  });

  assert.equal(result.allPassed, true, JSON.stringify(result.checks, null, 2));
  assert.equal(result.passedCount, 7);
  assert.equal(result.totalCount, 7);
});

test("Deterministic runtime returns HOLD on copyleft+CVE bundle and GO on clean MIT bundle", async () => {
  const manifest = await loadJson("docs/agent-manifest.json");
  const network = await loadJson("docs/release_coordinator.network.json");
  const fetchImpl = await createLocalDiskFetch();

  // Case 1: copyleft-cve -> HOLD
  const catalogBad = createSiteActionCatalog("copyleft-cve");
  const rtBad = new AgenticMeshRuntime({
    manifest,
    network,
    baseUrl: CANONICAL_BASE,
    siteCatalog: catalogBad,
    fetchImpl,
    onConsentRequest: async () => "session",
    onActionConfirm: async () => true,
  });
  const badRes = await rtBad.runTurn("Run a full release readiness audit.", {
    slyData: { release_id: "rel-2", secret_token: "nope" },
  });
  assert.equal(badRes.verdict, "HOLD");
  assert.equal(badRes.licenseReport.verdict, "FAIL");
  assert.equal(badRes.securityReport.verdict, "FAIL");
  assert.ok(badRes.answer.includes("CVE-2020-15084"));
  assert.ok(badRes.answer.includes("GPL-3.0-only"));

  // Case 2: clean-mit -> GO
  const catalogGood = createSiteActionCatalog("clean-mit");
  const rtGood = new AgenticMeshRuntime({
    manifest,
    network,
    baseUrl: CANONICAL_BASE,
    siteCatalog: catalogGood,
    fetchImpl,
    onConsentRequest: async () => "session",
    onActionConfirm: async () => true,
  });
  const goodRes = await rtGood.runTurn("Run a full release readiness audit and approve decision.");
  assert.equal(goodRes.verdict, "GO");
  assert.equal(goodRes.decisionReceipt.status, "succeeded");
  assert.equal(catalogGood.getDecisionLog().length, 1);
});

test("Declining consent sends ZERO requests to peer sites and declining write leaves ledger untouched", async () => {
  const manifest = await loadJson("docs/agent-manifest.json");
  const network = await loadJson("docs/release_coordinator.network.json");
  const fetchImpl = await createLocalDiskFetch();
  const siteCatalog = createSiteActionCatalog("clean-mit");

  const rt = new AgenticMeshRuntime({
    manifest,
    network,
    baseUrl: CANONICAL_BASE,
    siteCatalog,
    fetchImpl,
    onConsentRequest: async () => ({ approved: false }),
    onActionConfirm: async () => false,
  });

  const res = await rt.runTurn("Run a full release readiness audit and approve decision.");
  assert.equal(res.networkAuditLog.length, 0);
  assert.equal(res.verdict, "CONDITIONAL");
  assert.equal(res.decisionReceipt.status, "cancelled");
  assert.equal(siteCatalog.getDecisionLog().length, 0);
});

test("Live BYOK mode attaches API key ONLY to active LLM router and NEVER to peer fetches", async () => {
  const manifest = await loadJson("docs/agent-manifest.json");
  const network = await loadJson("docs/release_coordinator.network.json");
  const diskFetch = await createLocalDiskFetch();
  const siteCatalog = createSiteActionCatalog("clean-mit");
  const fakeKey = "sk-live-byok-proof-9876543210abcdef";

  let routerStep = 0;
  const routerRequests = [];
  const peerRequests = [];

  const hybridFetch = async (url, opts = {}) => {
    const auth = new Headers(opts.headers || {}).get("authorization");
    if (url.startsWith("https://mock-router.example/v1/chat/completions")) {
      routerRequests.push({ url, auth });
      routerStep += 1;
      if (routerStep === 1) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            choices: [
              {
                message: {
                  role: "assistant",
                  content: null,
                  tool_calls: [
                    {
                      id: "call_1",
                      type: "function",
                      function: {
                        name: "license_auditor",
                        arguments: JSON.stringify({ request: "Audit clean MIT dependencies" }),
                      },
                    },
                  ],
                },
              },
            ],
          }),
        };
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          choices: [{ message: { role: "assistant", content: "All MIT dependencies verified via peer." } }],
        }),
      };
    }
    peerRequests.push({ url, auth });
    return diskFetch(url, opts);
  };

  const rt = new AgenticMeshRuntime({
    manifest,
    network,
    baseUrl: CANONICAL_BASE,
    siteCatalog,
    fetchImpl: hybridFetch,
    byok: {
      provider: "openai",
      baseUrl: "https://mock-router.example/v1",
      model: "gpt-4.1-mini",
      apiKey: fakeKey,
    },
    onConsentRequest: async () => "session",
  });

  const res = await rt.runTurn("Check licenses via peer.");
  assert.equal(res.verdict, "LIVE_BYOK");
  assert.equal(routerRequests.length, 2);
  assert.ok(routerRequests.every((r) => r.auth === `Bearer ${fakeKey}`));
  assert.ok(peerRequests.length >= 2);
  assert.ok(peerRequests.every((r) => r.auth === null));
});

test("sly_data filtering is deny-by-default and redaction hides all values", () => {
  const priv = { release_id: "r1", secret: "s1", token: "t1" };
  assert.deepEqual(filterSlyData(priv, null), {});
  assert.deepEqual(filterSlyData(priv, []), {});
  assert.deepEqual(filterSlyData(priv, ["release_id"]), { release_id: "r1" });
  assert.deepEqual(redactSlyData(priv), {
    release_id: "<redacted>",
    secret: "<redacted>",
    token: "<redacted>",
  });
});

test("RemoteRegistry enforces cycle detection and depth limits", () => {
  const reg = new RemoteRegistry({ maxDepth: 2 });
  const k1 = RemoteRegistry.keyOf("https://a.example", "net1");
  const k2 = RemoteRegistry.keyOf("https://b.example", "net2");
  assert.throws(() => reg.checkCycleAndDepth([k1, k2], "https://a.example", "net1"), {
    code: "COMPOSITION_CYCLE",
  });
  assert.throws(() => reg.checkCycleAndDepth([k1, k2], "https://c.example", "net3"), {
    code: "COMPOSITION_DEPTH",
  });
});
