# AgenticMesh

> **Open Agentic Web (MVP Profile 0.3) Interconnected Multi-Agent Release Readiness Network, Browser-Native BYOK Runtime, and Community Spec Validator & Topology Inspector.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

**Live Static App (GitHub Pages):** `https://zoupeng-ai.github.io/agentic-mesh/`

AgenticMesh is a two-in-one entry for the **Open Agentic Web Challenge** (Cognizant + MIT Project NANDA + Mozilla.ai + AWS), engineered for strict compliance with [`docs/worldwide_agentic_web_mvp_spec.md`](https://github.com/cognizant-ai-labs/agentic-web/blob/main/docs/worldwide_agentic_web_mvp_spec.md) (**MVP Profile 0.3**):

1. **A Real Interconnected 3-Site Open Agentic Web Mesh (Developer Supply-Chain & Release Readiness):**
   - **Caller Site (`docs/`):** Publishes `agent-manifest.json`, `release_coordinator.network.json`, `links.json`, `agent-mcp.json`, `.well-known/nsdeploy.json`, `.well-known/nsdeploy-agent.json`, `.well-known/agent-card.json`, and `bridge/action-bridge.html`.
   - **Peer Site #1 (`docs/peers/license-auditor/`):** Independently published `license_auditor` Open Agentic Website (`license_auditor_front` -> `spdx_policy_checker`) auditing SPDX license compatibility and copyleft obligations.
   - **Peer Site #2 (`docs/peers/security-advisory/`):** Independently published `security_advisory` Open Agentic Website (`security_advisory_front` -> `cve_triage_analyst` + restricted MCP tool allowlist) triaging CVEs and supply-chain typosquatting.
   - **Zero-Install Browser Runtime:** Runs all three agent networks directly inside the visitor's browser with explicit per-hop consent cards, user-owned write confirmation for irreversible release sign-offs, deny-by-default `sly_data` private-context filtering, **BYOK** (Mozilla Otari, OpenAI, Anthropic, Google Gemini, OpenRouter, Ollama), and a **1-click Zero-Key Offline Deterministic Simulation Mode**.

2. **Reusable Community Tool — Open Agentic Web Spec Validator & Topology Inspector (Web UI + CLI + ES Module):**
   - Validates any `agent-manifest.json`, resolved Neuro SAN `.network.json`, `links.json`, or live HTTPS peer network URL against every normative check in MVP Profile 0.3.
   - Detects missing fields, duplicate/unreachable agents, unresolved HOCON `include`/`${...}`/`demo_mode`, internal & cross-site composition cycles, unsafe schemes & SSRF hosts, BYOK secret leaks, `peer_policy` gaps, wildcard `sly_data` forwarding, and malformed MCP descriptors.
   - Generates a compliance score (0–100), self-contained SVG compliance badge, machine-readable JSON audit report, and clickable inline SVG topology & trust-boundary graph.

---

## Architecture

```
+------------------------------------------------------------------------------+
|  Caller Browser Origin (Static GitHub Pages / Zero Backend / Zero CDN)       |
|                                                                              |
|  [release_coordinator_front] ---> [release_planner]                          |
|       |         |                                                            |
|       |         +--> Local Site Actions (MVP §3.1):                          |
|       |                - website_get_release_bundle      (read)              |
|       |                - website_analyze_dependencies    (read)              |
|       |                - website_record_release_decision (irreversible + UI) |
|       |                                                                      |
|  =====|====== CONSENT, ORIGIN POLICY & SLY_DATA BOUNDARY (MVP §3.2 & §5) === |
|       |       (sly_data: allow [release_id] ONLY; BYOK key -> router ONLY)   |
|       v                                                                      |
|  Peer Site #1: .../peers/license-auditor/license_auditor                     |
|    -> fetches agent-manifest.json -> exact match -> runs locally in browser  |
|    -> [license_auditor_front] -> [spdx_policy_checker]                       |
|                                                                              |
|  Peer Site #2: .../peers/security-advisory/security_advisory                 |
|    -> fetches agent-manifest.json -> exact match -> runs locally in browser  |
|    -> [security_advisory_front] -> [cve_triage_analyst]                      |
|    -> per-hop consent -> Restricted MCP Advisory Tools [lookup_cve, ...]     |
+------------------------------------------------------------------------------+
```

---

## Quick Start

Requires **Node.js >= 22** (zero `npm install` dependencies needed!).

### 1. Run the Local Static Site
```bash
npm run serve
# Opens CORS-enabled static server at http://127.0.0.1:8080/
```

### 2. Validate Any Open Agentic Website via CLI
```bash
# Validate AgenticMesh root site (manifest + resolved network + links.json)
node src/cli.mjs validate docs/agent-manifest.json

# Validate sibling peer agent sites
npm run validate:peers

# Validate any live Open Agentic Web peer URL or manifest URL
node src/cli.mjs validate https://zoupeng-ai.github.io/agentic-mesh/release_coordinator

# Export JSON report, SVG compliance badge, and interactive SVG topology graph
node src/cli.mjs validate docs/agent-manifest.json --json --badge badge.svg --topology topology.svg
```

### 3. Use as a Zero-Dependency ES Module
```js
import { validateBundle, validateRemoteUrl } from "./src/validator.mjs";
import { buildTopologyModel, renderTopologySvg } from "./src/topology.mjs";
```

### 4. Run Automated Tests (19 Tests)
```bash
npm test
```

---

## MVP Profile 0.3 Compliance Matrix

| Spec Section | Requirement | How AgenticMesh Complies |
| --- | --- | --- |
| **§2 / §2.1** | Portable Neuro SAN HOCON/JSON data model | Resolved `.network.json` files validated against both AgenticMesh's validator and upstream `cognizant-ai-labs/agentic-web` `validation.gen.mjs` (0 errors). |
| **§3.1** | Browser execution, grounded local site actions, write confirmation, bounded execution | `docs/js/runtime.mjs` + `docs/js/site-actions.mjs` validate JSON Schema arguments, enforce `maxSteps`/`maxDepth`/`maxRemoteCalls`/`timeoutMs`, and gate irreversible actions behind user confirmation with bound receipts. |
| **§3.2** | Cross-URL peer resolution via `agent-manifest.json` + local instantiation | Resolves `.../peers/license-auditor/license_auditor` -> exact `name` lookup -> validates before execution -> runs locally in caller's browser. |
| **§3.3 / §3.4** | Static public files (`agent-manifest.json`, `<net>.network.json`, `links.json`, `.well-known/`) + CORS | Published statically under `docs/` with zero server backend and optional A2A `/.well-known/agent-card.json`. |
| **§4** | Pluggable inference & BYOK isolation | Supports Otari, OpenAI, Anthropic (`anthropic-dangerous-direct-browser-access`), Gemini, OpenRouter, Ollama + zero-key Offline Simulation. Audited fetch wrapper strips credentials from all peer fetches. |
| **§5** | Security & Privacy (consent before contact, deny-by-default `sly_data`, fail closed, observable execution) | Inline consent cards before peer/MCP contact; explicit `allow.to_downstream.sly_data: ["release_id"]` strips secrets; live Execution Trace & Network Key Audit log. |
| **§6** | All 7 MVP Interoperability Checks | Built-in 1-click **MVP §6 Interoperability Self-Test** runs all 7 checks live in the browser and in `test/runtime.test.mjs`. |

---

## License

MIT — see [LICENSE](./LICENSE).
