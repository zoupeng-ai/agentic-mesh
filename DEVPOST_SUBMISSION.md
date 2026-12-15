# Devpost Submission Draft — AgenticMesh

## Project Title
**AgenticMesh — Interconnected Open Agentic Web Release Readiness Network & MVP 0.3 Compliance Studio**

## Tagline (<= 140 chars)
Zero-install multi-site Open Agentic Web release-audit mesh + browser BYOK runtime + community MVP 0.3 spec validator & topology inspector.

## Links
- **Official Open Agentic Web Directory Listing (TRIPLE-MERGED):** https://github.com/cognizant-ai-labs/agentic-web/pull/237 (MERGED into `docs/agentic_websites.md` alongside federated peers **ContractLens** PR https://github.com/cognizant-ai-labs/agentic-web/pull/238 and **FlightRights** PR https://github.com/cognizant-ai-labs/agentic-web/pull/239, approved & merged by `ofrancon` on `2026-12-16`, merge commit `6b341e3499ef17f37aac5b4e4e17bab3042df972`)
- **Architecture Diagram (Zero-External-Asset SVG):** `docs/architecture.svg` (`https://zoupeng-ai.github.io/agentic-mesh/architecture.svg`)
- **1-Command Judge Verification:** `npm run judge:verify`
- **Live Demo (GitHub Pages):** `https://zoupeng-ai.github.io/agentic-mesh/`
- **GitHub Repository:** `https://github.com/zoupeng-ai/agentic-mesh`
- **Root Agent Manifest:** `https://zoupeng-ai.github.io/agentic-mesh/agent-manifest.json`
- **Peer #1 (License Auditor):** `https://zoupeng-ai.github.io/agentic-mesh/peers/license-auditor/agent-manifest.json`
- **Peer #2 (Security Advisory):** `https://zoupeng-ai.github.io/agentic-mesh/peers/security-advisory/agent-manifest.json`
- **Federated Cross-Origin Peer (ContractLens — Live Bidirectional ActionBridge):** `https://zoupeng-ai.github.io/contractlens/`

---

## Inspiration
Software release managers and open-source maintainers constantly stitch together disconnected tools before cutting a release: checking `package.json` dependencies, auditing SPDX license compatibility (e.g., catching an accidental `GPL-3.0-only` transitive dependency in an MIT/Apache project), and triaging CVEs or npm typosquatting attacks. Today, automating this across specialist tools requires brittle CI tokens, centralized SaaS SaaS custody of credentials, or server-side agent frameworks.

The **Worldwide Agentic Web MVP Profile 0.3** unlocks a fundamentally better model: independent specialist teams can publish declarative, portable agent networks on ordinary HTTPS static hosting, and a developer's browser can compose them on demand—under explicit user consent, with deny-by-default private context (`sly_data`), and with **Bring-Your-Own-Key (BYOK)** inference where the publisher pays $0 and never sees the user's API key.

While building our own compliant 3-site agentic mesh, we realized every builder in the Open Agentic Web ecosystem also needs a fast, browser-native **Spec Validator & Trust-Boundary Topology Inspector** to catch cycle bugs, secret leaks, SSRF risks, and `agent-manifest.json` mismatches before publishing. So we built both together in **AgenticMesh**.

## What It Does
AgenticMesh is a zero-install, zero-backend, zero-CDN static web application (plus Node.js CLI) with four integrated workspaces:

1. **Live Multi-Agent Mesh (3 Interconnected Open Agentic Websites):**
   - **Release Coordinator (`release_coordinator`):** Front agent inspects local release bundles via registered site actions (`get_release_bundle`, `analyze_dependencies`, `record_release_decision`), delegates SPDX checks to the **License Auditor** peer site and CVE/typosquat checks to the **Security Advisory** peer site, synthesizes a Go/Conditional/Hold verdict via internal sub-agent `release_planner`, and requests explicit user confirmation before recording an irreversible release decision receipt.
   - **Explicit Per-Hop Consent & Trust Proof:** Before any peer `agent-manifest.json` or MCP server is contacted, the runtime renders an inline Consent Card showing destination origin, peer network name, and a <=140-character preview of the delegated request. A live **Observable Execution Trace** and **Network & BYOK Key Audit Table** prove that `maintainer_token` and `org_billing_id` are stripped by deny-by-default `sly_data` rules (only `release_id` crosses downstream) and that `Authorization` headers are NEVER sent to peer sites.
   - **1-Click Zero-Key Offline Simulation + Live BYOK:** Judges can run full multi-site audits immediately with zero API key, or switch to **Mozilla Otari**, **OpenAI**, **Anthropic**, **Google Gemini**, **OpenRouter**, or **Ollama**.

2. **Open Agentic Web Spec Validator Studio (Browser + CLI):**
   - Paste any `agent-manifest.json`, resolved Neuro SAN `.network.json`, `links.json`, or enter a live HTTPS URL (or run `node src/cli.mjs validate <file-or-url>`).
   - Audits compliance across MVP Profile 0.3 §2–§5 (required manifest fields, front agent parity, unresolved HOCON `include`/`${...}`/`demo_mode`, duplicate/unreachable agents, internal & cross-site composition cycles, HTTPS/SSRF URL hygiene, leaked BYOK keys, `peer_policy` enforcement, wildcard `sly_data` warnings, and MCP tool allowlists).
   - Generates a 0–100 Compliance Score, copyable inline SVG badge, and downloadable JSON report.

3. **Interactive Topology & Trust-Boundary Inspector:**
   - Renders a deterministic inline SVG graph separating the **Caller Browser Origin** from **Linked Peer Sites & MCP Capabilities** across an explicit **Consent & `sly_data` Boundary**. Clicking any node opens its schema, tools, and spec role.

4. **BYOK Settings & 1-Click MVP Section 6 Interoperability Self-Test:**
   - Executes all 7 official checks from `worldwide_agentic_web_mvp_spec.md` Section 6 live inside the browser and reports live PASS/FAIL evidence.

## How We Built It
- Read the complete official `cognizant-ai-labs/agentic-web` repository (`docs/worldwide_agentic_web_mvp_spec.md` MVP Profile 0.3, `docs/quickstart.md`, `docs/providers/providers.md`, `skills/agentify-website/scripts/build_network.mjs`, `validation.gen.mjs`, `graph.gen.mjs`, `sly_data.gen.mjs`, and `remote.js`).
- Implemented zero-dependency standard ES modules shared seamlessly between the static GitHub Pages browser app (`docs/js/`) and the Node.js CLI/library (`src/`).
- Cross-verified all three published `.network.json` artifacts directly against the official upstream `validation.gen.mjs` (0 errors) alongside 19 automated unit/integration tests via `node --test`.

## Challenges We Ran Into
- **Exact Spec Fidelity Across Static Hosting:** Matching official `RemoteRegistry.peerOf` path-segment parsing, exact network name matching (fail-closed), `nsdeploy-link/v1` / `nsdeploy-agent-mcp/v1` `.well-known` discovery parity, and `anthropic-dangerous-direct-browser-access` headers without needing any build bundler or backend proxy.
- **Demonstrating Real Security Invariants Visually:** Ensuring visitors can see—not just read about—`sly_data` field stripping, zero-request consent declines, and audited `authHeaderSent: false` peer fetches in real time.

## Accomplishments That We're Proud Of
- **Officially Merged in Cognizant AI Labs Open Agentic Web Directory (Triple-Merged Triad `#237` / `#238` / `#239`):**
  | Peer Site | Official Directory PR | Status | Merge Evidence |
  | :--- | :--- | :---: | :--- |
  | **AgenticMesh** | `cognizant-ai-labs/agentic-web#237` | **MERGED** | Listed in `docs/agentic_websites.md` (`validation.gen.mjs` 0 errors) |
  | **ContractLens** | `cognizant-ai-labs/agentic-web#238` | **MERGED** | Listed in `docs/agentic_websites.md` (`check_partner.mjs` OK) |
  | **FlightRights** | `cognizant-ai-labs/agentic-web#239` | **MERGED** | Approved & merged by `ofrancon` (`2026-12-16`, commit `6b341e3499ef17f37aac5b4e4e17bab3042df972`) |
- **1-Command Judge Verification (`npm run judge:verify`):** Runs full automated unit/federation tests, MVP Profile 0.3 manifest & peer validators, `.nojekyll` / `.well-known/*` / `docs/architecture.svg` integrity checks, and zero-CDN / zero-workflow hygiene audits.
- **True Live Bidirectional Cross-Origin Federation (`AgenticMesh` ↔ `ContractLens`):** Click **"Cross-Origin Legal Check via ContractLens"** inside AgenticMesh to trigger an explicit Visitor Consent Card and invoke ContractLens's read-only `ActionBridge` (`audit_clause_text`), or click **"Cross-Origin Peer Spec Check via AgenticMesh"** inside ContractLens to run AgenticMesh's live `validate_manifest_spec` over `postMessage` — zero silent egress, strict origin allowlists, and `sly_data: []` isolation.
- **22/22 Passing Automated Tests** covering all 7 official MVP §6 interoperability checks, bidirectional ActionBridge consent/origin/envelope security, validator edge cases, BYOK router isolation, and CLI exit codes.
- **Reusable Community Utility:** Any participant in the Open Agentic Web Challenge can immediately validate their own project's manifest/network JSON and generate a compliance badge + topology diagram in their browser or CI.

## What's Next for AgenticMesh
- Adding a GitHub Action / pre-commit wrapper around `agentic-mesh validate` for open-source maintainers publishing agentic websites.
- Expanding cross-site action bridge support (`bridge/bridge-actions.js`) and SRI integrity digest verification for optional Web Worker coded-tool bundles.
- Adding live OSV.dev CORS advisory queries alongside offline deterministic fixtures.
