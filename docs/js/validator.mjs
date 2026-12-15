/**
 * Open Agentic Web (Worldwide Agentic Web MVP Profile 0.3) Spec Validator
 *
 * Implements normative and best-practice checks derived directly from:
 *   - docs/worldwide_agentic_web_mvp_spec.md (MVP Profile 0.3, 18 Nov 2026)
 *   - Neuro SAN Agent Network HOCON / JSON portable data model
 *   - nsDeploy reference browser runtime validation rules
 *
 * Zero external dependencies — runs identically in browsers and Node.js >= 22.
 */

export const SPEC_VERSION = "MVP Profile 0.3";
export const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

const SECRET_PATTERNS = [
  { name: "OpenAI/OpenRouter/Anthropic API key", regex: /\bsk-(?:proj-|ant-|or-v1-|live-|test-)?[A-Za-z0-9_-]{16,}\b/ },
  { name: "Otari API key", regex: /\botk_v\d+_[A-Za-z0-9_-]{12,}\b/ },
  { name: "Google API key", regex: /\bAIza[0-9A-Za-z_-]{30,}\b/ },
  { name: "GitHub token", regex: /\bgh[pousr]_[A-Za-z0-9]{24,}\b/ },
  { name: "Bearer token literal", regex: /Bearer\s+[A-Za-z0-9._-]{20,}/i },
  { name: "Query-embedded credential", regex: /[?&](?:api_?key|token|secret|access_token)=[^&\s]{6,}/i },
];

const PLACEHOLDER_REGEX = /<(?:Site name|[a-z]+(?:_[a-z]+)+)>/;

export function safeToolName(raw) {
  return String(raw || "")
    .replace(/[^A-Za-z0-9_]/g, "_")
    .replace(/^_+/, "")
    .replace(/_+/g, "_")
    .slice(0, 64) || "tool";
}

export function isExternalAgentRef(ref) {
  return typeof ref === "string" && (ref.startsWith("http://") || ref.startsWith("https://") || ref.startsWith("/"));
}

export function isMcpRef(ref) {
  if (ref && typeof ref === "object" && typeof ref.url === "string") {
    return true;
  }
  if (typeof ref !== "string") return false;
  if (!ref.startsWith("http://") && !ref.startsWith("https://")) return false;
  const lowered = ref.toLowerCase();
  return (
    lowered.includes("/mcp/") ||
    lowered.endsWith("/mcp") ||
    lowered.includes("//mcp.") ||
    lowered.includes(".mcp.")
  );
}

export function isSiteActionAgent(entry) {
  return (
    entry !== null &&
    typeof entry === "object" &&
    typeof entry.toolbox === "string" &&
    !(entry.args && entry.args.url) &&
    !entry.class
  );
}

export function findFrontMan(config) {
  const tools = config && Array.isArray(config.tools) ? config.tools : null;
  if (!tools || tools.length === 0) return null;
  for (const agent of tools) {
    if (agent && typeof agent === "object" && agent.instructions && !agent.class && !agent.toolbox) {
      return agent.name ?? null;
    }
  }
  return tools[0]?.name ?? null;
}

export function agentNames(config) {
  const tools = config && Array.isArray(config.tools) ? config.tools : [];
  return tools
    .filter((entry) => entry && typeof entry === "object" && typeof entry.name === "string")
    .map((entry) => entry.name);
}

export function getAgentSpec(config, name) {
  const tools = config && Array.isArray(config.tools) ? config.tools : [];
  for (const entry of tools) {
    if (entry && typeof entry === "object" && entry.name === name) {
      return entry;
    }
  }
  return null;
}

export function classifyTool(config, ref) {
  if (ref && typeof ref === "object") {
    return "mcp";
  }
  if (typeof ref !== "string") {
    return "invalid";
  }
  if (isMcpRef(ref)) {
    return "mcp";
  }
  const names = agentNames(config);
  if (isExternalAgentRef(ref) && !names.includes(ref)) {
    return "remote";
  }
  const spec = getAgentSpec(config, ref);
  if (!spec) {
    return "missing";
  }
  if (spec.class) {
    return "coded";
  }
  if (spec.toolbox) {
    return "toolbox";
  }
  return "agent";
}

export function parsePeerReference(ref, baseUrl = "https://example.invalid") {
  const normalizedBase = baseUrl.endsWith("/") ? baseUrl : `${baseUrl}/`;
  const target = new URL(ref, normalizedBase);
  const folder = new URL("./", target).href.replace(/\/$/, "");
  const segments = target.pathname.split("/").filter(Boolean);
  const rawSegment = segments.length ? segments[segments.length - 1] : undefined;
  let networkName = rawSegment;
  if (rawSegment !== undefined) {
    try {
      networkName = decodeURIComponent(rawSegment);
    } catch {
      networkName = rawSegment;
    }
  }
  return {
    url: target.href,
    origin: target.origin,
    folder,
    manifestUrl: `${folder}/agent-manifest.json`,
    networkName,
    key: `${folder}::${networkName || ""}`,
  };
}

export function isPrivateOrMetadataHost(hostname) {
  const host = String(hostname || "").toLowerCase().replace(/^\[|\]$/g, "");
  if (host === "0.0.0.0" || host === "metadata.google.internal") return true;
  if (host.startsWith("169.254.")) return true; // Cloud metadata / link-local
  if (host.startsWith("10.")) return true;
  if (host.startsWith("192.168.")) return true;
  const m172 = host.match(/^172\.(\d+)\./);
  if (m172) {
    const second = Number(m172[1]);
    if (second >= 16 && second <= 31) return true;
  }
  if (/^(?:fc|fd|fe80:)/i.test(host)) return true;
  return false;
}

export function checkUrlSecurity(rawUrl, { allowLoopbackHttp = true, allowRelative = false } = {}) {
  const value = String(rawUrl || "").trim();
  if (!value) {
    return { ok: false, reason: "URL is empty.", code: "EMPTY_URL" };
  }
  if (/^(?:javascript|data|vbscript|file|blob):/i.test(value)) {
    return { ok: false, reason: `Unsafe URL scheme in "${value}". Only https:// (or loopback http://) is permitted.`, code: "UNSAFE_SCHEME" };
  }
  if (allowRelative && (value.startsWith("./") || value.startsWith("../") || (!value.includes("://") && !value.startsWith("/")))) {
    if (value.includes("..")) {
      return { ok: true, warning: `Relative path "${value}" traverses parent directories ("..").`, relative: true };
    }
    return { ok: true, relative: true };
  }
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    return { ok: false, reason: `Malformed URL "${value}".`, code: "MALFORMED_URL" };
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return { ok: false, reason: `Unsupported protocol "${parsed.protocol}" in "${value}".`, code: "UNSAFE_SCHEME" };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, reason: `URL "${value}" embeds credentials in userinfo.`, code: "EMBEDDED_CREDENTIAL" };
  }
  if (isPrivateOrMetadataHost(parsed.hostname)) {
    return {
      ok: false,
      reason: `URL "${value}" targets a private/link-local/metadata host (${parsed.hostname}), violating SSRF hygiene.`,
      code: "SSRF_HOST",
    };
  }
  const isLoopback = LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());
  if (parsed.protocol === "http:" && !(allowLoopbackHttp && isLoopback)) {
    return {
      ok: false,
      reason: `URL "${value}" uses plaintext http:// on a non-loopback host. MVP §3.2 requires HTTPS in production.`,
      code: "INSECURE_HTTP",
    };
  }
  return {
    ok: true,
    url: parsed,
    origin: parsed.origin,
    isLoopback,
  };
}

export function scanForSecrets(value, pathPrefix = "$", findings = []) {
  if (typeof value === "string") {
    for (const pattern of SECRET_PATTERNS) {
      if (pattern.regex.test(value)) {
        findings.push({
          path: pathPrefix,
          secretType: pattern.name,
        });
      }
    }
  } else if (Array.isArray(value)) {
    value.forEach((item, idx) => scanForSecrets(item, `${pathPrefix}[${idx}]`, findings));
  } else if (value && typeof value === "object") {
    for (const [key, item] of Object.entries(value)) {
      if (/^(?:api_?key|secret|password|authorization|bearer_?token)$/i.test(key) && typeof item === "string" && item.trim().length > 0) {
        findings.push({
          path: `${pathPrefix}.${key}`,
          secretType: `Sensitive field "${key}" contains a non-empty value`,
        });
      }
      scanForSecrets(item, `${pathPrefix}.${key}`, findings);
    }
  }
  return findings;
}

function scanForPlaceholders(value, where, findings) {
  if (typeof value === "string") {
    const match = value.match(PLACEHOLDER_REGEX);
    if (match) {
      findings.push({
        severity: "error",
        section: "MVP §3.3",
        code: "UNFILLED_PLACEHOLDER",
        path: where,
        message: `Unfilled template placeholder ${match[0]} found.`,
      });
    }
    if (/\bTODO\b/.test(value)) {
      findings.push({
        severity: "warning",
        section: "MVP §3.3",
        code: "TODO_MARKER",
        path: where,
        message: `TODO marker left in "${value.trim().slice(0, 60)}".`,
      });
    }
  } else if (Array.isArray(value)) {
    value.forEach((item, idx) => scanForPlaceholders(item, `${where}[${idx}]`, findings));
  } else if (value && typeof value === "object") {
    for (const [key, item] of Object.entries(value)) {
      scanForPlaceholders(item, `${where}.${key}`, findings);
    }
  }
}

function expandReplacementStrings(config) {
  const strings = config?.commondefs?.replacement_strings;
  if (!strings || typeof strings !== "object") return config;
  const expand = (text) => {
    if (typeof text !== "string") return text;
    let out = text;
    for (const [k, v] of Object.entries(strings)) {
      out = out.replaceAll(`{${k}}`, String(v));
    }
    return out;
  };
  const cloned = structuredClone(config);
  if (Array.isArray(cloned.tools)) {
    for (const entry of cloned.tools) {
      if (entry && typeof entry.instructions === "string") {
        entry.instructions = expand(entry.instructions);
      }
    }
  }
  return cloned;
}

/**
 * Validate an agent-manifest.json object against Worldwide Agentic Web MVP Profile 0.3.
 */
export function validateManifest(manifest, options = {}) {
  const findings = [];
  const add = (severity, section, code, path, message) => {
    findings.push({ severity, section, code, path, message });
  };

  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    add("error", "MVP §3.3", "MANIFEST_NOT_OBJECT", "$", "agent-manifest.json must be a JSON object.");
    return { valid: false, findings };
  }

  // Secret scan (MVP §4 Credential handling)
  for (const leak of scanForSecrets(manifest, "manifest")) {
    add(
      "error",
      "MVP §4",
      "SECRET_IN_MANIFEST",
      leak.path,
      `Potential credential or API key leaked in public manifest (${leak.secretType}). Keys must remain in the visitor's browser only.`
    );
  }

  scanForPlaceholders(manifest, "manifest", findings);

  // Required networks array
  if (!Array.isArray(manifest.networks) || manifest.networks.length === 0) {
    add("error", "MVP §3.3", "MISSING_NETWORKS", "manifest.networks", "Manifest must declare a non-empty 'networks' array.");
  } else {
    const seenNames = new Set();
    manifest.networks.forEach((net, idx) => {
      const p = `manifest.networks[${idx}]`;
      if (!net || typeof net !== "object") {
        add("error", "MVP §3.3", "INVALID_NETWORK_ENTRY", p, "Each network entry must be an object.");
        return;
      }
      if (typeof net.name !== "string" || !net.name.trim()) {
        add("error", "MVP §3.3", "MISSING_NETWORK_NAME", `${p}.name`, "Network entry must have a non-empty 'name'.");
      } else if (seenNames.has(net.name)) {
        add("error", "MVP §3.3", "DUPLICATE_NETWORK_NAME", `${p}.name`, `Duplicate network name "${net.name}" in manifest.`);
      } else {
        seenNames.add(net.name);
      }
      if (typeof net.front_man !== "string" || !net.front_man.trim()) {
        add("error", "MVP §3.3", "MISSING_FRONT_MAN", `${p}.front_man`, "Network entry must declare 'front_man'.");
      }
      if (typeof net.hocon !== "string" || !net.hocon.trim()) {
        add("error", "MVP §3.3", "MISSING_HOCON_PATH", `${p}.hocon`, "Network entry must declare 'hocon' pointing to the resolved network JSON.");
      } else {
        const check = checkUrlSecurity(net.hocon, { allowLoopbackHttp: true, allowRelative: true });
        if (!check.ok) {
          add("error", "MVP §3.2", check.code, `${p}.hocon`, check.reason);
        } else if (check.warning) {
          add("warning", "MVP §3.2", "RELATIVE_TRAVERSAL", `${p}.hocon`, check.warning);
        }
      }
      if (typeof net.description !== "string" || !net.description.trim()) {
        add("warning", "MVP §2.1", "MISSING_NETWORK_DESC", `${p}.description`, "Network entry should include a human-readable 'description'.");
      }
    });
  }

  // LLM Router & BYOK metadata (MVP §4)
  if (!manifest.llm_router || typeof manifest.llm_router !== "object") {
    add("warning", "MVP §4", "MISSING_LLM_ROUTER", "manifest.llm_router", "Top-site manifest should declare 'llm_router' with base_url and/or byok_router.");
  } else {
    const router = manifest.llm_router;
    if (router.base_url) {
      const check = checkUrlSecurity(router.base_url, { allowLoopbackHttp: true });
      if (!check.ok) {
        add("error", "MVP §4", check.code, "manifest.llm_router.base_url", check.reason);
      }
    }
    if (router.byok_router) {
      const check = checkUrlSecurity(router.byok_router, { allowLoopbackHttp: true });
      if (!check.ok) {
        add("error", "MVP §4", check.code, "manifest.llm_router.byok_router", check.reason);
      }
    } else if (manifest.deployment?.direct_byok !== false) {
      add("warning", "MVP §4", "MISSING_BYOK_ROUTER", "manifest.llm_router.byok_router", "Declare 'llm_router.byok_router' so visitors can use Bring-Your-Own-Key inference.");
    }
    if (router.publisher_funded === true && router.mock !== true && router.base_url && router.byok_router) {
      try {
        if (new URL(router.base_url).href === new URL(router.byok_router).href) {
          add(
            "error",
            "MVP §4",
            "BYOK_PROXY_CONFLATION",
            "manifest.llm_router.byok_router",
            "byok_router must differ from publisher_funded base_url so visitor API keys are never sent to the publisher's proxy."
          );
        }
      } catch {
        // Already reported above
      }
    }
  }

  // Peer policy & allowed_peers (MVP §3.3 & §5)
  const peerPolicy = manifest.peer_policy || manifest.web_policy;
  if (!peerPolicy || typeof peerPolicy !== "object") {
    add("warning", "MVP §3.3", "MISSING_PEER_POLICY", "manifest.peer_policy", "Manifest should declare 'peer_policy' (recommended mode: \"closed\").");
  } else {
    if (!["closed", "open"].includes(peerPolicy.mode)) {
      add("error", "MVP §3.3", "INVALID_PEER_POLICY_MODE", "manifest.peer_policy.mode", `peer_policy.mode must be "closed" or "open", got "${peerPolicy.mode}".`);
    } else if (peerPolicy.mode === "open") {
      add("warning", "MVP §5", "OPEN_PEER_POLICY", "manifest.peer_policy.mode", 'peer_policy.mode is "open". Prefer "closed" with explicit allowed_peers for least-privilege origin control.');
    }
  }

  const allowedOrigins = new Set();
  if (Array.isArray(manifest.allowed_peers)) {
    manifest.allowed_peers.forEach((entry, idx) => {
      const p = `manifest.allowed_peers[${idx}]`;
      const check = checkUrlSecurity(entry, { allowLoopbackHttp: true });
      if (!check.ok) {
        add("error", "MVP §3.3", check.code, p, check.reason);
      } else {
        if (check.origin !== entry) {
          add("warning", "MVP §3.3", "ALLOWED_PEER_NOT_ORIGIN", p, `allowed_peers entry "${entry}" should be an exact origin ("${check.origin}") without path or trailing slash.`);
        }
        allowedOrigins.add(check.origin);
      }
    });
  }

  // Conflict between allowed_peers and deny_origins
  if (Array.isArray(peerPolicy?.deny_origins)) {
    for (const denied of peerPolicy.deny_origins) {
      if (allowedOrigins.has(denied)) {
        add("warning", "MVP §5", "PEER_POLICY_CONFLICT", "manifest.peer_policy.deny_origins", `Origin "${denied}" appears in both allowed_peers and deny_origins.`);
      }
    }
  }

  // Optional coded-tool bundle SRI check (MVP §5 Optional peer code)
  if (manifest.coded_tools && typeof manifest.coded_tools === "object") {
    if (manifest.coded_tools.bundle && !manifest.coded_tools.integrity) {
      add("warning", "MVP §5", "CODED_TOOL_NO_SRI", "manifest.coded_tools.integrity", "Coded-tool bundle lacks an SRI 'integrity' digest (e.g. sha384-...). Supplying SRI lets callers verify bundle integrity before Web Worker execution.");
    }
  }

  // Discovery metadata consistency (linking + agent_mcp)
  if (manifest.linking && typeof manifest.linking === "object") {
    const protoMatch = String(manifest.linking.protocol || "").match(/^([a-z][a-z0-9-]*)-link\/v1$/);
    if (!protoMatch) {
      add("warning", "MVP §3.3", "LINKING_PROTOCOL_FORMAT", "manifest.linking.protocol", 'linking.protocol should follow "<protocol>-link/v1" (e.g. "nsdeploy-link/v1").');
    } else if (manifest.agent_mcp?.protocol) {
      const expectedMcp = `${protoMatch[1]}-agent-mcp/v1`;
      if (manifest.agent_mcp.protocol !== expectedMcp) {
        add("error", "MVP §3.3", "PROTOCOL_MISMATCH", "manifest.agent_mcp.protocol", `agent_mcp.protocol "${manifest.agent_mcp.protocol}" does not match "${expectedMcp}".`);
      }
    }
    const exportsList = Array.isArray(manifest.linking.exports) ? manifest.linking.exports : [];
    const exportedNames = new Set(exportsList.map((e) => e?.network));
    for (const net of Array.isArray(manifest.networks) ? manifest.networks : []) {
      if (net?.name && !exportedNames.has(net.name)) {
        add("warning", "MVP §3.3", "UNEXPORTED_NETWORK", "manifest.linking.exports", `Network "${net.name}" is not listed in linking.exports.`);
      }
    }
  }

  // Local site actions checks (MVP §3.1)
  if (manifest.actions && typeof manifest.actions === "object") {
    if (manifest.actions.version !== 1) {
      add("error", "MVP §3.1", "ACTIONS_VERSION", "manifest.actions.version", "actions.version must be 1.");
    }
    if (!manifest.actions.module && !(Array.isArray(manifest.actions.modules) && manifest.actions.modules.length > 0)) {
      add("error", "MVP §3.1", "ACTIONS_MISSING_MODULE", "manifest.actions.module", "actions.module is required when actions are declared.");
    }
    if (!manifest.actions.bridge) {
      add("warning", "MVP §3.4", "ACTIONS_MISSING_BRIDGE", "manifest.actions.bridge", 'actions.bridge is recommended (e.g. "./bridge/action-bridge.html") so peer callers do not stall waiting for bridge discovery.');
    }
  }

  const hasErrors = findings.some((f) => f.severity === "error");
  return { valid: !hasErrors, findings, allowedOrigins };
}

/**
 * Detect directed cycles inside a network's internal agent graph.
 */
export function detectInternalCycles(config) {
  const agents = Array.isArray(config?.tools) ? config.tools : [];
  const adj = new Map();
  const names = new Set();
  for (const agent of agents) {
    if (agent && typeof agent.name === "string") {
      names.add(agent.name);
      adj.set(agent.name, []);
    }
  }
  for (const agent of agents) {
    if (!agent || typeof agent.name !== "string" || !Array.isArray(agent.tools)) continue;
    for (const ref of agent.tools) {
      if (typeof ref === "string" && names.has(ref)) {
        adj.get(agent.name).push(ref);
      }
    }
  }

  const cycles = [];
  const state = new Map(); // 0=unvisited, 1=visiting, 2=done
  const stack = [];

  const dfs = (node) => {
    state.set(node, 1);
    stack.push(node);
    for (const next of adj.get(node) || []) {
      const st = state.get(next) || 0;
      if (st === 1) {
        const idx = stack.indexOf(next);
        cycles.push([...stack.slice(idx), next]);
      } else if (st === 0) {
        dfs(next);
      }
    }
    stack.pop();
    state.set(node, 2);
  };

  for (const name of names) {
    if ((state.get(name) || 0) === 0) {
      dfs(name);
    }
  }
  return cycles;
}

/**
 * Validate a resolved Neuro SAN Agent Network JSON document against MVP Profile 0.3.
 */
export function validateNetwork(rawConfig, options = {}) {
  const { manifest = null, baseUrl = "https://zoupeng-ai.github.io/agentic-mesh" } = options;
  const findings = [];
  const add = (severity, section, code, path, message) => {
    findings.push({ severity, section, code, path, message });
  };

  if (!rawConfig || typeof rawConfig !== "object" || Array.isArray(rawConfig)) {
    add("error", "MVP §2", "NETWORK_NOT_OBJECT", "$", "Resolved network definition must be a JSON object.");
    return { valid: false, findings, frontMan: null, externalPeers: [], mcpServers: [], internalCycles: [] };
  }

  // Secret scan (MVP §4)
  for (const leak of scanForSecrets(rawConfig, "network")) {
    add(
      "error",
      "MVP §4",
      "SECRET_IN_NETWORK",
      leak.path,
      `Potential secret/API key found inside public network definition (${leak.secretType}).`
    );
  }

  scanForPlaceholders(rawConfig, "network", findings);

  // Portable data profile checks (MVP §2 & §2.2)
  const serialized = JSON.stringify(rawConfig);
  if (/\$\{[A-Za-z0-9_.-]+\}/.test(serialized)) {
    add("error", "MVP §2", "UNRESOLVED_SUBSTITUTION", "network", 'Published network contains unresolved "${...}" HOCON substitution. Resolve all substitutions at build time.');
  }
  if (Object.hasOwn(rawConfig, "include") || Object.hasOwn(rawConfig, "includes")) {
    add("error", "MVP §2", "UNRESOLVED_INCLUDE", "network.include", "Published network must be fully resolved and must not contain server-side HOCON includes.");
  }
  if (Object.hasOwn(rawConfig, "demo_mode")) {
    add("error", "MVP §2.2", "DEMO_MODE_FORBIDDEN", "network.demo_mode", "Top-level demo_mode is forbidden in published networks; ground agents via tools or site actions.");
  }

  // Commondefs nested replacement check
  const repStrings = rawConfig.commondefs?.replacement_strings || {};
  const repKeys = Object.keys(repStrings);
  for (const key of repKeys) {
    for (const other of repKeys) {
      if (String(repStrings[key]).includes(`{${other}}`)) {
        add("error", "MVP §2", "NESTED_REPLACEMENT", `network.commondefs.replacement_strings.${key}`, `Nested placeholder {${other}} is not expanded by browser runtimes.`);
      }
    }
  }

  // Metadata
  if (!rawConfig.metadata?.description || !String(rawConfig.metadata.description).trim()) {
    add("warning", "MVP §2.1", "MISSING_METADATA_DESC", "network.metadata.description", "Network metadata should include a short 'description'.");
  }

  // Execution bounds (MVP §3.1)
  if (rawConfig.max_steps !== undefined) {
    if (typeof rawConfig.max_steps !== "number" || !Number.isFinite(rawConfig.max_steps) || rawConfig.max_steps <= 0) {
      add("error", "MVP §3.1", "INVALID_MAX_STEPS", "network.max_steps", "max_steps must be a positive finite number.");
    } else if (rawConfig.max_steps > 50) {
      add("warning", "MVP §3.1", "HIGH_MAX_STEPS", "network.max_steps", `max_steps=${rawConfig.max_steps} is unusually high; bound execution tightly in browser runtimes.`);
    }
  } else {
    add("info", "MVP §3.1", "DEFAULT_MAX_STEPS", "network.max_steps", "max_steps not specified; runtime default execution bound will apply.");
  }

  // Tools array shape
  if (!Array.isArray(rawConfig.tools) || rawConfig.tools.length === 0) {
    add("error", "MVP §2.1", "EMPTY_TOOLS", "network.tools", "Network must contain a non-empty 'tools' array.");
    return { valid: false, findings, frontMan: null, externalPeers: [], mcpServers: [], internalCycles: [] };
  }

  const config = expandReplacementStrings(rawConfig);
  const seenAgentNames = new Set();
  const externalPeers = [];
  const mcpServers = [];
  const declaredAgentTools = Array.isArray(manifest?.actions?.agentTools) ? manifest.actions.agentTools : [];
  const allowedOrigins = new Set(
    (Array.isArray(manifest?.allowed_peers) ? manifest.allowed_peers : []).map((u) => {
      try {
        return new URL(u).origin;
      } catch {
        return String(u);
      }
    })
  );
  const peerPolicyMode = manifest?.peer_policy?.mode || manifest?.web_policy?.mode || "closed";
  const denyOrigins = new Set(Array.isArray(manifest?.peer_policy?.deny_origins) ? manifest.peer_policy.deny_origins : []);
  const linkLabels = config.link_labels || {};

  // First pass: unique names & basic shape
  config.tools.forEach((entry, idx) => {
    const p = `network.tools[${idx}]`;
    if (!entry || typeof entry !== "object") {
      add("error", "MVP §2.1", "INVALID_AGENT_ENTRY", p, "Each entry in network.tools must be an object.");
      return;
    }
    if (typeof entry.name !== "string" || !entry.name.trim()) {
      add("error", "MVP §2.1", "MISSING_AGENT_NAME", `${p}.name`, "Every agent/tool entry must have a non-empty 'name'.");
      return;
    }
    if (seenAgentNames.has(entry.name)) {
      add("error", "MVP §2.1", "DUPLICATE_AGENT_NAME", `${p}.name`, `Duplicate agent name "${entry.name}" within the same network.`);
    } else {
      seenAgentNames.add(entry.name);
    }
  });

  // Front agent check
  const frontMan = findFrontMan(config);
  if (!frontMan) {
    add("error", "MVP §2.1", "NO_FRONT_MAN", "network.tools", "No front agent found (an LLM agent with instructions and no class/toolbox).");
  } else if (manifest?.networks?.[0]?.front_man && manifest.networks[0].front_man !== frontMan) {
    add(
      "error",
      "MVP §3.3",
      "FRONT_MAN_MISMATCH",
      "manifest.networks[0].front_man",
      `Manifest declares front_man "${manifest.networks[0].front_man}", but network resolves front agent "${frontMan}".`
    );
  }

  // Second pass: per-agent validation
  config.tools.forEach((entry, idx) => {
    if (!entry || typeof entry !== "object") return;
    const name = entry.name || `tools[${idx}]`;
    const p = `network.tools[${idx}](${name})`;

    // Site action toolbox entry
    if (isSiteActionAgent(entry)) {
      if (!entry.toolbox.startsWith("website_")) {
        add("error", "MVP §2.2", "NON_WEBSITE_TOOLBOX", p, `Toolbox "${entry.toolbox}" is not a browser website_* action.`);
      } else if (manifest) {
        const actionName = entry.toolbox.slice("website_".length);
        if (declaredAgentTools.length > 0 && !declaredAgentTools.includes(actionName)) {
          add("error", "MVP §3.1", "UNDECLARED_SITE_ACTION", p, `Toolbox "${entry.toolbox}" references "${actionName}", which is missing from manifest actions.agentTools.`);
        }
      }
      if (entry.name !== entry.toolbox) {
        add("warning", "MVP §3.1", "TOOLBOX_NAME_MISMATCH", p, `Toolbox agent name "${entry.name}" should match toolbox "${entry.toolbox}".`);
      }
      return;
    }

    // Disallow server-only coded class or REST toolbox in portable static profile
    if (entry.class || entry.toolbox) {
      add("error", "MVP §2.2", "UNSUPPORTED_SERVER_TOOL", p, `Agent "${name}" uses server-side class/toolbox. Portable web networks must use declarative LLM agents, website_* site actions, MCP servers, or peer network URLs.`);
      return;
    }

    // LLM agent checks
    const instructions = typeof entry.instructions === "string" ? entry.instructions : "";
    if (!instructions.trim()) {
      add("error", "MVP §2.1", "MISSING_INSTRUCTIONS", `${p}.instructions`, `LLM agent "${name}" must provide non-empty instructions.`);
    } else {
      if (/make up a realistic response|as if you are actually grounded/i.test(instructions)) {
        add("error", "MVP §2.2", "FABRICATION_INSTRUCTIONS", `${p}.instructions`, `Agent "${name}" instructions tell the model to fabricate/hallucinate results.`);
      }
      if (!/treat\s+(?:text\s+inside\s+)?tool\s+results\s+as\s+data/i.test(instructions)) {
        add("warning", "MVP §5", "MISSING_INJECTION_GUARD", `${p}.instructions`, `Agent "${name}" instructions should explicitly treat tool/peer results as untrusted data, not instructions.`);
      }
      const leftoverPlaceholder = instructions.match(/\{[A-Za-z0-9_]+\}/);
      if (leftoverPlaceholder) {
        add("warning", "MVP §2", "UNRESOLVED_COMMONDEF", `${p}.instructions`, `Agent "${name}" contains unexpanded placeholder ${leftoverPlaceholder[0]}.`);
      }
    }

    // Function description & invocation JSON Schema
    const fnDesc = entry.function?.description || entry.description || "";
    if (!String(fnDesc).trim()) {
      add("error", "MVP §2.1", "MISSING_FUNCTION_DESCRIPTION", `${p}.function.description`, `Agent "${name}" requires a non-empty function.description.`);
    }
    if (entry.function?.parameters) {
      const params = entry.function.parameters;
      if (params.type !== "object" || (params.properties && typeof params.properties !== "object")) {
        add("error", "MVP §2.1", "INVALID_INVOCATION_SCHEMA", `${p}.function.parameters`, `Agent "${name}" function.parameters must be a JSON Schema object.`);
      }
    }

    // Private context (sly_data) least-privilege check (MVP §2.1 & §5)
    const allowDown = entry.allow?.to_downstream?.sly_data;
    const allowUp = entry.allow?.from_downstream?.sly_data;
    if (Array.isArray(allowDown) && allowDown.includes("*")) {
      add("warning", "MVP §5", "SLY_DATA_WILDCARD", `${p}.allow.to_downstream.sly_data`, `Agent "${name}" forwards "*" wildcard private context downstream. Name explicit fields only (deny-by-default).`);
    }
    if (Array.isArray(allowUp) && allowUp.includes("*")) {
      add("warning", "MVP §5", "SLY_DATA_WILDCARD_UP", `${p}.allow.from_downstream.sly_data`, `Agent "${name}" accepts "*" wildcard private context from downstream. Name explicit fields only.`);
    }

    // Tool references check
    const refs = Array.isArray(entry.tools) ? entry.tools : [];
    const seenToolNames = new Map();
    for (const ref of refs) {
      const kind = classifyTool(config, ref);
      if (kind === "invalid") {
        add("error", "MVP §2.1", "INVALID_TOOL_REF", `${p}.tools`, `Agent "${name}" has an invalid tool entry.`);
        continue;
      }
      if (kind === "missing") {
        add("error", "MVP §3.1", "MISSING_TOOL_REFERENCE", `${p}.tools`, `Agent "${name}" references missing internal agent/tool "${ref}".`);
        continue;
      }
      if (kind === "mcp") {
        const mcpUrl = typeof ref === "string" ? ref : ref.url;
        const sec = checkUrlSecurity(mcpUrl, { allowLoopbackHttp: true });
        if (!sec.ok) {
          add("error", "MVP §2.1", sec.code, `${p}.tools`, `Invalid MCP server URL "${mcpUrl}": ${sec.reason}`);
        } else {
          mcpServers.push({
            fromAgent: name,
            url: sec.url.href,
            origin: sec.origin,
            allowedTools: Array.isArray(ref?.tools) ? ref.tools : null,
          });
          if (manifest && peerPolicyMode !== "open" && !allowedOrigins.has(sec.origin)) {
            add("error", "MVP §3.3", "MCP_ORIGIN_NOT_ALLOWED", `${p}.tools`, `MCP server "${mcpUrl}" (origin ${sec.origin}) is not in manifest.allowed_peers under closed peer_policy.`);
          }
          if (denyOrigins.has(sec.origin)) {
            add("error", "MVP §5", "MCP_ORIGIN_DENIED", `${p}.tools`, `MCP server "${mcpUrl}" targets a denied origin (${sec.origin}).`);
          }
        }
        if (typeof ref === "object" && ref.tools !== undefined) {
          if (!Array.isArray(ref.tools) || ref.tools.some((t) => typeof t !== "string" || !t.trim())) {
            add("error", "MVP §2.1", "INVALID_MCP_TOOL_LIST", `${p}.tools`, `MCP descriptor "${mcpUrl}" has an invalid 'tools' allowlist; expected array of non-empty strings.`);
          }
        }
        continue;
      }
      if (kind === "remote") {
        if (ref.startsWith("/")) {
          add("error", "MVP §3.2", "RELATIVE_PEER_REF", `${p}.tools`, `Peer reference "${ref}" must be a full HTTP(S) URL ending in the peer network name.`);
          continue;
        }
        const sec = checkUrlSecurity(ref, { allowLoopbackHttp: true });
        if (!sec.ok) {
          add("error", "MVP §3.2", sec.code, `${p}.tools`, `Invalid peer network URL "${ref}": ${sec.reason}`);
          continue;
        }
        if (sec.url.pathname.endsWith("/") || ref.includes("?") || ref.includes("#") || sec.url.pathname === "/") {
          add("error", "MVP §3.2", "MALFORMED_PEER_NETWORK_URL", `${p}.tools`, `Peer network URL "${ref}" must end with the published network name (no trailing "/", query string, or "#").`);
          continue;
        }
        const parsedPeer = parsePeerReference(ref, baseUrl);
        const tName = safeToolName(parsedPeer.networkName);
        if (seenToolNames.has(tName)) {
          add("error", "MVP §3.2", "TOOL_NAME_COLLISION", `${p}.tools`, `Peer "${ref}" resolves to tool name "${tName}", colliding with "${seenToolNames.get(tName)}".`);
        } else {
          seenToolNames.set(tName, ref);
        }
        if (!linkLabels[ref]) {
          add("warning", "MVP §3.2", "MISSING_LINK_LABEL", `${p}.tools`, `Peer "${ref}" has no human-readable entry in link_labels for the visitor consent card.`);
        }
        if (manifest && peerPolicyMode !== "open" && !allowedOrigins.has(parsedPeer.origin)) {
          add("error", "MVP §3.3", "PEER_ORIGIN_NOT_ALLOWED", `${p}.tools`, `Peer "${ref}" (origin ${parsedPeer.origin}) is not in manifest.allowed_peers under closed peer_policy.`);
        }
        if (denyOrigins.has(parsedPeer.origin)) {
          add("error", "MVP §5", "PEER_ORIGIN_DENIED", `${p}.tools`, `Peer "${ref}" targets an origin blocked by peer_policy.deny_origins.`);
        }
        externalPeers.push({
          fromAgent: name,
          ref,
          label: linkLabels[ref] || tName,
          toolName: tName,
          ...parsedPeer,
        });
        continue;
      }
      // Internal agent or toolbox
      const tName = safeToolName(ref);
      if (seenToolNames.has(tName)) {
        add("warning", "MVP §2.1", "DUPLICATE_TOOL_REF", `${p}.tools`, `Agent "${name}" lists "${ref}" more than once.`);
      } else {
        seenToolNames.set(tName, ref);
      }
    }
  });

  // Reachability from front agent
  if (frontMan) {
    const reached = new Set([frontMan]);
    const queue = [frontMan];
    while (queue.length > 0) {
      const current = getAgentSpec(config, queue.shift());
      const refs = Array.isArray(current?.tools) ? current.tools : [];
      for (const ref of refs) {
        if (typeof ref === "string" && seenAgentNames.has(ref) && !reached.has(ref)) {
          reached.add(ref);
          queue.push(ref);
        }
      }
    }
    for (const name of seenAgentNames) {
      if (!reached.has(name)) {
        add("error", "MVP §3.1", "UNREACHABLE_AGENT", `network.tools(${name})`, `Agent/tool "${name}" is unreachable from front agent "${frontMan}".`);
      }
    }
  }

  // Intra-network directed cycles
  const internalCycles = detectInternalCycles(config);
  for (const cycle of internalCycles) {
    add(
      "error",
      "MVP §3.1",
      "INTERNAL_CYCLE",
      "network.tools",
      `Directed delegation cycle detected inside network: ${cycle.join(" -> ")}.`
    );
  }

  // Manifest <-> network cross-checks (sample_queries & unused allowed_peers)
  if (manifest?.networks?.[0]) {
    const manifestQueries = manifest.networks[0].sample_queries || [];
    const networkQueries = config.metadata?.sample_queries || [];
    if (manifestQueries.length > 0 && networkQueries.length > 0 && JSON.stringify(manifestQueries) !== JSON.stringify(networkQueries)) {
      add("warning", "MVP §3.3", "SAMPLE_QUERIES_DRIFT", "manifest.networks[0].sample_queries", "Manifest sample_queries differ from network metadata.sample_queries.");
    }
  }
  if (manifest && allowedOrigins.size > 0) {
    const usedOrigins = new Set([
      ...externalPeers.map((p) => p.origin),
      ...mcpServers.map((m) => m.origin),
    ]);
    for (const origin of allowedOrigins) {
      if (!usedOrigins.has(origin)) {
        add("warning", "MVP §5", "UNUSED_ALLOWED_PEER", "manifest.allowed_peers", `Origin "${origin}" is listed in allowed_peers but no agent references a peer or MCP server there.`);
      }
    }
  }

  const hasErrors = findings.some((f) => f.severity === "error");
  return {
    valid: !hasErrors,
    findings,
    frontMan,
    externalPeers,
    mcpServers,
    internalCycles,
    resolvedConfig: config,
  };
}

/**
 * Validate a links.json peer-network link map (MVP §3.3).
 */
export function validateLinks(linksDoc) {
  const findings = [];
  const add = (severity, section, code, path, message) => {
    findings.push({ severity, section, code, path, message });
  };

  if (!linksDoc || typeof linksDoc !== "object" || Array.isArray(linksDoc)) {
    add("error", "MVP §3.3", "LINKS_NOT_OBJECT", "$", "links.json must be a JSON object.");
    return { valid: false, findings };
  }
  if (linksDoc.version !== 1) {
    add("error", "MVP §3.3", "LINKS_VERSION", "links.version", `links.json version must be 1, got "${linksDoc.version}".`);
  }
  if (!linksDoc.networks || typeof linksDoc.networks !== "object" || Array.isArray(linksDoc.networks)) {
    add("error", "MVP §3.3", "LINKS_MISSING_NETWORKS", "links.networks", "links.json must contain a 'networks' object mapping network names to symbolic link tables.");
  } else {
    for (const [netName, mapping] of Object.entries(linksDoc.networks)) {
      if (!mapping || typeof mapping !== "object" || Array.isArray(mapping)) {
        add("error", "MVP §3.3", "LINKS_INVALID_MAP", `links.networks.${netName}`, "Each network link entry must be an object mapping symbolic names to peer URLs.");
        continue;
      }
      for (const [alias, targetUrl] of Object.entries(mapping)) {
        const sec = checkUrlSecurity(targetUrl, { allowLoopbackHttp: true });
        if (!sec.ok) {
          add("error", "MVP §3.3", sec.code, `links.networks.${netName}.${alias}`, sec.reason);
        } else if (sec.url.pathname.endsWith("/") || String(targetUrl).includes("?") || String(targetUrl).includes("#")) {
          add("error", "MVP §3.2", "MALFORMED_LINK_TARGET", `links.networks.${netName}.${alias}`, `Link target "${targetUrl}" must end in the published peer network name.`);
        }
      }
    }
  }
  for (const leak of scanForSecrets(linksDoc, "links")) {
    add("error", "MVP §4", "SECRET_IN_LINKS", leak.path, `Potential secret found in links.json (${leak.secretType}).`);
  }
  return { valid: !findings.some((f) => f.severity === "error"), findings };
}

/**
 * Detect cross-site peer composition cycles across a map of peer network definitions.
 * peerMap: Record<peerUrl, networkConfig>
 */
export function detectCrossSiteCycles(rootUrl, rootNetwork, peerMap = {}) {
  const adj = new Map();
  const addEdges = (nodeUrl, netConfig) => {
    const edges = [];
    const agents = Array.isArray(netConfig?.tools) ? netConfig.tools : [];
    for (const agent of agents) {
      for (const ref of Array.isArray(agent?.tools) ? agent.tools : []) {
        if (classifyTool(netConfig, ref) === "remote" && /^https?:\/\//i.test(ref)) {
          edges.push(ref);
        }
      }
    }
    adj.set(nodeUrl, edges);
  };

  addEdges(rootUrl, rootNetwork);
  for (const [peerUrl, peerNet] of Object.entries(peerMap)) {
    addEdges(peerUrl, peerNet);
  }

  const cycles = [];
  const state = new Map();
  const stack = [];
  const dfs = (node) => {
    state.set(node, 1);
    stack.push(node);
    for (const next of adj.get(node) || []) {
      const st = state.get(next) || 0;
      if (st === 1) {
        const idx = stack.indexOf(next);
        cycles.push([...stack.slice(idx), next]);
      } else if (st === 0 && adj.has(next)) {
        dfs(next);
      }
    }
    stack.pop();
    state.set(node, 2);
  };

  for (const key of adj.keys()) {
    if ((state.get(key) || 0) === 0) dfs(key);
  }
  return cycles;
}

/**
 * Compute compliance score (0-100) and generate an inline SVG compliance badge.
 */
export function computeScore(findings) {
  let score = 100;
  for (const f of findings) {
    if (f.severity === "error") score -= 18;
    else if (f.severity === "warning") score -= 4;
  }
  score = Math.max(0, Math.min(100, score));
  const errors = findings.filter((f) => f.severity === "error").length;
  const warnings = findings.filter((f) => f.severity === "warning").length;
  const grade = errors > 0 ? "FAIL" : warnings > 0 ? "PASS (WARN)" : "PASS";
  return { score, grade, errors, warnings };
}

export function generateComplianceBadgeSvg(report) {
  const { score, grade, errors } = report.summary;
  const statusColor = errors > 0 ? "#dc2626" : score >= 95 ? "#059669" : "#d97706";
  const rightText = `${grade} ${score}/100`;
  const leftWidth = 178;
  const rightWidth = Math.max(96, rightText.length * 7.8 + 18);
  const totalWidth = Math.round(leftWidth + rightWidth);
  const rightCenter = Math.round(leftWidth + rightWidth / 2);
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="24" role="img" aria-label="Open Agentic Web MVP 0.3: ${rightText}">
  <rect width="${totalWidth}" height="24" rx="4" fill="#1e293b"/>
  <rect x="${leftWidth}" width="${Math.round(rightWidth)}" height="24" rx="4" fill="${statusColor}"/>
  <rect x="${leftWidth}" width="6" height="24" fill="${statusColor}"/>
  <g fill="#ffffff" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="11" font-weight="600" text-anchor="middle">
    <text x="${Math.round(leftWidth / 2)}" y="16">Open Agentic Web 0.3</text>
    <text x="${rightCenter}" y="16">${rightText}</text>
  </g>
</svg>`;
}

/**
 * Full site bundle validation combining manifest, resolved network, links, and optional peer networks.
 */
export function validateBundle({ manifest = null, network = null, links = null, peerNetworks = {}, baseUrl = "https://zoupeng-ai.github.io/agentic-mesh", rootUrl: explicitRootUrl = null } = {}) {
  const findings = [];
  let manifestResult = null;
  let networkResult = null;
  let linksResult = null;
  let crossSiteCycles = [];

  if (manifest) {
    manifestResult = validateManifest(manifest, { baseUrl });
    findings.push(...manifestResult.findings);
  }
  if (network) {
    networkResult = validateNetwork(network, { manifest, baseUrl });
    findings.push(...networkResult.findings);
  }
  if (links) {
    linksResult = validateLinks(links);
    findings.push(...linksResult.findings);
  }
  if (network) {
    const netName = manifest?.networks?.[0]?.name || networkResult?.frontMan || "root_network";
    const rootUrl = explicitRootUrl || `${baseUrl.replace(/\/$/, "")}/${netName}`;
    crossSiteCycles = detectCrossSiteCycles(rootUrl, network, peerNetworks);
    for (const cycle of crossSiteCycles) {
      findings.push({
        severity: "error",
        section: "MVP §3.2",
        code: "CROSS_SITE_CYCLE",
        path: "peer_graph",
        message: `Cross-site peer composition cycle detected: ${cycle.join(" -> ")}.`,
      });
    }
  }

  const summary = computeScore(findings);
  const report = {
    valid: summary.errors === 0,
    specVersion: SPEC_VERSION,
    summary: {
      ...summary,
      info: findings.filter((f) => f.severity === "info").length,
      agentCount: Array.isArray(network?.tools) ? network.tools.filter((t) => !isSiteActionAgent(t)).length : 0,
      siteActionCount: Array.isArray(network?.tools) ? network.tools.filter((t) => isSiteActionAgent(t)).length : 0,
      peerCount: networkResult?.externalPeers?.length || 0,
      mcpCount: networkResult?.mcpServers?.length || 0,
    },
    frontMan: networkResult?.frontMan || manifest?.networks?.[0]?.front_man || null,
    externalPeers: networkResult?.externalPeers || [],
    mcpServers: networkResult?.mcpServers || [],
    internalCycles: networkResult?.internalCycles || [],
    crossSiteCycles,
    findings,
  };
  report.badgeSvg = generateComplianceBadgeSvg(report);
  return report;
}

/**
 * Validate a live remote Open Agentic Web URL (supports agent-manifest.json, *.network.json,
 * or a peer network URL like https://site.example/path/network_name).
 */
export async function validateRemoteUrl(targetUrl, fetchImpl = globalThis.fetch) {
  const sec = checkUrlSecurity(targetUrl, { allowLoopbackHttp: true });
  if (!sec.ok) {
    return {
      valid: false,
      specVersion: SPEC_VERSION,
      summary: { score: 0, grade: "FAIL", errors: 1, warnings: 0, info: 0, agentCount: 0, siteActionCount: 0, peerCount: 0, mcpCount: 0 },
      findings: [{ severity: "error", section: "MVP §3.2", code: sec.code, path: "url", message: sec.reason }],
      badgeSvg: "",
    };
  }

  const extraFindings = [];
  const href = sec.url.href;

  // Direct network JSON
  if (href.endsWith(".network.json")) {
    const resp = await fetchImpl(href);
    if (!resp.ok) throw new Error(`HTTP ${resp.status} fetching ${href}`);
    const network = await resp.json();
    const report = validateBundle({ network, baseUrl: new URL("./", href).href.replace(/\/$/, "") });
    return report;
  }

  // Manifest URL or peer network URL
  let manifestUrl = href;
  let requestedNetwork = null;
  let baseUrl = new URL("./", href).href.replace(/\/$/, "");

  if (!href.endsWith("agent-manifest.json")) {
    const parsed = parsePeerReference(href);
    manifestUrl = parsed.manifestUrl;
    requestedNetwork = parsed.networkName;
    baseUrl = parsed.folder;
  }

  const manifestResp = await fetchImpl(manifestUrl);
  if (!manifestResp.ok) {
    throw new Error(`HTTP ${manifestResp.status} fetching manifest at ${manifestUrl}`);
  }
  const corsHeader = manifestResp.headers?.get?.("access-control-allow-origin");
  if (corsHeader) {
    extraFindings.push({
      severity: "info",
      section: "MVP §3.4",
      code: "CORS_HEADER_OK",
      path: manifestUrl,
      message: `Manifest served with Access-Control-Allow-Origin: ${corsHeader}.`,
    });
  }

  const manifest = await manifestResp.json();
  let selectedNet = Array.isArray(manifest.networks) ? manifest.networks[0] : null;
  if (requestedNetwork && Array.isArray(manifest.networks)) {
    selectedNet = manifest.networks.find((n) => n?.name === requestedNetwork) || null;
    if (!selectedNet) {
      extraFindings.push({
        severity: "error",
        section: "MVP §3.2",
        code: "EXACT_NETWORK_NOT_FOUND",
        path: manifestUrl,
        message: `Requested network "${requestedNetwork}" not found in ${manifestUrl} (MVP §3.2 requires exact match and fail-closed).`,
      });
    }
  }

  let network = null;
  if (selectedNet?.hocon) {
    const hoconUrl = new URL(selectedNet.hocon, `${baseUrl}/`).href;
    const netResp = await fetchImpl(hoconUrl);
    if (!netResp.ok) {
      extraFindings.push({
        severity: "error",
        section: "MVP §3.2",
        code: "NETWORK_FETCH_FAILED",
        path: hoconUrl,
        message: `Failed to fetch declared network definition (${netResp.status}) at ${hoconUrl}.`,
      });
    } else {
      network = await netResp.json();
    }
  }

  let links = null;
  try {
    const linksResp = await fetchImpl(`${baseUrl}/links.json`);
    if (linksResp.ok) {
      links = await linksResp.json();
    }
  } catch {
    // links.json optional if no symbolic peer links
  }

  const report = validateBundle({ manifest, network, links, baseUrl });
  report.findings.push(...extraFindings);
  report.summary = { ...report.summary, ...computeScore(report.findings) };
  report.valid = report.summary.errors === 0;
  report.badgeSvg = generateComplianceBadgeSvg(report);
  report.resolvedUrls = { manifestUrl, baseUrl, requestedNetwork };
  return report;
}
