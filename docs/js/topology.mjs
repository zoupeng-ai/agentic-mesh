/**
 * Deterministic Interactive SVG Topology Graph Generator for Open Agentic Websites
 *
 * Visualizes:
 *   - Caller site & internal agent graph (front_man + sub-agents)
 *   - Local site action toolbox nodes (website_*)
 *   - MCP server bindings & restricted tool allowlists
 *   - Cross-URL peer agentic websites & their expanded sub-agents
 *   - Origin / Consent Trust Boundary & sly_data isolation policy
 *   - Highlighted cycle / policy-violation edges when detected by validator
 */

import { classifyTool, findFrontMan, isSiteActionAgent, parsePeerReference } from "./validator.mjs";

function escapeXml(text) {
  return String(text ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function truncate(text, max = 26) {
  const s = String(text ?? "");
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

/**
 * Build a normalized graph model (nodes + edges + metadata) from a manifest, network, and optional resolved peers.
 */
export function buildTopologyModel({
  manifest = null,
  network = null,
  peerBundles = {},
  baseUrl = "https://zoupeng-ai.github.io/agentic-mesh",
  cycles = [],
} = {}) {
  const nodes = [];
  const edges = [];
  const nodeMap = new Map();

  const addNode = (node) => {
    if (!nodeMap.has(node.id)) {
      nodeMap.set(node.id, node);
      nodes.push(node);
    }
    return nodeMap.get(node.id);
  };

  const frontMan = network ? findFrontMan(network) : manifest?.networks?.[0]?.front_man || null;
  const siteBrand = manifest?.brand || manifest?.networks?.[0]?.name || "Caller Agent Site";
  const linkLabels = network?.link_labels || {};

  // 1. Caller agents & local toolbox actions
  const tools = Array.isArray(network?.tools) ? network.tools : [];
  for (const entry of tools) {
    if (!entry || typeof entry !== "object" || !entry.name) continue;
    if (isSiteActionAgent(entry)) {
      addNode({
        id: `action:${entry.name}`,
        label: entry.name.replace(/^website_/, ""),
        subtitle: "Local Site Action",
        kind: "action",
        zone: "caller",
        meta: {
          name: entry.name,
          toolbox: entry.toolbox,
          origin: baseUrl,
          specSection: "MVP §3.1 Local Site Action",
        },
      });
    } else {
      const isFront = entry.name === frontMan;
      addNode({
        id: `agent:${entry.name}`,
        label: entry.name,
        subtitle: isFront ? "Front Agent" : "Internal Agent",
        kind: isFront ? "front" : "agent",
        zone: "caller",
        meta: {
          name: entry.name,
          description: entry.function?.description || "",
          allowDownstream: entry.allow?.to_downstream?.sly_data || [],
          allowUpstream: entry.allow?.from_downstream?.sly_data || [],
          tools: Array.isArray(entry.tools) ? entry.tools : [],
          specSection: isFront ? "MVP §1.2 Front Agent" : "MVP §2.1 Internal Agent",
        },
      });
    }
  }

  // 2. Edges from caller agents
  const cyclePairs = new Set();
  for (const cycle of cycles) {
    for (let i = 0; i < cycle.length - 1; i += 1) {
      cyclePairs.add(`${cycle[i]}->${cycle[i + 1]}`);
    }
  }

  for (const entry of tools) {
    if (!entry || isSiteActionAgent(entry) || !Array.isArray(entry.tools)) continue;
    const fromId = `agent:${entry.name}`;
    for (const ref of entry.tools) {
      const kind = classifyTool(network, ref);
      if (kind === "agent") {
        const isCycle = cyclePairs.has(`${entry.name}->${ref}`);
        edges.push({
          from: fromId,
          to: `agent:${ref}`,
          kind: isCycle ? "cycle" : "internal",
          label: isCycle ? "CYCLE" : "delegates",
        });
      } else if (kind === "toolbox") {
        edges.push({
          from: fromId,
          to: `action:${ref}`,
          kind: "action",
          label: "site action",
        });
      } else if (kind === "mcp") {
        const mcpUrl = typeof ref === "string" ? ref : ref.url;
        const allowedTools = typeof ref === "object" && Array.isArray(ref.tools) ? ref.tools : [];
        const mcpId = `mcp:${mcpUrl}`;
        let host = mcpUrl;
        try {
          host = new URL(mcpUrl).hostname;
        } catch {
          // keep raw
        }
        addNode({
          id: mcpId,
          label: host,
          subtitle: allowedTools.length ? `MCP (${allowedTools.length} tools)` : "MCP Server",
          kind: "mcp",
          zone: "external",
          meta: {
            url: mcpUrl,
            allowedTools,
            specSection: "MVP §2.1 MCP Capability",
          },
        });
        edges.push({
          from: fromId,
          to: mcpId,
          kind: "mcp",
          label: "consent + MCP",
        });
      } else if (kind === "remote") {
        let peerInfo;
        try {
          peerInfo = parsePeerReference(ref, baseUrl);
        } catch {
          peerInfo = { url: ref, networkName: ref, origin: "invalid", manifestUrl: ref };
        }
        const peerId = `peer:${ref}`;
        const label = linkLabels[ref] || peerInfo.networkName || ref;
        const peerBundle = peerBundles[ref] || null;
        addNode({
          id: peerId,
          label,
          subtitle: `Peer: ${peerInfo.networkName || "network"}`,
          kind: "peer",
          zone: "peer",
          meta: {
            url: ref,
            origin: peerInfo.origin,
            manifestUrl: peerInfo.manifestUrl,
            networkName: peerInfo.networkName,
            frontMan: peerBundle?.manifest?.networks?.[0]?.front_man || (peerBundle?.network ? findFrontMan(peerBundle.network) : null),
            description: peerBundle?.manifest?.networks?.[0]?.description || "",
            specSection: "MVP §3.2 Peer Agent Site",
          },
        });
        const isCycle = cyclePairs.has(`${entry.name}->${ref}`);
        edges.push({
          from: fromId,
          to: peerId,
          kind: isCycle ? "cycle" : "peer",
          label: isCycle ? "CYCLE" : "consent + fetch",
        });

        // Expand resolved peer internals if provided
        if (peerBundle?.network && Array.isArray(peerBundle.network.tools)) {
          const peerFront = findFrontMan(peerBundle.network);
          for (const pAgent of peerBundle.network.tools) {
            if (!pAgent || !pAgent.name || isSiteActionAgent(pAgent)) continue;
            if (pAgent.name !== peerFront) {
              const subId = `peer-sub:${ref}::${pAgent.name}`;
              addNode({
                id: subId,
                label: pAgent.name,
                subtitle: "Peer Sub-Agent",
                kind: "peer-sub",
                zone: "peer-detail",
                meta: {
                  parentPeer: ref,
                  name: pAgent.name,
                  description: pAgent.function?.description || "",
                  tools: pAgent.tools || [],
                  specSection: "MVP §3.2 Local Peer Execution",
                },
              });
              edges.push({
                from: peerId,
                to: subId,
                kind: "peer-internal",
                label: "runs locally",
              });
            }
            for (const pTool of Array.isArray(pAgent.tools) ? pAgent.tools : []) {
              if (classifyTool(peerBundle.network, pTool) === "mcp") {
                const mcpUrl = typeof pTool === "string" ? pTool : pTool.url;
                const allowedTools = typeof pTool === "object" && Array.isArray(pTool.tools) ? pTool.tools : [];
                const mcpId = `mcp:${mcpUrl}`;
                let host = mcpUrl;
                try {
                  host = new URL(mcpUrl).hostname;
                } catch {
                  // ignore
                }
                addNode({
                  id: mcpId,
                  label: host,
                  subtitle: allowedTools.length ? `MCP: ${allowedTools.join(", ")}` : "MCP Server",
                  kind: "mcp",
                  zone: "external",
                  meta: {
                    url: mcpUrl,
                    allowedTools,
                    specSection: "MVP §2.1 & §5 Per-Hop MCP Consent",
                  },
                });
                const sourceNode = pAgent.name === peerFront ? peerId : `peer-sub:${ref}::${pAgent.name}`;
                edges.push({
                  from: sourceNode,
                  to: mcpId,
                  kind: "mcp",
                  label: "per-hop MCP",
                });
              }
            }
          }
        }
      }
    }
  }

  return {
    siteBrand,
    frontMan,
    peerPolicyMode: manifest?.peer_policy?.mode || "closed",
    nodes,
    edges,
  };
}

/**
 * Render the topology model to a self-contained, theme-aware, clickable SVG string.
 */
export function renderTopologySvg(model, { width = 940 } = {}) {
  const fronts = model.nodes.filter((n) => n.kind === "front");
  const internalAgents = model.nodes.filter((n) => n.kind === "agent");
  const actions = model.nodes.filter((n) => n.kind === "action");
  const peers = model.nodes.filter((n) => n.kind === "peer");
  const peerSubs = model.nodes.filter((n) => n.kind === "peer-sub");
  const mcps = model.nodes.filter((n) => n.kind === "mcp");

  const columns = [
    { x: 40, items: [...fronts, ...internalAgents] },
    { x: 285, items: actions },
    { x: 520, items: peers },
    { x: 745, items: [...peerSubs, ...mcps] },
  ];

  // Compact column positions if actions column is empty
  if (actions.length === 0) {
    columns[2].x = 340;
    columns[3].x = 620;
  }

  const nodeW = 190;
  const nodeH = 60;
  const gapY = 26;
  const topOffset = 88;
  const maxRows = Math.max(1, ...columns.map((c) => c.items.length));
  const height = Math.max(360, topOffset + maxRows * (nodeH + gapY) + 56);

  const positions = new Map();
  for (const col of columns) {
    const colHeight = col.items.length * nodeH + Math.max(0, col.items.length - 1) * gapY;
    const startY = topOffset + Math.max(0, (height - topOffset - 40 - colHeight) / 2);
    col.items.forEach((node, idx) => {
      positions.set(node.id, {
        x: col.x,
        y: Math.round(startY + idx * (nodeH + gapY)),
        w: nodeW,
        h: nodeH,
      });
    });
  }

  const boundaryX = actions.length > 0 ? 495 : 295;

  const palette = {
    front: { fill: "#1d4ed8", stroke: "#60a5fa", text: "#ffffff", sub: "#dbeafe" },
    agent: { fill: "#1e293b", stroke: "#64748b", text: "#f8fafc", sub: "#cbd5e1" },
    action: { fill: "#0f766e", stroke: "#5eead4", text: "#ffffff", sub: "#ccfbf1" },
    peer: { fill: "#6d28d9", stroke: "#c4b5fd", text: "#ffffff", sub: "#ede9fe" },
    "peer-sub": { fill: "#312e81", stroke: "#818cf8", text: "#f8fafc", sub: "#c7d2fe" },
    mcp: { fill: "#b45309", stroke: "#fcd34d", text: "#ffffff", sub: "#fef3c7" },
  };

  const edgeStyle = {
    internal: { stroke: "#60a5fa", dash: "", marker: "arrow-blue" },
    action: { stroke: "#2dd4bf", dash: "", marker: "arrow-teal" },
    peer: { stroke: "#a78bfa", dash: "6 4", marker: "arrow-purple" },
    "peer-internal": { stroke: "#818cf8", dash: "", marker: "arrow-purple" },
    mcp: { stroke: "#f59e0b", dash: "4 3", marker: "arrow-amber" },
    cycle: { stroke: "#ef4444", dash: "3 2", marker: "arrow-red" },
  };

  const svgParts = [
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="100%" height="${height}" class="topology-svg" role="img" aria-label="Open Agentic Web Topology Graph">`,
    `<defs>
      <marker id="arrow-blue" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#60a5fa"/></marker>
      <marker id="arrow-teal" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#2dd4bf"/></marker>
      <marker id="arrow-purple" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#a78bfa"/></marker>
      <marker id="arrow-amber" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#f59e0b"/></marker>
      <marker id="arrow-red" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#ef4444"/></marker>
    </defs>`,
    // Caller Origin Zone
    `<rect x="16" y="16" width="${boundaryX - 28}" height="${height - 32}" rx="12" fill="rgba(37,99,235,0.06)" stroke="rgba(96,165,250,0.35)" stroke-width="1.5"/>`,
    `<text x="32" y="42" fill="#93c5fd" font-family="system-ui, -apple-system, sans-serif" font-size="12" font-weight="700">CALLER BROWSER ORIGIN · ${escapeXml(truncate(model.siteBrand, 34))}</text>`,
    `<text x="32" y="60" fill="#94a3b8" font-family="ui-monospace, monospace" font-size="10.5">BYOK Key → Active Router Only · peer_policy: ${escapeXml(model.peerPolicyMode)}</text>`,
    // Trust Boundary Divider
    `<line x1="${boundaryX}" y1="18" x2="${boundaryX}" y2="${height - 18}" stroke="#f59e0b" stroke-width="2" stroke-dasharray="7 5"/>`,
    `<rect x="${boundaryX - 84}" y="10" width="168" height="22" rx="11" fill="#78350f" stroke="#f59e0b" stroke-width="1"/>`,
    `<text x="${boundaryX}" y="25" text-anchor="middle" fill="#fef3c7" font-family="ui-monospace, monospace" font-size="10" font-weight="700">CONSENT &amp; SLY_DATA BOUNDARY</text>`,
    // Peer & External Zone
    `<rect x="${boundaryX + 12}" y="16" width="${width - boundaryX - 28}" height="${height - 32}" rx="12" fill="rgba(124,58,237,0.06)" stroke="rgba(167,139,250,0.35)" stroke-width="1.5"/>`,
    `<text x="${boundaryX + 26}" y="42" fill="#c4b5fd" font-family="system-ui, -apple-system, sans-serif" font-size="12" font-weight="700">LINKED PEER SITES &amp; MCP CAPABILITIES (FETCHED &amp; RUN LOCALLY)</text>`,
    `<text x="${boundaryX + 26}" y="60" fill="#94a3b8" font-family="ui-monospace, monospace" font-size="10.5">sly_data: deny-by-default · Untrusted instructions isolated · Per-hop consent</text>`,
  ];

  // Edges
  for (const edge of model.edges) {
    const a = positions.get(edge.from);
    const b = positions.get(edge.to);
    if (!a || !b) continue;
    const style = edgeStyle[edge.kind] || edgeStyle.internal;
    let d;
    let lx;
    let ly;
    if (a.x === b.x) {
      // Same-column vertical connector (e.g. front agent -> internal sub-agent)
      const startX = a.x + a.w / 2;
      const startY = a.y < b.y ? a.y + a.h : a.y;
      const endY = a.y < b.y ? b.y : b.y + b.h;
      d = `M ${startX} ${startY} L ${startX} ${endY}`;
      lx = startX + 8;
      ly = (startY + endY) / 2 + 4;
    } else {
      const x1 = a.x + a.w;
      const y1 = a.y + a.h / 2;
      const x2 = b.x;
      const y2 = b.y + b.h / 2;
      const cx = (x1 + x2) / 2;
      d = `M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}`;
      lx = cx;
      ly = (y1 + y2) / 2 - 6;
    }
    svgParts.push(
      `<path d="${d}" fill="none" stroke="${style.stroke}" stroke-width="${edge.kind === "cycle" ? 2.6 : 1.8}" ${style.dash ? `stroke-dasharray="${style.dash}"` : ""} marker-end="url(#${style.marker})"/>`
    );
    if (edge.label) {
      svgParts.push(
        `<text x="${Math.round(lx)}" y="${Math.round(ly)}" text-anchor="${a.x === b.x ? "start" : "middle"}" fill="${style.stroke}" font-family="ui-monospace, monospace" font-size="9.5" font-weight="600">${escapeXml(edge.label)}</text>`
      );
    }
  }

  // Nodes
  for (const node of model.nodes) {
    const pos = positions.get(node.id);
    if (!pos) continue;
    const pal = palette[node.kind] || palette.agent;
    svgParts.push(
      `<g class="topology-node" data-node-id="${escapeXml(node.id)}" tabindex="0" role="button" aria-label="${escapeXml(node.label)} (${escapeXml(node.subtitle)})" style="cursor:pointer">
        <rect x="${pos.x}" y="${pos.y}" width="${pos.w}" height="${pos.h}" rx="9" fill="${pal.fill}" stroke="${pal.stroke}" stroke-width="1.6"/>
        <text x="${pos.x + 12}" y="${pos.y + 25}" fill="${pal.text}" font-family="system-ui, -apple-system, sans-serif" font-size="12.5" font-weight="700">${escapeXml(truncate(node.label, 23))}</text>
        <text x="${pos.x + 12}" y="${pos.y + 44}" fill="${pal.sub}" font-family="ui-monospace, monospace" font-size="10">${escapeXml(truncate(node.subtitle, 28))}</text>
      </g>`
    );
  }

  svgParts.push("</svg>");
  return svgParts.join("\n");
}
