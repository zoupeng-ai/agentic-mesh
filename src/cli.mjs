#!/usr/bin/env node
/**
 * AgenticMesh CLI — Open Agentic Web MVP Profile 0.3 Spec Validator & Topology Generator
 *
 * Usage:
 *   node src/cli.mjs validate <file-or-url> [--json] [--badge <file.svg>] [--topology <file.svg>]
 *   node src/cli.mjs help
 */

import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";
import {
  SPEC_VERSION,
  validateBundle,
  validateLinks,
  validateRemoteUrl,
} from "./validator.mjs";
import { buildTopologyModel, renderTopologySvg } from "./topology.mjs";

function printHelp() {
  console.log(`AgenticMesh CLI (${SPEC_VERSION})

Usage:
  agentic-mesh validate <path-or-url> [options]

Targets:
  <path/to/agent-manifest.json>    Validates manifest + linked network JSON + links.json
  <path/to/foo.network.json>       Validates a resolved Neuro SAN network JSON
  <path/to/links.json>             Validates a peer-network link map
  <https://site/path/network_name> Validates a live Open Agentic Web peer URL or manifest URL

Options:
  --json                 Emit full machine-readable JSON report
  --badge <path.svg>     Write compliance SVG badge to file
  --topology <path.svg>  Write interactive SVG topology graph to file
  -h, --help             Show this help
`);
}

async function readJsonSafe(filePath) {
  const raw = await readFile(filePath, "utf8");
  return JSON.parse(raw);
}

async function validateLocalFile(targetPath) {
  const absPath = path.resolve(targetPath);
  const dir = path.dirname(absPath);
  const baseName = path.basename(absPath);
  const doc = await readJsonSafe(absPath);

  if (baseName === "links.json" || (doc.version === 1 && doc.networks && !Array.isArray(doc.networks))) {
    const res = validateLinks(doc);
    return {
      report: {
        valid: res.valid,
        specVersion: SPEC_VERSION,
        summary: {
          score: res.valid ? 100 : Math.max(0, 100 - res.findings.length * 18),
          grade: res.valid ? "PASS" : "FAIL",
          errors: res.findings.filter((f) => f.severity === "error").length,
          warnings: res.findings.filter((f) => f.severity === "warning").length,
          info: 0,
          agentCount: 0,
          siteActionCount: 0,
          peerCount: 0,
          mcpCount: 0,
        },
        findings: res.findings,
      },
      manifest: null,
      network: null,
    };
  }

  // Manifest file?
  if (Array.isArray(doc.networks)) {
    const manifest = doc;
    let network = null;
    let links = null;
    const hoconRel = manifest.networks[0]?.hocon;
    if (hoconRel && !/^https?:\/\//i.test(hoconRel)) {
      try {
        network = await readJsonSafe(path.resolve(dir, hoconRel));
      } catch (err) {
        return {
          report: {
            valid: false,
            specVersion: SPEC_VERSION,
            summary: { score: 0, grade: "FAIL", errors: 1, warnings: 0, info: 0, agentCount: 0, siteActionCount: 0, peerCount: 0, mcpCount: 0 },
            findings: [
              {
                severity: "error",
                section: "MVP §3.2",
                code: "MISSING_NETWORK_FILE",
                path: hoconRel,
                message: `Declared network file "${hoconRel}" could not be read: ${err.message}`,
              },
            ],
          },
          manifest,
          network: null,
        };
      }
    }
    try {
      links = await readJsonSafe(path.join(dir, "links.json"));
    } catch {
      // optional
    }
    const report = validateBundle({ manifest, network, links });
    return { report, manifest, network };
  }

  // Resolved network JSON
  const report = validateBundle({ network: doc });
  return { report, manifest: null, network: doc };
}

function formatTextReport(target, report) {
  const lines = [
    `AgenticMesh Validator — ${report.specVersion}`,
    `Target: ${target}`,
    `Result: ${report.summary.grade} (Score ${report.summary.score}/100 | ${report.summary.errors} error(s), ${report.summary.warnings} warning(s))`,
  ];
  if (report.frontMan) {
    lines.push(
      `Graph:  front_man=${report.frontMan} | agents=${report.summary.agentCount} | actions=${report.summary.siteActionCount} | peers=${report.summary.peerCount} | mcp=${report.summary.mcpCount}`
    );
  }
  if (report.findings.length === 0) {
    lines.push("  ✓ Zero spec issues detected.");
  } else {
    lines.push("Findings:");
    for (const f of report.findings) {
      const icon = f.severity === "error" ? "✗" : f.severity === "warning" ? "!" : "i";
      lines.push(`  [${icon}] (${f.section} ${f.code}) ${f.path}: ${f.message}`);
    }
  }
  return lines.join("\n");
}

export async function runCli(argv) {
  if (argv.length === 0 || argv.includes("-h") || argv.includes("--help") || argv[0] === "help") {
    printHelp();
    return 0;
  }

  const command = argv[0];
  if (command !== "validate") {
    console.error(`Unknown command: ${command}. Run with --help for usage.`);
    return 2;
  }

  let target = null;
  let jsonMode = false;
  let badgePath = null;
  let topologyPath = null;

  for (let i = 1; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--json") {
      jsonMode = true;
    } else if (arg === "--badge") {
      badgePath = argv[++i];
    } else if (arg === "--topology") {
      topologyPath = argv[++i];
    } else if (!target) {
      target = arg;
    } else {
      console.error(`Unexpected argument: ${arg}`);
      return 2;
    }
  }

  if (!target) {
    console.error("Missing <file-or-url> argument. Usage: agentic-mesh validate <file-or-url>");
    return 2;
  }

  try {
    let report;
    let manifest = null;
    let network = null;

    if (/^https?:\/\//i.test(target)) {
      report = await validateRemoteUrl(target);
    } else {
      const res = await validateLocalFile(target);
      report = res.report;
      manifest = res.manifest;
      network = res.network;
    }

    if (badgePath && report.badgeSvg) {
      await writeFile(badgePath, `${report.badgeSvg}\n`, "utf8");
    }
    if (topologyPath && network) {
      const model = buildTopologyModel({
        manifest,
        network,
        cycles: [...(report.internalCycles || []), ...(report.crossSiteCycles || [])],
      });
      await writeFile(topologyPath, `${renderTopologySvg(model)}\n`, "utf8");
    }

    if (jsonMode) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(formatTextReport(target, report));
    }
    return report.valid ? 0 : 1;
  } catch (err) {
    console.error(`Validation error: ${err.message}`);
    return 2;
  }
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isMain) {
  process.exitCode = await runCli(process.argv.slice(2));
}
