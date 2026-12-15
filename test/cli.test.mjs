import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const ROOT = path.resolve(fileURLToPath(new URL("../", import.meta.url)));
const CLI = path.join(ROOT, "src/cli.mjs");

async function runCliProc(args) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [CLI, ...args], { cwd: ROOT });
    return { code: 0, stdout, stderr };
  } catch (err) {
    return { code: err.code ?? 1, stdout: err.stdout || "", stderr: err.stderr || "" };
  }
}

test("CLI validates valid manifest with exit code 0 and emits JSON, SVG badge, and SVG topology", async () => {
  const tmpDir = await mkdtemp(path.join(os.tmpdir(), "agentic-mesh-cli-"));
  try {
    const badgeOut = path.join(tmpDir, "badge.svg");
    const topoOut = path.join(tmpDir, "topo.svg");
    const res = await runCliProc([
      "validate",
      "docs/agent-manifest.json",
      "--json",
      "--badge",
      badgeOut,
      "--topology",
      topoOut,
    ]);
    assert.equal(res.code, 0, res.stderr);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.valid, true);
    assert.equal(parsed.summary.score, 100);

    const badgeSvg = await readFile(badgeOut, "utf8");
    const topoSvg = await readFile(topoOut, "utf8");
    assert.match(badgeSvg, /PASS 100\/100/);
    assert.match(topoSvg, /release_coordinator_front/);
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }
});

test("CLI returns exit code 1 on invalid network JSON and exit code 2 on invalid arguments", async () => {
  const tmpDir = await mkdtemp(path.join(os.tmpdir(), "agentic-mesh-cli-bad-"));
  try {
    const badFile = path.join(tmpDir, "bad.network.json");
    await writeFile(
      badFile,
      JSON.stringify({
        demo_mode: true,
        tools: [{ name: "a", instructions: "", tools: ["missing_peer"] }],
      }),
      "utf8"
    );
    const res = await runCliProc(["validate", badFile]);
    assert.equal(res.code, 1);
    assert.match(res.stdout, /FAIL/);

    const usageErr = await runCliProc(["unknown-cmd"]);
    assert.equal(usageErr.code, 2);

    const helpRes = await runCliProc(["--help"]);
    assert.equal(helpRes.code, 0);
    assert.match(helpRes.stdout, /AgenticMesh CLI/);
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }
});
