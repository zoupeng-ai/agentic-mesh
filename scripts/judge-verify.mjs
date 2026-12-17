#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

function run(label, cmd, args) {
  console.log(`\n[judge:verify] ${label}...`);
  const r = spawnSync(cmd, args, { cwd: ROOT, stdio: 'inherit' });
  if (r.status !== 0) {
    console.error(`[FAIL] ${label} exited with code ${r.status}`);
    process.exit(r.status || 1);
  }
}

function assertExists(rel) {
  const full = path.join(ROOT, rel);
  if (!fs.existsSync(full)) {
    console.error(`[FAIL] Missing required artifact: ${rel}`);
    process.exit(1);
  }
  return full;
}

// 1. Automated tests
run('Unit & Federation Tests (node --test)', process.execPath, ['--test', 'test/cli.test.mjs', 'test/federation.test.mjs', 'test/runtime.test.mjs', 'test/validator.test.mjs']);

// 2. OAW MVP Profile 0.3 Manifest & Peer Validation
run('OAW Root Manifest Validation', process.execPath, ['src/cli.mjs', 'validate', 'docs/agent-manifest.json']);
run('OAW Peer #1 (license-auditor) Validation', process.execPath, ['src/cli.mjs', 'validate', 'docs/peers/license-auditor/agent-manifest.json']);
run('OAW Peer #2 (security-advisory) Validation', process.execPath, ['src/cli.mjs', 'validate', 'docs/peers/security-advisory/agent-manifest.json']);

// 3. Discovery, .nojekyll, architecture.svg & Hygiene Checks
console.log('\n[judge:verify] Checking .nojekyll, .well-known/*, architecture.svg, zero external CDNs, and zero .github/workflows...');
const requiredFiles = [
  'docs/.nojekyll',
  'docs/agent-manifest.json',
  'docs/release_coordinator.network.json',
  'docs/links.json',
  'docs/.well-known/agent-card.json',
  'docs/.well-known/nsdeploy.json',
  'docs/.well-known/nsdeploy-agent.json',
  'docs/bridge/action-bridge.html',
  'docs/bridge/agent-manifest.json',
  'docs/bridge/bridge-actions.js',
  'docs/runtime/action-bridge.js',
  'docs/runtime/action-transport.js',
  'docs/runtime/actions.js',
  'docs/peers/license-auditor/site-actions.js',
  'docs/peers/license-auditor/bridge/action-bridge.html',
  'docs/peers/license-auditor/bridge/agent-manifest.json',
  'docs/peers/license-auditor/bridge/bridge-actions.js',
  'docs/peers/license-auditor/runtime/action-bridge.js',
  'docs/peers/license-auditor/runtime/action-transport.js',
  'docs/peers/security-advisory/site-actions.js',
  'docs/peers/security-advisory/bridge/action-bridge.html',
  'docs/peers/security-advisory/bridge/agent-manifest.json',
  'docs/peers/security-advisory/bridge/bridge-actions.js',
  'docs/peers/security-advisory/runtime/action-bridge.js',
  'docs/peers/security-advisory/runtime/action-transport.js',
  'docs/architecture.svg',
  'DEVPOST_SUBMISSION.md',
];
for (const rel of requiredFiles) {
  const full = assertExists(rel);
  if (rel.endsWith('.json')) {
    JSON.parse(fs.readFileSync(full, 'utf8'));
  }
}

const indexHtml = fs.readFileSync(path.join(ROOT, 'docs/index.html'), 'utf8');
if (/<(?:script|link)\b[^>]*(?:src|href)=["']https?:\/\//i.test(indexHtml)) {
  console.error('[FAIL] docs/index.html contains external CDN script/link asset');
  process.exit(1);
}

const archSvg = fs.readFileSync(path.join(ROOT, 'docs/architecture.svg'), 'utf8');
if (/<(?:script|image|foreignObject)\b/i.test(archSvg) || /href=["']https?:\/\//i.test(archSvg)) {
  console.error('[FAIL] docs/architecture.svg contains disallowed external/script element');
  process.exit(1);
}

if (fs.existsSync(path.join(ROOT, '.github', 'workflows'))) {
  console.error('[FAIL] Disallowed .github/workflows directory found');
  process.exit(1);
}

console.log('\n[PASS] AgenticMesh judge:verify — ALL checks passed (tests + OAW 0.3 + .nojekyll + architecture.svg + zero-CDN + zero-workflows).');
