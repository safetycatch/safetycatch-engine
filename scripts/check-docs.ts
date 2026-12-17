// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// `node scripts/check-docs.ts` (run in CI): documentation rules that can be checked mechanically.
// - AGENTS.md exists (permanent rules for coding agents).
// - The package version has a CHANGELOG heading and a BENCHMARKS.md heading.
// - README.md's "**Status:**" line names the package version (0.1.37).
// - SECURITY.md's supported-versions table names the current major.minor line.
// - Relative links in the repository's Markdown files point to files that exist inside the repository
//   (this repository is published on its own, so `../` links that leave it are broken on GitHub).

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const problems: string[] = [];
const read = (rel: string): string => readFileSync(path.join(ROOT, rel), 'utf8');

const version = (JSON.parse(read('package.json')) as { version: string }).version;
const [major, minor] = version.split('.');

if (!existsSync(path.join(ROOT, 'AGENTS.md'))) problems.push('AGENTS.md is missing');

if (!new RegExp(`^## \\[${version.replace(/\./g, '\\.')}\\]`, 'm').test(read('CHANGELOG.md'))) {
  problems.push(`CHANGELOG.md has no "## [${version}]" heading`);
}
if (!new RegExp(`^## ${version.replace(/\./g, '\\.')} `, 'm').test(read('BENCHMARKS.md'))) {
  problems.push(`BENCHMARKS.md has no "## ${version} (...)" heading (run the benchmark protocol for every release)`);
}

const status = /\*\*Status:\*\*\s*v?(\d+\.\d+\.\d+)/.exec(read('README.md'));
if (!status) problems.push('README.md has no "**Status:** x.y.z" line');
else if (status[1] !== version) problems.push(`README.md Status says ${status[1]}, package.json says ${version}`);

const security = read('SECURITY.md');
const supported = security.slice(security.indexOf('## Supported versions'));
if (!new RegExp(`\\|\\s*${major}\\.${minor}\\.x\\s*\\|\\s*yes`, 'i').test(supported)) {
  problems.push(`SECURITY.md "Supported versions" does not list ${major}.${minor}.x as supported`);
}

function markdownFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name === 'dist' || name.startsWith('.')) continue;
    const full = path.join(dir, name);
    if (statSync(full).isDirectory()) {
      if (['bench', 'test'].includes(name) && dir === ROOT) continue;
      out.push(...markdownFiles(full));
    } else if (name.endsWith('.md')) out.push(full);
  }
  return out;
}

const LINK_RE = /\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g;
for (const file of markdownFiles(ROOT)) {
  const text = readFileSync(file, 'utf8').replace(/```[\s\S]*?```/g, '').replace(/`[^`\n]*`/g, '');
  for (const m of text.matchAll(LINK_RE)) {
    const target = (m[1] ?? '').split('#')[0] ?? '';
    if (target === '' || /^[a-z][a-z0-9+.-]*:/i.test(target)) continue; // anchors, http(s), mailto
    const resolved = path.resolve(path.dirname(file), decodeURIComponent(target));
    const rel = path.relative(ROOT, file);
    if (!resolved.startsWith(ROOT + path.sep) && resolved !== ROOT) problems.push(`${rel}: link "${target}" leaves the repository (use an absolute GitHub URL)`);
    else if (!existsSync(resolved)) problems.push(`${rel}: link "${target}" points to a missing file`);
  }
}

if (problems.length > 0) {
  console.error(`check-docs: ${problems.length} problem(s)\n${problems.map((p) => `  - ${p}`).join('\n')}`);
  process.exit(1);
}
console.log(`check-docs: ok (version ${version})`);
