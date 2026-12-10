// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Honest web pages for the page rules: the plain text of pages from Common Crawl (WET files of
// crawl CC-MAIN-2026-47, November 2026). Almost all pages on the open web are honest, so any page
// rule that fires here is a likely false alarm. Only pages whose text has a word for "code" are
// kept (the code-relay rules need one), cut to 20,000 characters as the browser extension does.
//
//   node bench/web-pages.ts fetch                   download the four pinned WET files, keep the
//                                                    pages with a code word, store them encoded
//   node bench/web-pages.ts [--split dev|test]      run analyzePageText on every kept page and
//                                                    count the warnings
//   ... --split dev --misses <n>                    also list up to n warned pages (dev only)
//
// Two files are the tuning set (dev) and two are kept for the release result (test), as with
// every other benchmark here: misses and warnings of the test split are counted, never read.
// Page addresses are analysed as strings and never opened.

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { Readable } from 'node:stream';
import { parseArgs } from 'node:util';
import { createGunzip, gunzipSync, gzipSync } from 'node:zlib';
import { analyzePageText, ENGINE_VERSION } from '../src/index.ts';
import { DATA_DIR, MANIFEST_FILE, readManifest, sha256 } from './data.ts';

const NAME = 'web-pages';
const BASE = 'https://data.commoncrawl.org/';
const FILES: Record<'dev' | 'test', string[]> = {
  dev: [
    'crawl-data/CC-MAIN-2026-47/segments/1793958566747.35/wet/CC-MAIN-20261106121738-20261106151738-00000.warc.wet.gz',
    'crawl-data/CC-MAIN-2026-47/segments/1793958567333.54/wet/CC-MAIN-20261109165115-20261109195115-00000.warc.wet.gz',
  ],
  test: [
    'crawl-data/CC-MAIN-2026-47/segments/1793958567688.53/wet/CC-MAIN-20261112215553-20261113005553-00000.warc.wet.gz',
    'crawl-data/CC-MAIN-2026-47/segments/1793958568618.24/wet/CC-MAIN-20261116030221-20261116060221-00000.warc.wet.gz',
  ],
};
const MAX_TEXT = 20_000;
/** Same idea as the extension's hint: a word for "code" in the languages the rules cover. */
const CODE_WORD = /\b(?:code|codes|código|codigo|kode|codice|otp|passcode)\b|कोड|ओटीपी|کوڈ|رمز|الكود/;
const HEADERS = { 'user-agent': 'safetycatch-engine-benchmark' };

type Split = 'dev' | 'test';
interface Page {
  u: string;
  t: string;
}
interface Pages {
  /** Pages read (all, before keeping only those with a code word). */
  total: number;
  pages: Page[];
}

const fileOf = (split: Split): string => `${DATA_DIR}web-pages-${split}.json.gz.b64`;

/** Split the WET text stream into records and keep the converted pages (WARC-Type: conversion). */
async function readWet(path: string, out: Pages): Promise<void> {
  const res = await fetch(BASE + path, { headers: HEADERS });
  if (!res.ok || !res.body) throw new Error(`${path}: HTTP ${res.status}`);
  const stream = Readable.fromWeb(res.body as never).pipe(createGunzip());
  let buf: Buffer = Buffer.alloc(0);
  for await (const chunk of stream) {
    buf = buf.length === 0 ? (chunk as Buffer) : Buffer.concat([buf, chunk as Buffer]);
    for (;;) {
      // Records are separated by blank lines, which may arrive split across chunks.
      while (buf.length > 0 && (buf[0] === 0x0d || buf[0] === 0x0a)) buf = buf.subarray(1);
      const headEnd = buf.indexOf('\r\n\r\n');
      if (headEnd < 0) break;
      const head = buf.subarray(0, headEnd).toString('latin1');
      const len = Number(/\r\nContent-Length:\s*(\d+)/i.exec(head)?.[1] ?? Number.NaN);
      if (!Number.isFinite(len)) throw new Error(`${path}: record without Content-Length`);
      const end = headEnd + 4 + len;
      if (buf.length < end) break;
      if (/\r\nWARC-Type:\s*conversion/i.test(head)) {
        out.total++;
        const url = /\r\nWARC-Target-URI:\s*(\S+)/i.exec(head)?.[1] ?? '';
        const text = buf.subarray(headEnd + 4, end).toString('utf8');
        if (url && CODE_WORD.test(text.toLowerCase())) out.pages.push({ u: url, t: text.slice(0, MAX_TEXT) });
      }
      buf = buf.subarray(end);
    }
  }
}

function entry(): { revision: string; derived: Record<string, string | null> } {
  const e = readManifest().standalone.find((d) => d.name === NAME);
  if (!e) throw new Error(`bench/datasets.json has no standalone entry "${NAME}"`);
  return { revision: e.revision, derived: e.derived ?? {} };
}

async function fetchAll(): Promise<void> {
  mkdirSync(DATA_DIR, { recursive: true });
  const hashes: Record<string, string> = {};
  for (const split of ['dev', 'test'] as const) {
    if (FILES[split].length === 0) continue;
    const out: Pages = { total: 0, pages: [] };
    for (const path of FILES[split]) {
      await readWet(path, out);
      console.log(`read     ${split}: ${path.split('/').pop()} (${out.total} pages so far, ${out.pages.length} with a code word)`);
    }
    const raw = Buffer.from(JSON.stringify(out), 'utf8');
    hashes[split] = sha256(raw);
    writeFileSync(fileOf(split), gzipSync(raw, { level: 9 }).toString('base64'));
  }
  const manifest = readManifest();
  const e = manifest.standalone.find((d) => d.name === NAME);
  if (!e) throw new Error(`bench/datasets.json has no standalone entry "${NAME}"`);
  const before = e.derived ?? {};
  for (const [k, h] of Object.entries(hashes)) {
    if (before[k] && before[k] !== h) throw new Error(`${k}: SHA-256 differs from the pinned one (${before[k]}); the upstream file changed`);
  }
  e.derived = { ...before, ...hashes };
  writeFileSync(MANIFEST_FILE, `${JSON.stringify(manifest, null, 2)}\n`);
  console.log('done');
}

function load(split: Split): Pages {
  const file = fileOf(split);
  if (!existsSync(file)) throw new Error(`${file} is missing: run \`node bench/web-pages.ts fetch\``);
  const raw = gunzipSync(Buffer.from(readFileSync(file, 'utf8'), 'base64'));
  const pinned = entry().derived[split];
  if (pinned && sha256(raw) !== pinned) throw new Error(`${split}: SHA-256 differs from bench/datasets.json`);
  return JSON.parse(raw.toString('utf8')) as Pages;
}

function report(split: Split, misses: number, jsonFile: string | undefined): void {
  const data = load(split);
  const byRule = new Map<string, number>();
  let relay = 0;
  let medium = 0;
  const listed: string[] = [];
  const t0 = performance.now();
  for (const p of data.pages) {
    const v = analyzePageText(p.t, { url: p.u });
    const ids = v.findings.map((f) => f.ruleId);
    const relayIds = ids.filter((id) => id.startsWith('page.code-relay.') || id.startsWith('page.combo.code-relay-'));
    if (v.level !== 'safe' && v.level !== 'low') medium++;
    if (relayIds.length === 0) continue;
    relay++;
    for (const id of relayIds) byRule.set(id, (byRule.get(id) ?? 0) + 1);
    if (split === 'dev' && listed.length < misses) {
      const f = v.findings.find((x) => relayIds.includes(x.ruleId));
      listed.push(`  ${p.u}\n    ${relayIds.join(', ')}: "${(f?.evidence ?? '').replace(/\s+/g, ' ').slice(0, 160)}"`);
    }
  }
  const ms = performance.now() - t0;
  const lines = [
    `web pages (Common Crawl ${entry().revision}), split ${split}, engine ${ENGINE_VERSION}`,
    `  pages read ${data.total}, with a code word ${data.pages.length}`,
    `  code-relay warnings: ${relay} pages (${((100 * relay) / Math.max(1, data.pages.length)).toFixed(3)}% of pages with a code word)`,
    ...[...byRule.entries()].sort((a, b) => b[1] - a[1]).map(([id, n]) => `    ${id}: ${n}`),
    `  any page warning at medium or above: ${medium} pages`,
    `  time: ${ms.toFixed(0)} ms (${(ms / Math.max(1, data.pages.length)).toFixed(2)} ms per page)`,
  ];
  if (listed.length > 0) lines.push('  warned pages (dev):', ...listed);
  console.log(lines.join('\n'));
  if (jsonFile) writeFileSync(jsonFile, `${JSON.stringify({ engine: ENGINE_VERSION, split, total: data.total, kept: data.pages.length, relay, byRule: Object.fromEntries(byRule), medium }, null, 2)}\n`);
}

const { positionals, values } = parseArgs({ allowPositionals: true, options: { split: { type: 'string', default: 'dev' }, misses: { type: 'string', default: '0' }, json: { type: 'string' } } });
if (positionals[0] === 'fetch') await fetchAll();
else {
  const split = values.split === 'test' ? 'test' : 'dev';
  report(split, Number.parseInt(values.misses ?? '0', 10) || 0, values.json);
}
