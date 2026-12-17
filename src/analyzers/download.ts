// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import { platformOf } from '../core/brand-match.ts';
import { skeleton } from '../core/confusables.ts';
import { hostInfo, hostMatches } from '../core/domain.ts';
import { capInput, hasBidiControls, isJsSpace, safeEvidence, stripInvisible, trimEndWhile } from '../core/text.ts';
import { parseUrlLoose } from '../core/urls.ts';
import { guarded, VerdictBuilder } from '../core/verdict.ts';
import { CRACK_NAME_RE, DECOY_EXTENSIONS, DOWNLOAD_RULES, EXTENSIONS, LURE_NAME_RE, SOFTWARE } from '../rules/download.ts';
import { AD_CLICK_HOSTS, AD_CLICK_PARAMS, AD_CLICK_PATHS } from '../rules/platforms.ts';
import type { DownloadContext, Verdict } from '../types.ts';
import { analyzeUrlInternal } from './url.ts';

type Category = 'script' | 'executable' | 'diskImage' | 'android' | 'iosProfile' | 'macroDoc' | 'archive' | 'other';

const RULE_FOR: Readonly<Record<Exclude<Category, 'other'>, string>> = {
  script: 'download.ext.script',
  executable: 'download.ext.executable',
  diskImage: 'download.ext.disk-image',
  android: 'download.ext.android-app',
  iosProfile: 'download.ext.ios-profile',
  macroDoc: 'download.ext.macro-doc',
  archive: 'download.ext.archive',
};
const RISKY: ReadonlySet<Category> = new Set(['script', 'executable', 'diskImage', 'android', 'iosProfile', 'macroDoc']);
const RUNNABLE: ReadonlySet<Category> = new Set(['script', 'executable', 'diskImage', 'android']);
const WEB_PAGE_EXTS: ReadonlySet<string> = new Set(['svg', 'svgz', 'html', 'htm', 'shtml', 'xhtml', 'xht', 'mht', 'mhtml']);
/** Voicemail and secure-message lures, and a victim's e-mail address in the name ("VM_Play_0042_jane@corp.example.html"). */
const WEB_LURE_RE = /(?:^|[^a-z])(?:vm|voice[_ -]?(?:mail|message|note)|play|audio|listen|secure[_ -]?(?:message|doc\w*|file)|encrypted|e-?sign\w*|docu-?sign|shared[_ -]?(?:doc\w*|file))(?![a-z])|[a-z0-9._%+-]{1,64}@[a-z0-9-]{1,63}\.[a-z]{2,24}/i;
const PASSWORD_NAME_RE = /(?:^|[^a-z])(?:pass(?:word)?|pwd|pw|senha|contraseña|parol[ae]?|mot de passe|kennwort)\s?[:=_ -]\s?[a-z0-9]{2,}/i;

const EXTENSION_TAIL_RE = /\.[a-z0-9]{2,12}$/i;

/**
 * True when at least five white-space characters come right before the final
 * extension ("Invoice.pdf          .exe"). Linear-time form of `/\s{5,}\.[a-z0-9]{2,12}$/i`,
 * which is quadratic on long runs of spaces.
 */
function paddedExtension(name: string): boolean {
  const m = EXTENSION_TAIL_RE.exec(name);
  if (!m || m.index < 5) return false;
  for (let k = m.index - 5; k < m.index; k++) if (!isJsSpace(name.charCodeAt(k))) return false;
  return true;
}

/** Category of a lower-case extension. */
function extensionCategory(ext: string): Category {
  for (const [cat, list] of Object.entries(EXTENSIONS) as Array<[Exclude<Category, 'other'>, readonly string[]]>) {
    if (list.includes(ext)) return cat;
  }
  return 'other';
}

function domainOf(url: string | undefined): string | undefined {
  if (!url) return undefined;
  const p = parseUrlLoose(url);
  if (!p || !p.url.hostname) return undefined;
  const info = hostInfo(p.url.hostname);
  return info.domain ?? info.host;
}

/** Search, redirect and click-through paths: a page there is not "the maker's own download page". */
const NOT_A_DOWNLOAD_PAGE = /^\/(?:search|url|aclk|imgres|link|redirect|out|r)(?:\/|$|\?)/i;

/** A page on the software maker's own site that is not a search, redirect or user-content page. */
function isMakerPage(u: string | undefined, domains: readonly string[]): boolean {
  if (typeof u !== 'string' || u.length === 0) return false;
  const p = parseUrlLoose(u);
  if (!p || (p.scheme !== 'https' && p.scheme !== 'http') || !p.url.hostname) return false;
  const d = domainOf(u);
  if (d === undefined || !domains.includes(d)) return false;
  if (platformOf(p.url.hostname, p.url.pathname)) return false;
  // A bare origin ("https://www.google.com/") is what browsers send as a cross-site referrer: it says nothing about
  // which page started the download.
  if (p.url.pathname.length <= 1) return false;
  return !NOT_A_DOWNLOAD_PAGE.test(p.url.pathname);
}

function isAdClick(url: string | undefined): boolean {
  if (!url) return false;
  const p = parseUrlLoose(url);
  if (!p) return false;
  const host = p.url.hostname.toLowerCase();
  if (AD_CLICK_HOSTS.some((h) => hostMatches(host, h))) return true;
  if (AD_CLICK_PATHS.some((a) => (hostMatches(host, a.host) || /^(?:www\.)?google\.[a-z.]{2,8}$/.test(host) && a.host === 'google.com') && p.url.pathname.startsWith(a.path))) return true;
  for (const param of AD_CLICK_PARAMS) if (p.url.searchParams.has(param)) return true;
  const medium = (p.url.searchParams.get('utm_medium') ?? '').toLowerCase();
  return medium === 'cpc' || medium === 'ppc' || medium === 'paid' || medium === 'paidsearch';
}

/**
 * Check a file that is being downloaded: dangerous types, disguised names
 * (double extensions, right-to-left override), well-known software served from
 * the wrong site, files on anonymous hosting, and downloads that started from an ad.
 */
export function analyzeDownload(fileName: string, ctx: DownloadContext): Verdict {
  return guarded('download', () => analyzeDownloadInternal(fileName, ctx));
}

function analyzeDownloadInternal(input: unknown, ctxIn: unknown): Verdict {
  const b = new VerdictBuilder('download');
  const ctx: Partial<DownloadContext> = typeof ctxIn === 'object' && ctxIn !== null ? (ctxIn as Partial<DownloadContext>) : {};
  const { text, truncated } = capInput(input, 4096);
  b.truncated = truncated;
  const base = (text.split(/[\\/]/).pop() ?? '').trim();
  const bidi = hasBidiControls(base);
  const name = trimEndWhile(stripInvisible(base), (c) => c === 0x2e || isJsSpace(c));
  const parts = name.split('.');
  const rawExt = parts.length > 1 ? (parts[parts.length - 1] ?? '').toLowerCase().trim() : '';
  let ext = rawExt;
  if (/[^\x00-\x7f]/.test(rawExt)) {
    const skel = skeleton(rawExt);
    if (extensionCategory(skel) !== 'other') {
      b.add('download.lookalike-extension', { params: { ext: skel }, evidence: rawExt });
      ext = skel;
    }
  }
  const category = extensionCategory(ext);
  b.meta['fileName'] = safeEvidence(name, 200);
  b.meta['extension'] = ext;
  b.meta['category'] = category;
  if (bidi) b.add('download.bidi-override', { params: { ext: ext || 'unknown' }, evidence: base });
  if (category !== 'other') b.add(RULE_FOR[category], { params: { ext } });

  if (parts.length >= 3 && RUNNABLE.has(category)) {
    const prev = (parts[parts.length - 2] ?? '').toLowerCase().trim();
    if (DECOY_EXTENSIONS.includes(prev)) b.add('download.double-extension', { params: { name, fake: prev, ext }, evidence: name });
  }
  if (RUNNABLE.has(category) && paddedExtension(name) && !b.has('download.double-extension')) {
    b.add('download.double-extension', { params: { name, fake: 'document', ext }, evidence: name });
  }

  const risky = RISKY.has(category);
  const runnable = RUNNABLE.has(category);
  const lure = LURE_NAME_RE.exec(name);
  if (runnable && lure) b.add('download.lure-name', { params: { word: lure[0] } });
  const crack = CRACK_NAME_RE.exec(name);
  if ((runnable || category === 'archive') && crack) b.add('download.crack-keygen', { params: { word: crack[0] } });
  if (category === 'archive' && PASSWORD_NAME_RE.test(name)) b.add('download.password-in-name');
  const webLure = WEB_PAGE_EXTS.has(ext) ? (LURE_NAME_RE.exec(name)?.[0] ?? WEB_LURE_RE.exec(name)?.[0]) : undefined;

  const url = typeof ctx.url === 'string' ? ctx.url : '';
  const parsed = url ? parseUrlLoose(url) : undefined;
  if (parsed) {
    const host = parsed.url.hostname.toLowerCase();
    b.meta['host'] = host;
    if ((parsed.scheme === 'data' || parsed.scheme === 'blob') && (risky || category === 'archive')) {
      b.add('download.smuggled', { params: { scheme: parsed.scheme } });
    }
    if (webLure !== undefined && (parsed.scheme === 'data' || parsed.scheme === 'blob')) {
      b.add('download.web-page-lure', { severity: 'high', params: { ext, word: webLure } });
    }
    if (parsed.scheme === 'http' && runnable && !hostInfo(host).isPrivateIp) b.add('download.insecure');
    const platform = host ? platformOf(host, parsed.url.pathname) : undefined;
    if (platform) {
      b.meta['platform'] = platform.name;
      const severity = !risky ? 'low' : platform.kind === 'code-hosting' ? 'low' : 'medium';
      b.add('download.ugc-host', { severity, params: { platform: platform.name } });
    }
    if (parsed.scheme === 'http' || parsed.scheme === 'https') {
      const v = analyzeUrlInternal(url, {}, 1);
      b.merge(v, {
        minSeverity: 'medium',
        exclude: (f) => ['url.ugc-platform', 'url.ai-share-page', 'url.executable-path', 'url.tunnel', 'url.ipfs'].includes(f.ruleId),
      });
    }
  }

  if (webLure !== undefined && !b.has('download.web-page-lure')) b.add('download.web-page-lure', { params: { ext, word: webLure } });

  if (runnable) {
    // 0.1.36: "official" comes from the final download address, or from the maker's own download page: a page on
    // the maker's site with a real path that is not a search, redirect or user-content page (mirrors such as
    // VideoLAN's hand the file to other servers). Before, any address on the maker's registrable domain counted,
    // so a google.com search or redirect page, a bare-origin referrer or an attacker's own sites.google.com page
    // made a fake installer from any host "official".
    const fileDomain = domainOf(url);
    for (const sw of SOFTWARE) {
      if (!sw.re.test(name)) continue;
      const byFile = fileDomain !== undefined && sw.domains.includes(fileDomain);
      const byPage = !byFile && [ctx.pageUrl, ctx.referrer].some((u) => isMakerPage(u, sw.domains));
      if (!byFile && !byPage) {
        b.add('download.brand-mismatch', { params: { software: sw.name, ...(fileDomain ? { domain: fileDomain } : {}), domainText: fileDomain ?? 'an unknown site' } });
      } else if (category === 'executable' && !bidi && !b.has('download.double-extension')) {
        // Well-known software from its maker's own site: still a program, but expected.
        b.remove((f) => f.ruleId === 'download.ext.executable');
        b.add('download.ext.executable', { severity: 'low', params: { ext } });
        b.meta['officialSource'] = byFile ? true : 'page';
      }
      b.meta['software'] = sw.name;
      break;
    }
  }

  if (isAdClick(ctx.referrer) || isAdClick(ctx.pageUrl) || isAdClick(url)) {
    b.add('download.ad-referrer', { severity: runnable ? 'medium' : 'low' });
  }

  b.applyCombos(DOWNLOAD_RULES);
  return b.build();
}
