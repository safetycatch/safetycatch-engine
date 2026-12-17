// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import { isBrandUserContent, platformOf } from '../core/brand-match.ts';
import { skeleton } from '../core/confusables.ts';
import { hostInfo, hostMatches } from '../core/domain.ts';
import { capInput, hasBidiControls, isJsSpace, safeEvidence, stripInvisible, trimEndWhile } from '../core/text.ts';
import { parseUrlLoose } from '../core/urls.ts';
import { guarded, VerdictBuilder } from '../core/verdict.ts';
import { CRACK_NAME_RE, DECOY_EXTENSIONS, DOWNLOAD_RULES, EXTENSIONS, LURE_NAME_RE, SOFTWARE, type Software } from '../rules/download.ts';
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

/** Host (lower case, no trailing dot) and path of an http(s) address. */
function hostPath(u: string | undefined): { host: string; path: string } | undefined {
  if (typeof u !== 'string' || u.length === 0) return undefined;
  const p = parseUrlLoose(u);
  if (!p || (p.scheme !== 'https' && p.scheme !== 'http') || !p.url.hostname) return undefined;
  return { host: p.url.hostname.toLowerCase().replace(/\.$/, ''), path: p.url.pathname };
}

/** The address is the maker's listed download page (exact host, path prefix). */
function isListedPage(u: string | undefined, pages: readonly string[] | undefined): boolean {
  if (!pages) return false;
  const hp = hostPath(u);
  if (!hp) return false;
  const here = `${hp.host}${hp.path}`.toLowerCase();
  return pages.some((p) => here.startsWith(p));
}

/**
 * The address is in one of the maker's GitHub repositories. `file`: only a release download
 * (github.com/<owner>/<repo>/releases/download/...); anything else in a repository (raw files of a pull request
 * or of a fork's commit, issue attachments) can be published by anyone. `page`: the repository's front page or
 * its releases pages, never issues, discussions or pull requests (0.1.38, round-5 revalidation).
 */
function isInRepo(u: string | undefined, repos: readonly string[] | undefined, mode: 'file' | 'page'): boolean {
  if (!repos) return false;
  const hp = hostPath(u);
  if (!hp || !['github.com', 'www.github.com'].includes(hp.host)) return false;
  const parts = hp.path.split('/').filter(Boolean);
  const [owner, repo] = parts;
  if (!owner || !repo || !repos.includes(`${owner}/${repo}`.toLowerCase())) return false;
  const rest = parts.slice(2).map((p) => p.toLowerCase());
  if (mode === 'file') return rest[0] === 'releases' && rest[1] === 'download' && rest.length >= 4;
  return rest.length === 0 || rest[0] === 'releases';
}

/** The file is on the maker's own project path on a host where anyone can publish ([host suffix, path prefix]). */
function isMakerPath(u: string | undefined, paths: Software['filePaths']): boolean {
  if (!paths) return false;
  const hp = hostPath(u);
  if (!hp) return false;
  const path = hp.path.toLowerCase();
  return paths.some(([h, p]) => (hp.host === h || hp.host.endsWith(`.${h}`)) && path.startsWith(p));
}

/** A host and path where anyone can publish a file: a listed platform or user content on a company's host. */
function isPublishable(u: string | undefined): boolean {
  const hp = hostPath(u);
  return hp !== undefined && (platformOf(hp.host, hp.path) !== undefined || isBrandUserContent(hp.host, hp.path));
}

/** GitHub's release-asset hosts: the file address names no repository, so the page that started it must. */
function isGithubAsset(u: string | undefined): boolean {
  const hp = hostPath(u);
  return hp !== undefined && /(?:^|\.)githubusercontent\.com$/.test(hp.host) && hp.host !== 'raw.githubusercontent.com';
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
    // 0.1.37: "official" comes from the final download address: a listed domain, or a file under the maker's own
    // GitHub repository. The page or referrer can vouch only in two listed cases: the maker's exact download page
    // that hands the file to mirrors (VideoLAN), and a GitHub asset download started from the maker's repository
    // page. Any other page on the maker's domain (search, redirect, forum, AMP, translate proxy, groups, an
    // attacker's own GitHub repository) never makes a foreign file official. 0.1.35 trusted any page on the
    // maker's domain; 0.1.36 used a list of paths that are not download pages, which the round-5 review bypassed.
    const fileDomain = domainOf(url);
    for (const sw of SOFTWARE) {
      if (!sw.re.test(name)) continue;
      const byFile =
        (fileDomain !== undefined && sw.domains.includes(fileDomain) && !isPublishable(url)) ||
        isMakerPath(url, sw.filePaths) ||
        isInRepo(url, sw.repos, 'file');
      const pages = [ctx.pageUrl, ctx.referrer];
      const byPage =
        !byFile &&
        (pages.some((u) => isListedPage(u, sw.pages)) || (isGithubAsset(url) && pages.some((u) => isInRepo(u, sw.repos, 'page'))));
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
