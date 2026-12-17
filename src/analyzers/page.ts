// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import { isKnownBrandHost, isBrandUserContent, platformOf } from '../core/brand-match.ts';
import { hostInfo } from '../core/domain.ts';
import { levelRank } from '../core/levels.ts';
import { capInput, firstMatch, normalizeForMatch } from '../core/text.ts';
import { LONG_TEXT, mayMatchAll, TextIndex } from '../core/prefilter.ts';
import { parseUrlLoose } from '../core/urls.ts';
import { guarded, VerdictBuilder } from '../core/verdict.ts';
import { COMMAND_LINE_HINT, EDUCATIONAL_PATTERNS, PAGE_RULES, STRONG_EDUCATIONAL } from '../rules/page.ts';
import { EDUCATIONAL_KEY, tableClauses } from '../rules/prefilter-table.ts';
import type { PageContext, RiskLevel, Verdict } from '../types.ts';
import { analyzeCommandInternal } from './command.ts';

const INSTRUCTION_TAGS = ['run-dialog', 'win-x', 'terminal', 'file-explorer', 'download-run', 'bypass-warning'];
/** Tags of the silent code-relay context rules (cleared on a company's own site). */
const CODE_RELAY_SIGNALS = ['link-steps', 'view-gate', 'phone-entry', 'fee-story', 'otp-ask', 'card-form', 'toll-story'];
/** One call to the command analyzer gets at most this many command-looking lines and characters (a chunk). */
const MAX_COMMAND_LINES = 200;
const COMMAND_CHARS = 24_000;
/** A command-looking line with an address, a pipe, an encoded or hidden part, or text run as code. */
const SUSPICIOUS_LINE = /https?:|\/\/|\||\biex\b|invoke-expression|-e(?:nc(?:odedcommand)?)?\s|frombase64|\\\\[a-z0-9]|mshta|-decode|\$\(/i;
/** A line that runs something it fetched or decoded: piped into a shell or iex, encoded, mshta, a decode step. */
const DANGER_LINE = /\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\|\s*(?:iex|invoke-expression)\b|\biex\b|invoke-expression|-e(?:nc(?:odedcommand)?)?\s+[a-z0-9+/=]{16}|frombase64|mshta|-decode|\$\((?:curl|wget)/i;

/**
 * Analyse the visible text of a page for "paste and run" instructions
 * (ClickFix, FileFix, fake CAPTCHA and fake error pages) in several languages.
 * Commands shown on the page are checked with {@link analyzeCommand}.
 */
export function analyzePageText(text: string, ctx?: PageContext): Verdict {
  return guarded('page', () => analyzePageInternal(text, ctx ?? {}));
}

function analyzePageInternal(input: unknown, ctx: PageContext): Verdict {
  const b = new VerdictBuilder('page');
  const { text: raw, truncated } = capInput(input);
  b.truncated = truncated;
  if (raw.trim().length === 0) {
    b.meta['empty'] = true;
    return b.build();
  }
  const norm = normalizeForMatch(raw);
  b.matchPatterns(PAGE_RULES, norm.text, { norm, original: raw });

  // Commands written on the page itself: lines (split at "\n" or "\r\n") that look like commands.
  // 0.1.36: before, only the first 40 such lines were kept, so 40 filler lines that merely name "bash" or "curl" hid a
  // real download-and-run line below them. Now every hint line of the (already capped) text is seen, and when they
  // exceed the character budget the lines that carry an address, a pipe or a run-text-as-code word are kept first.
  // Page order is kept when everything fits (a variable set on one line may be used on the next).
  const hinted: string[] = [];
  let total = 0;
  for (let start = 0; start <= raw.length; ) {
    let end = raw.indexOf('\n', start);
    if (end < 0) end = raw.length;
    const cut = end < raw.length && end > start && raw.charCodeAt(end - 1) === 0x0d ? end - 1 : end;
    const len = cut - start;
    if (len > 0) {
      const line = raw.slice(start, cut);
      if (COMMAND_LINE_HINT.test(line)) {
        hinted.push(line);
        total += len + 1;
      }
    }
    start = end + 1;
  }
  // 0.1.37 (round-5 review): over one chunk, EVERY hint line is still analysed, in chunks, so filler lines that look
  // suspicious ("curl https://docs... | less") cannot push the real line out. Lines that run what they fetch or
  // decode go first, then lines with an address or pipe, then the rest; the worst chunk wins and a critical chunk
  // stops early. The page text is already capped (100,000 characters), which bounds the work. Lines over 4,000
  // characters are no longer dropped (padding a command line used to hide it).
  const chunks: string[][] = [];
  if (hinted.length <= MAX_COMMAND_LINES && total <= COMMAND_CHARS) {
    if (hinted.length > 0) chunks.push(hinted);
  } else {
    const danger = hinted.filter((l) => DANGER_LINE.test(l));
    const suspicious = hinted.filter((l) => !DANGER_LINE.test(l) && SUSPICIOUS_LINE.test(l));
    const rest = hinted.filter((l) => !DANGER_LINE.test(l) && !SUSPICIOUS_LINE.test(l));
    let current: string[] = [];
    let size = 0;
    for (const line of [...danger, ...suspicious, ...rest]) {
      if (current.length > 0 && (current.length >= MAX_COMMAND_LINES || size + line.length + 1 > COMMAND_CHARS)) {
        chunks.push(current);
        current = [];
        size = 0;
      }
      current.push(line);
      size += line.length + 1;
    }
    if (current.length > 0) chunks.push(current);
    b.meta['commandChunks'] = chunks.length;
  }
  let cmd: Verdict | undefined;
  for (const chunk of chunks) {
    const v = analyzeCommandInternal(chunk.join('\n'), 0);
    if (!cmd || levelRank(v.level) > levelRank(cmd.level) || (v.level === cmd.level && v.score > cmd.score)) cmd = v;
    if (cmd.level === 'critical') break;
  }
  if (cmd) {
    if (levelRank(cmd.level) >= levelRank('medium')) {
      const top = cmd.findings[0];
      const severity: RiskLevel = cmd.level === 'critical' ? 'critical' : cmd.level === 'high' ? 'high' : 'medium';
      b.add('page.embedded-command', { severity, params: { command: top?.title ?? 'risky command' }, evidence: top?.evidence });
      b.meta['embeddedCommand'] = { level: cmd.level, score: cmd.score, ruleIds: cmd.findings.map((f) => f.ruleId).slice(0, 10) };
    }
  }

  // Instructions on a page anyone can publish (AI chat shares, site builders).
  if (typeof ctx.url === 'string' && ctx.url.length > 0) {
    const parsed = parseUrlLoose(ctx.url);
    const platform = parsed ? platformOf(parsed.url.hostname, parsed.url.pathname) : undefined;
    // A company's own site may show its own linking code or ask for the code it sent (web.whatsapp.com, a bank's
    // 3-D Secure page): code-relay findings are only about other sites.
    // 0.1.36: not on pages anyone can publish under a brand's domain (sites.google.com, Google Forms, SharePoint,
    // shared AI chats): those are the scammer's page, not the company's.
    // 0.1.37: also not on forum threads, groups, posts and proxies on a brand's own host (BRAND_USER_CONTENT), and
    // a trailing dot no longer hides the platform.
    if (parsed && !platform && !isBrandUserContent(parsed.url.hostname, parsed.url.pathname) && isKnownBrandHost(hostInfo(parsed.url.hostname))) {
      b.remove((f) => f.ruleId.startsWith('page.code-relay.'));
      for (const tag of CODE_RELAY_SIGNALS) b.clearTag(tag);
    }
    if (parsed) {
      if (platform) {
        b.meta['platform'] = platform.name;
        if (INSTRUCTION_TAGS.some((t) => b.hasTag(t))) b.add('page.ugc-host', { params: { platform: platform.name } });
      }
    }
  }

  // Articles that describe ClickFix are capped at medium.
  // 0.1.32: two everyday words ("protects visitors from malware and spam campaigns") in a lure page's footer capped a
  // critical page at medium. Now at least one strong word (clickfix, filefix, threat actor, social engineering,
  // infostealer) is needed; a short page also needs a second strong word or four words in all.
  let educational = 0;
  let strong = 0;
  const index = new TextIndex(norm.text);
  for (const [i, re] of EDUCATIONAL_PATTERNS.entries()) {
    if (mayMatchAll(tableClauses(EDUCATIONAL_KEY, i, re, norm.text.length >= LONG_TEXT), index) && firstMatch(re, norm.text)) {
      educational++;
      if (STRONG_EDUCATIONAL.has(i)) strong++;
    }
  }
  const educationalPage = educational >= 2 && strong >= 1 && (norm.text.length >= 3000 || strong >= 2 || educational >= 4);

  b.applyCombos(PAGE_RULES);
  if (educationalPage) {
    b.add('page.educational');
    // 0.1.34: a lure page's author can write the strong words too ("This check protects you from ClickFix and FileFix
    // tricks."). When the page itself carries a command that runs a download, only a long article (3,000 characters
    // and four educational words) is still capped at medium; a short page is capped at high, so it keeps a warning.
    const runsCommand =
      b.has('page.combo.clickfix-with-command') ||
      b.findings.some((f) => f.ruleId === 'page.embedded-command' && levelRank(f.severity) >= levelRank('high'));
    const article = norm.text.length >= 3000 && educational >= 4;
    b.capLevel(runsCommand && !article ? 'high' : 'medium');
  }
  // Both tell the same story (a toll or parcel page that wants the bank's code): keep one, so the level stays high.
  if (b.has('page.combo.code-relay-bank')) b.remove((f) => f.ruleId === 'page.combo.code-relay-card-otp');
  return b.build();
}
