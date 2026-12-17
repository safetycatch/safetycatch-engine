// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import { brandsClaimedInText, isGovernmentHost, isKnownBrandHost, isOfficialFor } from '../core/brand-match.ts';
import { isMixedScript, scriptsOf } from '../core/confusables.ts';
import { hostInfo, hostMatches } from '../core/domain.ts';
import { capInput, charClass, normalizeForMatch, safeEvidence, WORD_CLASS } from '../core/text.ts';
import { extractUrls } from '../core/urls.ts';
import { guarded, VerdictBuilder } from '../core/verdict.ts';
import { UNVERIFIED_BRAND_DOMAINS } from '../rules/brands.ts';
import { FREE_EMAIL_DOMAINS, SHORTENERS } from '../rules/platforms.ts';
import { MESSAGE_RULES } from '../rules/message.ts';
import type { MessageContext, Verdict } from '../types.ts';
import { analyzeAuthInternal } from './auth.ts';
import { readCodeInternal } from './code.ts';
import { analyzeQrInternal } from './qr.ts';
import { analyzeUrlInternal } from './url.ts';

/**
 * Links extracted from one message. Each gets the official-host, URL, sign-in (device-code, consent) and
 * brand-mismatch checks (the full URL analysis since 0.1.38). 0.1.37: raised from 40 so that a pile of real links cannot push a phishing link out
 * of sight; a message with even more links is marked "could not check" instead of being judged on part of it.
 */
const MAX_EXTRACTED = 200;
/** Invisible characters hidden inside words (zero-width joiner is excluded because emoji use it). */
const HIDDEN_IN_WORD_RE = new RegExp(`${WORD_CLASS}${charClass([[0xad, 0xad], [0x180e, 0x180e], [0x200b, 0x200c], [0x2060, 0x2060], [0xfeff, 0xfeff]])}{1,40}${WORD_CLASS}`, 'g');
const WORD_RE = new RegExp(`${WORD_CLASS}{3,40}`, 'g');
const LOOKALIKE_SCRIPTS = new Set(['Cyrillic', 'Greek', 'Armenian', 'Cherokee']);

/**
 * Check an SMS, WhatsApp, Telegram, email or social message for scam patterns
 * (parcel and toll fees, account scares, one-time-code requests, gift cards,
 * "Hi Mum" new-number scams, job and investment scams) and check every link
 * in it with {@link analyzeUrl}.
 */
export function analyzeMessage(text: string, ctx?: MessageContext): Verdict {
  return guarded('message', () => analyzeMessageInternal(text, ctx ?? {}, 0));
}

/** @internal */
export function analyzeMessageInternal(input: unknown, ctx: MessageContext, depth: number): Verdict {
  const b = new VerdictBuilder('message');
  const { text: raw, truncated } = capInput(input);
  b.truncated = truncated;
  if (ctx.channel) b.meta['channel'] = ctx.channel;
  if (raw.trim().length === 0) {
    b.meta['empty'] = true;
    return b.build();
  }

  HIDDEN_IN_WORD_RE.lastIndex = 0;
  const hidden = raw.match(HIDDEN_IN_WORD_RE);
  if (hidden && hidden.length > 0) b.add('msg.hidden-chars', { params: { count: String(hidden.length) }, evidence: hidden[0] });

  const norm = normalizeForMatch(raw);
  b.matchPatterns(MESSAGE_RULES, norm.text, { norm, original: raw });

  let checkedWords = 0;
  WORD_RE.lastIndex = 0;
  for (const m of raw.matchAll(WORD_RE)) {
    if (checkedWords++ > 2000) break;
    const w = m[0];
    if (/^[A-Za-z0-9_]+$/.test(w)) continue;
    const scripts = scriptsOf(w);
    if (scripts.size < 2 || !isMixedScript(w)) continue;
    if (scripts.has('Latin') && [...scripts].some((s) => LOOKALIKE_SCRIPTS.has(s))) {
      b.add('msg.mixed-script', { params: { word: w }, span: [m.index ?? 0, (m.index ?? 0) + w.length] });
      break;
    }
  }

  // Links: every one is checked with the URL and sign-in analyzers; app links
  // (tg://login, sgnl://linkdevice, upi://...) are classified like QR payloads.
  // An unknown destination enables the "story + link" combos.
  const found = extractUrls(raw, MAX_EXTRACTED + 1, { appLinks: true });
  if (found.length > MAX_EXTRACTED) {
    // More links than are checked: the links past the limit are unseen, so the verdict says so and a
    // medium warning keeps it from looking calm (a device-code link can hide behind 200 harmless ones).
    found.length = MAX_EXTRACTED;
    b.meta['linksSkipped'] = true;
    b.markIncomplete();
    b.add('msg.link-flood', { params: { count: String(MAX_EXTRACTED) } });
  }
  const links = found.filter((l) => l.kind !== 'app');
  const appLinks = found.filter((l) => l.kind === 'app');
  if (links.length > 0) {
    b.add('msg.link');
    b.meta['links'] = links.map((l) => safeEvidence(l.url, 300));
  }
  if (appLinks.length > 0) {
    b.add('msg.link');
    b.meta['appLinks'] = appLinks.map((l) => safeEvidence(l.url, 300));
  }
  if (depth < 2) {
    // 0.1.36: every link gets the cheap official-host check, and the full analysis goes to links on other sites
    // first. Before, only the first 5 links were looked at, so five real usps.com links hid a phishing link.
    const officialOf = (url: string): boolean => {
      try {
        const linked = hostInfo(new URL(url).hostname);
        return isKnownBrandHost(linked) || isGovernmentHost(linked);
      } catch {
        return false;
      }
    };
    const checked = links.map((link) => ({ link, official: officialOf(link.url) }));
    if (checked.some((c) => !c.official)) b.add('msg.link-unofficial');
    // 0.1.38: every extracted link (at most MAX_EXTRACTED) gets the full URL analysis. 0.1.36-0.1.37 gave it to
    // five links only, links on other sites first, so five harmless links on other sites hid a sixth
    // (user@host, brand-in-subdomain, IP host...). 200 links take about 100 ms on a desktop.
    for (const { link } of checked) {
      const v = analyzeUrlInternal(link.url, {}, depth + 1);
      b.merge(v, { minSeverity: 'low', exclude: (f) => f.ruleId === 'url.insecure-http' });
    }
    // A sign-in link that arrives in a message was sent by someone: device-code and consent links are judged
    // accordingly. 0.1.37: every link gets this check, whatever its position. In 0.1.36 the reordering above
    // pushed an official device-code link (microsoft.com/devicelogin) out of the five full checks.
    for (const { link } of checked) b.merge(analyzeAuthInternal(link.url, { via: 'message' }), { minSeverity: 'low' });
    for (const link of appLinks) {
      b.add('msg.link-unofficial');
      b.merge(analyzeQrInternal(link.url), { minSeverity: 'low' });
    }
  }

  // The message speaks as a known company but its link goes somewhere else. Not judged: a link to any
  // known company's own site, a shortener (the destination is unknown), and domains a brand may use
  // but that could not be confirmed (UNVERIFIED_BRAND_DOMAINS).
  if (depth < 2 && links.length > 0) {
    const speakers = brandsClaimedInText(raw, true);
    if (speakers.length > 0) {
      for (const link of links) {
        let info: ReturnType<typeof hostInfo>;
        try {
          info = hostInfo(new URL(link.url).hostname);
        } catch {
          continue;
        }
        const site = info.domain ?? info.host;
        if (!site || isKnownBrandHost(info) || SHORTENERS.some((s) => hostMatches(info.host, s))) continue;
        if (speakers.some((b) => (UNVERIFIED_BRAND_DOMAINS[b.id] ?? []).some((d) => hostMatches(info.host, d)))) continue;
        b.add('msg.brand-link-mismatch', { params: { brand: speakers[0]?.name ?? '', domain: site }, evidence: link.url });
        break;
      }
    }
  }

  // Sender address that does not match the brand the message claims to be from.
  const sender = typeof ctx.sender === 'string' ? ctx.sender.trim() : '';
  const at = sender.lastIndexOf('@');
  if (at > 0) {
    const senderHost = sender
      .slice(at + 1)
      .replace(/[>\s].*$/s, '')
      .toLowerCase();
    const info = hostInfo(senderHost);
    const claimed = brandsClaimedInText(raw);
    if (claimed.length > 0 && info.domain) {
      b.meta['claimedBrands'] = claimed.map((c) => c.name);
      if (!claimed.some((c) => isOfficialFor(c, info))) {
        const brand = claimed[0]?.name ?? '';
        const official = claimed[0]?.domains[0] ?? '';
        if (FREE_EMAIL_DOMAINS.includes(info.domain) || FREE_EMAIL_DOMAINS.includes(senderHost)) {
          b.add('msg.sender-freemail', { params: { brand, domain: info.domain, official }, evidence: sender });
        } else {
          b.add('msg.sender-mismatch', { params: { brand, domain: info.domain, official }, evidence: sender });
        }
      }
    }
  }

  // A security code from a company: say what it really does (analyzers/code.ts). The company's own "if this was
  // not you, call us" line is not an account scare, so it no longer joins a number into "account scare plus a
  // number to call"; the code finding's advice is to call the number on the card instead.
  const code = readCodeInternal(raw, norm.text);
  if (code) {
    b.meta['code'] = { ...code };
    b.remove((f) => f.ruleId === 'msg.account-threat' && NOT_YOU_RE.test(f.evidence ?? ''));
    b.add(`msg.code.${code.purpose}`, { evidence: code.code });
  }

  // "We could not deliver your parcel; collect it tomorrow at the post office" with no link, no number to call,
  // no fee and no address to confirm is what carriers really send: there is nothing in it to act on. Kept as a
  // low note instead of a warning.
  if (found.length === 0 && b.has('msg.delivery-fee') && PICKUP_RE.test(norm.text) && !PARCEL_ASK_RE.test(norm.text) && !CALLABLE_RE.test(raw)) {
    const notice = b.findings.find((f) => f.ruleId === 'msg.delivery-fee');
    b.remove((f) => f.ruleId === 'msg.delivery-fee');
    b.add('msg.delivery-fee', notice?.evidence === undefined ? { severity: 'low' } : { severity: 'low', evidence: notice.evidence });
  }

  b.applyCombos(MESSAGE_RULES);
  return b.build();
}

/** A place where a parcel is collected in person. */
const PICKUP_RE =
  /\b(?:post office|parcel ?shop|pick-?up point|collection point|parcel locker|bureau de poste|point (?:relais|de retrait)|loja ctt|ponto de (?:recolha|entrega)|posto (?:de|dos) correios|ag[eê]ncia dos correios|oficina de correos|punto de recogida|postfiliale|paketshop|packstation|afhaalpunt|pakketpunt|postnl-punt|ufficio postale|punto di ritiro|kantor pos)\b/i;
/** Anything a parcel scam asks for: money, an address, a click or a reply. */
const PARCEL_ASK_RE =
  /\b(?:fees?|charges?|pay(?:ment)?|customs|dut(?:y|ies)|tax(?:es)?|address|click|tap|reply|confirm|verify|update|frais|pa[iy]e(?:r|z|ment)|douan\w*|adresse|cliqu\w*|confirm\w*|r[eé]pond\w*|taxas?|pag(?:ar|ue|amento)|alf[aâ]ndega|endere[cç]o|morada|cli(?:que|car)|respond\w*|tasas?|tarifas?|pagos?|aduanas?|direcci[oó]n|haz clic|pulsa|geb[uü]hr\w*|zoll\w*|zahl\w*|adresse|klick\w*|best[aä]tig\w*|kosten|betaal\w*|adres|klik\w*|bevestig\w*|spese|pagament\w*|dogan\w*|indirizzo|clicca\w*|conferma\w*|biaya|bayar|alamat|klik|konfirmasi)\b/i;
/** A phone number or a short code to write to. */
const CALLABLE_RE = /\d[\d\s().-]{6,}\d/;

/** The "if this was not you" line companies print under a code ("If you did not request this, call ..."). */
const NOT_YOU_RE = /^\s*(?:if\b|not you)/i;
