// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Code-purpose reader: recognises a security-code message from a company ("Your WhatsApp code: 123-456",
// "Use 482913 to add your card ending 4821 to Apple Pay") and says what the code really does. Toll,
// parcel, "view this photo" and "close your case" scams all end with the victim typing such a code into
// the criminal's page; the code's real purpose (add a card to a phone wallet, link a device) is printed
// in the company's own message, where the person can compare it with what they think they are doing.

import { brandsInTitle } from '../core/brand-match.ts';
import { capInput, normalizeForMatch, rx } from '../core/text.ts';
import { CODE_WORD, type CodePurpose, DO_NOT_SHARE, ISSUERS, PURPOSE_PATTERNS } from '../rules/code-purpose.ts';
import { patternSource } from '../rules/types.ts';

export type { CodePurpose } from '../rules/code-purpose.ts';

/** What a security-code message says about its code. Every field except `purpose` and `doNotShare` is best effort. */
export interface CodeMessage {
  /** What the code does. `generic` when the message does not say. */
  purpose: CodePurpose;
  /** The company named in the message (WhatsApp, Google, ...), when one is recognised. */
  issuer?: string;
  /** The code itself, as written. */
  code?: string;
  /** The message says not to share the code. */
  doNotShare: boolean;
  /** Last four digits of the card the message names. */
  cardEnding?: string;
  /** Amount of a payment the code approves, as written ("$49.99"). */
  amount?: string;
  /** Shop or payee of that payment, as written. */
  merchant?: string;
  /** Site a domain-bound code may be used on ("@apple.com #123456" on iPhone and Android). */
  boundDomain?: string;
}

/** Only the start of long texts is read: code messages are short. */
const READ_CHARS = 3000;
/** How far apart (in characters) a code word and the code may be. */
const NEAR = 40;

/** Codes: 4-8 digits, "123-456", "123 456", Google's "G-123456" or an 8-character linking code ("K7QX-9M2D"); not part of a phone number, amount, date or time. */
const TOKEN_RE = /(?<![\w.,:/+*•#-]|\d )(?:g-\d{6}|(?=[a-z0-9-]{0,8}\d)[a-z0-9]{4}-[a-z0-9]{4}|\d{3}[- ]\d{3}|\d{4,8})(?![\d,:/-]|\.\d| \d|\s?(?:%|kb|mb|gb|km|kg|am|pm|h\b))/g;
/** A currency or card-ending word just before a number: an amount or a card, not a code. */
const NOT_CODE_BEFORE = /(?:[$€£₹¥]|\b(?:usd|eur|gbp|inr|pkr|aed|sar|idr|mxn|brl|cad|aud|rs|rp|r\$|no|nr|ref|order|ending(?: in| with)?|ends? (?:in|with)|terminada en|terminado em|finissant par|berakhiran|eindigend op|endend auf|termina con)\.?)\s?$/;
/** "code" words that name something else: promo codes, postcodes, tracking codes, Indian "pin code" (a postcode). */
const OTHER_CODE_BEFORE = /\b(?:tracking|promo|promotional|coupon|discount|voucher|booking|reservation|reference|postal|post|zip|area|dress|qr|bar|gift|referral|invite|invitation|country|error|source|sort|swift|ifsc|branch|pin|product|offer|sale)\s?$/;
const CARD_ENDING_RE = /(?:ending(?: in| with)?|ends? (?:in|with)|terminada en|terminado em|finissant par|se terminant par|berakhiran|eindigend op|endend (?:auf|mit)|che termina (?:con|in)|[x*•]{2,}|\bx)\s?(\d{4})\b/;
const AMOUNT_RE = /(?:(?:\b(?:usd|eur|gbp|inr|pkr|aed|sar|idr|mxn|brl|cad|aud|rs\.?|rp\.?)|r\$|us\$|[$€£₹¥])\s?\d(?:[\d,.]*\d)?|\b\d(?:[\d,.]*\d)?\s?(?:€|\beur\b|\busd\b|\bgbp\b|\binr\b|\bpkr\b|\bsar\b|\baed\b))/i;
const MERCHANT_RE = /^\s*(?:at|to|with|chez|en|em|bei|presso|bij|di)\s+([A-Z0-9][\w&'.-]{1,30}(?: [A-Z0-9][\w&'.-]{1,30}){0,3})/;
const BOUND_RE = /(?:^|\s)@([a-z0-9-]+(?:\.[a-z0-9-]+)+)\s+#([a-z0-9-]{4,12})\b/i;
/** "Chase: Your code ...": the sender's name in front of the message. */
const SENDER_PREFIX_RE = /^\s*(?:<#>\s*)?([A-Z][A-Za-z0-9&'.-]{1,20}(?: [A-Z][A-Za-z0-9&'.-]{1,20}){0,2}):\s/;
/** Wallet names: they say where a card goes, not who sent the code. */
const WALLET_NAMES_RE = /\b(?:apple pay|apple wallet|google pay|google wallet|samsung pay|samsung wallet|amazon pay|paypal wallet)\b/g;
/** Words right before a code that make it the code even far from the word "code": "... is 482913", "Use 4821 to ...". */
const CODE_LEAD_RE = /(?:\b(?:is|are|es|est|é|adalah|ist|è|is uw|use|enter|type|utilice|usa|use o|saisissez|gunakan|verwenden sie|inserisci)|[:：])\s?$/;
/** "482913 is your ..." */
const CODE_TRAIL_RE = /^\s(?:is|es|est|é|adalah|ist|è|هو|है|ہے)\s/;
/** "Enter 123456 to verify your ... card for Google Wallet" (Google's issuer template has no word "code"). */
const USE_TO_RE = /\b(?:enter|use)\s(\d{4,8}|\d{3}[- ]\d{3})\s(?:to|as)\s(?:verify|add|confirm|sign|log|link|reset|activate|approve|complete)\b/;
/** How far a code with a lead or trail word may be from a code word. */
const FAR = 160;

let codeWordRe: RegExp | undefined;
/** All code words as one global pattern (built on first use). */
function codeWords(): RegExp {
  codeWordRe ??= rx(CODE_WORD.map((p) => `(?:${patternSource(p).source})`).join('|'), 'g');
  return codeWordRe;
}

/**
 * Read a security-code message: say whether it is one and, if so, what its code does, who sent it and
 * any card, amount or shop it names. Returns `undefined` for anything that is not a security-code
 * message (no code word next to a code). Works on the text alone; it cannot tell a genuine message from
 * a copy, so the answer is "what this code would do", never "this message is genuine".
 */
export function readCodeMessage(text: string): CodeMessage | undefined {
  try {
    const { text: raw } = capInput(text, READ_CHARS);
    return readCodeInternal(raw, normalizeForMatch(raw).text);
  } catch {
    return undefined;
  }
}

/** @internal `norm` is `normalizeForMatch(raw).text`. */
export function readCodeInternal(raw: string, norm: string): CodeMessage | undefined {
  const t = norm.slice(0, READ_CHARS);
  const bound = BOUND_RE.exec(raw.slice(0, READ_CHARS));
  const code = bound?.[2] ?? findCode(t);
  if (code === undefined) return undefined;

  let purpose: CodePurpose = 'generic';
  for (const [p, patterns] of PURPOSE_PATTERNS) {
    if (patterns.some((x) => x.re.test(t))) {
      purpose = p;
      break;
    }
  }
  const out: CodeMessage = { purpose, code, doNotShare: DO_NOT_SHARE.some((x) => x.re.test(t)) };
  // A bank named in the message sent it ("HDFC Bank card ... at Amazon"); otherwise the app or company it names.
  // Wallet names say where the card goes, not who sent the code.
  const named = t.replace(WALLET_NAMES_RE, ' ');
  const claimed = brandsInTitle(named);
  const issuer = claimed.find((x) => x.category === 'bank')?.name ?? ISSUERS.find(([, re]) => re.test(named))?.[0] ?? SENDER_PREFIX_RE.exec(raw)?.[1] ?? claimed[0]?.name;
  if (issuer) out.issuer = issuer;
  if (bound?.[1]) out.boundDomain = bound[1].toLowerCase();
  const card = CARD_ENDING_RE.exec(t);
  if (card?.[1]) out.cardEnding = card[1];
  const amount = AMOUNT_RE.exec(raw);
  if (amount && (purpose === 'payment' || purpose === 'wallet')) {
    out.amount = amount[0].trim();
    const merchant = MERCHANT_RE.exec(raw.slice(amount.index + amount[0].length, amount.index + amount[0].length + 80));
    if (merchant?.[1]) out.merchant = merchant[1].replace(/[.,]+$/, '');
  }
  return out;
}

/** The code in the text: a token within {@link NEAR} characters of a code word that names a security code. */
function findCode(t: string): string | undefined {
  // Numbers first (cheap); the code words are only looked for around them.
  if (!/\d/.test(t)) return undefined;
  const tokens: Array<{ code: string; start: number; end: number; reach: number }> = [];
  TOKEN_RE.lastIndex = 0;
  for (const m of t.matchAll(TOKEN_RE)) {
    if (tokens.length >= 20) break;
    const start = m.index;
    const end = start + m[0].length;
    const before = t.slice(Math.max(0, start - 16), start);
    if (NOT_CODE_BEFORE.test(before)) continue;
    const reach = CODE_LEAD_RE.test(before) || CODE_TRAIL_RE.test(t.slice(end, end + 8)) ? FAR : NEAR;
    tokens.push({ code: m[0].toUpperCase(), start, end, reach });
  }
  const first = tokens[0];
  const last = tokens[tokens.length - 1];
  if (!first || !last) return undefined;

  const from = Math.max(0, first.start - FAR);
  const window = t.slice(from, last.end + FAR);
  const words: Array<[number, number]> = [];
  const cw = codeWords();
  cw.lastIndex = 0;
  for (const m of window.matchAll(cw)) {
    if (words.length >= 20) break;
    const ws = from + m.index;
    const we = ws + m[0].length;
    // "pin code", "otp code": the second word decides.
    if (/^\s?code\b/.test(t.slice(we, we + 6))) continue;
    if (OTHER_CODE_BEFORE.test(t.slice(Math.max(0, ws - 16), ws))) continue;
    words.push([ws, we]);
  }
  if (words.length === 0) return USE_TO_RE.exec(t)?.[1]?.toUpperCase();
  let best: { code: string; dist: number } | undefined;
  for (const { code, start, end, reach } of tokens) {
    for (const [ws, we] of words) {
      const dist = start >= we ? start - we : ws >= end ? ws - end : 0;
      if (dist > reach) continue;
      if (!best || dist < best.dist) best = { code, dist };
    }
  }
  return best?.code;
}
