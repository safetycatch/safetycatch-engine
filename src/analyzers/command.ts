// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import { platformOf } from '../core/brand-match.ts';
import { hostInfo } from '../core/domain.ts';
import { decodeBase64Text, decodePowerShellEncoded } from '../core/encoding.ts';
import { levelRank } from '../core/levels.ts';
import { capInput, countInvisible, safeEvidence, stripInvisible, trimEndWhile } from '../core/text.ts';
import { extractUrls, type FoundUrl } from '../core/urls.ts';
import { guarded, VerdictBuilder } from '../core/verdict.ts';
import { COMMAND_RULES, HIDDEN_KEYWORDS, INSTALLER_TOOLS, KNOWN_INSTALLERS } from '../rules/command.ts';
import type { Verdict } from '../types.ts';
import { analyzeUrlInternal } from './url.ts';

/** Maximum nesting when decoding payloads inside payloads. */
const MAX_DEPTH = 2;
/**
 * Encoded or hidden payloads decoded per command. 0.1.37: raised from 5 (five harmless encoded commands hid a
 * sixth that downloads and runs); when the budget is used up the verdict is marked incomplete, never calm.
 */
const MAX_PAYLOADS = 12;
/** Addresses in one command that are looked at (one more is extracted to notice that there are more). */
const MAX_URLS = 10;

const ENCODED_FLAG_RE =
  /(?:^|[\s"'])[-/\u2013\u2014\u2015](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s{1,5}["']?([A-Za-z0-9+/]{4,}={0,2})/gi;
const FROM_B64_LITERAL_RE = /frombase64string\s*\(\s*["']([A-Za-z0-9+/]{16,}={0,2})["']/gi;
const SHELL_B64_RE =
  /\b(?:echo|printf)\s{1,5}(?:-[a-z]{1,3}\s{1,5})?["']?([A-Za-z0-9+/]{24,}={0,2})["']?\s*\|\s*base64\s{1,5}(?:-d|-D|--decode)|\bbase64\s{1,5}(?:-d|-D|--decode)\s{0,5}<<<\s{0,5}["']?([A-Za-z0-9+/]{24,}={0,2})/g;
// The look-behind makes the start of each run the only candidate (linear time); without it a
// long text of 119-character pieces was re-scanned from every position.
const BLOB_RE = /(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{120,}={0,2}/g;
const PS_CONTEXT_RE = /\b(?:powershell|pwsh)\b/i;
// 0.1.28: the Braille blank (U+2800) and the Ogham space (U+1680) render as empty space too.
const PADDING_RE = /\S([ \t\u00a0\u1680\u2000-\u200a\u202f\u205f\u2800\u3000]{40,})\S/;

/** 0.1.31: a link that opens Script Editor on a Mac with the script in the "script" parameter. */
const APPLESCRIPT_URL_RE = /\bapplescript:\/\/[^\s"'<>]{0,200}?[?&]script=([^&\s"'<>]{1,20000})/gi;

/** Percent-decoding that never throws: a broken sequence is left as it is. */
function percentDecode(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s.replace(/%([0-9a-f]{2})/gi, (_m, h: string) => String.fromCharCode(Number.parseInt(h, 16)));
  }
}

const INT_PIPE_RE = /\|\s{0,3}(?:%|foreach(?:-object)?)\s{0,3}\{\s{0,3}\[char\]\s{0,3}\(?\s{0,3}\$_\s{0,3}(?:(-bxor|[-+])\s{0,3}(0x[0-9a-f]{1,4}|\d{1,5}))?\s{0,3}\)?\s{0,3}\}/gi;

/**
 * 0.1.28: a list of numbers piped into "[char]($_ - 7)" (or + or -bxor, or no
 * offset at all) is how 2026 paste-and-run pages hide a command name from the
 * plain "[char]105" decoder. The list directly before the pipe is decoded once,
 * for matching only, and only when every result is a printable character.
 * Bounded: at most 12,000 characters before each pipe are read.
 */
function decodeIntPipelines(t: string): string {
  if (!t.includes('$_') || !/\[char\]/i.test(t)) return t;
  let out = '';
  let last = 0;
  INT_PIPE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = INT_PIPE_RE.exec(t)) !== null) {
    let start = m.index;
    const floor = Math.max(last, m.index - 12_000);
    while (start > floor) {
      const c = t.charCodeAt(start - 1);
      // digits, comma, space, tab, brackets, @
      if ((c >= 0x30 && c <= 0x39) || c === 0x2c || c === 0x20 || c === 0x09 || c === 0x28 || c === 0x29 || c === 0x40) start--;
      else break;
    }
    const list = t.slice(start, m.index).match(/\d{1,5}/g);
    if (list === null || list.length < 4) continue;
    const k = m[2] === undefined ? 0 : Number(m[2]);
    const op = m[1]?.toLowerCase();
    let decoded = '';
    let printable = true;
    for (const n of list) {
      const v = Number(n);
      const code = op === undefined ? v : op === '+' ? v + k : op === '-' ? v - k : v ^ k;
      if (code !== 9 && code !== 10 && (code < 0x20 || code > 0x7e)) {
        printable = false;
        break;
      }
      decoded += String.fromCharCode(code);
    }
    if (!printable) continue;
    out += t.slice(last, start) + decoded;
    last = INT_PIPE_RE.lastIndex;
  }
  return last === 0 ? t : out + t.slice(last);
}
const UNC_HOST_RE = /\\\\([a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,10})(?:@(?:ssl|\d{2,5}))?\\/gi;
const PRIVATE_SUFFIX_RE = /\.(?:local|lan|corp|internal|intranet|home|home\.arpa|localdomain|ad|domain)$/i;

const KEYWORD_RES: ReadonlyArray<readonly [string, RegExp]> = HIDDEN_KEYWORDS.map((k) => [
  k,
  new RegExp(`(?<![a-z0-9-])${k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![a-z0-9-])`, 'i'),
]);

const TOOL_RES: ReadonlyArray<{ readonly name: string; readonly domains: readonly string[]; readonly re: RegExp }> = INSTALLER_TOOLS.map((t) => ({
  name: t.name,
  domains: t.domains,
  re: new RegExp(`(?:^|[-.])(?:${t.tokens.join('|')})(?:$|[-.])`),
}));

/**
 * The tool whose name a host uses without being on one of that tool's own
 * domains ("claude-code-macos.example.com"), or undefined. The name must be a
 * whole part of the host name: "dockerhub-mirror" and "claudette" are not hits.
 * Hosts on a private suffix (.corp, .internal and similar) are left alone.
 */
function lookalikeInstallerTool(rawHost: string): string | undefined {
  const host = rawHost.toLowerCase();
  if (PRIVATE_SUFFIX_RE.test(host)) return undefined;
  const info = hostInfo(host);
  if (info.isIp || !info.isIcann || !info.domain) return undefined;
  const own = info.domain.split('.')[0] ?? '';
  const named = host.slice(0, Math.max(0, host.length - info.domain.length)) + own;
  for (const tool of TOOL_RES) {
    if (tool.domains.includes(info.domain)) continue;
    if (tool.re.test(named)) return tool.name;
  }
  return undefined;
}

const DOWNLOADER_RE = /\b(?:curl|wget|fetch|iwr|irm|invoke-webrequest|invoke-restmethod|download(?:string|file|data)|start-bitstransfer)(?:\.exe)?\b/i;
const URL_END_OK = /[\s|;&)`]/;

/**
 * 0.1.32: an address counts as a known installer only when it is written out in full as the argument of a download
 * command: not glued to more text ("https://get.docker.com"".example.com/a" downloads from another host), not stored
 * in a variable that is then extended ("$U".example.com), and without "." or ".." path steps, which curl removes
 * (".../Homebrew/install/../../someone/else/install.sh").
 */
function isLiteralDownloadArg(view: string, f: FoundUrl): boolean {
  const end = f.index + f.raw.length;
  const after = view[end];
  if (after !== undefined && !URL_END_OK.test(after)) {
    if (after !== '"' && after !== "'") return false;
    const next = view[end + 1];
    if (next !== undefined && !URL_END_OK.test(next)) return false;
  }
  let path = f.raw.replace(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i, '');
  path = path.replace(/[?#].*$/, '');
  if (/(?:^|\/)\.{1,2}(?:\/|$)|%2e/i.test(path)) return false;
  let i = f.index - 1;
  if (view[i] === '"' || view[i] === "'") i--;
  // Before the address: a space, or "(", "," or "=" as in DownloadString('https://...') and -Uri=https://...
  if (i >= 0 && !/[\s(,=]/.test(view[i] ?? '')) return false;
  const start = Math.max(0, f.index - 400);
  const before = view.slice(start, f.index);
  const cut = Math.max(before.lastIndexOf(';'), before.lastIndexOf('|'), before.lastIndexOf('&'), before.lastIndexOf('\n'));
  return DOWNLOADER_RE.test(before.slice(cut + 1));
}

const DECODE_VAR_RE = /\b([a-z_]\w{0,30})=["']?\$\([^\n]{0,200}?\bbase64\s{1,5}(?:-d|-D|--decode)\b/gi;

/**
 * 0.1.32: "NAME=$(... base64 -d ...)" and later "eval $NAME" (or "eval \"$NAME", "eval ${NAME"). Done in code with
 * bounded work: at most 20 assignments, each followed by a search of the next 8,000 characters.
 */
function decodedVariableEval(view: string): string | undefined {
  if (!/\beval\b/i.test(view) || !/base64/i.test(view)) return undefined;
  DECODE_VAR_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  let count = 0;
  while ((m = DECODE_VAR_RE.exec(view)) !== null && count++ < 20) {
    const name = m[1] ?? '';
    const tail = view.slice(DECODE_VAR_RE.lastIndex, DECODE_VAR_RE.lastIndex + 8000);
    if (new RegExp(`\\beval\\s{1,5}["']?\\$\\{?${name}\\b`, 'i').test(tail)) return m[0];
  }
  DECODE_VAR_RE.lastIndex = 0;
  return undefined;
}

/**
 * 0.1.32: "curl -O <url>" and "wget <url>" save the file under the last part of the address; running that name in
 * the next step is the "curl | bash" trick split in two. Works on commands split at ";", "&&", "||" and line breaks.
 */
function remoteNameRun(view: string): string | undefined {
  if (!/\b(?:curl|wget)\b/i.test(view)) return undefined;
  const parts = view.split(/;|&&|\|\||\n/, 200);
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i] ?? '';
    const isWget = /^\s*(?:sudo\s+)?wget\b/i.test(p) && !/\s(?:-O|--output-document)(?:\s|=)/.test(p);
    const isCurlO = /^\s*(?:sudo\s+)?curl(?:\.exe)?\b/i.test(p) && /\s(?:-[a-zA-Z]*O[a-zA-Z]*|--remote-name)(?=\s|$)/.test(p);
    if (!isWget && !isCurlO) continue;
    const url = /https?:\/\/[^\s"'<>|;&]{1,500}/i.exec(p)?.[0];
    if (!url) continue;
    const file = url.replace(/[?#].*$/, '').split('/').pop() ?? '';
    if (!/^[\w.-]{1,100}$/.test(file) || !/[a-z]/i.test(file)) continue;
    const esc = file.replace(/[.\\+*?^${}()|[\]-]/g, '\\$&');
    const runRe = new RegExp(`^\\s*(?:chmod\\s{1,5}(?:\\+x|[0-7]{3,4})\\s{1,5}\\S+\\s*$|(?:sudo\\s{1,5})?(?:(?:(?:\\/(?:usr\\/)?bin\\/)?(?:ba|z|k|da)?sh|source|\\.|python[0-9.]{0,4}|node|perl|ruby)\\s{1,5})?["']?(?:\\.\\/)?${esc}["']?(?:\\s|$))`, 'i');
    for (let k = i + 1; k <= i + 3 && k < parts.length; k++) {
      const q = parts[k] ?? '';
      if (!runRe.test(q)) break;
      if (!/^\s*chmod\b/i.test(q)) return `${p.trim()} … ${q.trim()}`.slice(0, 200);
    }
  }
  return undefined;
}

/** Tags whose presence means an "official installer" explanation is not enough. */
const DANGER_TAGS = ['lure', 'concealment', 'stealth', 'encoded', 'obfuscation', 'lolbin', 'defense-evasion', 'remote-access', 'destructive', 'credential-theft', 'in-memory'];
/** Tags explained away by an official installer URL. */
const INSTALLER_TAGS = ['download', 'execute', 'pipe-to-shell', 'powershell-flags', 'policy-bypass', 'tls-setup'];

/** Rules whose findings an install-script address explains (they carry an installer tag). */
const INSTALLER_RULE_IDS: ReadonlySet<string> = new Set([...COMMAND_RULES.filter((r) => r.tags?.some((t) => INSTALLER_TAGS.includes(t))).map((r) => r.id), 'url.executable-path']);
/** First host label that names an install or download service ("get.k0s.sh", "install.zerotier.com"). */
const INSTALL_HOST_LABEL_RE = /^(?:get|install|installer|setup|sh|sdk|dl|download|downloads|pkg|run|cli)[.-]/;
/** A file name that names an install script ("/install.sh", "/linux-installer.sh", "/get-cli", "/elan-init.sh"). */
const INSTALL_PATH_RE = /(?:^|[/_.-])(?:install|setup|bootstrap|kickstart|get|init|launch|download)/;
/** Things honest install one-liners do not do: send data, skip certificate checks, hide output, run in the background. */
const NOT_INSTALLER_RE = /\bcurl(?:\.exe)?\b[^|\n)]{0,300}\s(?:-[a-zA-Z]*k[a-zA-Z]*|--insecure|-d|--data(?:-[a-z]+)?|-F|--form)(?=\s|$)|\bnohup\b|\bdisown\b|>\s{0,3}\/dev\/null|>\s{0,3}nul\b|[;&]\s{0,3}exit\b|\bcmd(?:\.exe)?\s{1,5}\/[ck]\b/;

/**
 * The host of a download-and-run command that has the shape of an honest
 * project installer, or undefined. Every address must be on one registrable
 * domain, plain (https or no scheme, no IP address, no long hex or UUID id, no
 * query) and at least one must name an install script. This is a shape, not a
 * reputation: an attacker can copy it, which is why the result stays medium.
 */
function unlistedInstallerHost(view: string, urls: readonly string[]): string | undefined {
  // Plain http is never an honest installer. Addresses written without a scheme come back from
  // extractUrls with one added, so the command text is checked, not the extracted address.
  if (urls.length === 0 || NOT_INSTALLER_RE.test(view) || /\bhttp:\/\//i.test(view)) return undefined;
  let domain: string | undefined;
  let host = '';
  let named = false;
  for (const raw of urls) {
    let parsed: URL;
    try {
      parsed = new URL(/^https?:\/\//i.test(raw) ? raw : `https://${raw}`);
    } catch {
      return undefined;
    }
    const info = hostInfo(parsed.hostname);
    if (info.isIp || !info.isIcann || !info.domain || parsed.search !== '' || parsed.port !== '') return undefined;
    if (domain !== undefined && info.domain !== domain) return undefined;
    domain = info.domain;
    // Shared hosting (GitHub raw files, cloud storage, tunnels, site builders): anyone can put a
    // script there, so the address says nothing about who published it.
    if (platformOf(parsed.hostname, parsed.pathname)) return undefined;
    const path = parsed.pathname.toLowerCase();
    if (path.split('/').some((seg) => /^[0-9a-f]{8,}$/.test(seg) && /\d/.test(seg) && /[a-f]/.test(seg)) || /[0-9a-f]{8}-[0-9a-f]{4}-/.test(path)) return undefined;
    // A host label counts only directly on the registrable domain ("get.k0s.sh"), so that
    // "get.docker.com.evil.example" does not.
    const label = parsed.hostname.slice(0, Math.max(0, parsed.hostname.length - info.domain.length - 1));
    // The install word must be in the file name, not in a folder ("/Get-System-Techniques/…/x.ps1").
    const file = path.split('/').filter((seg) => seg.length > 0).pop() ?? '';
    if ((INSTALL_HOST_LABEL_RE.test(`${label}.`) && !label.includes('.')) || INSTALL_PATH_RE.test(`/${file}`)) {
      named = true;
      host ||= parsed.hostname;
    }
  }
  return named ? host : undefined;
}

/** Undo common command obfuscation so that hidden words can be matched. */
export function deobfuscateCommand(text: string): { text: string; tricks: string[] } {
  const tricks: string[] = [];
  // 0.1.32: a line continuation (backslash, PowerShell backtick or cmd caret before the line break) is one command to
  // the shell. Joined with a space so the words stay apart; not counted as a trick, because people write it too.
  let t = stripInvisible(text).replace(/[\\`^]\r?\n[ \t]*/g, ' ');
  if (t.length !== text.length) tricks.push('invisible characters');
  const nfkc = t.normalize('NFKC');
  if (nfkc !== t) tricks.push('look-alike characters');
  // PowerShell reads en and em dashes as "-" and curly quotes as quotes (0.1.27: quotes too, so a command name split
  // across curly-quoted pieces is joined again; https://devblogs.microsoft.com/powershell/em-dash-en-dash-dash-dash-dash/).
  t = nfkc.replace(/[\u2013\u2014\u2015]/g, '-').replace(/[\u2018\u2019\u201a\u201b]/g, "'").replace(/[\u201c\u201d\u201e]/g, '"');
  const steps: ReadonlyArray<readonly [RegExp, string, string]> = [
    [/(?<=[A-Za-z0-9])`(?=[A-Za-z0-9])/g, '', 'backticks'],
    [/(?<=[A-Za-z0-9])\^(?=[A-Za-z0-9])/g, '', 'carets'],
    [/(?<=[A-Za-z0-9])""(?=[A-Za-z0-9])/g, '', 'empty quotes'],
    [/(['"])\s{0,3}\+\s{0,3}\1/g, '', 'split strings'],
  ];
  for (const [re, rep, name] of steps) {
    const next = t.replace(re, rep);
    if (next !== t) {
      tricks.push(name);
      t = next;
    }
  }
  // 0.1.34: bash and zsh drop quotes and backslashes inside a word before running it, so "cu''rl", "\"cu\"rl" and
  // "ba\sh" run curl and bash, and a wildcard such as "/bin/ba?h" after a pipe runs a shell. Only words that come
  // out as a shell or downloader name are rewritten; any other quoted text is left alone.
  const shellWords = unquoteShellWords(t);
  if (shellWords !== t) {
    tricks.push('quotes inside a word');
    t = shellWords;
  }
  const globbed = expandShellGlobs(t);
  if (globbed !== t) {
    tricks.push('wildcards in the shell name');
    t = globbed;
  }
  // 0.1.28: "[char](98+7)" is folded to "[char]105" first, and number lists with an offset are decoded.
  const piped = decodeIntPipelines(t.replace(/\[char\]\s{0,3}\(\s{0,3}(\d{1,5})\s{0,3}([-+])\s{0,3}(\d{1,5})\s{0,3}\)/gi, (_m, a: string, op: string, b: string) => `[char]${Math.max(0, op === '+' ? Number(a) + Number(b) : Number(a) - Number(b))}`));
  if (piped !== t) {
    tricks.push('character codes');
    t = piped;
  }
  const charCodes = t.replace(/(?:\[char\]\s{0,3}(?:0x[0-9a-f]{1,4}|\d{1,5})\s{0,3}\+?\s{0,3}){2,}/gi, (run) => {
    const codes = run.match(/0x[0-9a-f]{1,4}|\d{1,5}/gi) ?? [];
    return codes.map((c) => String.fromCharCode(Number(c) & 0xffff)).join('');
  });
  const charArrays = charCodes.replace(/\[char\[\]\]\s{0,3}\(\s{0,3}((?:(?:0x[0-9a-f]{1,4}|\d{1,5})\s{0,3},\s{0,3}){1,500}(?:0x[0-9a-f]{1,4}|\d{1,5}))\s{0,3}\)/gi, (_m, list: string) =>
    list
      .split(',')
      .map((c) => String.fromCharCode(Number(c.trim()) & 0xffff))
      .join(''),
  );
  if (charArrays !== t) {
    if (!tricks.includes('character codes')) tricks.push('character codes');
    t = charArrays;
  }
  // 0.1.19: strings built at run time ("'iZZwr'.Replace('ZZ','')", "('i','e','x') -join ''") and variables that hold a
  // program name ("set a=ms&set b=hta&call !a!!b!", "$c='iex'; & $c"). Each is expanded once, for matching only.
  const built = buildPsStrings(t);
  if (built !== t) {
    tricks.push('strings built at run time');
    t = built;
  }
  const cmdVars = expandCmdVariables(t);
  if (cmdVars !== t) {
    tricks.push('cmd variables');
    t = cmdVars;
  }
  const psVars = expandPsVariables(t);
  if (psVars !== t) {
    tricks.push('PowerShell variables');
    t = psVars;
  }
  return { text: t, tricks };
}

/** Program names that a quote or backslash inside the word may hide (see {@link unquoteShellWords}). */
const SHELL_WORD_NAMES: ReadonlySet<string> = new Set([
  'bash', 'sh', 'zsh', 'dash', 'ksh', 'fish', 'curl', 'wget', 'python', 'python3', 'perl', 'ruby', 'node', 'php',
  'osascript', 'base64', 'eval', 'source', 'nc', 'ncat', 'sudo',
]);
/** A shell word made of plain characters, backslash-escaped letters and short quoted pieces. */
const SHELL_WORD_RE = /(?<![\w'"\\$])(?:[A-Za-z0-9_/.-]|\\[A-Za-z]|'[A-Za-z0-9_/.-]{0,12}'|"[A-Za-z0-9_/.-]{0,12}")+/g;

/** Join "cu''rl", "\"cu\"rl" and "ba\sh" when the joined word (or its last path part) is a program name. */
function unquoteShellWords(text: string): string {
  if (!/['"\\]/.test(text)) return text;
  return text.replace(SHELL_WORD_RE, (word) => {
    if (!/['"\\]/.test(word)) return word;
    const joined = word.replace(/\\([A-Za-z])/g, '$1').replace(/['"]/g, '');
    const base = (joined.split('/').pop() ?? '').toLowerCase();
    return SHELL_WORD_NAMES.has(base) ? joined : word;
  });
}

const SHELL_NAMES = ['bash', 'sh', 'zsh', 'dash', 'ksh'] as const;
/** A wildcard program name right after a pipe ("| /bin/ba?h", "| ba[s]h"). */
const PIPE_GLOB_RE = /(\|\s{0,3}(?:sudo\s+)?(?:\/[\w.-]{1,20}){0,3}\/?)([a-z?*[\]]{1,12})(?=\s|$|;|&|\))/gi;

/** Replace a wildcard shell name after a pipe with the one shell name it matches. */
function expandShellGlobs(text: string): string {
  if (!text.includes('|') || !/[?*[]/.test(text)) return text;
  return text.replace(PIPE_GLOB_RE, (all, head: string, name: string) => {
    if (!/[?*[]/.test(name)) return all;
    let source = '';
    for (let i = 0; i < name.length; i++) {
      const c = name[i] as string;
      if (c === '?') source += '.';
      else if (c === '*') source += '.{0,8}';
      else if (c === '[') {
        const end = name.indexOf(']', i + 1);
        if (end < 0) return all;
        source += `[${name.slice(i + 1, end).replace(/[^a-z]/gi, '')}]`;
        i = end;
      } else if (c === ']') return all;
      else source += c.toLowerCase();
    }
    let re: RegExp;
    try {
      re = new RegExp(`^${source}$`, 'i');
    } catch {
      return all;
    }
    const hit = SHELL_NAMES.find((s) => re.test(s));
    return hit !== undefined ? `${head}${hit}` : all;
  });
}

const QUOTED_RE = /(['"])([^'"\n]{0,40})\1/g;
/** Only plain text is replaced; a regular expression from the pasted text is never compiled. */
const LITERAL_RE = /^[\w .,:/\\-]{1,40}$/;

/** PowerShell `.Replace()`, literal `-replace` and `-join` on quoted strings, repeated for chains (at most 8 rounds). */
function buildPsStrings(text: string): string {
  if (!/\.replace\(|-c?replace\b|-join\b/i.test(text)) return text;
  let out = text;
  for (let round = 0; round < 8; round++) {
    const next = out
      .replace(/(['"])([^'"\n]{0,500})\1\s{0,3}\.replace\(\s{0,3}(['"])([^'"\n]{1,40})\3\s{0,3},\s{0,3}(['"])([^'"\n]{0,40})\5\s{0,3}\)/gi, (all, q: string, s: string, _q2, from: string, _q3, to: string) =>
        LITERAL_RE.test(from) ? `${q}${s.split(from).join(to)}${q}` : all,
      )
      .replace(/(['"])([^'"\n]{0,500})\1\s{0,3}-c?replace\s{0,3}(['"])([^'"\n]{1,40})\3\s{0,3},\s{0,3}(['"])([^'"\n]{0,40})\5/gi, (all, q: string, s: string, _q2, from: string, _q3, to: string) =>
        LITERAL_RE.test(from) ? `${q}${s.split(new RegExp(from.replace(/[.\\/-]/g, '\\$&'), 'i')).join(to)}${q}` : all,
      )
      .replace(/\(\s{0,3}((?:['"][^'"\n]{0,40}['"]\s{0,3},\s{0,3}){1,200}['"][^'"\n]{0,40}['"])\s{0,3}\)\s{0,3}-join\s{0,3}(['"])([^'"\n]{0,5})\2/gi, (_all, list: string, _q, sep: string) =>
        `'${[...list.matchAll(QUOTED_RE)].map((x) => x[2] ?? '').join(sep)}'`,
      )
      .replace(/-join\s{0,3}\(\s{0,3}((?:['"][^'"\n]{0,40}['"]\s{0,3},\s{0,3}){1,200}['"][^'"\n]{0,40}['"])\s{0,3}\)/gi, (_all, list: string) =>
        `'${[...list.matchAll(QUOTED_RE)].map((x) => x[2] ?? '').join('')}'`,
      );
    if (next === out) break;
    out = next;
  }
  return out;
}

/** cmd `set name=value` followed by `%name%`, `!name!` or a substring `%name:~2,5%`. */
function expandCmdVariables(text: string): string {
  if (!/\bset\s/i.test(text)) return text;
  const vars = new Map<string, string>();
  const setRe = /\bset\s{1,3}"?([a-z_]\w{0,30})=([^&|\n"]{0,300})/gi;
  let m: RegExpExecArray | null;
  while ((m = setRe.exec(text)) !== null && vars.size < 50) vars.set((m[1] ?? '').toLowerCase(), m[2] ?? '');
  if (vars.size === 0) return text;
  const part = (v: string, a: string | undefined, l: string | undefined): string => {
    if (a === undefined) return v;
    const s = Number(a) < 0 ? Math.max(0, v.length + Number(a)) : Number(a);
    if (l === undefined) return v.slice(s);
    const n = Number(l);
    return n < 0 ? v.slice(s, Math.max(s, v.length + n)) : v.slice(s, s + n);
  };
  return text.replace(/([%!])([a-z_]\w{0,30})(?::~(-?\d{1,4})(?:,(-?\d{1,4}))?)?\1/gi, (all, _d, name: string, a: string | undefined, l: string | undefined) => {
    const v = vars.get(name.toLowerCase());
    return v === undefined ? all : part(v, a, l);
  });
}

/** PowerShell `$name = 'text'` followed by `$name` or `${name}` (not where it is assigned again). */
function expandPsVariables(text: string): string {
  if (!/\$[a-z_]\w{0,30}\s{0,3}=\s{0,3}['"]/i.test(text)) return text;
  const vars = new Map<string, string>();
  const setRe = /\$([a-z_]\w{0,30})\s{0,3}=\s{0,3}(['"])([^'"\n]{0,300})\2/gi;
  let m: RegExpExecArray | null;
  while ((m = setRe.exec(text)) !== null && vars.size < 50) vars.set((m[1] ?? '').toLowerCase(), m[3] ?? '');
  return text.replace(/\$\{?([a-z_]\w{0,30})\}?(?!\s{0,3}=[^=])/gi, (all, name: string) => vars.get(name.toLowerCase()) ?? all);
}

const INSTALLER_URL_TAIL: ReadonlySet<number> = new Set([...')"\'`;,'].map((c) => c.charCodeAt(0)));

function normalizeForInstaller(url: string): string {
  return trimEndWhile(url.toLowerCase().replace(/^https?:\/\//, ''), (c) => INSTALLER_URL_TAIL.has(c));
}

/** A command segment that downloads something or pipes into a shell or iex. */
const FETCH_OR_RUN_SEGMENT_RE =
  /\b(?:curl|wget|aria2c|iwr|irm|invoke-webrequest|invoke-restmethod|start-bitstransfer|bitsadmin|certutil|downloadstring|downloadfile|downloaddata)\b|\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\|\s*(?:iex|invoke-expression)\b/i;

/** Download tools whose plain arguments are fetch targets. */
const FETCH_TOOL_RE = /^(?:curl|wget|aria2c|iwr|irm|invoke-webrequest|invoke-restmethod|start-bitstransfer)(?:\.exe)?$/i;
/** Options of those tools that take a value which is not a fetch target (output file, header, user agent...). */
const VALUE_OPTIONS: ReadonlySet<string> = new Set([
  '-o', '--output', '-h', '--header', '-a', '--user-agent', '-e', '--referer', '-u', '--user', '-d', '--data', '--data-raw',
  '--data-binary', '-x', '--proxy', '--proto', '--proto-redir', '-w', '--write-out', '-t', '--upload-file', '-k', '--config',
  '--cacert', '--cert', '--key', '-b', '--cookie', '-c', '--cookie-jar', '-m', '--max-time', '--connect-timeout', '--retry',
  '-r', '--range', '-p', '--directory-prefix', '--output-document', '-outfile', '-useragent', '-headers', '-method', '-body',
  '-timeoutsec', '-proxy', '-destination', '--tlsv1.2',
]);
/** A host with a path ("evil.example/x.sh") anywhere in a downloading segment. */
const HOST_WITH_PATH_RE = /(?<![\w./@-])(?:[a-z0-9-]+\.)+[a-z]{2,63}(?::\d{1,5})?\/[^\s'"`)]*/gi;
/** A bare host ("evil.example") given to a download tool as a plain argument. */
const BARE_HOST_RE = /^(?:https?:\/\/)?(?:[a-z0-9-]+\.)+[a-z]{2,63}(?::\d{1,5})?(?:[/?#]\S*)?$/i;

function stripShellToken(t: string): string {
  return t.replace(/^[$(`'"{]+/, '').replace(/[)`'"};,]+$/, '');
}

/**
 * Every fetch target in a segment that downloads something must be one of the listed installer addresses.
 * 0.1.37 (round-5 review, ENG-N01) checked only that the segment contained one listed address. 0.1.38 (round-5
 * revalidation): segments are also split at a single "&" and at pipes, every plain argument of curl, wget,
 * iwr or irm counts as a target (option values such as -o file.sh do not), and every host with a path in the
 * segment must belong to a listed address. Before, "curl -sSf https://sh.rustup.rs evil.example/x.sh | sh", a
 * single "&", a pipe chain or "$(curl … evil.example/…)" next to a listed installer was rated "official installer".
 */
function everyFetchSegmentAttributed(view: string, installerUrls: readonly string[]): boolean {
  const listed = installerUrls.map(normalizeForInstaller).filter((u) => u.length > 0);
  const isListed = (token: string): boolean => {
    const t = normalizeForInstaller(token);
    return t.length > 0 && listed.some((u) => t === u || t.startsWith(u) || u.startsWith(t + '/'));
  };
  for (const segment of view.split(/;|&&?|\|\|?|\r?\n|\$\(|`/)) {
    if (!FETCH_OR_RUN_SEGMENT_RE.test(segment)) continue;
    if (!installerUrls.some((u) => segment.includes(u))) return false;
    for (const m of segment.matchAll(HOST_WITH_PATH_RE)) {
      // A host with a path that is part of a listed address (its own path, or the listed address's host) is fine.
      const at = m.index ?? 0;
      const covering = installerUrls.some((u) => {
        const i = segment.indexOf(u);
        return i >= 0 && at >= i && at < i + u.length;
      });
      if (!covering && !isListed(m[0])) return false;
    }
    const tokens = segment.trim().split(/\s+/).map(stripShellToken).filter(Boolean);
    for (let i = 0; i < tokens.length; i++) {
      if (!FETCH_TOOL_RE.test(tokens[i] ?? '')) continue;
      for (let j = i + 1; j < tokens.length; j++) {
        const t = tokens[j] ?? '';
        if (t.startsWith('-')) {
          if (VALUE_OPTIONS.has(t.toLowerCase()) && !t.includes('=')) j++;
          continue;
        }
        if (BARE_HOST_RE.test(t) && !isListed(t)) return false;
      }
    }
  }
  return true;
}

function knownInstallerFor(url: string): string | undefined {
  const u = normalizeForInstaller(url);
  for (const inst of KNOWN_INSTALLERS) {
    for (const prefix of inst.prefixes) {
      const p = normalizeForInstaller(prefix);
      if (u === p || u.startsWith(p.endsWith('/') ? p : `${p}/`) || u.startsWith(`${p}?`) || u.startsWith(`${p}#`) || (p.endsWith('/') && u.startsWith(p))) {
        return inst.name;
      }
    }
  }
  return undefined;
}

/**
 * Analyse text that is about to be pasted into a terminal, the Windows Run box,
 * PowerShell, or File Explorer's address bar (ClickFix, FileFix and similar).
 * Encoded payloads (PowerShell -EncodedCommand, inline Base64) are decoded and
 * analysed too.
 */
export function analyzeCommand(text: string): Verdict {
  return guarded('command', () => analyzeCommandInternal(text, 0));
}

/** @internal Recursive implementation (depth counts decoded layers). */
export function analyzeCommandInternal(input: unknown, depth: number): Verdict {
  const b = new VerdictBuilder('command');
  const { text, truncated } = capInput(input);
  b.truncated = truncated;
  if (text.trim().length === 0) {
    b.meta['empty'] = true;
    return b.build();
  }

  const invisible = countInvisible(text);
  if (invisible > 0) b.add('cmd.hidden-chars', { params: { count: String(invisible) } });

  const pad = PADDING_RE.exec(text);
  if (pad && pad[1]) {
    const start = pad.index + 1;
    b.add('cmd.padding.spaces', { params: { count: String(pad[1].length) }, span: [start, start + pad[1].length], evidence: text.slice(Math.max(0, start - 30), start + pad[1].length + 60) });
  }

  // 1. Patterns on the raw text (exact spans), then on the de-obfuscated view.
  b.matchPatterns(COMMAND_RULES, text);
  const deob = deobfuscateCommand(text);
  if (deob.text !== text) {
    b.matchPatterns(COMMAND_RULES, deob.text, { spans: false, evidencePrefix: '(after removing disguises) ' });
    const rawLower = text.toLowerCase();
    for (const [kw, re] of KEYWORD_RES) {
      if (re.test(deob.text) && !re.test(rawLower)) {
        b.add('cmd.obfuscation.hidden-keyword', { params: { keyword: kw, trick: deob.tricks.join(', ') || 'character tricks' }, evidence: kw });
        break;
      }
    }
  }
  const view = deob.text;
  const varEval = decodedVariableEval(view);
  if (varEval !== undefined) b.add('cmd.unix.decode-unpack-exec', { evidence: varEval });
  const remoteRun = remoteNameRun(view);
  if (remoteRun !== undefined && !b.has('cmd.unix.download-then-run')) b.add('cmd.unix.download-then-run', { evidence: remoteRun });

  // 2. Encoded payloads: decode and analyse what is inside.
  const decoded: string[] = [];
  const seen = new Set<string>();
  const decodeAndMerge = (payload: string, source: string): void => {
    if (decoded.length >= MAX_PAYLOADS || seen.has(payload)) return;
    seen.add(payload);
    decoded.push(payload);
    if (depth >= MAX_DEPTH) return;
    const inner = analyzeCommandInternal(payload, depth + 1);
    b.merge(inner, { evidencePrefix: `decoded ${source}: ` });
  };

  // 0.1.37: matchAll works on its own copy of each pattern. Before, the nested analysis of a decoded payload reset
  // the shared global patterns' lastIndex, so this loop started again from the first match, used up its budget on
  // repeats and never reached a later payload (five harmless encoded commands hid a sixth).
  let m: RegExpExecArray | null;
  let flagCount = 0;
  let payloadsSkipped = false;
  for (const fm of view.matchAll(ENCODED_FLAG_RE)) {
    if (flagCount++ >= MAX_PAYLOADS) {
      payloadsSkipped = true;
      break;
    }
    m = fm;
    const value = m[1] ?? '';
    const plain = decodePowerShellEncoded(value);
    if (plain !== undefined) {
      b.add('cmd.ps.encoded', { evidence: `decoded: ${plain.slice(0, 100)}` });
      decodeAndMerge(plain, '-EncodedCommand');
    } else if (PS_CONTEXT_RE.test(view)) {
      b.add('cmd.ps.encoded', { evidence: value.slice(0, 40) });
    }
  }

  const budgetLeft = (): boolean => {
    if (decoded.length < MAX_PAYLOADS) return true;
    payloadsSkipped = true;
    return false;
  };
  for (m of view.matchAll(FROM_B64_LITERAL_RE)) {
    if (!budgetLeft()) break;
    const plain = decodeBase64Text(m[1] ?? '');
    if (plain !== undefined) decodeAndMerge(plain, 'Base64 text');
  }

  for (m of view.matchAll(SHELL_B64_RE)) {
    if (!budgetLeft()) break;
    const plain = decodeBase64Text(m[1] ?? m[2] ?? '');
    if (plain !== undefined) decodeAndMerge(plain, 'Base64 text');
  }

  for (m of view.matchAll(APPLESCRIPT_URL_RE)) {
    if (!budgetLeft()) break;
    const script = percentDecode(m[1] ?? '');
    b.add('cmd.mac.applescript-url', { evidence: `script: ${script.slice(0, 100)}` });
    decodeAndMerge(script, 'Script Editor link');
  }

  for (m of view.matchAll(BLOB_RE)) {
    if (!budgetLeft()) break;
    const blob = m[0];
    if ([...seen].some((s) => s.length > 0 && blob.includes(s.slice(0, 16)))) continue;
    const plain = decodeBase64Text(blob);
    if (plain !== undefined && !decoded.includes(plain)) {
      b.add('cmd.encoded-blob', { evidence: `decoded: ${plain.slice(0, 100)}` });
      decodeAndMerge(plain, 'Base64 block');
    }
  }
  if (payloadsSkipped) {
    b.meta['payloadsSkipped'] = true;
    b.markIncomplete();
  }

  // 3. Network shares on internet hosts (FileFix / WebDAV).
  UNC_HOST_RE.lastIndex = 0;
  while ((m = UNC_HOST_RE.exec(view)) !== null) {
    const host = (m[1] ?? '').toLowerCase();
    if (PRIVATE_SUFFIX_RE.test(host)) continue;
    const info = hostInfo(host);
    if (!info.isIp && info.isIcann && info.domain) {
      b.add('cmd.unc-remote', { params: { host }, evidence: m[0] });
      break;
    }
  }
  UNC_HOST_RE.lastIndex = 0;

  // 4. URLs: official installers, paste sites, and risky destinations.
  // 0.1.36: one address more than is checked is extracted. When there are more, the command is never "all known
  // installers": ten listed installer addresses used to push a foreign download out of view and clear every
  // download-and-run finding.
  const extracted = extractUrls(view, MAX_URLS + 1);
  const urlsOverflow = extracted.length > MAX_URLS;
  if (urlsOverflow) b.meta['urlsSkipped'] = true;
  const found = extracted.slice(0, MAX_URLS);
  const urls = found.map((u) => u.url);
  const literal = found.map((f) => isLiteralDownloadArg(view, f));
  const installers = found.map((f, i) => (literal[i] ? knownInstallerFor(f.url) : undefined));
  const allKnown =
    urls.length > 0 &&
    !urlsOverflow &&
    installers.every((n) => n !== undefined) &&
    everyFetchSegmentAttributed(
      view,
      found.map((f) => f.raw),
    );
  b.meta['urls'] = urls.map((u) => safeEvidence(u, 200));
  let urlChecks = 0;
  // Download-and-run in any form: piped into a shell, or fetched and then started.
  const runsDownload = b.hasTag('pipe-to-shell') || ((b.hasTag('download') || b.hasTag('remote-payload')) && (b.hasTag('execute') || b.hasTag('in-memory')));
  urls.forEach((u, i) => {
    if (installers[i]) return;
    let parsedHost = '';
    let parsedPath = '';
    try {
      const parsed = new URL(u);
      parsedHost = parsed.hostname;
      parsedPath = parsed.pathname;
    } catch {
      return;
    }
    if (depth === 0 && runsDownload && !b.has('cmd.installer-lookalike')) {
      const tool = lookalikeInstallerTool(parsedHost);
      if (tool !== undefined) b.add('cmd.installer-lookalike', { params: { name: tool, host: parsedHost }, evidence: u });
    }
    const platform = platformOf(parsedHost, parsedPath);
    if (platform && (platform.kind === 'paste' || platform.kind === 'file-sharing')) {
      b.add('cmd.paste-site', { params: { platform: platform.name }, evidence: u });
    }
    if (urlChecks++ < 5 && depth === 0) {
      const v = analyzeUrlInternal(u, {}, 1);
      if (levelRank(v.level) >= levelRank('medium')) b.merge(v, { minSeverity: 'medium', extraTags: ['remote-payload'] });
    }
  });

  if (allKnown && !DANGER_TAGS.some((t) => b.hasTag(t)) && depth === 0) {
    const name = installers.find((n) => n !== undefined) ?? 'a known project';
    b.remove((_f, tags) => tags.some((t) => INSTALLER_TAGS.includes(t)));
    b.clearTag('download');
    b.clearTag('execute');
    b.add('cmd.known-installer', { params: { name }, evidence: urls[0] });
    b.meta['knownInstaller'] = name;
  } else if (depth === 0 && !DANGER_TAGS.some((t) => b.hasTag(t)) && b.findings.some((f) => !f.ruleId.startsWith('url.')) && b.findings.every((f) => INSTALLER_RULE_IDS.has(f.ruleId))) {
    // 0.1.14: an installer that is not on the list. Without this, every honest
    // `curl … | sh` from a project the list does not know was rated like an attack.
    // 0.1.37: as above, every downloading segment must carry one of the extracted addresses.
    const host =
      literal.every(Boolean) && !urlsOverflow && everyFetchSegmentAttributed(view, found.map((f) => f.raw)) ? unlistedInstallerHost(view, urls) : undefined;
    if (host !== undefined) {
      b.remove(() => true);
      b.clearTag('download');
      b.clearTag('execute');
      b.add('cmd.unlisted-installer', { params: { host }, evidence: urls[0] });
      b.meta['unlistedInstaller'] = host;
    }
  }

  if (decoded.length > 0) b.meta['decodedPayloads'] = decoded.length;
  b.applyCombos(COMMAND_RULES);

  // A link is not a command: if only the URL checks found something serious (for
  // example a copied look-alike link), report at most medium. analyzeUrl is the
  // right place to judge links.
  const trimmed = text.trim();
  if (urls.length === 1 && /^(?:https?:\/\/|www\.)\S+$/i.test(trimmed)) b.meta['bareLink'] = true;
  const findings = b.findings;
  const seriousUrl = findings.some((f) => f.ruleId.startsWith('url.') && levelRank(f.severity) >= levelRank('high'));
  const seriousCmd = findings.some((f) => !f.ruleId.startsWith('url.') && levelRank(f.severity) >= levelRank('high'));
  if (seriousUrl && !seriousCmd) b.capLevel('medium');
  return b.build();
}
