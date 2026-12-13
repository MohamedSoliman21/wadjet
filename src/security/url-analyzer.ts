import { parse as parseDomain } from 'tldts';
import type { NormalizedUrlInfo } from '@/shared/types';

// TLDs disproportionately observed in disposable phishing/spam campaigns.
// Treated strictly as a mild heuristic signal, never a standalone threat verdict.
const ELEVATED_RISK_TLDS = new Set<string>([
  'zip',
  'mov',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'top',
  'xyz',
  'buzz',
  'click',
  'link',
  'work',
  'loan',
  'men',
  'country',
  'kim',
  'science',
  'racing',
  'win',
  'bid',
  'stream',
  'download',
  'gdn',
  'icu',
  'cyou',
  'cfd',
  'sbs',
  'rest',
]);

const IPV4_REGEX = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const IPV6_HEX_GROUP = /^[0-9a-fA-F]{1,4}$/;
const INTRANET_SUFFIXES = ['.localhost', '.local', '.internal', '.lan', '.home.arpa'];
const DOUBLE_EXT_MATCH = /\.([a-z0-9]+)\.([a-z0-9]+)$/i;
const DOUBLE_EXT_FIRST = new Set([
  'pdf',
  'doc',
  'docx',
  'xls',
  'xlsx',
  'jpg',
  'png',
  'txt',
  'invoice',
]);
const DOUBLE_EXT_SECOND = new Set([
  'exe',
  'scr',
  'bat',
  'cmd',
  'msi',
  'vbs',
  'js',
  'ps1',
  'apk',
  'dmg',
  'zip',
  'hta',
  'lnk',
  'iso',
]);
const CREDENTIAL_PATH_REGEX =
  /(?:verify|update|confirm|secure|validate|unlock|suspend|billing|wallet|signin|log-?in|account-?recovery)/i;

function hasDoubleFileExtension(pathname: string): boolean {
  const match = DOUBLE_EXT_MATCH.exec(pathname);
  if (!match?.[1] || !match[2]) return false;
  return (
    DOUBLE_EXT_FIRST.has(match[1].toLowerCase()) && DOUBLE_EXT_SECOND.has(match[2].toLowerCase())
  );
}

// RFC 3492 Punycode constants
const PUNY_BASE = 36;
const PUNY_TMIN = 1;
const PUNY_TMAX = 26;
const PUNY_SKEW = 38;
const PUNY_DAMP = 700;
const PUNY_INITIAL_BIAS = 72;
const PUNY_INITIAL_N = 128;
const MAX_UNICODE = 0x10ffff;

function adaptBias(delta: number, numPoints: number, firstTime: boolean): number {
  let d = firstTime ? Math.floor(delta / PUNY_DAMP) : delta >> 1;
  d += Math.floor(d / numPoints);
  let k = 0;
  while (d > ((PUNY_BASE - PUNY_TMIN) * PUNY_TMAX) >> 1) {
    d = Math.floor(d / (PUNY_BASE - PUNY_TMIN));
    k += PUNY_BASE;
  }
  return k + Math.floor(((PUNY_BASE - PUNY_TMIN + 1) * d) / (d + PUNY_SKEW));
}

function basicToDigit(codePoint: number): number {
  if (codePoint >= 48 && codePoint <= 57) return codePoint - 48 + 26; // '0'-'9' -> 26..35
  if (codePoint >= 65 && codePoint <= 90) return codePoint - 65; // 'A'-'Z' -> 0..25
  if (codePoint >= 97 && codePoint <= 122) return codePoint - 97; // 'a'-'z' -> 0..25
  return PUNY_BASE;
}

function punycodeThreshold(k: number, bias: number): number {
  if (k <= bias) return PUNY_TMIN;
  if (k >= bias + PUNY_TMAX) return PUNY_TMAX;
  return k - bias;
}

function extractPunycodeBasicPrefix(
  input: string
): { output: number[]; startIndex: number } | null {
  const output: number[] = [];
  const lastDelim = input.lastIndexOf('-');
  if (lastDelim < 0) {
    return { output, startIndex: 0 };
  }
  for (let j = 0; j < lastDelim; j++) {
    const cp = input.codePointAt(j) || 0;
    if (cp >= 0x80) return null;
    output.push(cp);
  }
  return { output, startIndex: lastDelim + 1 };
}

function readPunycodeDelta(
  input: string,
  startIndex: number,
  startI: number,
  bias: number
): { nextIndex: number; nextI: number } | null {
  let index = startIndex;
  let i = startI;
  let w = 1;
  for (let k = PUNY_BASE; ; k += PUNY_BASE) {
    if (index >= input.length) return null;
    const digit = basicToDigit(input.codePointAt(index++) || 0);
    if (digit >= PUNY_BASE) return null;
    if (digit > Math.floor((Number.MAX_SAFE_INTEGER - i) / w)) return null;
    i += digit * w;
    const t = punycodeThreshold(k, bias);
    if (digit < t) return { nextIndex: index, nextI: i };
    if (w > Math.floor(Number.MAX_SAFE_INTEGER / (PUNY_BASE - t))) return null;
    w *= PUNY_BASE - t;
  }
}

/**
 * Pure TypeScript RFC 3492 Punycode decoder for a single DNS label (e.g. "xn--pple-43d" -> "аpple").
 * Returns the original label if not valid Punycode.
 */
export function decodePunycodeLabel(label: string): string {
  const lower = label.toLowerCase();

  if (!lower.startsWith('xn--') || lower.length > 253) {
    return label;
  }

  const input = lower.slice(4);
  if (!input) return label;

  const prefix = extractPunycodeBasicPrefix(input);
  if (!prefix) return label;

  const { output } = prefix;
  const index = prefix.startIndex;

  // RFC 3492: a delimiter must be followed by at least one non-basic delta.
  if (prefix.startIndex > 0 && index >= input.length) {
    return label;
  }

  const decoded = decodePunycode(input, index, output);
  if (!decoded) return label;

  try {
    return String.fromCodePoint(...decoded);
  } catch {
    return label;
  }
}

function decodePunycode(input: string, index: number, output: number[]): number[] | null {
  let n = PUNY_INITIAL_N;
  let i = 0;
  let bias = PUNY_INITIAL_BIAS;
  let insertedNonAscii = false;

  while (index < input.length) {
    const oldi = i;
    const step = readPunycodeDelta(input, index, i, bias);

    if (!step) return null;

    index = step.nextIndex;
    i = step.nextI;

    const outLen = output.length + 1;
    bias = adaptBias(i - oldi, outLen, oldi === 0);

    const deltaN = Math.floor(i / outLen);
    if (deltaN > MAX_UNICODE - n) return null;

    n += deltaN;
    i %= outLen;

    if (isInvalidCodePoint(n)) return null;

    insertedNonAscii = true;
    output.splice(i, 0, n);
    i += 1;

    if (output.length > 256) return null;
  }

  return insertedNonAscii ? output : null;
}

function isInvalidCodePoint(n: number): boolean {
  return (
    n < 0x80 ||
    (n >= 0x80 && n <= 0x9f) || // C1 control characters
    n === 0x061c || // Arabic Letter Mark
    (n >= 0x200e && n <= 0x200f) || // LRM / RLM
    (n >= 0x202a && n <= 0x202e) || // BiDi embedding / override controls (incl. RLO U+202E)
    (n >= 0x2066 && n <= 0x2069) || // BiDi isolate controls
    n > MAX_UNICODE ||
    (n >= 0xd800 && n <= 0xdfff)
  );
}

/**
 * Decodes every `xn--` Punycode label in a hostname into Unicode for accurate
 * homograph, mixed-script, normalization, and lookalike analysis.
 */
export function decodeHostnamePunycode(hostname: string): string {
  return hostname
    .split('.')
    .map((label) => (label.toLowerCase().startsWith('xn--') ? decodePunycodeLabel(label) : label))
    .join('.');
}

const UNICODE_SCRIPT_RANGES: ReadonlyArray<readonly [number, number, string]> = [
  [0x0041, 0x005a, 'Latin'],
  [0x0061, 0x007a, 'Latin'],
  [0x00c0, 0x024f, 'Latin'],
  [0x0250, 0x02af, 'IPA'],
  [0x1d00, 0x1dbf, 'Phonetic'],
  [0x1e00, 0x1eff, 'Latin'],
  [0x2c60, 0x2c7f, 'Latin'],
  [0xa720, 0xa7ff, 'Latin'],
  [0x0400, 0x052f, 'Cyrillic'],
  [0x1c80, 0x1c8f, 'Cyrillic'],
  [0x2de0, 0x2dff, 'Cyrillic'],
  [0xa640, 0xa69f, 'Cyrillic'],
  [0x0370, 0x03ff, 'Greek'],
  [0x1f00, 0x1fff, 'Greek'],
  [0x0530, 0x058f, 'Armenian'],
  [0x13a0, 0x13ff, 'Cherokee'],
  [0x10a0, 0x10ff, 'Georgian'],
  [0x0590, 0x05ff, 'Hebrew'],
  [0x0600, 0x06ff, 'Arabic'],
  [0x0900, 0x097f, 'Devanagari'],
  [0x0980, 0x09ff, 'Bengali'],
  [0x0b80, 0x0bff, 'Tamil'],
  [0x0e00, 0x0e7f, 'Thai'],
  [0x3040, 0x309f, 'Hiragana'],
  [0x30a0, 0x30ff, 'Katakana'],
  [0x4e00, 0x9fff, 'Han'],
  [0xac00, 0xd7af, 'Hangul'],
  [0xff01, 0xff5e, 'Fullwidth'],
  [0x1d400, 0x1d7ff, 'Mathematical'],
];

function classifyCodePointScript(code: number): string | null {
  for (const [start, end, script] of UNICODE_SCRIPT_RANGES) {
    if (code >= start && code <= end) return script;
  }
  return null;
}

/**
 * Identifies distinct Unicode scripts present in a hostname (decoding Punycode first).
 */
export function detectScriptsInHostname(hostname: string): string[] {
  const decoded = decodeHostnamePunycode(hostname);
  const scripts = new Set<string>();
  for (const ch of decoded) {
    const code = ch.codePointAt(0) ?? 0;
    const script = classifyCodePointScript(code);
    if (script) scripts.add(script);
  }
  return Array.from(scripts);
}

/**
 * Detects mixed Unicode scripts within any single DNS label (e.g. Latin + Cyrillic "аpple",
 * Latin + Greek, Latin + Armenian/Cherokee/Fullwidth/Mathematical).
 * Automatically decodes Punycode (`xn--`) labels first so real Chrome URLs are caught.
 */
export function detectMixedScriptHostname(hostname: string): boolean {
  const decoded = decodeHostnamePunycode(hostname);
  const labels = decoded.split('.').filter(Boolean);

  for (const label of labels) {
    const labelScripts = new Set<string>();
    for (const ch of label) {
      const code = ch.codePointAt(0) ?? 0;
      const script = classifyCodePointScript(code);
      if (script) labelScripts.add(script);
    }

    // Japanese commonly combines Han + Hiragana + Katakana; exclude that legitimate combination
    if (labelScripts.size > 1) {
      const nonJapaneseScripts = Array.from(labelScripts).filter(
        (s) => s !== 'Han' && s !== 'Hiragana' && s !== 'Katakana'
      );
      if (nonJapaneseScripts.length > 0) {
        return true;
      }
    }
  }

  return false;
}

/**
 * Checks for Unicode normalization anomalies (e.g. fullwidth characters, compatibility
 * confusables, mathematical alphanumerics, or non-NFC combining sequences).
 */
export function detectUnicodeNormalizationAnomaly(
  rawHostname: string,
  decodedHostname: string
): boolean {
  const combined = [rawHostname, decodedHostname];
  for (const host of combined) {
    if (!host) continue;
    // Any non-ASCII string whose NFKC form differs from itself (e.g., fullwidth, ligatures, superscripts, math bold)
    if (host.normalize('NFKC') !== host) {
      return true;
    }
    if (host.normalize('NFC') !== host) {
      return true;
    }
  }
  return false;
}

function parseIpv4Octets(host: string): number[] | null {
  if (!IPV4_REGEX.test(host)) return null;
  const octets = host.split('.').map(Number);
  return octets.length === 4 && octets.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)
    ? octets
    : null;
}

function isValidIpv6Address(raw: string): boolean {
  if (!raw.includes(':') || raw.includes(':::')) return false;
  const doubleColonParts = raw.split('::');
  if (doubleColonParts.length > 2) return false;

  const validateSide = (side: string, allowTrailingIpv4: boolean): number => {
    if (!side) return 0;
    const parts = side.split(':');
    let count = 0;
    for (let idx = 0; idx < parts.length; idx++) {
      const part = parts[idx] ?? '';
      if (allowTrailingIpv4 && idx === parts.length - 1 && part.includes('.')) {
        if (!parseIpv4Octets(part)) return -1;
        count += 2;
      } else if (IPV6_HEX_GROUP.test(part)) {
        count += 1;
      } else {
        return -1;
      }
    }
    return count;
  };

  if (doubleColonParts.length === 2) {
    const leftCount = validateSide(doubleColonParts[0] ?? '', false);
    const rightCount = validateSide(doubleColonParts[1] ?? '', true);
    return leftCount >= 0 && rightCount >= 0 && leftCount + rightCount < 8;
  }

  const totalGroups = validateSide(raw, true);
  return totalGroups === 8;
}

export function isIpLiteralHost(hostname: string): boolean {
  const clean = hostname.trim().replace(/^\[|\]$/g, '');
  if (!clean) return false;
  if (parseIpv4Octets(clean) !== null) return true;
  return isValidIpv6Address(clean);
}

export function isLocalhostHost(hostname: string): boolean {
  let clean = hostname.trim().toLowerCase();

  while (clean.endsWith('.')) {
    clean = clean.slice(0, -1);
  }

  if (clean.startsWith('[')) {
    clean = clean.slice(1);
  }

  if (clean.endsWith(']')) {
    clean = clean.slice(0, -1);
  }

  if (!clean) return false;

  if (clean === 'localhost' || clean === '::1' || clean.endsWith('.localhost')) {
    return true;
  }
  const octets = parseIpv4Octets(clean);
  if (octets?.[0] === 127) {
    return true;
  }
  return false;
}

/**
 * Returns true for loopback, RFC 1918 private IPs, link-local, IPv6 ULA/link-local,
 * unspecified addresses, single-label intranet hostnames, and reserved local suffixes.
 * Used to ensure private/corporate internal addresses are NEVER sent to external APIs.
 */
export function isPrivateOrLocalHost(hostname: string): boolean {
  const clean = normalizeHostname(hostname);

  if (!clean || isLocalhostHost(clean)) return true;

  const octets = parseIpv4Octets(clean);
  if (octets) return isPrivateIpv4(octets);

  if (isValidIpv6Address(clean)) {
    return isPrivateIpv6(clean);
  }

  return isLocalHostname(clean);
}

function normalizeHostname(hostname: string): string {
  let clean = hostname.trim().toLowerCase();

  while (clean.endsWith('.')) {
    clean = clean.slice(0, -1);
  }

  if (clean.startsWith('[')) {
    clean = clean.slice(1);
  }

  if (clean.endsWith(']')) {
    clean = clean.slice(0, -1);
  }

  return clean;
}

function isPrivateIpv4(octets: number[]): boolean {
  const [a, b] = octets;

  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b !== undefined && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b !== undefined && b >= 64 && b <= 127) ||
    (a !== undefined && a >= 224)
  );
}

function expandIpv6ToGroups(address: string): number[] | null {
  const parts = address.split('::');
  if (parts.length > 2) return null;

  const parseSide = (side: string, allowIpv4: boolean): number[] | null => {
    if (!side) return [];
    const tokens = side.split(':');
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i] ?? '';
      if (allowIpv4 && i === tokens.length - 1 && tok.includes('.')) {
        const octets = parseIpv4Octets(tok);
        if (!octets) return null;
        out.push(
          ((octets[0] ?? 0) << 8) | (octets[1] ?? 0),
          ((octets[2] ?? 0) << 8) | (octets[3] ?? 0)
        );
      } else if (IPV6_HEX_GROUP.test(tok)) {
        out.push(Number.parseInt(tok, 16));
      } else {
        return null;
      }
    }
    return out;
  };

  if (parts.length === 2) {
    const left = parseSide(parts[0] ?? '', false);
    const right = parseSide(parts[1] ?? '', true);
    if (!left || !right || left.length + right.length >= 8) return null;
    const zeros = new Array<number>(8 - left.length - right.length).fill(0);
    return [...left, ...zeros, ...right];
  }

  const all = parseSide(address, true);
  return all?.length === 8 ? all : null;
}

function isPrivateIpv6(address: string): boolean {
  const groups = expandIpv6ToGroups(address);
  if (!groups) {
    return (
      isIpv6LoopbackOrUnspecified(address) ||
      isIpv6UniqueLocal(address) ||
      isIpv6LinkLocal(address) ||
      (address.startsWith('::ffff:') && isPrivateIpv4MappedAddress(address))
    );
  }

  const allZeroPrefix = groups.slice(0, 7).every((g) => g === 0);
  if (allZeroPrefix && (groups[7] === 0 || groups[7] === 1)) {
    return true; // :: (unspecified) or ::1 (loopback) in any expanded/leading-zero form
  }

  const first = groups[0] ?? 0;
  if ((first & 0xfe00) === 0xfc00) return true; // fc00::/7 Unique Local
  if ((first & 0xffc0) === 0xfe80) return true; // fe80::/10 Link-Local
  if ((first & 0xff00) === 0xff00) return true; // ff00::/8 Multicast

  // IPv4-mapped IPv6 ::ffff:0:0/96
  if (groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff) {
    const hi = groups[6] ?? 0;
    const lo = groups[7] ?? 0;
    return isPrivateIpv4([(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff]);
  }

  return false;
}

function isIpv6LoopbackOrUnspecified(address: string): boolean {
  return address === '::' || address === '::1' || address === '0:0:0:0:0:0:0:1';
}

function isIpv6UniqueLocal(address: string): boolean {
  const firstGroup = address.split(':')[0] ?? '';
  return /^f[cd][0-9a-f]{2}$/i.test(firstGroup);
}

function isIpv6LinkLocal(address: string): boolean {
  const firstGroup = address.split(':')[0] ?? '';
  return /^fe[89ab][0-9a-f]$/i.test(firstGroup);
}

function isPrivateIpv4MappedAddress(address: string): boolean {
  const mapped = address.slice('::ffff:'.length);

  if (parseIpv4Octets(mapped)) {
    return isPrivateOrLocalHost(mapped);
  }

  const hexParts = mapped.split(':');
  if (hexParts.length !== 2 || !hexParts[0] || !hexParts[1]) {
    return false;
  }

  const hi = Number.parseInt(hexParts[0], 16);
  const lo = Number.parseInt(hexParts[1], 16);

  if (!Number.isFinite(hi) || !Number.isFinite(lo)) {
    return false;
  }

  const ipv4 = [(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff].join('.');

  return isPrivateOrLocalHost(ipv4);
}

function isLocalHostname(hostname: string): boolean {
  if (!hostname.includes('.')) return true;

  return INTRANET_SUFFIXES.some((suffix) => hostname.endsWith(suffix));
}

export interface RegistrableDomainDetails {
  registrableDomain: string;
  subdomain: string;
  publicSuffix: string;
  isPrivateSuffixHost: boolean;
}

/**
 * Extracts registrable domain (eTLD+1) locally using the maintained offline
 * Public Suffix List via `tldts` (including both ICANN and private multi-tenant suffixes
 * such as github.io, pages.dev, vercel.app, netlify.app, s3.amazonaws.com).
 */
export function extractRegistrableDomainDetails(hostname: string): RegistrableDomainDetails {
  let clean = hostname.toLowerCase();

  while (clean.endsWith('.')) {
    clean = clean.slice(0, -1);
  }

  if (!clean) {
    return { registrableDomain: '', subdomain: '', publicSuffix: '', isPrivateSuffixHost: false };
  }

  if (clean === 'localhost' || isIpLiteralHost(clean)) {
    return {
      registrableDomain: clean,
      subdomain: '',
      publicSuffix: '',
      isPrivateSuffixHost: false,
    };
  }

  const parsed = parseDomain(clean, { allowPrivateDomains: true });
  if (parsed.domain) {
    return {
      registrableDomain: parsed.domain,
      subdomain: parsed.subdomain ?? '',
      publicSuffix: parsed.publicSuffix ?? '',
      isPrivateSuffixHost: Boolean(parsed.isPrivate),
    };
  }

  // Fallback for non-ICANN reserved test/intranet TLDs (e.g. .test, .example, .local, .internal)
  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) {
    return {
      registrableDomain: clean,
      subdomain: '',
      publicSuffix: parts.length === 2 ? (parts[1] ?? '') : '',
      isPrivateSuffixHost: false,
    };
  }
  const reg = `${parts.at(-2)}.${parts.at(-1)}`;
  const sub = parts.slice(0, -2).join('.');
  return {
    registrableDomain: reg,
    subdomain: sub,
    publicSuffix: parts.at(-1) ?? '',
    isPrivateSuffixHost: false,
  };
}

export function extractRegistrableDomain(hostname: string): string {
  return extractRegistrableDomainDetails(hostname).registrableDomain;
}

function collectSuspiciousUrlPatterns(params: {
  hasUserInfoAtSymbol: boolean;
  isIpAddress: boolean;
  isLocalhost: boolean;
  isPunycode: boolean;
  hasNonAsciiHostname: boolean;
  hasMixedScripts: boolean;
  scriptsDetected: string[];
  hasUnicodeNormalizationAnomaly: boolean;
  subdomainDepth: number;
  port: string;
  hostname: string;
  registrableDomain: string;
  normalizedPathname: string;
  subdomain: string;
  suspiciousTld: boolean;
  trimmedLength: number;
  search: string;
}): string[] {
  const hyphenCount = (params.registrableDomain.match(/-/g) ?? []).length;
  const hasSuspiciousCredentialSubdomain =
    Boolean(params.subdomain) &&
    CREDENTIAL_PATH_REGEX.test(params.subdomain) &&
    (params.suspiciousTld || hyphenCount >= 2 || params.subdomainDepth >= 3);
  const hasNonStandardPort =
    Boolean(params.port) && params.port !== '80' && params.port !== '443' && !params.isLocalhost;

  const checks: Array<[boolean, string]> = [
    [params.hasUserInfoAtSymbol, 'Embedded credentials or deceptive "@" syntax in URL authority'],
    [
      params.isIpAddress && !params.isLocalhost,
      'Direct IP address used instead of a registered domain name',
    ],
    [
      params.isPunycode || params.hasNonAsciiHostname,
      'Internationalized domain name (IDN/Punycode) present — verify spelling carefully',
    ],
    [
      params.hasMixedScripts,
      `Mixed Unicode character scripts detected in hostname (${params.scriptsDetected.join(' + ')}) — potential homograph attack`,
    ],
    [
      params.hasUnicodeNormalizationAnomaly,
      'Unicode normalization anomaly detected in hostname (compatibility or confusable form)',
    ],
    [
      params.subdomainDepth >= 4,
      `Unusually deep subdomain hierarchy (${params.subdomainDepth} levels)`,
    ],
    [
      params.hostname.includes('--') && !params.isPunycode,
      'Multiple consecutive hyphens in hostname',
    ],
    [hyphenCount >= 3, `Registrable domain contains many hyphens (${hyphenCount})`],
    [
      hasDoubleFileExtension(params.normalizedPathname),
      'Suspicious double file extension in URL path',
    ],
    [
      hasSuspiciousCredentialSubdomain,
      'Account-verification language combined with suspicious subdomain structure',
    ],
    [params.trimmedLength > 350, `Unusually long URL (${params.trimmedLength} characters)`],
    [hasNonStandardPort, `Non-standard network port (:${params.port}) in website address`],
  ];

  const suspiciousPatterns = checks.filter(([matched]) => matched).map(([, message]) => message);
  if (
    /%[0-9a-fA-F]{2}(?:[^/]*%[0-9a-fA-F]{2}){10,}/.test(params.normalizedPathname + params.search)
  ) {
    suspiciousPatterns.push('Heavily percent-encoded URL path or query string');
  }
  return suspiciousPatterns;
}

/**
 * Normalizes and inspects a URL purely locally.
 * Strips fragments (#...) and embedded credentials from normalizedUrl for privacy hygiene.
 */
export function analyzeUrl(rawUrl: string): NormalizedUrlInfo {
  const empty: NormalizedUrlInfo = {
    isValid: false,
    isWebUrl: false,
    originalProtocol: '',
    normalizedUrl: '',
    origin: '',
    hostname: '',
    decodedHostname: '',
    registrableDomain: '',
    decodedRegistrableDomain: '',
    subdomain: '',
    tld: '',
    port: '',
    pathname: '',
    hasQueryParams: false,
    queryParamCount: 0,
    isHttps: false,
    isIpAddress: false,
    isLocalhost: false,
    isPrivateSuffixHost: false,
    isPunycode: false,
    hasNonAsciiHostname: false,
    hasMixedScripts: false,
    hasUnicodeNormalizationAnomaly: false,
    scriptsDetected: [],
    hasUserInfoAtSymbol: false,
    subdomainDepth: 0,
    urlLength: typeof rawUrl === 'string' ? rawUrl.length : 0,
    suspiciousTld: false,
    suspiciousPatterns: [],
  };

  if (!rawUrl || typeof rawUrl !== 'string') {
    return empty;
  }

  const trimmed = rawUrl.trim();
  const authorityMatch = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#\\]+)/.exec(trimmed);
  const rawAuthority = authorityMatch?.[1] ?? '';
  const hasUserInfoAtSymbol = rawAuthority.includes('@');

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return empty;
  }

  const protocol = parsed.protocol.toLowerCase();
  const isWebUrl = protocol === 'http:' || protocol === 'https:';
  if (!isWebUrl) {
    return {
      ...empty,
      isValid: true,
      isWebUrl: false,
      originalProtocol: protocol,
      normalizedUrl: `${protocol}//${parsed.hostname}`,
      hostname: parsed.hostname.toLowerCase(),
      decodedHostname: parsed.hostname.toLowerCase(),
    };
  }

  let hostname = parsed.hostname.toLowerCase();

  while (hostname.endsWith('.')) {
    hostname = hostname.slice(0, -1);
  }

  const decodedHostname = decodeHostnamePunycode(hostname);
  const isIpAddress = isIpLiteralHost(hostname);
  const isLocalhost = isLocalhostHost(hostname);

  const psl = extractRegistrableDomainDetails(hostname);
  const registrableDomain = psl.registrableDomain;
  const decodedRegistrableDomain = decodeHostnamePunycode(registrableDomain);
  const subdomain = !isIpAddress ? psl.subdomain : '';
  const subdomainDepth = subdomain ? subdomain.split('.').filter(Boolean).length : 0;

  const hostParts = hostname.split('.');
  const tld = !isIpAddress && hostParts.length > 1 ? (hostParts.at(-1) ?? '') : '';

  const rawHostSegment = rawAuthority.split('@').pop() ?? hostname;
  const rawHostOnly = rawHostSegment.startsWith('[')
    ? (/^\[[^\]]+\]/.exec(rawHostSegment)?.[0] ?? hostname)
    : (rawHostSegment.split(':')[0] ?? hostname);
  const isPunycode = hostname.split('.').some((label) => label.startsWith('xn--'));
  const hasNonAsciiHostname =
    // eslint-disable-next-line no-control-regex
    /[^\x00-\x7F]/.test(rawHostOnly) || /[^\x00-\x7F]/.test(decodedHostname);
  const scriptsDetected = detectScriptsInHostname(decodedHostname);
  const hasMixedScripts =
    detectMixedScriptHostname(rawHostOnly) || detectMixedScriptHostname(decodedHostname);
  const hasUnicodeNormalizationAnomaly = detectUnicodeNormalizationAnomaly(
    rawHostOnly,
    decodedHostname
  );

  // Build normalized URL without fragment and without userinfo
  const portSegment =
    parsed.port &&
    !(
      (protocol === 'https:' && parsed.port === '443') ||
      (protocol === 'http:' && parsed.port === '80')
    )
      ? `:${parsed.port}`
      : '';
  const normalizedPathname = parsed.pathname || '/';
  const normalizedUrl = `${protocol}//${hostname}${portSegment}${normalizedPathname}${parsed.search}`;

  let queryParamCount = 0;
  parsed.searchParams.forEach(() => {
    queryParamCount += 1;
  });

  const suspiciousTld = !isIpAddress && !isLocalhost && ELEVATED_RISK_TLDS.has(tld);
  const suspiciousPatterns = collectSuspiciousUrlPatterns({
    hasUserInfoAtSymbol,
    isIpAddress,
    isLocalhost,
    isPunycode,
    hasNonAsciiHostname,
    hasMixedScripts,
    scriptsDetected,
    hasUnicodeNormalizationAnomaly,
    subdomainDepth,
    port: parsed.port,
    hostname,
    registrableDomain,
    normalizedPathname,
    subdomain,
    suspiciousTld,
    trimmedLength: trimmed.length,
    search: parsed.search,
  });

  return {
    isValid: true,
    isWebUrl: true,
    originalProtocol: protocol,
    normalizedUrl,
    origin: `${protocol}//${hostname}${portSegment}`,
    hostname,
    decodedHostname,
    registrableDomain,
    decodedRegistrableDomain,
    subdomain,
    tld,
    port: parsed.port,
    pathname: normalizedPathname,
    hasQueryParams: queryParamCount > 0,
    queryParamCount,
    isHttps: protocol === 'https:',
    isIpAddress,
    isLocalhost,
    isPrivateSuffixHost: psl.isPrivateSuffixHost,
    isPunycode,
    hasNonAsciiHostname,
    hasMixedScripts,
    hasUnicodeNormalizationAnomaly,
    scriptsDetected,
    hasUserInfoAtSymbol,
    subdomainDepth,
    urlLength: trimmed.length,
    suspiciousTld,
    suspiciousPatterns,
  };
}
