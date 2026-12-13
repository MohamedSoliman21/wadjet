import { resolveDocumentBaseUrl } from '@/content/form-analyzer';
import { extractCookieNamesOnly } from '@/privacy/cookie-analyzer';
import { extractRegistrableDomainFast } from '@/shared/domain-utils';
import type { PageResourceRecord, PageScriptIndicators, PrivacyPolicyLink } from '@/shared/types';

const CRYPTO_MINER_DOMAINS = [
  'coinhive.com',
  'coin-hive.com',
  'coinimp.com',
  'cryptoloot.pro',
  'crypto-loot.com',
  'jsecoin.com',
  'minero.cc',
  'webminepool.com',
  'authedmine.com',
  'ppoi.org',
  'moneroocean.stream',
  'hostingcloud.racing',
];

const CRYPTO_MINER_CODE_REGEX =
  /\b(?:CoinHive\.Anonymous|CryptoLoot\.Anonymous|Client\.Anonymous|CRLT\.Anonymous|cryptonight\.wasm|deepMiner)\b/i;

const EXECUTABLE_LINK_REGEX =
  /\.(?:exe|scr|bat|cmd|msi|vbs|ps1|pif|com|jar|apk|hta|lnk|iso|dmg|pkg|sh)(?:\?|#|$)/i;

const PRIVACY_TEXT_REGEX = /\bprivacy(?:\s+policy|\s+notice|\s+statement)?\b/i;
const COOKIE_TEXT_REGEX = /\bcookie(?:\s+policy|\s+settings|\s+preferences|\s+notice)\b/i;
const OPT_OUT_TEXT_PATTERNS = [
  /\bdo\s+not\s+(?:sell|share)\b/i,
  /\b(?:your\s+privacy\s+choices|opt[\s-]?out|ca\s+privacy)\b/i,
];
const TERMS_TEXT_REGEX = /\bterms\s+of\s+(?:service|use)\b/i;
const HIDDEN_IFRAME_STYLE_PATTERNS = [
  /display\s*:\s*none|visibility\s*:\s*hidden/,
  /opacity\s*:\s*0\b|(?:left|top)\s*:\s*-\d{3,}px/,
  /(?:^|;)\s*(?:width|height)\s*:\s*0(?:px|%|rem|em)?\b/,
];

const MAX_INLINE_SCRIPTS_SCANNED = 80;
const MAX_ANCHORS_SCANNED = 1500;
const MAX_IFRAMES_SCANNED = 100;

/**
 * Collects page resources locally via PerformanceResourceTiming and DOM attributes
 * without issuing any additional network requests.
 */
export function collectPageResources(
  doc: Document,
  win: Window,
  pageUrl: string
): {
  resources: PageResourceRecord[];
  mixedActiveUrls: string[];
  mixedPassiveUrls: string[];
} {
  const seen = new Set<string>();
  const resources: PageResourceRecord[] = [];
  const mixedActive = new Set<string>();
  const mixedPassive = new Set<string>();
  const isHttpsPage = pageUrl.startsWith('https://');
  const baseUrl = resolveDocumentBaseUrl(doc, pageUrl);

  const addResource = (rawUrl: string, initiatorType: string, isActive: boolean) => {
    if (!rawUrl || resources.length >= 450) return;
    let resolved: URL;
    try {
      resolved = new URL(rawUrl, baseUrl);
    } catch {
      return;
    }
    if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') return;
    const cleanUrl = `${resolved.origin}${resolved.pathname}`;
    const dedupKey = `${initiatorType}:${cleanUrl}`;
    if (!seen.has(dedupKey)) {
      seen.add(dedupKey);
      resources.push({ url: cleanUrl, initiatorType });
    }
    if (isHttpsPage && resolved.protocol === 'http:') {
      if (isActive) mixedActive.add(cleanUrl);
      else mixedPassive.add(cleanUrl);
    }
  };

  // 1. Performance Resource Timing entries (captures XHR/fetch/beacon/script/img)
  try {
    if (typeof win.performance?.getEntriesByType === 'function') {
      const entries = win.performance.getEntriesByType('resource') as PerformanceResourceTiming[];
      for (const entry of entries.slice(-400)) {
        const type = entry.initiatorType || 'other';
        const isActive =
          type === 'script' ||
          type === 'iframe' ||
          type === 'link' ||
          type === 'xmlhttprequest' ||
          type === 'fetch';
        addResource(entry.name, type, isActive);
      }
    }
  } catch {
    // Ignore restricted timing contexts
  }

  // 2. DOM elements (catches blocked/pending/newly injected elements)
  const scanSelector = (
    selector: string,
    attr: 'src' | 'href',
    initiatorType: string,
    isActive: boolean,
    cap: number
  ) => {
    const nodes = doc.querySelectorAll(selector);
    const limit = Math.min(nodes.length, cap);
    for (let i = 0; i < limit; i++) {
      addResource(nodes[i]?.getAttribute(attr) ?? '', initiatorType, isActive);
    }
  };

  scanSelector('script[src]', 'src', 'script', true, 150);
  scanSelector('iframe[src]', 'src', 'iframe', true, MAX_IFRAMES_SCANNED);
  scanSelector('link[rel="stylesheet"][href]', 'href', 'link', true, 100);
  scanSelector('img[src]', 'src', 'img', false, 200);
  scanSelector('video[src], audio[src], source[src]', 'src', 'media', false, 100);

  return {
    resources,
    mixedActiveUrls: Array.from(mixedActive).slice(0, 50),
    mixedPassiveUrls: Array.from(mixedPassive).slice(0, 50),
  };
}

/**
 * Extracts accessible cookie names ONLY (values are immediately discarded).
 */
export function collectAccessibleCookieNames(doc: Document): string[] {
  try {
    return extractCookieNamesOnly(doc.cookie || '');
  } catch {
    return [];
  }
}

function classifyPrivacyLinkType(text: string, rawHref: string): PrivacyPolicyLink['type'] | null {
  const combined = `${text} ${rawHref}`;
  if (OPT_OUT_TEXT_PATTERNS.some((re) => re.test(combined))) {
    return 'do_not_sell';
  }
  if (PRIVACY_TEXT_REGEX.test(text) || /\/privacy(?:-policy)?(?:\/|$|\.)/i.test(rawHref)) {
    return 'privacy_policy';
  }
  if (COOKIE_TEXT_REGEX.test(text) || /\/cookie(?:-policy)?(?:\/|$|\.)/i.test(rawHref)) {
    return 'cookie_policy';
  }
  if (TERMS_TEXT_REGEX.test(text)) {
    return 'terms';
  }
  return null;
}

function resolveHttpUrl(rawHref: string, pageUrl: string): URL | null {
  try {
    const resolved = new URL(rawHref, pageUrl);
    if (resolved.protocol === 'http:' || resolved.protocol === 'https:') {
      return resolved;
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Scans page anchor tags for Privacy Policy, Cookie Policy, and Opt-Out links locally.
 */
export function collectPrivacyPolicyLinks(doc: Document, pageUrl: string): PrivacyPolicyLink[] {
  let pageRegDomain: string;
  try {
    pageRegDomain = extractRegistrableDomainFast(new URL(pageUrl).hostname);
  } catch {
    return [];
  }

  const baseUrl = resolveDocumentBaseUrl(doc, pageUrl);
  const found: PrivacyPolicyLink[] = [];
  const seenHrefs = new Set<string>();
  const anchors = doc.querySelectorAll('a[href]');
  const limit = Math.min(anchors.length, MAX_ANCHORS_SCANNED);

  for (let i = 0; i < limit && found.length < 20; i++) {
    const a = anchors[i];
    const rawHref = a?.getAttribute('href') ?? '';
    if (!rawHref || rawHref.startsWith('#') || /^javascript:/i.test(rawHref)) continue;

    const text = (a?.textContent ?? '').replace(/\s+/g, ' ').trim().slice(0, 100);
    const linkType = classifyPrivacyLinkType(text, rawHref);
    if (!linkType) continue;

    const resolved = resolveHttpUrl(rawHref, baseUrl);
    if (!resolved) continue;

    const cleanHref = `${resolved.origin}${resolved.pathname}`;
    if (seenHrefs.has(cleanHref)) continue;
    seenHrefs.add(cleanHref);

    const targetRegDomain = extractRegistrableDomainFast(resolved.hostname);
    found.push({
      text: text || linkType.replaceAll('_', ' '),
      href: cleanHref,
      isHttps: resolved.protocol === 'https:',
      isSameSite: Boolean(pageRegDomain && targetRegDomain === pageRegDomain),
      type: linkType,
    });
  }

  return found;
}

function scanInlineScripts(
  doc: Document,
  minerMatches: Set<string>
): { inlineObfuscationHits: number; evalChainHits: number } {
  let inlineObfuscationHits = 0;
  let evalChainHits = 0;

  const inlineScripts = doc.querySelectorAll('script:not([src])');
  const scriptLimit = Math.min(inlineScripts.length, MAX_INLINE_SCRIPTS_SCANNED);
  for (let i = 0; i < scriptLimit; i++) {
    const code = (inlineScripts[i]?.textContent ?? '').slice(0, 20000);
    if (!code) continue;

    const hasEvalAtob = /\beval\s*\(\s*(?:atob|unescape|decodeURIComponent)\s*\(/i.test(code);
    const hasFromCharCodeEval =
      /\beval\s*\([\s\S]{0,120}String\.fromCharCode/i.test(code) ||
      /\bFunction\s*\([\s\S]{0,120}(?:atob|fromCharCode|unescape)/i.test(code) ||
      /\bdocument\.write\s*\(\s*(?:unescape|atob)\s*\(/i.test(code) ||
      /\b(?:setTimeout|setInterval)\s*\(\s*(?:atob|unescape)\s*\(/i.test(code);
    const hasHeavyHexEscape = (code.match(/\\x[0-9a-fA-F]{2}/g)?.length ?? 0) > 40;

    if (hasEvalAtob || hasFromCharCodeEval) {
      evalChainHits += 1;
      inlineObfuscationHits += 1;
    } else if (hasHeavyHexEscape) {
      inlineObfuscationHits += 1;
    }

    const minerCodeMatch = CRYPTO_MINER_CODE_REGEX.exec(code);
    if (minerCodeMatch?.[0]) {
      minerMatches.add(`inline:${minerCodeMatch[0]}`);
    }
  }

  return { inlineObfuscationHits, evalChainHits };
}

function parseTinyDimensionAttr(raw: string | null): boolean {
  if (raw === null) return false;
  const trimmed = raw.trim();
  if (!trimmed) return false;
  const parsed = Number.parseFloat(trimmed);
  return Number.isFinite(parsed) && parsed >= 0 && parsed <= 1;
}

function isHiddenIframe(iframe: Element): boolean {
  if (iframe.hasAttribute('hidden')) return true;
  if (parseTinyDimensionAttr(iframe.getAttribute('width'))) return true;
  if (parseTinyDimensionAttr(iframe.getAttribute('height'))) return true;
  const style = (iframe.getAttribute('style') ?? '').toLowerCase();
  return HIDDEN_IFRAME_STYLE_PATTERNS.some((re) => re.test(style));
}

function countHiddenExternalIframes(doc: Document, pageUrl: string, pageRegDomain: string): number {
  let count = 0;
  const iframes = doc.querySelectorAll('iframe[src]');
  const iframeLimit = Math.min(iframes.length, MAX_IFRAMES_SCANNED);
  for (let i = 0; i < iframeLimit; i++) {
    const iframe = iframes[i];
    if (!iframe) continue;
    const resolved = resolveHttpUrl(iframe.getAttribute('src') ?? '', pageUrl);
    if (!resolved) continue;
    const targetReg = extractRegistrableDomainFast(resolved.hostname);
    if (!targetReg || targetReg === pageRegDomain) continue;
    if (isHiddenIframe(iframe)) {
      count += 1;
    }
  }
  return count;
}

function countSuspiciousDownloadLinks(doc: Document): number {
  let count = 0;
  const anchors = doc.querySelectorAll('a[href]');
  const anchorLimit = Math.min(anchors.length, MAX_ANCHORS_SCANNED);
  for (let i = 0; i < anchorLimit; i++) {
    const href = anchors[i]?.getAttribute('href') ?? '';
    if (EXECUTABLE_LINK_REGEX.test(href)) {
      count += 1;
    }
  }
  return count;
}

function scanResourceMinerMatches(
  resources: PageResourceRecord[],
  minerMatches: Set<string>
): void {
  for (const res of resources) {
    try {
      const parsed = new URL(res.url);
      const host = parsed.hostname.toLowerCase();
      for (const miner of CRYPTO_MINER_DOMAINS) {
        if (host === miner || host.endsWith(`.${miner}`)) {
          minerMatches.add(miner);
        }
      }
      if (/cryptonight\.wasm|coinhive\.min\.js|coinimp/i.test(parsed.pathname)) {
        minerMatches.add(host);
      }
    } catch {
      // ignore
    }
  }
}

/**
 * Inspects local page DOM/script structural heuristics strictly statically
 * (NEVER executes page code or downloads files).
 */
export function collectScriptIndicators(
  doc: Document,
  pageUrl: string,
  resources: PageResourceRecord[]
): PageScriptIndicators {
  let pageRegDomain = '';
  try {
    pageRegDomain = extractRegistrableDomainFast(new URL(pageUrl).hostname);
  } catch {
    // ignore
  }

  const minerMatches = new Set<string>();
  const { inlineObfuscationHits, evalChainHits } = scanInlineScripts(doc, minerMatches);
  const hiddenExternalIframeCount = countHiddenExternalIframes(doc, pageUrl, pageRegDomain);
  const metaRefreshDetected = Boolean(doc.querySelector('meta[http-equiv="refresh" i][content]'));
  const suspiciousDownloadLinks = countSuspiciousDownloadLinks(doc);
  scanResourceMinerMatches(resources, minerMatches);

  return {
    inlineObfuscationHits,
    evalChainHits,
    hiddenExternalIframeCount,
    metaRefreshDetected,
    suspiciousDownloadLinks,
    cryptoMinerMatches: Array.from(minerMatches).slice(0, 15),
  };
}
