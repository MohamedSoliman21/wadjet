import { t } from '@/i18n';
import { URL_SHORTENER_DOMAINS } from '@/shared/constants';
import { extractRegistrableDomain } from '@/security/url-analyzer';
import type {
  NavigationMechanism,
  NormalizedUrlInfo,
  RedirectAnalysis,
  RedirectHop,
  SecurityFinding,
} from '@/shared/types';

const OPEN_REDIRECT_PARAM_NAMES = new Set<string>([
  'redirect',
  'redirect_uri',
  'redirect_url',
  'return',
  'return_url',
  'returnurl',
  'next',
  'url',
  'goto',
  'dest',
  'destination',
  'continue',
  'target',
  'redir',
  'rurl',
  'forward',
]);

function extractExternalTargetFromParam(rawVal: string): string | null {
  let candidate = rawVal.trim();
  // Decode up to 3 layers for multi-encoded redirect values
  for (let i = 0; i < 3; i++) {
    if (!/%2f/i.test(candidate) && !/%3a/i.test(candidate) && !/%5c/i.test(candidate)) break;
    try {
      const decoded = decodeURIComponent(candidate).trim();
      if (decoded === candidate) break;
      candidate = decoded;
    } catch {
      break;
    }
  }
  // Normalize browser backslash-based protocol-relative tricks (e.g. /\evil.test or \\evil.test)
  const normalizedSlashes = candidate.replace(/^[/\\]{2}/, '//');
  if (/^https?:\/\//i.test(candidate)) {
    return candidate;
  }
  if (
    normalizedSlashes.startsWith('//') &&
    normalizedSlashes.length > 2 &&
    !normalizedSlashes.startsWith('///')
  ) {
    return `https:${normalizedSlashes}`;
  }
  return null;
}

export function detectOpenRedirectParam(rawUrl: string, currentRegistrableDomain: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    const isStandardOAuthFlow =
      parsed.searchParams.has('client_id') &&
      (parsed.searchParams.has('response_type') || parsed.searchParams.has('scope'));
    for (const [key, value] of parsed.searchParams.entries()) {
      const lowerKey = key.toLowerCase();
      if (!OPEN_REDIRECT_PARAM_NAMES.has(lowerKey)) continue;
      if (lowerKey === 'redirect_uri' && isStandardOAuthFlow) continue;
      const targetStr = extractExternalTargetFromParam(value);
      if (!targetStr) continue;
      try {
        const target = new URL(targetStr);
        const targetDomain = extractRegistrableDomain(target.hostname);
        if (targetDomain && targetDomain !== currentRegistrableDomain) {
          return true;
        }
      } catch {
        // Ignore malformed query value
      }
    }
  } catch {
    return false;
  }
  return false;
}

export function buildRedirectHop(
  fromUrl: string,
  toUrl: string,
  statusCode: number,
  timestamp = Date.now()
): RedirectHop {
  let fromDomain = '';
  let toDomain = '';
  let cleanFromUrl = '';
  let cleanToUrl = '';
  let isProtocolDowngrade = false;

  try {
    const f = new URL(fromUrl);
    const t = new URL(toUrl);
    fromDomain = extractRegistrableDomain(f.hostname);
    toDomain = extractRegistrableDomain(t.hostname);
    // Strip query strings and fragments for privacy hygiene
    cleanFromUrl = `${f.origin}${f.pathname}`;
    cleanToUrl = `${t.origin}${t.pathname}`;
    isProtocolDowngrade = f.protocol === 'https:' && t.protocol === 'http:';
  } catch {
    // fallback empty
  }

  return {
    fromUrl: cleanFromUrl,
    toUrl: cleanToUrl,
    fromDomain,
    toDomain,
    statusCode,
    timestamp,
    isCrossDomain: Boolean(fromDomain && toDomain && fromDomain !== toDomain),
    isProtocolDowngrade,
  };
}

function resolveNavigationMechanism(
  totalHops: number,
  metaRefreshDetected: boolean,
  jsRedirectDetected: boolean,
  spaNavigationDetected: boolean
): NavigationMechanism {
  if (totalHops > 0) return 'http_redirect';
  if (metaRefreshDetected) return 'meta_refresh';
  if (jsRedirectDetected) return 'js_redirect';
  if (spaNavigationDetected) return 'spa_navigation';
  return 'direct';
}

/**
 * Evaluates HTTP redirect chains, JavaScript/client redirects (`client_redirect`),
 * meta-refresh tags, SPA history transitions, protocol downgrades, URL shorteners,
 * and open-redirect query parameters.
 */
export function analyzeRedirects(params: {
  urlInfo: NormalizedUrlInfo;
  hops: RedirectHop[];
  metaRefreshDetected?: boolean;
  isSpaNavigation?: boolean;
  transitionType?: string;
  transitionQualifiers?: string[];
}): RedirectAnalysis {
  const {
    urlInfo,
    hops,
    metaRefreshDetected = false,
    isSpaNavigation = false,
    transitionType,
    transitionQualifiers = [],
  } = params;
  const findings: SecurityFinding[] = [];

  const totalHops = hops.length;
  const crossDomainHops = hops.filter((h) => h.isCrossDomain).length;
  const hasProtocolDowngrade = hops.some((h) => h.isProtocolDowngrade);
  const usedUrlShortener =
    URL_SHORTENER_DOMAINS.has(urlInfo.registrableDomain) ||
    hops.some((h) => URL_SHORTENER_DOMAINS.has(h.fromDomain));
  const hasOpenRedirectParam = urlInfo.isWebUrl
    ? detectOpenRedirectParam(urlInfo.normalizedUrl, urlInfo.registrableDomain)
    : false;
  const jsRedirectDetected = transitionQualifiers.includes('client_redirect');
  const spaNavigationDetected = Boolean(isSpaNavigation);

  const navigationMechanism = resolveNavigationMechanism(
    totalHops,
    metaRefreshDetected,
    jsRedirectDetected,
    spaNavigationDetected
  );

  if (hasProtocolDowngrade) {
    findings.push({
      id: 'redirect-https-downgrade',
      category: 'connectionSecurity',
      severity: 'high',
      evidenceType: 'heuristic_warning',
      title: t('findings.redirectDowngradeTitle'),
      description: t('findings.redirectDowngradeDesc'),
      whyItMatters: t('findings.redirectDowngradeWhy'),
      recommendation: t('findings.redirectDowngradeRec'),
      source: 'Local Redirect Monitor',
    });
  }

  if (crossDomainHops >= 2 || totalHops >= 5) {
    findings.push({
      id: 'redirect-excessive-chain',
      category: 'domainReputation',
      severity: crossDomainHops >= 3 ? 'high' : 'medium',
      evidenceType: 'heuristic_warning',
      title: t('findings.redirectChainTitle', { total: totalHops, cross: crossDomainHops }),
      description: t('findings.redirectChainDesc', { total: totalHops, cross: crossDomainHops }),
      whyItMatters: t('findings.redirectChainWhy'),
      recommendation: t('findings.redirectChainRec'),
      source: 'Local Redirect Monitor',
    });
  } else if (crossDomainHops === 1) {
    const hop = hops.find((h) => h.isCrossDomain);
    findings.push({
      id: 'redirect-cross-domain-info',
      category: 'domainReputation',
      severity: 'info',
      evidenceType: 'informational',
      title: t('findings.redirectCrossDomainTitle'),
      description: hop
        ? t('findings.redirectCrossDomainDescHop', {
            from: hop.fromDomain,
            to: hop.toDomain,
            code: hop.statusCode,
          })
        : t('findings.redirectCrossDomainDescGeneric'),
      whyItMatters: t('findings.redirectCrossDomainWhy'),
      recommendation: t('findings.redirectCrossDomainRec'),
      source: 'Local Redirect Monitor',
    });
  }

  if (jsRedirectDetected) {
    findings.push({
      id: 'redirect-client-js',
      category: 'domainReputation',
      severity: 'info',
      evidenceType: 'informational',
      title: t('findings.redirectClientJsTitle'),
      description: t('findings.redirectClientJsDesc'),
      whyItMatters: t('findings.redirectClientJsWhy'),
      recommendation: t('findings.redirectClientJsRec'),
      source: 'Chrome Navigation Monitor',
    });
  }

  if (usedUrlShortener) {
    findings.push({
      id: 'redirect-url-shortener',
      category: 'domainReputation',
      severity: 'low',
      evidenceType: 'heuristic_warning',
      title: t('findings.redirectShortenerTitle'),
      description: t('findings.redirectShortenerDesc'),
      whyItMatters: t('findings.redirectShortenerWhy'),
      recommendation: t('findings.redirectShortenerRec'),
      source: 'Local Redirect Monitor',
    });
  }

  if (hasOpenRedirectParam) {
    findings.push({
      id: 'redirect-open-redirect-param',
      category: 'phishingMalware',
      severity: 'medium',
      evidenceType: 'heuristic_warning',
      title: t('findings.redirectOpenParamTitle'),
      description: t('findings.redirectOpenParamDesc'),
      whyItMatters: t('findings.redirectOpenParamWhy'),
      recommendation: t('findings.redirectOpenParamRec'),
      source: 'Local URL Analyzer',
    });
  }

  if (metaRefreshDetected) {
    findings.push({
      id: 'redirect-meta-refresh',
      category: 'domainReputation',
      severity: 'low',
      evidenceType: 'heuristic_warning',
      title: t('findings.redirectMetaRefreshTitle'),
      description: t('findings.redirectMetaRefreshDesc'),
      whyItMatters: t('findings.redirectMetaRefreshWhy'),
      recommendation: t('findings.redirectMetaRefreshRec'),
      source: 'Local DOM Analyzer',
    });
  }

  return {
    hops,
    totalHops,
    crossDomainHops,
    hasProtocolDowngrade,
    hasOpenRedirectParam,
    usedUrlShortener,
    metaRefreshDetected,
    jsRedirectDetected,
    spaNavigationDetected,
    navigationMechanism,
    transitionType,
    transitionQualifiers,
    findings,
  };
}
