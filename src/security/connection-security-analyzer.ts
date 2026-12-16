import { t } from '@/i18n';
import type {
  ConnectionSecurityReport,
  NormalizedUrlInfo,
  SecurityFinding,
  SecurityHeaderCheck,
} from '@/shared/types';

export type ResponseHeaderMap = Record<string, string>;

export interface CapturedHeadersState {
  captured: boolean;
  headers: ResponseHeaderMap;
  origin?: string;
}

const BROWSER_TLS_NOTE =
  'Chrome validates the TLS certificate chain, expiration, and revocation status before loading an HTTPS page. However, Chrome MV3 extensions cannot directly inspect raw X.509 certificate fields (issuer, subject, expiry date, or cipher suite).';

const EXTERNAL_CHECKS_NOTE =
  'Deep TLS certificate inspection (issuer organization, certificate transparency logs, expiry countdown, and TLS cipher grading) requires external server-side infrastructure and is intentionally not fabricated by Wadjet.';

function normalizeHeaderInput(input?: ResponseHeaderMap | CapturedHeadersState): {
  captured: boolean;
  headers: ResponseHeaderMap;
} {
  if (!input) {
    return { captured: false, headers: {} };
  }
  if (
    'captured' in input &&
    typeof input.captured === 'boolean' &&
    'headers' in input &&
    typeof input.headers === 'object' &&
    input.headers !== null
  ) {
    const normalized: ResponseHeaderMap = {};
    for (const [k, v] of Object.entries(input.headers as ResponseHeaderMap)) {
      if (typeof v === 'string') {
        normalized[k.toLowerCase()] = v;
      }
    }
    return { captured: input.captured, headers: normalized };
  }

  const normalized: ResponseHeaderMap = {};
  for (const [k, v] of Object.entries(input as ResponseHeaderMap)) {
    if (typeof v === 'string') {
      normalized[k.toLowerCase()] = v;
    }
  }
  return { captured: true, headers: normalized };
}

function splitCspPolicies(csp: string): string[] {
  return csp
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean);
}

function extractCspDirective(csp: string, directiveName: string): string | null {
  const target = directiveName.toLowerCase();

  const matchedValues = splitCspPolicies(csp)
    .map((policy) => extractDirectiveFromPolicy(policy, target))
    .filter((value): value is string => value !== null);

  return matchedValues.length > 0 ? matchedValues.join(' ; ') : null;
}

function extractDirectiveFromPolicy(policy: string, target: string): string | null {
  for (const part of policy.split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;

    const spaceIdx = trimmed.search(/\s/);
    const name = (spaceIdx >= 0 ? trimmed.slice(0, spaceIdx) : trimmed).toLowerCase();

    if (name === target) {
      return spaceIdx >= 0 ? trimmed.slice(spaceIdx + 1).trim() : '';
    }
  }

  return null;
}

function isSinglePolicyWeakForScripts(policy: string): { weak: boolean; reason?: string } {
  const scriptSrc =
    extractCspDirective(policy, 'script-src') ?? extractCspDirective(policy, 'script-src-elem');
  const defaultSrc = extractCspDirective(policy, 'default-src');
  const effectiveScript = (scriptSrc ?? defaultSrc ?? '').toLowerCase();

  if (!effectiveScript) {
    return {
      weak: true,
      reason: t('headers.cspNoScriptSrc'),
    };
  }

  const tokens = effectiveScript.split(/\s+/).filter(Boolean);
  const hasUnsafeEval = tokens.includes("'unsafe-eval'");
  const hasUnsafeInline = tokens.includes("'unsafe-inline'");
  const hasStrictDynamic = tokens.includes("'strict-dynamic'");
  const hasWildcard = hasStrictDynamic
    ? tokens.includes('data:') || tokens.includes('blob:')
    : tokens.includes('*') ||
      tokens.includes('http:') ||
      tokens.includes('https:') ||
      tokens.includes('data:') ||
      tokens.includes('blob:');
  const hasStrictDynamicOrNonce = tokens.some(
    (tok) =>
      tok === "'strict-dynamic'" ||
      tok.startsWith("'nonce-") ||
      tok.startsWith("'sha256-") ||
      tok.startsWith("'sha384-") ||
      tok.startsWith("'sha512-")
  );

  if (hasUnsafeEval && hasUnsafeInline) {
    return {
      weak: true,
      reason: t('headers.cspUnsafeBoth'),
    };
  }
  if (hasUnsafeEval) {
    return {
      weak: true,
      reason: t('headers.cspUnsafeEval'),
    };
  }
  if (hasUnsafeInline && !hasStrictDynamicOrNonce) {
    return {
      weak: true,
      reason: t('headers.cspUnsafeInline'),
    };
  }
  if (hasWildcard) {
    return {
      weak: true,
      reason: t('headers.cspWildcard'),
    };
  }
  return { weak: false };
}

function isWeakCsp(csp: string): { weak: boolean; reason?: string } {
  const policies = splitCspPolicies(csp);
  if (policies.length === 0) {
    return { weak: true, reason: t('headers.cspEmpty') };
  }
  // Per CSP3 spec, multiple CSP headers are intersected: if ANY policy strongly restricts scripts, it is enforced.
  let firstReason: string | undefined;
  for (const policy of policies) {
    const res = isSinglePolicyWeakForScripts(policy);
    if (!res.weak) {
      return { weak: false };
    }
    firstReason ??= res.reason;
  }
  return { weak: true, reason: firstReason };
}

function evaluateHstsHeader(hsts: string | undefined): SecurityHeaderCheck {
  if (!hsts) {
    return {
      name: 'Strict-Transport-Security (HSTS)',
      present: false,
      status: 'missing',
      explanation: t('headers.hstsMissing'),
    };
  }
  const maxAgeMatch = /max-age\s*=\s*"?(\d+)"?/i.exec(hsts);
  const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 0;
  const isStrong = Number.isFinite(maxAge) && maxAge >= 15552000;
  return {
    name: 'Strict-Transport-Security (HSTS)',
    present: true,
    valuePreview: hsts.slice(0, 120),
    status: isStrong ? 'strong' : 'weak',
    explanation: isStrong ? t('headers.hstsStrong') : t('headers.hstsWeak'),
  };
}

function evaluateCspHeader(csp: string | undefined): SecurityHeaderCheck {
  if (!csp) {
    return {
      name: 'Content-Security-Policy (CSP)',
      present: false,
      status: 'missing',
      explanation: t('headers.cspMissing'),
    };
  }
  const cspEval = isWeakCsp(csp);
  return {
    name: 'Content-Security-Policy (CSP)',
    present: true,
    valuePreview: csp.slice(0, 140),
    status: cspEval.weak ? 'weak' : 'strong',
    explanation: cspEval.weak
      ? (cspEval.reason ?? t('headers.cspWeakDefault'))
      : t('headers.cspStrong'),
  };
}

function evaluateClickjackingHeader(
  xfo: string | undefined,
  csp: string | undefined
): SecurityHeaderCheck {
  const xfoTokens = (xfo ?? '')
    .toUpperCase()
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const hasStrongXfo =
    xfoTokens.length > 0 && xfoTokens.every((tok) => tok === 'DENY' || tok === 'SAMEORIGIN');

  const framePolicies = csp
    ? splitCspPolicies(csp)
        .map((p) => extractCspDirective(p, 'frame-ancestors'))
        .filter((v): v is string => v !== null)
    : [];
  const strongFramePolicy = framePolicies.find((val) => {
    const tokens = val.toLowerCase().split(/\s+/).filter(Boolean);
    return (
      tokens.length > 0 &&
      !tokens.some((tok) => tok === '*' || tok === 'http:' || tok === 'https:' || tok.includes('*'))
    );
  });
  const hasStrongFrameAncestors = Boolean(strongFramePolicy);

  if (hasStrongFrameAncestors || hasStrongXfo) {
    const preview = hasStrongFrameAncestors ? `frame-ancestors ${strongFramePolicy}` : (xfo ?? '');
    return {
      name: 'Clickjacking Protection (X-Frame-Options / frame-ancestors)',
      present: true,
      valuePreview: preview.slice(0, 100),
      status: 'strong',
      explanation: t('headers.clickjackingStrong'),
    };
  }
  if (xfo || framePolicies.length > 0) {
    const preview = framePolicies.length > 0 ? `frame-ancestors ${framePolicies[0]}` : (xfo ?? '');
    return {
      name: 'Clickjacking Protection (X-Frame-Options / frame-ancestors)',
      present: true,
      valuePreview: preview.slice(0, 100),
      status: 'weak',
      explanation: t('headers.clickjackingWeak'),
    };
  }
  return {
    name: 'Clickjacking Protection (X-Frame-Options / frame-ancestors)',
    present: false,
    status: 'missing',
    explanation: t('headers.clickjackingMissing'),
  };
}

function evaluateXctoHeader(xcto: string | undefined): SecurityHeaderCheck {
  const tokens = (xcto ?? '')
    .toLowerCase()
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const isNoSniff = tokens.length > 0 && tokens.every((tok) => tok === 'nosniff');
  let status: SecurityHeaderCheck['status'] = 'missing';
  if (isNoSniff) {
    status = 'strong';
  } else if (xcto) {
    status = 'weak';
  }
  return {
    name: 'X-Content-Type-Options',
    present: Boolean(xcto),
    valuePreview: xcto?.slice(0, 80),
    status,
    explanation: isNoSniff ? t('headers.xctoStrong') : t('headers.xctoWeak'),
  };
}

function evaluateReferrerHeader(referrer: string | undefined): SecurityHeaderCheck {
  const strongReferrers = new Set([
    'no-referrer',
    'same-origin',
    'strict-origin',
    'strict-origin-when-cross-origin',
  ]);
  const referrerTokens = (referrer ?? '')
    .toLowerCase()
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const effectiveReferrer = referrerTokens.at(-1) ?? '';
  const isStrongReferrer = strongReferrers.has(effectiveReferrer);

  let status: SecurityHeaderCheck['status'] = 'missing';
  let explanation = t('headers.referrerMissing');
  if (isStrongReferrer) {
    status = 'strong';
    explanation = t('headers.referrerStrong');
  } else if (referrer) {
    status = 'weak';
    explanation = t('headers.referrerWeak', { value: effectiveReferrer });
  }

  return {
    name: 'Referrer-Policy',
    present: Boolean(referrer),
    valuePreview: referrer?.slice(0, 80),
    status,
    explanation,
  };
}

function evaluateHeaders(headers: ResponseHeaderMap, isHttps: boolean): SecurityHeaderCheck[] {
  const getHeader = (name: string): string | undefined => headers[name.toLowerCase()];
  const checks: SecurityHeaderCheck[] = [];

  if (isHttps) {
    checks.push(evaluateHstsHeader(getHeader('strict-transport-security')));
  }
  const csp = getHeader('content-security-policy');
  checks.push(
    evaluateCspHeader(csp),
    evaluateClickjackingHeader(getHeader('x-frame-options')?.trim(), csp),
    evaluateXctoHeader(getHeader('x-content-type-options')?.trim()),
    evaluateReferrerHeader(getHeader('referrer-policy')?.trim())
  );

  const permPolicy = (getHeader('permissions-policy') || getHeader('feature-policy'))?.trim();
  const isPermissivePermPolicy = Boolean(
    permPolicy && (permPolicy === '*' || /=\s*(?:\*|\(\s*\*\s*\))/.test(permPolicy))
  );
  let permStatus: SecurityHeaderCheck['status'] = 'missing';
  let permExplanation = t('headers.permMissing');
  if (permPolicy && isPermissivePermPolicy) {
    permStatus = 'weak';
    permExplanation = t('headers.permWeak');
  } else if (permPolicy) {
    permStatus = 'strong';
    permExplanation = t('headers.permStrong');
  }
  checks.push({
    name: 'Permissions-Policy',
    present: Boolean(permPolicy),
    valuePreview: permPolicy?.slice(0, 120),
    status: permStatus,
    explanation: permExplanation,
  });

  return checks;
}

function addTransportFindings(
  urlInfo: NormalizedUrlInfo,
  mixedActiveUrls: string[],
  mixedPassiveUrls: string[],
  findings: SecurityFinding[]
): void {
  if (!urlInfo.isHttps && urlInfo.isWebUrl && !urlInfo.isLocalhost) {
    findings.push({
      id: 'transport-no-https',
      category: 'connectionSecurity',
      severity: 'high',
      evidenceType: 'heuristic_warning',
      title: t('findings.transportNoHttpsTitle'),
      description: t('findings.transportNoHttpsDesc'),
      whyItMatters: t('findings.transportNoHttpsWhy'),
      recommendation: t('findings.transportNoHttpsRec'),
      source: 'Local Connection Security Analyzer',
    });
  } else if (urlInfo.isHttps) {
    findings.push({
      id: 'transport-https-active',
      category: 'connectionSecurity',
      severity: 'info',
      evidenceType: 'informational',
      isPositive: true,
      title: t('report.findingHttpsTitle'),
      description: t('report.findingHttpsDesc'),
      whyItMatters: t('report.findingHttpsWhy'),
      recommendation: t('report.findingHttpsRec'),
      source: 'Local Connection Security Analyzer',
    });
  }

  if (urlInfo.isHttps && mixedActiveUrls.length > 0) {
    findings.push({
      id: 'transport-mixed-active',
      category: 'connectionSecurity',
      severity: 'high',
      evidenceType: 'heuristic_warning',
      title: t('findings.transportMixedActiveTitle', { count: mixedActiveUrls.length }),
      description: t('findings.transportMixedActiveDesc', { count: mixedActiveUrls.length }),
      whyItMatters: t('findings.transportMixedActiveWhy'),
      recommendation: t('findings.transportMixedActiveRec'),
      source: 'Local Mixed-Content Inspector',
    });
  }

  if (urlInfo.isHttps && mixedPassiveUrls.length > 0) {
    findings.push({
      id: 'transport-mixed-passive',
      category: 'connectionSecurity',
      severity: 'low',
      evidenceType: 'heuristic_warning',
      title: t('findings.transportMixedPassiveTitle', { count: mixedPassiveUrls.length }),
      description: t('findings.transportMixedPassiveDesc', { count: mixedPassiveUrls.length }),
      whyItMatters: t('findings.transportMixedPassiveWhy'),
      recommendation: t('findings.transportMixedPassiveRec'),
      source: 'Local Mixed-Content Inspector',
    });
  }
}

/**
 * Evaluates HTTPS transport, active/passive mixed content, and captured HTTP security headers.
 * Explicitly emphasizes that HTTPS encrypts transit but does NOT prove website trustworthiness,
 * and never fabricates raw TLS certificate chain details unavailable in Chrome MV3.
 */
export function analyzeConnectionSecurity(params: {
  urlInfo: NormalizedUrlInfo;
  responseHeaders?: ResponseHeaderMap | CapturedHeadersState;
  mixedActiveUrls?: string[];
  mixedPassiveUrls?: string[];
}): ConnectionSecurityReport {
  const { urlInfo, responseHeaders, mixedActiveUrls = [], mixedPassiveUrls = [] } = params;
  const findings: SecurityFinding[] = [];
  const { captured: headersCaptured, headers } = normalizeHeaderInput(responseHeaders);
  const securityHeaders = headersCaptured ? evaluateHeaders(headers, urlInfo.isHttps) : [];

  addTransportFindings(urlInfo, mixedActiveUrls, mixedPassiveUrls, findings);

  if (headersCaptured) {
    const missingCritical = securityHeaders.filter(
      (h) =>
        h.status === 'missing' &&
        (h.name.startsWith('Strict-Transport-Security') ||
          h.name.startsWith('Content-Security-Policy') ||
          h.name.startsWith('Clickjacking'))
    );
    const weakHeaders = securityHeaders.filter((h) => h.status === 'weak');

    if (missingCritical.length >= 2) {
      findings.push({
        id: 'transport-missing-security-headers',
        category: 'connectionSecurity',
        severity: 'low',
        evidenceType: 'informational',
        title: t('findings.transportMissingHeadersTitle', { count: missingCritical.length }),
        description: t('findings.transportMissingHeadersDesc', {
          headers: missingCritical.map((h) => h.name).join(', '),
        }),
        whyItMatters: t('findings.transportMissingHeadersWhy'),
        recommendation: t('findings.transportMissingHeadersRec'),
        source: 'Local Header Inspector',
      });
    }

    if (weakHeaders.length > 0) {
      findings.push({
        id: 'transport-weak-security-headers',
        category: 'connectionSecurity',
        severity: 'low',
        evidenceType: 'informational',
        title: t('findings.transportWeakHeadersTitle', { count: weakHeaders.length }),
        description: t('findings.transportWeakHeadersDesc', {
          headers: weakHeaders.map((h) => h.name).join(', '),
        }),
        whyItMatters: t('findings.transportWeakHeadersWhy'),
        recommendation: t('findings.transportWeakHeadersRec'),
        source: 'Local Header Inspector',
      });
    }
  } else if (urlInfo.isWebUrl && !urlInfo.isLocalhost) {
    findings.push({
      id: 'transport-headers-unavailable',
      category: 'connectionSecurity',
      severity: 'info',
      evidenceType: 'informational',
      title: t('report.findingHeadersTitle'),
      description: t('report.findingHeadersDesc'),
      whyItMatters: t('report.findingHeadersWhy'),
      recommendation: t('report.findingHeadersRec'),
      source: 'Local Header Inspector',
    });
  }

  return {
    isHttps: urlInfo.isHttps,
    protocol: urlInfo.originalProtocol,
    mixedActiveContentCount: mixedActiveUrls.length,
    mixedPassiveContentCount: mixedPassiveUrls.length,
    mixedContentUrls: [...mixedActiveUrls, ...mixedPassiveUrls].slice(0, 20),
    headersCaptured,
    securityHeaders,
    browserTlsNote: t('report.browserTlsNote') || BROWSER_TLS_NOTE,
    externalChecksRequiredNote: t('report.externalTlsNote') || EXTERNAL_CHECKS_NOTE,
    findings,
  };
}

// Backwards-compatible alias
export const analyzeTransportSecurity = analyzeConnectionSecurity;
