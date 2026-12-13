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
      reason:
        'CSP does not define script-src or default-src restrictions against script injection.',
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
    (t) =>
      t === "'strict-dynamic'" ||
      t.startsWith("'nonce-") ||
      t.startsWith("'sha256-") ||
      t.startsWith("'sha384-") ||
      t.startsWith("'sha512-")
  );

  if (hasUnsafeEval && hasUnsafeInline) {
    return {
      weak: true,
      reason:
        'CSP allows both unsafe-inline and unsafe-eval for scripts, substantially weakening XSS protection.',
    };
  }
  if (hasUnsafeEval) {
    return {
      weak: true,
      reason: 'CSP permits unsafe-eval, allowing dynamic string-to-code execution.',
    };
  }
  if (hasUnsafeInline && !hasStrictDynamicOrNonce) {
    return {
      weak: true,
      reason: 'CSP permits unsafe-inline scripts without nonces or hashes.',
    };
  }
  if (hasWildcard) {
    return {
      weak: true,
      reason: 'CSP uses an overly broad wildcard or data/blob script source.',
    };
  }
  return { weak: false };
}

function isWeakCsp(csp: string): { weak: boolean; reason?: string } {
  const policies = splitCspPolicies(csp);
  if (policies.length === 0) {
    return { weak: true, reason: 'CSP header is empty.' };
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
      explanation: 'Without HSTS, initial visits over HTTP may be vulnerable to downgrade attacks.',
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
    explanation: isStrong
      ? 'Instructs browsers to enforce HTTPS connections for this domain.'
      : 'HSTS header is present, but max-age is shorter than recommended (6 months / 15552000s).',
  };
}

function evaluateCspHeader(csp: string | undefined): SecurityHeaderCheck {
  if (!csp) {
    return {
      name: 'Content-Security-Policy (CSP)',
      present: false,
      status: 'missing',
      explanation:
        'Missing CSP makes it harder to contain injected third-party scripts if a site vulnerability occurs.',
    };
  }
  const cspEval = isWeakCsp(csp);
  return {
    name: 'Content-Security-Policy (CSP)',
    present: true,
    valuePreview: csp.slice(0, 140),
    status: cspEval.weak ? 'weak' : 'strong',
    explanation: cspEval.weak
      ? (cspEval.reason ?? 'CSP directives are overly permissive.')
      : 'Restricts which scripts and resources the page is permitted to load, helping mitigate XSS and skimming.',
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
    xfoTokens.length > 0 && xfoTokens.every((t) => t === 'DENY' || t === 'SAMEORIGIN');

  const framePolicies = csp
    ? splitCspPolicies(csp)
        .map((p) => extractCspDirective(p, 'frame-ancestors'))
        .filter((v): v is string => v !== null)
    : [];
  const strongFramePolicy = framePolicies.find((val) => {
    const tokens = val.toLowerCase().split(/\s+/).filter(Boolean);
    return (
      tokens.length > 0 &&
      !tokens.some((t) => t === '*' || t === 'http:' || t === 'https:' || t.includes('*'))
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
      explanation: 'Helps prevent malicious sites from embedding this page inside hidden frames.',
    };
  }
  if (xfo || framePolicies.length > 0) {
    const preview = framePolicies.length > 0 ? `frame-ancestors ${framePolicies[0]}` : (xfo ?? '');
    return {
      name: 'Clickjacking Protection (X-Frame-Options / frame-ancestors)',
      present: true,
      valuePreview: preview.slice(0, 100),
      status: 'weak',
      explanation:
        'A framing header is present, but its value is overly permissive or non-standard (use DENY, SAMEORIGIN, or restricted CSP frame-ancestors).',
    };
  }
  return {
    name: 'Clickjacking Protection (X-Frame-Options / frame-ancestors)',
    present: false,
    status: 'missing',
    explanation:
      'No framing restriction header detected; sensitive actions could be framed on third-party sites.',
  };
}

function evaluateXctoHeader(xcto: string | undefined): SecurityHeaderCheck {
  const tokens = (xcto ?? '')
    .toLowerCase()
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const isNoSniff = tokens.length > 0 && tokens.every((t) => t === 'nosniff');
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
    explanation: isNoSniff
      ? 'Prevents browsers from MIME-sniffing responses away from their declared content type.'
      : 'Recommended "nosniff" directive is not set.',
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
  let explanation =
    'Explicit privacy-preserving Referrer-Policy header was not detected (browser default applies).';
  if (isStrongReferrer) {
    status = 'strong';
    explanation =
      'Limits how much URL path information is shared with third-party websites when following links.';
  } else if (referrer) {
    status = 'weak';
    explanation = `Referrer-Policy "${effectiveReferrer}" may leak URL details across origins.`;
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
  let permExplanation =
    'No Permissions-Policy header detected restricting browser feature delegation.';
  if (permPolicy && isPermissivePermPolicy) {
    permStatus = 'weak';
    permExplanation =
      'Permissions-Policy uses wildcard (*) allowances that permit sensitive browser features across all origins.';
  } else if (permPolicy) {
    permStatus = 'strong';
    permExplanation =
      'Restricts access to sensitive browser features (such as camera, microphone, or payment APIs).';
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
      title: 'Unencrypted HTTP connection (no HTTPS)',
      description:
        'This website is served over plain HTTP instead of HTTPS. Data sent to or received from this site is not encrypted in transit.',
      whyItMatters:
        'Anyone on the same Wi-Fi network, ISP, or intermediary network can read or modify traffic, including passwords and personal information.',
      recommendation:
        'Never enter passwords, payment cards, or private information on an unencrypted HTTP website.',
      source: 'Local Connection Security Analyzer',
    });
  } else if (urlInfo.isHttps) {
    findings.push({
      id: 'transport-https-active',
      category: 'connectionSecurity',
      severity: 'info',
      evidenceType: 'informational',
      isPositive: true,
      title: 'Encrypted HTTPS connection active',
      description:
        'Traffic between your browser and this website is encrypted via HTTPS. Note: HTTPS protects data in transit, but phishing and malicious websites also commonly use HTTPS.',
      whyItMatters:
        'Encryption prevents eavesdropping on your network connection, though it does not verify the website owner’s honesty.',
      recommendation:
        'Verify the domain identity and website reputation in addition to checking for HTTPS.',
      source: 'Local Connection Security Analyzer',
    });
  }

  if (urlInfo.isHttps && mixedActiveUrls.length > 0) {
    findings.push({
      id: 'transport-mixed-active',
      category: 'connectionSecurity',
      severity: 'high',
      evidenceType: 'heuristic_warning',
      title: `Insecure active mixed content detected (${mixedActiveUrls.length} resource${mixedActiveUrls.length > 1 ? 's' : ''})`,
      description: `This HTTPS page references ${mixedActiveUrls.length} active resource(s) (scripts, iframes, or stylesheets) over unencrypted HTTP.`,
      whyItMatters:
        'Active mixed content can be tampered with on the network to inject malicious code into an otherwise HTTPS page.',
      recommendation: 'Avoid sharing sensitive information on pages loading insecure scripts.',
      source: 'Local Mixed-Content Inspector',
    });
  }

  if (urlInfo.isHttps && mixedPassiveUrls.length > 0) {
    findings.push({
      id: 'transport-mixed-passive',
      category: 'connectionSecurity',
      severity: 'low',
      evidenceType: 'heuristic_warning',
      title: `Mixed passive media content detected (${mixedPassiveUrls.length} item${mixedPassiveUrls.length > 1 ? 's' : ''})`,
      description: `This HTTPS page references ${mixedPassiveUrls.length} image, audio, or video resource(s) over plain HTTP.`,
      whyItMatters:
        'Passive HTTP resources can expose partial browsing activity or be altered by network intermediaries.',
      recommendation: 'Site operators should migrate all embedded media URLs to HTTPS.',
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
        title: `Missing recommended HTTP security headers (${missingCritical.length})`,
        description: `The server response did not include: ${missingCritical.map((h) => h.name).join(', ')}.`,
        whyItMatters:
          'Security headers provide defense-in-depth against script injection, clickjacking, and protocol downgrade attacks.',
        recommendation:
          'Missing headers alone do not mean a site is malicious, but indicate weaker technical hardening.',
        source: 'Local Header Inspector',
      });
    }

    if (weakHeaders.length > 0) {
      findings.push({
        id: 'transport-weak-security-headers',
        category: 'connectionSecurity',
        severity: 'low',
        evidenceType: 'informational',
        title: `Weak HTTP security header configuration (${weakHeaders.length})`,
        description: `Permissive or weak directives detected in: ${weakHeaders.map((h) => h.name).join(', ')}.`,
        whyItMatters:
          'Overly permissive policies such as unsafe-inline/unsafe-eval CSP or wildcard framing weaken browser defense-in-depth.',
        recommendation:
          'Review sensitive form destinations and site trustworthiness independently of headers.',
        source: 'Local Header Inspector',
      });
    }
  } else if (urlInfo.isWebUrl && !urlInfo.isLocalhost) {
    findings.push({
      id: 'transport-headers-unavailable',
      category: 'connectionSecurity',
      severity: 'info',
      evidenceType: 'informational',
      title: 'HTTP response headers not yet captured for this tab',
      description:
        'Security headers are observed passively during main-frame page loads. Reload the page to capture live HTTP response headers.',
      whyItMatters:
        'Wadjet avoids issuing redundant background network requests to websites just to inspect headers.',
      recommendation: 'Refresh the tab if you want to inspect the server security headers.',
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
    browserTlsNote: BROWSER_TLS_NOTE,
    externalChecksRequiredNote: EXTERNAL_CHECKS_NOTE,
    findings,
  };
}

// Backwards-compatible alias
export const analyzeTransportSecurity = analyzeConnectionSecurity;
