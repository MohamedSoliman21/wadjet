import { t } from '@/i18n';
import { PROTECTED_BRANDS, type ProtectedBrand } from '@/security/brand-catalog';
import { decodeHostnamePunycode } from '@/security/url-analyzer';
import type {
  FormAnalysisReport,
  NormalizedUrlInfo,
  PhishingAnalysis,
  RdapResult,
  SecurityFinding,
} from '@/shared/types';

const PHISHING_ACTION_TOKENS = [
  'login',
  'signin',
  'verify',
  'secure',
  'account',
  'update',
  'confirm',
  'billing',
  'wallet',
  'support',
  'helpdesk',
  'recover',
  'unlock',
  'auth',
  'security',
  'service',
  'portal',
  'validate',
  'banking',
];

const CONFUSABLE_CHAR_MAP: Record<string, string> = {
  '0': 'o',
  '1': 'l',
  '3': 'e',
  '4': 'a',
  '5': 's',
  '7': 't',
  '8': 'b',
  // Cyrillic lookalikes
  '\u0430': 'a', // а
  '\u0432': 'b', // в
  '\u0435': 'e', // е
  '\u043a': 'k', // к
  '\u043c': 'm', // м
  '\u043d': 'h', // н
  '\u043e': 'o', // о
  '\u0440': 'p', // р
  '\u0441': 'c', // с
  '\u0442': 't', // т
  '\u0443': 'y', // у
  '\u0445': 'x', // х
  '\u0454': 'e', // є
  '\u0455': 's', // ѕ
  '\u0456': 'i', // і
  '\u0457': 'i', // ї
  '\u0458': 'j', // ј
  '\u04bb': 'h', // һ
  '\u04c0': 'l', // Ӏ (palochka)
  '\u04cf': 'l', // ӏ (small palochka — used in classic xn--80ak6aa92e.com "аррӏе")
  '\u0501': 'd', // ԁ
  '\u051b': 'q', // ԛ
  '\u051d': 'w', // ԝ
  // Greek lookalikes
  '\u03b1': 'a', // α
  '\u03b5': 'e', // ε
  '\u03b9': 'i', // ι
  '\u03ba': 'k', // κ
  '\u03bd': 'v', // ν
  '\u03bf': 'o', // ο
  '\u03c1': 'p', // ρ
  '\u03c4': 't', // τ
  '\u03c5': 'u', // υ
  // Armenian / Latin extended / IPA lookalikes
  '\u0578': 'n', // ո
  '\u0570': 'h', // հ
  '\u0585': 'o', // օ
  '\u0261': 'g', // ɡ
  '\u0131': 'i', // ı (dotless i)
  '\u017f': 's', // ſ (long s)
  '\u2113': 'l', // ℓ (script small l)
};

/**
 * Normalizes common homoglyph, Unicode compatibility (NFKC), and leet-speak substitutions
 * into an ASCII skeleton for lookalike detection (e.g., "paypa1" -> "paypal",
 * "rnicrosoft" -> "microsoft", Cyrillic "аpple" -> "apple").
 */
export function normalizeHomoglyphSkeleton(label: string): string {
  // Apply NFKD and strip combining diacritical marks so accented Latin lookalikes
  // (e.g. "pàypàl", "góògle", "ápplé") reduce cleanly to their base ASCII skeleton.
  const nfkd = label
    .normalize('NFKD')
    .replace(/\p{Mn}+/gu, '')
    .toLowerCase();
  let out = '';
  for (const ch of nfkd) {
    out += CONFUSABLE_CHAR_MAP[ch] ?? ch;
  }
  return out
    .replaceAll('rn', 'm')
    .replaceAll('vv', 'w')
    .replaceAll('cl', 'd')
    .replace(/[^a-z0-9]/g, '');
}

export function levenshteinDistance(a: string, b: string): number {
  if (a === b) return 0;
  if (a.length === 0) return b.length;
  if (b.length === 0) return a.length;

  const prev = new Array<number>(b.length + 1);
  const curr = new Array<number>(b.length + 1);

  for (let j = 0; j <= b.length; j++) prev[j] = j;

  for (let i = 1; i <= a.length; i++) {
    curr[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      curr[j] = Math.min((prev[j] ?? 0) + 1, (curr[j - 1] ?? 0) + 1, (prev[j - 1] ?? 0) + cost);
    }
    for (let j = 0; j <= b.length; j++) prev[j] = curr[j] ?? 0;
  }

  return prev[b.length] ?? 0;
}

function isOfficialBrandDomain(registrableDomain: string, brand: ProtectedBrand): boolean {
  return brand.officialDomains.some(
    (d) => registrableDomain === d || registrableDomain.endsWith(`.${d}`)
  );
}

const COMMON_WORD_EXCLUSIONS = new Set([
  'apply',
  'ample',
  'maple',
  'phase',
  'case',
  'chose',
  'chaste',
  'strip',
  'strife',
  'stipe',
  'steam',
  'stream',
  'stead',
  'steal',
]);

function hasTokenMatch(rawLabel: string, rawKeyword: string, skeletonKeyword: string): boolean {
  const tokens = rawLabel
    .toLowerCase()
    .split(/[^a-z0-9\p{L}]+/u)
    .filter(Boolean);
  for (const tok of tokens) {
    if (tok === rawKeyword || normalizeHomoglyphSkeleton(tok) === skeletonKeyword) {
      return true;
    }
  }
  return false;
}

function checkTyposquatMatch(
  brand: (typeof PROTECTED_BRANDS)[number],
  rawKeyword: string,
  brandKey: string,
  skeletonBase: string,
  registrableDomain: string,
  findings: SecurityFinding[],
  impersonationSignals: string[]
): { lookalikeTarget: string; lookalikeDistance: number } | null {
  if (rawKeyword.length < 5 || Math.abs(skeletonBase.length - brandKey.length) > 2) {
    return null;
  }
  if (COMMON_WORD_EXCLUSIONS.has(skeletonBase)) {
    return null;
  }
  const dist = levenshteinDistance(skeletonBase, brandKey);
  const maxAllowedDist = brandKey.length >= 8 ? 2 : 1;
  if (dist <= 0 || dist > maxAllowedDist) return null;

  impersonationSignals.push(
    t('signals.impersonationTyposquat', { brand: brand.name, distance: dist })
  );
  findings.push({
    id: 'phish-typosquat-lookalike',
    category: 'phishingMalware',
    severity: 'high',
    evidenceType: 'heuristic_warning',
    title: t('findings.phishTyposquatTitle', { brand: brand.name }),
    description: t('findings.phishTyposquatDesc', {
      domain: registrableDomain,
      distance: dist,
      brand: brand.name,
      official: brand.officialDomains[0] ?? '',
    }),
    whyItMatters: t('findings.phishTyposquatWhy'),
    recommendation: t('findings.phishTyposquatRec'),
    source: 'Local Lookalike Analyzer',
  });
  return { lookalikeTarget: brand.name, lookalikeDistance: dist };
}

function addHomographFindings(urlInfo: NormalizedUrlInfo, findings: SecurityFinding[]): void {
  if (urlInfo.hasMixedScripts) {
    findings.push({
      id: 'phish-idn-mixed-scripts',
      category: 'phishingMalware',
      severity: 'critical',
      evidenceType: 'heuristic_warning',
      title: t('findings.phishMixedScriptsTitle'),
      description: t('findings.phishMixedScriptsDesc', {
        hostname: urlInfo.hostname,
        decoded: urlInfo.decodedHostname,
        scripts: urlInfo.scriptsDetected.join(', '),
      }),
      whyItMatters: t('findings.phishMixedScriptsWhy'),
      recommendation: t('findings.phishMixedScriptsRec'),
      source: 'Local IDN & Punycode Analyzer',
    });
  } else if (urlInfo.hasUnicodeNormalizationAnomaly) {
    findings.push({
      id: 'phish-unicode-normalization',
      category: 'phishingMalware',
      severity: 'high',
      evidenceType: 'heuristic_warning',
      title: t('findings.phishUnicodeNormTitle'),
      description: t('findings.phishUnicodeNormDesc'),
      whyItMatters: t('findings.phishUnicodeNormWhy'),
      recommendation: t('findings.phishUnicodeNormRec'),
      source: 'Local IDN & Punycode Analyzer',
    });
  } else if (urlInfo.isPunycode) {
    findings.push({
      id: 'phish-idn-punycode',
      category: 'phishingMalware',
      severity: 'medium',
      evidenceType: 'heuristic_warning',
      title: t('findings.phishPunycodeTitle'),
      description: t('findings.phishPunycodeDesc', {
        hostname: urlInfo.hostname,
        decoded: urlInfo.decodedHostname,
      }),
      whyItMatters: t('findings.phishPunycodeWhy'),
      recommendation: t('findings.phishPunycodeRec'),
      source: 'Local IDN & Punycode Analyzer',
    });
  }
}

function checkCredentialHarvestingRisk(
  urlInfo: NormalizedUrlInfo,
  formReport: FormAnalysisReport | undefined,
  rdap: RdapResult | undefined,
  lookalikeTarget: string | undefined,
  homographRisk: boolean,
  findings: SecurityFinding[]
): boolean {
  const hasSensitiveLoginOrPayment = Boolean(
    formReport && (formReport.hasPasswordField || formReport.hasPaymentField)
  );
  const isVeryNewDomain =
    rdap?.status === 'available' &&
    typeof rdap.domainAgeDays === 'number' &&
    rdap.domainAgeDays < 30;

  if (
    !hasSensitiveLoginOrPayment ||
    (!lookalikeTarget && !urlInfo.isIpAddress && !homographRisk && !isVeryNewDomain)
  ) {
    return false;
  }

  const riskFactors: string[] = [];
  if (lookalikeTarget) {
    riskFactors.push(t('signals.riskFactorLookalike', { brand: lookalikeTarget }));
  }
  if (urlInfo.isIpAddress) riskFactors.push(t('signals.riskFactorDirectIp'));
  if (homographRisk) riskFactors.push(t('signals.riskFactorHomograph'));
  if (isVeryNewDomain) {
    riskFactors.push(t('signals.riskFactorVeryNewDomain', { days: rdap?.domainAgeDays ?? 0 }));
  }

  findings.push({
    id: 'phish-credential-harvesting-pattern',
    category: 'phishingMalware',
    severity: 'critical',
    evidenceType: 'heuristic_warning',
    title: t('findings.phishCredHarvestTitle'),
    description: t('findings.phishCredHarvestDesc', { factors: riskFactors.join(', ') }),
    whyItMatters: t('findings.phishCredHarvestWhy'),
    recommendation: t('findings.phishCredHarvestRec'),
    source: 'Local Credential Protection Heuristics',
  });
  return true;
}

function checkBrandImpersonationForKeyword(
  brand: (typeof PROTECTED_BRANDS)[number],
  rawKeyword: string,
  ctx: {
    urlInfo: NormalizedUrlInfo;
    domainBaseLabel: string;
    skeletonBase: string;
    fullHostSkeleton: string;
    subdomainLower: string;
    pathLower: string;
  },
  findings: SecurityFinding[],
  impersonationSignals: string[]
): { lookalikeTarget: string; lookalikeDistance?: number } | null {
  const { urlInfo, skeletonBase } = ctx;
  const brandKey = normalizeHomoglyphSkeleton(rawKeyword);

  const checks = [
    () => checkVisualHomoglyph(brand, rawKeyword, brandKey, ctx, findings, impersonationSignals),
    () =>
      checkUnofficialBrandDomain(brand, rawKeyword, brandKey, ctx, findings, impersonationSignals),
    () =>
      checkTyposquatMatch(
        brand,
        rawKeyword,
        brandKey,
        skeletonBase,
        urlInfo.registrableDomain,
        findings,
        impersonationSignals
      ),
    () => checkBrandSubdomain(brand, rawKeyword, brandKey, ctx, findings, impersonationSignals),
    () =>
      checkCompoundBrandDomain(brand, rawKeyword, brandKey, ctx, findings, impersonationSignals),
  ];

  for (const check of checks) {
    const result = check();
    if (result) return result;
  }

  return null;
}

function checkBrandImpersonationForBrand(
  brand: (typeof PROTECTED_BRANDS)[number],
  ctx: {
    urlInfo: NormalizedUrlInfo;
    domainBaseLabel: string;
    skeletonBase: string;
    fullHostSkeleton: string;
    subdomainLower: string;
    pathLower: string;
  },
  findings: SecurityFinding[],
  impersonationSignals: string[]
): { lookalikeTarget: string; lookalikeDistance?: number } | null {
  const keywords = [brand.keyword, ...(brand.aliases ?? [])];
  for (const rawKeyword of keywords) {
    const result = checkBrandImpersonationForKeyword(
      brand,
      rawKeyword,
      ctx,
      findings,
      impersonationSignals
    );
    if (result) return result;
  }
  return null;
}

function checkVisualHomoglyph(
  brand: (typeof PROTECTED_BRANDS)[number],
  rawKeyword: string,
  brandKey: string,
  ctx: {
    urlInfo: NormalizedUrlInfo;
    domainBaseLabel: string;
    skeletonBase: string;
  },
  findings: SecurityFinding[],
  impersonationSignals: string[]
): { lookalikeTarget: string; lookalikeDistance: number } | null {
  const { urlInfo, domainBaseLabel, skeletonBase } = ctx;

  const isMatch =
    skeletonBase === brandKey &&
    (domainBaseLabel !== rawKeyword ||
      urlInfo.isPunycode ||
      urlInfo.hasMixedScripts ||
      urlInfo.hasUnicodeNormalizationAnomaly);

  if (!isMatch) return null;

  impersonationSignals.push(t('signals.impersonationHomoglyph', { brand: brand.name }));

  const official = brand.officialDomains[0] ?? '';
  const hasDecodedDiff = urlInfo.decodedRegistrableDomain !== urlInfo.registrableDomain;
  findings.push({
    id: 'phish-homoglyph-lookalike',
    category: 'phishingMalware',
    severity: 'critical',
    evidenceType: 'heuristic_warning',
    title: t('findings.phishHomoglyphTitle', { brand: brand.name }),
    description: hasDecodedDiff
      ? t('findings.phishHomoglyphDescDecoded', {
          domain: urlInfo.registrableDomain,
          decoded: urlInfo.decodedRegistrableDomain,
          brand: brand.name,
          official,
        })
      : t('findings.phishHomoglyphDesc', {
          domain: urlInfo.registrableDomain,
          brand: brand.name,
          official,
        }),
    whyItMatters: t('findings.phishHomoglyphWhy'),
    recommendation: t('findings.phishHomoglyphRec', { official, brand: brand.name }),
    source: 'Local Lookalike & Homograph Analyzer',
  });

  return { lookalikeTarget: brand.name, lookalikeDistance: 0 };
}

function checkUnofficialBrandDomain(
  brand: (typeof PROTECTED_BRANDS)[number],
  rawKeyword: string,
  brandKey: string,
  ctx: {
    urlInfo: NormalizedUrlInfo;
    skeletonBase: string;
    pathLower: string;
  },
  findings: SecurityFinding[],
  impersonationSignals: string[]
): { lookalikeTarget: string; lookalikeDistance: number } | null {
  const { urlInfo, skeletonBase, pathLower } = ctx;

  if (skeletonBase !== brandKey || rawKeyword.length < 3) return null;

  const hasActionPath = PHISHING_ACTION_TOKENS.some((token) => pathLower.includes(token));

  const highRiskUnofficial = urlInfo.isPrivateSuffixHost || urlInfo.suspiciousTld || hasActionPath;

  impersonationSignals.push(
    t('signals.impersonationUnofficial', {
      brand: brand.name,
      domain: urlInfo.registrableDomain,
    })
  );

  const official = brand.officialDomains[0] ?? '';
  findings.push({
    id: 'phish-brand-unofficial-domain',
    category: 'phishingMalware',
    severity: highRiskUnofficial ? 'high' : 'medium',
    evidenceType: 'heuristic_warning',
    title: t('findings.phishUnofficialTitle', { brand: brand.name }),
    description: urlInfo.isPrivateSuffixHost
      ? t('findings.phishUnofficialDescMultiTenant', {
          domain: urlInfo.registrableDomain,
          brand: brand.name,
          official,
        })
      : t('findings.phishUnofficialDescTld', {
          domain: urlInfo.registrableDomain,
          brand: brand.name,
          official,
        }),
    whyItMatters: t('findings.phishUnofficialWhy'),
    recommendation: t('findings.phishUnofficialRec', { brand: brand.name, official }),
    source: 'Local Lookalike Analyzer',
  });

  return { lookalikeTarget: brand.name, lookalikeDistance: 0 };
}

function isAnyOfficialBrandDomain(registrableDomain: string): boolean {
  return PROTECTED_BRANDS.some((b) => isOfficialBrandDomain(registrableDomain, b));
}

function checkBrandSubdomain(
  brand: (typeof PROTECTED_BRANDS)[number],
  rawKeyword: string,
  brandKey: string,
  ctx: {
    urlInfo: NormalizedUrlInfo;
    subdomainLower: string;
  },
  findings: SecurityFinding[],
  impersonationSignals: string[]
): { lookalikeTarget: string } | null {
  const { urlInfo, subdomainLower } = ctx;

  // Avoid false-positiving legitimate cross-brand partner subdomains (e.g., apple.amazon.com)
  if (isAnyOfficialBrandDomain(urlInfo.registrableDomain)) return null;

  // Require token-boundary match so "purchase.merchant.example" does NOT false-positive on "chase"
  const brandInSubdomain =
    rawKeyword.length >= 3 && hasTokenMatch(subdomainLower, rawKeyword, brandKey);

  if (!brandInSubdomain) return null;

  impersonationSignals.push(
    t('signals.impersonationSubdomain', {
      brand: brand.name,
      domain: urlInfo.registrableDomain,
    })
  );

  findings.push({
    id: 'phish-brand-subdomain-impersonation',
    category: 'phishingMalware',
    severity: 'high',
    evidenceType: 'heuristic_warning',
    title: t('findings.phishBrandSubTitle', { brand: brand.name }),
    description: t('findings.phishBrandSubDesc', {
      brand: brand.name,
      domain: urlInfo.registrableDomain,
      official: brand.officialDomains[0] ?? '',
    }),
    whyItMatters: t('findings.phishBrandSubWhy'),
    recommendation: t('findings.phishBrandSubRec', { domain: urlInfo.registrableDomain }),
    source: 'Local Lookalike Analyzer',
  });

  return { lookalikeTarget: brand.name };
}

function checkCompoundBrandDomain(
  brand: (typeof PROTECTED_BRANDS)[number],
  rawKeyword: string,
  brandKey: string,
  ctx: {
    urlInfo: NormalizedUrlInfo;
    domainBaseLabel: string;
    skeletonBase: string;
    fullHostSkeleton: string;
    pathLower: string;
  },
  findings: SecurityFinding[],
  impersonationSignals: string[]
): { lookalikeTarget: string } | null {
  const { urlInfo, domainBaseLabel, skeletonBase, fullHostSkeleton, pathLower } = ctx;

  // Require token-boundary match (e.g. "cloudflare-login", "dhl-tracking") so ordinary words
  // like "purchase-support" ("chase") or "pineapple-store" ("apple") do NOT false-positive.
  const brandInCompoundDomain =
    rawKeyword.length >= 3 &&
    skeletonBase.length > brandKey.length &&
    hasTokenMatch(domainBaseLabel, rawKeyword, brandKey);

  if (!brandInCompoundDomain) return null;

  const hasActionToken = PHISHING_ACTION_TOKENS.some(
    (token) => fullHostSkeleton.includes(token) || pathLower.includes(token)
  );

  const isSuspicious =
    hasActionToken ||
    urlInfo.suspiciousTld ||
    urlInfo.isPrivateSuffixHost ||
    urlInfo.registrableDomain.includes('-');

  if (!isSuspicious) return null;

  impersonationSignals.push(
    t('signals.impersonationCompound', {
      brand: brand.name,
      domain: urlInfo.registrableDomain,
    })
  );

  findings.push({
    id: 'phish-brand-compound-domain',
    category: 'phishingMalware',
    severity: 'high',
    evidenceType: 'heuristic_warning',
    title: t('findings.phishCompoundTitle', { brand: brand.name }),
    description: t('findings.phishCompoundDesc', {
      domain: urlInfo.registrableDomain,
      brand: brand.name,
    }),
    whyItMatters: t('findings.phishCompoundWhy'),
    recommendation: t('findings.phishCompoundRec', { brand: brand.name }),
    source: 'Local Lookalike Analyzer',
  });

  return { lookalikeTarget: brand.name };
}

/**
 * Performs local heuristic phishing, lookalike, decoded-IDN homograph, and
 * credential-harvesting detection.
 */
export function analyzePhishingRisk(
  urlInfo: NormalizedUrlInfo,
  formReport?: FormAnalysisReport,
  rdap?: RdapResult
): PhishingAnalysis {
  const findings: SecurityFinding[] = [];
  const impersonationSignals: string[] = [];
  let lookalikeTarget: string | undefined;
  let lookalikeDistance: number | undefined;
  // Only true mixed-script or Unicode normalization anomalies count as homograph risk;
  // ordinary single-script IDNs (e.g. münchen.de, 日本語.jp) must not trigger critical interstitials.
  const homographRisk = urlInfo.hasMixedScripts || urlInfo.hasUnicodeNormalizationAnomaly;

  if (!urlInfo.isWebUrl || urlInfo.isLocalhost) {
    return {
      impersonationSignals,
      homographRisk: false,
      credentialHarvestingRisk: false,
      findings,
    };
  }

  // Always analyze the decoded Unicode hostname and subdomain so Punycode (xn--) homographs are caught!
  const effectiveRegDomain = urlInfo.decodedRegistrableDomain || urlInfo.registrableDomain;
  const effectiveHostname = urlInfo.decodedHostname || urlInfo.hostname;
  const decodedSubdomain = decodeHostnamePunycode(urlInfo.subdomain);
  const domainBaseLabel = (effectiveRegDomain.split('.')[0] ?? '').toLowerCase();
  const brandCtx = {
    urlInfo,
    domainBaseLabel,
    skeletonBase: normalizeHomoglyphSkeleton(domainBaseLabel),
    fullHostSkeleton: normalizeHomoglyphSkeleton(effectiveHostname),
    subdomainLower: decodedSubdomain.toLowerCase(),
    pathLower: urlInfo.pathname.toLowerCase(),
  };

  for (const brand of PROTECTED_BRANDS) {
    if (isOfficialBrandDomain(urlInfo.registrableDomain, brand)) continue;
    const match = checkBrandImpersonationForBrand(brand, brandCtx, findings, impersonationSignals);
    if (match) {
      lookalikeTarget = match.lookalikeTarget;
      lookalikeDistance = match.lookalikeDistance;
      break;
    }
  }

  addHomographFindings(urlInfo, findings);

  // 3. Deceptive "@" credential syntax in URL
  if (urlInfo.hasUserInfoAtSymbol) {
    findings.push({
      id: 'phish-userinfo-at-symbol',
      category: 'phishingMalware',
      severity: 'high',
      evidenceType: 'heuristic_warning',
      title: t('findings.phishAtSymbolTitle'),
      description: t('findings.phishAtSymbolDesc'),
      whyItMatters: t('findings.phishAtSymbolWhy'),
      recommendation: t('findings.phishAtSymbolRec'),
      source: 'Local URL Analyzer',
    });
  }

  const credentialHarvestingRisk = checkCredentialHarvestingRisk(
    urlInfo,
    formReport,
    rdap,
    lookalikeTarget,
    homographRisk,
    findings
  );

  return {
    lookalikeTarget,
    lookalikeDistance,
    impersonationSignals,
    homographRisk,
    credentialHarvestingRisk,
    findings,
  };
}
