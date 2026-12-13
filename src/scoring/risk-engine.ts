import { DEFAULT_SCORING_CONFIG } from '@/shared/constants';
import {
  buildEvidenceRecommendations,
  buildOverallSummary,
  explainCategoryScore,
  SAFETY_DISCLAIMER,
} from '@/scoring/explanations';
import {
  calculateFindingPenalty,
  CATEGORY_LABELS,
  clampScore,
  computeHighestEvidenceSeverity,
  SEVERITY_RANK,
} from '@/scoring/risk-rules';
import type {
  CategoryScore,
  ConnectionSecurityReport,
  DomainReputationReport,
  EvidenceType,
  FinalVerdict,
  FormAnalysisReport,
  MalwareAnalysis,
  NormalizedUrlInfo,
  PhishingAnalysis,
  PrivacyReport,
  RedirectAnalysis,
  RiskAssessment,
  RiskCategory,
  RiskLevel,
  ScanCoverage,
  ScanCoverageItem,
  ScoreConfidence,
  ScoringConfig,
  SecurityFinding,
} from '@/shared/types';

export interface RiskScoringInput {
  urlInfo: NormalizedUrlInfo;
  hasPageSnapshot: boolean;
  domainReputation: DomainReputationReport;
  phishing: PhishingAnalysis;
  malware: MalwareAnalysis;
  transport: ConnectionSecurityReport;
  redirects: RedirectAnalysis;
  privacy: PrivacyReport;
  forms: FormAnalysisReport;
  config?: ScoringConfig;
}

const EVIDENCE_SORT_RANK: Record<EvidenceType, number> = {
  confirmed_threat: 0,
  heuristic_warning: 1,
  informational: 2,
};

function buildScanCoverage(input: RiskScoringInput): ScanCoverage {
  const { urlInfo, hasPageSnapshot, domainReputation, malware, transport } = input;
  const items: ScanCoverageItem[] = [];
  const incompleteReasons: string[] = [];

  items.push(
    {
      module: 'URL & Phishing Analysis',
      status: urlInfo.isWebUrl ? 'completed' : 'skipped',
      detail: urlInfo.isWebUrl
        ? 'Normalized URL, PSL domain, IDN/Punycode, and brand impersonation rules evaluated locally.'
        : 'Non-HTTP/HTTPS page.',
    },
    {
      module: 'Page DOM, Forms & Scripts',
      status: hasPageSnapshot ? 'completed' : 'unavailable',
      detail: hasPageSnapshot
        ? 'Analyzed forms, destinations, resources, cookies (names only), and static script indicators.'
        : 'Content script snapshot unavailable (page may be restricted or still loading).',
    }
  );
  if (!hasPageSnapshot && urlInfo.isWebUrl) {
    incompleteReasons.push('Page content snapshot was unavailable');
  }

  items.push({
    module: 'HTTP Security Headers',
    status: transport.headersCaptured ? 'completed' : 'unavailable',
    detail: transport.headersCaptured
      ? 'Main-frame HTTP security response headers observed.'
      : 'Response headers were not captured on this navigation (reload to capture).',
  });
  if (!transport.headersCaptured && urlInfo.isWebUrl && !urlInfo.isLocalhost) {
    incompleteReasons.push('HTTP security headers were not yet captured');
  }

  const mapExternalStatus = (name: string, status: string, detail: string): ScanCoverageItem => {
    if (status === 'disabled') {
      return { module: name, status: 'skipped', detail: 'Disabled (Local-Only default).' };
    }
    if (status === 'available' || status === 'clean' || status === 'threat_detected') {
      return { module: name, status: 'completed', detail };
    }
    incompleteReasons.push(`${name} check did not complete (${status.replaceAll('_', ' ')})`);
    return {
      module: name,
      status: status === 'not_configured' || status === 'unavailable' ? 'unavailable' : 'failed',
      detail,
    };
  };

  items.push(
    mapExternalStatus(
      'RDAP Domain Lookup',
      domainReputation.rdap.status,
      domainReputation.rdap.detail
    ),
    mapExternalStatus('URLhaus Malware Lookup', malware.urlhaus.status, malware.urlhaus.detail),
    mapExternalStatus(
      'Google Safe Browsing',
      malware.safeBrowsing.status,
      malware.safeBrowsing.detail
    )
  );

  const activeItems = items.filter((i) => i.status !== 'skipped');
  const completedCount = activeItems.filter((i) => i.status === 'completed').length;
  const hasIncompleteExternal = items.some(
    (i) =>
      i.module !== 'HTTP Security Headers' &&
      i.module !== 'Page DOM, Forms & Scripts' &&
      (i.status === 'failed' || i.status === 'unavailable')
  );
  const hasUnavailableActive = activeItems.some((i) => i.status === 'unavailable');

  let status: ScanCoverage['status'] = 'complete';
  if (hasIncompleteExternal || !hasPageSnapshot) {
    status = 'incomplete';
  } else if (hasUnavailableActive || items.some((i) => i.status === 'skipped')) {
    status = 'partial';
  }

  return {
    status,
    completedCount,
    totalCount: activeItems.length,
    incompleteReasons,
    items,
  };
}

/**
 * Deterministic, transparent weighted risk scoring engine.
 *
 * Weights (configurable):
 * - Domain Reputation: 30%
 * - Phishing & Malicious Activity: 25%
 * - Connection Security: 15%
 * - Privacy & Tracking: 15%
 * - Forms & Data-Sharing Risks: 15%
 *
 * Strictly separates:
 * - `overallScore` (0-100 or null)
 * - `riskLevel` (low | medium | high | unknown)
 * - `finalVerdict` (low_risk | medium_risk | high_risk | unknown | confirmed_threat)
 * - `confidence` (full | partial | limited)
 * - `evidenceSeverity` (highest non-positive finding severity)
 * - `scanCoverage` (complete | partial | incomplete + per-module details)
 */
function compareFindingPriority(a: SecurityFinding, b: SecurityFinding): number {
  const posDiff = Number(Boolean(a.isPositive)) - Number(Boolean(b.isPositive));
  if (posDiff !== 0) return posDiff;
  const evDiff = EVIDENCE_SORT_RANK[a.evidenceType] - EVIDENCE_SORT_RANK[b.evidenceType];
  if (evDiff !== 0) return evDiff;
  return SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
}

function deduplicateAndSortFindings(input: RiskScoringInput): SecurityFinding[] {
  const findingMap = new Map<string, SecurityFinding>();
  const allRawFindings: SecurityFinding[] = [
    ...input.domainReputation.findings,
    ...input.phishing.findings,
    ...input.malware.findings,
    ...input.transport.findings,
    ...input.redirects.findings,
    ...input.privacy.findings,
    ...input.forms.findings,
  ];
  for (const f of allRawFindings) {
    const existing = findingMap.get(f.id);
    // Retain the higher-priority (more severe / stronger evidence) finding on duplicate ID collision
    if (!existing || compareFindingPriority(f, existing) < 0) {
      findingMap.set(f.id, f);
    }
  }
  return Array.from(findingMap.values()).sort(compareFindingPriority);
}

function computeDomainReputationBaseline(
  domainReputation: RiskScoringInput['domainReputation'],
  rdapFailed: boolean
): { baseline: number; confidence: ScoreConfidence } {
  if (domainReputation.externalChecksPerformed === 0) {
    return { baseline: rdapFailed ? 74 : 76, confidence: rdapFailed ? 'limited' : 'partial' };
  }
  if (
    domainReputation.rdap.status === 'available' &&
    (domainReputation.rdap.domainAgeDays ?? 0) >= 365
  ) {
    return { baseline: 96, confidence: 'full' };
  }
  return { baseline: rdapFailed ? 80 : 86, confidence: 'partial' };
}

function computePhishingMalwareBaseline(
  malware: RiskScoringInput['malware'],
  threatIntelFailed: boolean
): { baseline: number; confidence: ScoreConfidence } {
  const hasThreatIntel =
    malware.safeBrowsing.status === 'clean' ||
    malware.safeBrowsing.status === 'threat_detected' ||
    malware.urlhaus.status === 'clean' ||
    malware.urlhaus.status === 'threat_detected';
  if (!hasThreatIntel) {
    return {
      baseline: threatIntelFailed ? 80 : 85,
      confidence: threatIntelFailed ? 'limited' : 'partial',
    };
  }
  return {
    baseline: threatIntelFailed ? 88 : 96,
    confidence: threatIntelFailed ? 'partial' : 'full',
  };
}

function computeConnectionSecurityBaseline(
  urlInfo: RiskScoringInput['urlInfo'],
  transport: RiskScoringInput['transport']
): { baseline: number; confidence: ScoreConfidence } {
  if (!urlInfo.isHttps && !urlInfo.isLocalhost) {
    return { baseline: 60, confidence: transport.headersCaptured ? 'full' : 'partial' };
  }
  if (!transport.headersCaptured) {
    return { baseline: 86, confidence: 'partial' };
  }
  return { baseline: 96, confidence: 'full' };
}

function computeCategoryBaseline(
  category: RiskCategory,
  input: RiskScoringInput,
  rdapFailed: boolean,
  threatIntelFailed: boolean
): { baseline: number; confidence: ScoreConfidence } | { uninspectedSummary: string } {
  const { urlInfo, hasPageSnapshot, domainReputation, malware, transport, privacy } = input;

  if (category === 'domainReputation') {
    return computeDomainReputationBaseline(domainReputation, rdapFailed);
  }
  if (category === 'phishingMalware') {
    return computePhishingMalwareBaseline(malware, threatIntelFailed);
  }
  if (category === 'connectionSecurity') {
    return computeConnectionSecurityBaseline(urlInfo, transport);
  }
  if (category === 'privacyTracking') {
    if (!hasPageSnapshot) {
      return { uninspectedSummary: 'Page resources were not inspected yet.' };
    }
    const baseline = privacy.trackerCount === 0 ? 96 : Math.max(70, 96 - privacy.trackerCount * 3);
    return { baseline, confidence: 'full' };
  }
  if (!hasPageSnapshot) {
    return { uninspectedSummary: 'Page forms were not inspected yet.' };
  }
  return { baseline: 96, confidence: 'full' };
}

function normalizeScoringConfig(raw?: ScoringConfig): ScoringConfig {
  const base = raw ?? DEFAULT_SCORING_CONFIG;
  const rawMedium = Number.isFinite(base.thresholds?.mediumRiskMin)
    ? clampScore(base.thresholds.mediumRiskMin)
    : DEFAULT_SCORING_CONFIG.thresholds.mediumRiskMin;
  const rawLow = Number.isFinite(base.thresholds?.lowRiskMin)
    ? clampScore(base.thresholds.lowRiskMin)
    : DEFAULT_SCORING_CONFIG.thresholds.lowRiskMin;
  const mediumRiskMin = Math.min(rawMedium, rawLow);
  const lowRiskMin = Math.max(rawMedium, rawLow);
  const confirmedThreatMaxScore = Number.isFinite(base.confirmedThreatMaxScore)
    ? clampScore(base.confirmedThreatMaxScore)
    : DEFAULT_SCORING_CONFIG.confirmedThreatMaxScore;

  return {
    weights: base.weights ?? DEFAULT_SCORING_CONFIG.weights,
    thresholds: { lowRiskMin, mediumRiskMin },
    confirmedThreatMaxScore,
  };
}

function applyNonCriticalScoreCaps(
  overallScore: number,
  findings: SecurityFinding[],
  urlInfo: RiskScoringInput['urlInfo'],
  scanCoverage: ScanCoverage,
  config: ScoringConfig
): number {
  let capped = overallScore;

  const hasHighPhishingRisk = findings.some(
    (f) =>
      !f.isPositive &&
      f.evidenceType !== 'informational' &&
      f.category === 'phishingMalware' &&
      (f.severity === 'high' || f.severity === 'critical')
  );
  if (hasHighPhishingRisk) {
    capped = Math.min(capped, Math.max(0, config.thresholds.lowRiskMin - 15));
  }

  // Prevent high-severity findings in ANY category (e.g., cross-domain password/card exfiltration,
  // active mixed content, session replay on login, newly registered domain) from being diluted
  // into a green "Low Risk" verdict by harmless categories.
  const highFindings = findings.filter(
    (f) => !f.isPositive && f.evidenceType !== 'informational' && f.severity === 'high'
  );
  if (highFindings.length >= 2) {
    capped = Math.min(capped, Math.max(0, config.thresholds.mediumRiskMin - 1));
  } else if (highFindings.length === 1) {
    capped = Math.min(capped, Math.max(0, config.thresholds.lowRiskMin - 10));
  }

  if (!urlInfo.isHttps && !urlInfo.isLocalhost) {
    capped = Math.min(capped, Math.max(0, config.thresholds.lowRiskMin - 4));
  }

  // Missing or failed checks must never produce a "Low Risk" verdict
  if (scanCoverage.status === 'incomplete') {
    capped = Math.min(capped, Math.max(0, config.thresholds.lowRiskMin - 1));
  }

  return clampScore(capped);
}

function applyScoreOverrides(
  initialScore: number | null,
  findings: SecurityFinding[],
  urlInfo: RiskScoringInput['urlInfo'],
  scanCoverage: ScanCoverage,
  config: ScoringConfig
): {
  overallScore: number | null;
  confirmedThreatOverride: boolean;
  overrideReason?: string;
} {
  let overallScore = initialScore;
  const confirmedCritical = findings.find(
    (f) => f.evidenceType === 'confirmed_threat' && f.severity === 'critical'
  );
  const heuristicCritical = findings.find(
    (f) => f.evidenceType === 'heuristic_warning' && f.severity === 'critical'
  );

  let confirmedThreatOverride = false;
  let overrideReason: string | undefined;

  if (confirmedCritical) {
    confirmedThreatOverride = true;
    overrideReason = confirmedCritical.title;
    overallScore =
      overallScore !== null
        ? Math.min(overallScore, config.confirmedThreatMaxScore)
        : config.confirmedThreatMaxScore;
  } else if (heuristicCritical && overallScore !== null) {
    overrideReason = heuristicCritical.title;
    const heuristicCap = Math.max(
      0,
      Math.min(
        config.thresholds.mediumRiskMin - 1,
        Math.max(35, config.thresholds.mediumRiskMin - 11)
      )
    );
    overallScore = Math.min(overallScore, heuristicCap);
  }

  if (overallScore !== null) {
    overallScore = applyNonCriticalScoreCaps(overallScore, findings, urlInfo, scanCoverage, config);
  }

  return { overallScore, confirmedThreatOverride, overrideReason };
}

function classifyVerdict(
  overallScore: number | null,
  confirmedThreatOverride: boolean,
  config: ScoringConfig
): { riskLevel: RiskLevel; finalVerdict: FinalVerdict } {
  if (overallScore === null) {
    return { riskLevel: 'unknown', finalVerdict: 'unknown' };
  }
  if (confirmedThreatOverride) {
    return { riskLevel: 'high', finalVerdict: 'confirmed_threat' };
  }
  if (overallScore >= config.thresholds.lowRiskMin) {
    return { riskLevel: 'low', finalVerdict: 'low_risk' };
  }
  if (overallScore >= config.thresholds.mediumRiskMin) {
    return { riskLevel: 'medium', finalVerdict: 'medium_risk' };
  }
  return { riskLevel: 'high', finalVerdict: 'high_risk' };
}

function resolveOverallConfidence(
  categories: CategoryScore[],
  scanCoverage: ScanCoverage
): ScoreConfidence {
  if (categories.some((c) => c.confidence === 'limited') || scanCoverage.status === 'incomplete') {
    return 'limited';
  }
  if (categories.some((c) => c.confidence === 'partial')) {
    return 'partial';
  }
  return 'full';
}

/**
 * Computes transparent, calibrated, evidence-based risk scoring with:
 * - `riskLevel` (low | medium | high | unknown)
 * - `finalVerdict` (low_risk | medium_risk | high_risk | unknown | confirmed_threat)
 * - `confidence` (full | partial | limited)
 * - `evidenceSeverity` (highest non-positive finding severity)
 * - `scanCoverage` (complete | partial | incomplete + per-module details)
 */
export function assessWebsiteRisk(input: RiskScoringInput): RiskAssessment {
  const config = normalizeScoringConfig(input.config);
  const { urlInfo, hasPageSnapshot, domainReputation, malware, transport } = input;

  const findings = deduplicateAndSortFindings(input);
  const scanCoverage = buildScanCoverage(input);
  const evidenceSeverity = computeHighestEvidenceSeverity(findings);
  const evidenceRecommendations = buildEvidenceRecommendations(findings);
  const recommendations = evidenceRecommendations.map((r) => r.text);

  const hasAnyExternalResult = domainReputation.externalChecksPerformed > 0;
  const hasCriticalOrHighLocalUrlRisk = findings.some(
    (f) =>
      !f.isPositive &&
      (f.severity === 'critical' || f.severity === 'high') &&
      (f.evidenceType === 'confirmed_threat' || f.evidenceType === 'heuristic_warning')
  );

  if (!urlInfo.isValid || !urlInfo.isWebUrl) {
    return {
      overallScore: null,
      riskLevel: 'unknown',
      finalVerdict: 'unknown',
      confidence: 'limited',
      evidenceSeverity: 'info',
      scanCoverage,
      confirmedThreatOverride: false,
      categories: buildUnknownCategories(config),
      findings,
      recommendations: [
        'Wadjet scans standard HTTP and HTTPS websites. Internal browser pages and local files are not scored.',
      ],
      evidenceRecommendations,
      summary: 'This page is not a standard web address (HTTP/HTTPS) and cannot be scored.',
      disclaimer: SAFETY_DISCLAIMER,
    };
  }

  if (
    !hasPageSnapshot &&
    !hasAnyExternalResult &&
    !transport.headersCaptured &&
    !hasCriticalOrHighLocalUrlRisk
  ) {
    return {
      overallScore: null,
      riskLevel: 'unknown',
      finalVerdict: 'unknown',
      confidence: 'limited',
      evidenceSeverity,
      scanCoverage,
      confirmedThreatOverride: false,
      categories: buildUnknownCategories(config),
      findings,
      recommendations:
        recommendations.length > 0
          ? recommendations
          : [
              'Reload the webpage or trigger a rescan so Wadjet can inspect forms, trackers, and transport headers.',
            ],
      evidenceRecommendations,
      summary:
        'Insufficient information: page content, response headers, and external reputation data are not yet available.',
      disclaimer: SAFETY_DISCLAIMER,
    };
  }

  const categoryOrder: RiskCategory[] = [
    'domainReputation',
    'phishingMalware',
    'connectionSecurity',
    'privacyTracking',
    'formDataSharing',
  ];

  const rdapFailed =
    domainReputation.rdap.status !== 'disabled' && domainReputation.rdap.status !== 'available';
  const threatIntelFailed =
    (malware.safeBrowsing.status !== 'disabled' &&
      malware.safeBrowsing.status !== 'clean' &&
      malware.safeBrowsing.status !== 'threat_detected') ||
    (malware.urlhaus.status !== 'disabled' &&
      malware.urlhaus.status !== 'clean' &&
      malware.urlhaus.status !== 'threat_detected');

  const categories: CategoryScore[] = categoryOrder.map((category) => {
    const catFindings = findings.filter((f) => f.category === category);
    const weight = config.weights[category];
    const base = computeCategoryBaseline(category, input, rdapFailed, threatIntelFailed);

    if ('uninspectedSummary' in base) {
      return {
        category,
        label: CATEGORY_LABELS[category],
        weight,
        score: null,
        confidence: 'limited',
        summary: base.uninspectedSummary,
        findingIds: catFindings.map((f) => f.id),
      };
    }

    const totalPenalty = catFindings.reduce((acc, f) => acc + calculateFindingPenalty(f), 0);
    const score = clampScore(base.baseline - totalPenalty);

    return {
      category,
      label: CATEGORY_LABELS[category],
      weight,
      score,
      confidence: base.confidence,
      summary: explainCategoryScore(category, score, catFindings, base.confidence, {
        isHttps: urlInfo.isHttps,
        isLocalhost: urlInfo.isLocalhost,
      }),
      findingIds: catFindings.map((f) => f.id),
    };
  });

  // Compute weighted average across scored categories (ignoring invalid non-positive weights)
  let weightedSum = 0;
  let totalWeight = 0;
  for (const cat of categories) {
    if (cat.score !== null && Number.isFinite(cat.weight) && cat.weight > 0) {
      weightedSum += cat.score * cat.weight;
      totalWeight += cat.weight;
    }
  }

  const initialOverallScore = totalWeight > 0 ? clampScore(weightedSum / totalWeight) : null;
  const { overallScore, confirmedThreatOverride, overrideReason } = applyScoreOverrides(
    initialOverallScore,
    findings,
    urlInfo,
    scanCoverage,
    config
  );

  const { riskLevel, finalVerdict } = classifyVerdict(
    overallScore,
    confirmedThreatOverride,
    config
  );
  const confidence = resolveOverallConfidence(categories, scanCoverage);

  return {
    overallScore,
    riskLevel,
    finalVerdict,
    confidence,
    evidenceSeverity,
    scanCoverage,
    confirmedThreatOverride,
    overrideReason,
    categories,
    findings,
    recommendations,
    evidenceRecommendations,
    summary: buildOverallSummary({
      riskLevel,
      finalVerdict,
      overallScore,
      confidence,
      scanCoverage,
      confirmedThreatOverride,
      overrideReason,
      categories,
    }),
    disclaimer: SAFETY_DISCLAIMER,
  };
}

function buildUnknownCategories(config: ScoringConfig): CategoryScore[] {
  const order: RiskCategory[] = [
    'domainReputation',
    'phishingMalware',
    'connectionSecurity',
    'privacyTracking',
    'formDataSharing',
  ];
  return order.map((category) => ({
    category,
    label: CATEGORY_LABELS[category],
    weight: config.weights[category],
    score: null,
    confidence: 'limited',
    summary: 'Insufficient data available to score this category.',
    findingIds: [],
  }));
}
