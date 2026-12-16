import { t } from '@/i18n';
import { SEVERITY_RANK } from '@/scoring/risk-rules';
import type {
  CategoryScore,
  EvidenceRecommendation,
  FinalVerdict,
  RiskCategory,
  RiskLevel,
  ScanCoverage,
  ScoreConfidence,
  SecurityFinding,
} from '@/shared/types';

export function getSafetyDisclaimer(): string {
  return t('explain.disclaimer');
}

export const SAFETY_DISCLAIMER =
  'Wadjet provides risk indicators based on local analysis and any optional threat intelligence sources you enable. A high score or absence of warnings does not guarantee a website is completely safe, and HTTPS alone does not prove trustworthiness.';

export function explainCategoryScore(
  category: RiskCategory,
  score: number | null,
  findings: SecurityFinding[],
  confidence: ScoreConfidence,
  context?: { isHttps?: boolean; isLocalhost?: boolean }
): string {
  if (score === null) {
    return t('explain.categoryInsufficient');
  }

  const confirmed = findings.find((f) => f.evidenceType === 'confirmed_threat');
  const warnings = findings.filter((f) => f.evidenceType === 'heuristic_warning');

  const leadConfirmed = confirmed;
  if (leadConfirmed) {
    return t('explain.categoryConfirmed', { title: leadConfirmed.title });
  }

  const leadWarning = warnings[0];
  if (leadWarning) {
    return t('explain.categoryWarnings', { count: warnings.length, title: leadWarning.title });
  }

  switch (category) {
    case 'domainReputation':
      return confidence === 'full' ? t('explain.domainFull') : t('explain.domainLocal');
    case 'phishingMalware':
      return confidence === 'full' ? t('explain.phishingFull') : t('explain.phishingLocal');
    case 'connectionSecurity':
      if (context?.isHttps === false) {
        return context.isLocalhost ? t('explain.connectionLocalhost') : t('explain.connectionHttp');
      }
      return t('explain.connectionHttps');
    case 'privacyTracking':
      return t('explain.privacyClean');
    case 'formDataSharing':
      return t('explain.formsClean');
  }
}

/**
 * Builds evidence-linked recommendations strictly from actual scan findings.
 */
export function buildEvidenceRecommendations(
  findings: SecurityFinding[]
): EvidenceRecommendation[] {
  const seen = new Set<string>();
  const sorted = [...findings]
    .filter((f) => !f.isPositive || findings.every((x) => x.isPositive))
    .sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]);

  const result: EvidenceRecommendation[] = [];
  for (const finding of sorted) {
    const text = finding.recommendation.trim();
    if (!text || seen.has(text)) continue;
    seen.add(text);
    result.push({
      text,
      findingId: finding.id,
      severity: finding.severity,
      evidenceType: finding.evidenceType,
    });
    if (result.length >= 6) break;
  }

  return result;
}

export function buildRecommendations(findings: SecurityFinding[]): string[] {
  return buildEvidenceRecommendations(findings).map((r) => r.text);
}

export function buildOverallSummary(params: {
  riskLevel: RiskLevel;
  finalVerdict: FinalVerdict;
  overallScore: number | null;
  confidence: ScoreConfidence;
  scanCoverage: ScanCoverage;
  confirmedThreatOverride: boolean;
  overrideReason?: string;
  categories: CategoryScore[];
}): string {
  const {
    finalVerdict,
    overallScore,
    confidence,
    scanCoverage,
    confirmedThreatOverride,
    overrideReason,
  } = params;

  if (finalVerdict === 'unknown' || overallScore === null) {
    return t('explain.summaryUnknown');
  }

  if (confirmedThreatOverride && overrideReason) {
    return t('explain.summaryConfirmed', { reason: overrideReason });
  }

  if (finalVerdict === 'high_risk') {
    return t('explain.summaryHighRisk', { score: overallScore });
  }

  if (finalVerdict === 'medium_risk') {
    const incompleteNote = scanCoverage.status === 'incomplete' ? t('explain.incompleteNote') : '';
    return t('explain.summaryMediumRisk', { score: overallScore, incompleteNote });
  }

  let scopeNote: string;
  if (scanCoverage.status === 'incomplete') {
    const missingDom = scanCoverage.items.some(
      (i) =>
        (i.module === t('coverage.domModule') || i.module === 'Page DOM, Forms & Scripts') &&
        i.status !== 'completed'
    );
    scopeNote = missingDom ? t('explain.scopeMissingDom') : t('explain.scopeIncompleteExternal');
  } else if (confidence === 'full') {
    scopeNote = t('explain.scopeFull');
  } else {
    scopeNote = t('explain.scopeLocal');
  }
  return t('explain.summaryLowRisk', { score: overallScore, scopeNote });
}
