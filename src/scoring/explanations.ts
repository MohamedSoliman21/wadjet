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
    return 'Insufficient data available to assess this category.';
  }

  const confirmed = findings.find((f) => f.evidenceType === 'confirmed_threat');
  const warnings = findings.filter((f) => f.evidenceType === 'heuristic_warning');

  const leadConfirmed = confirmed;
  if (leadConfirmed) {
    return `Confirmed security threat detected: ${leadConfirmed.title}.`;
  }

  const leadWarning = warnings[0];
  if (leadWarning) {
    return `${warnings.length} heuristic warning(s) identified, led by: ${leadWarning.title}.`;
  }

  switch (category) {
    case 'domainReputation':
      return confidence === 'full'
        ? 'No domain reputation warnings detected across local and external checks.'
        : 'No local structural red flags found; external reputation feeds were not queried (ceiling applied).';
    case 'phishingMalware':
      return confidence === 'full'
        ? 'No phishing lookalike signals or confirmed malware listings detected.'
        : 'No local phishing or malicious script indicators detected; external threat feeds were not queried.';
    case 'connectionSecurity':
      if (context?.isHttps === false) {
        return context.isLocalhost
          ? 'Local development HTTP connection on localhost (not encrypted over HTTPS).'
          : 'Unencrypted HTTP connection detected (no HTTPS transport encryption).';
      }
      return 'Connection uses HTTPS with no critical transport issues detected (HTTPS encrypts transit only).';
    case 'privacyTracking':
      return 'Minimal third-party tracking footprint observed on this page.';
    case 'formDataSharing':
      return 'No risky form submission destinations or unencrypted sensitive fields detected.';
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
    return 'Insufficient information was available to produce a reliable risk score for this page.';
  }

  if (confirmedThreatOverride && overrideReason) {
    return `Confirmed Threat override active: ${overrideReason}`;
  }

  if (finalVerdict === 'high_risk') {
    return `Significant security or privacy risks were detected (score ${overallScore}/100). Avoid sharing passwords, payment details, or sensitive documents here.`;
  }

  if (finalVerdict === 'medium_risk') {
    const incompleteNote =
      scanCoverage.status === 'incomplete' ? ' Some enabled checks were incomplete.' : '';
    return `Moderate risk indicators or caution signals were observed (score ${overallScore}/100).${incompleteNote} Review the individual findings before sharing sensitive information.`;
  }

  let scopeNote: string;
  if (scanCoverage.status === 'incomplete') {
    const missingDom = scanCoverage.items.some(
      (i) => i.module === 'Page DOM, Forms & Scripts' && i.status !== 'completed'
    );
    scopeNote = missingDom
      ? 'with incomplete coverage (page DOM, forms, and scripts were unavailable).'
      : 'with incomplete external coverage (some enabled checks failed or were unavailable).';
  } else if (confidence === 'full') {
    scopeNote = 'based on local checks and enabled threat intelligence.';
  } else {
    scopeNote = 'based on local on-device checks (external reputation feeds not queried).';
  }
  return `No major security threats were detected (score ${overallScore}/100) ${scopeNote}`;
}
