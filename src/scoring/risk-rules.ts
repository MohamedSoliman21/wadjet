import { t } from '@/i18n';
import type { RiskCategory, SecurityFinding, Severity } from '@/shared/types';

export const CATEGORY_LABELS: Record<RiskCategory, string> = {
  domainReputation: 'Domain Reputation',
  phishingMalware: 'Phishing & Malicious Activity',
  connectionSecurity: 'Connection Security',
  privacyTracking: 'Privacy & Tracking',
  formDataSharing: 'Forms & Data Sharing',
};

export function getCategoryLabel(category: RiskCategory): string {
  switch (category) {
    case 'domainReputation':
      return t('category.domainReputation');
    case 'phishingMalware':
      return t('category.phishingMalware');
    case 'connectionSecurity':
      return t('category.connectionSecurity');
    case 'privacyTracking':
      return t('category.privacyTracking');
    case 'formDataSharing':
      return t('category.formDataSharing');
  }
}

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

/**
 * Penalty points deducted from each category's baseline score based on finding
 * severity and evidence category (Confirmed Threat, Heuristic Warning, Informational Finding).
 */
export const SEVERITY_PENALTIES: Record<
  'confirmed_threat' | 'heuristic_warning',
  Record<Severity, number>
> = {
  confirmed_threat: {
    critical: 95,
    high: 65,
    medium: 35,
    low: 15,
    info: 0,
  },
  heuristic_warning: {
    critical: 65,
    high: 38,
    medium: 20,
    low: 9,
    info: 0,
  },
};

export const INFORMATIONAL_PENALTY: Record<Severity, number> = {
  critical: 0,
  high: 0,
  medium: 8,
  low: 5,
  info: 0,
};

export function calculateFindingPenalty(finding: SecurityFinding): number {
  if (finding.isPositive) {
    return 0;
  }
  if (finding.evidenceType === 'confirmed_threat') {
    return SEVERITY_PENALTIES.confirmed_threat[finding.severity] ?? 0;
  }
  if (finding.evidenceType === 'heuristic_warning') {
    return SEVERITY_PENALTIES.heuristic_warning[finding.severity] ?? 0;
  }
  return INFORMATIONAL_PENALTY[finding.severity] ?? 0;
}

export function computeHighestEvidenceSeverity(findings: SecurityFinding[]): Severity {
  let highest: Severity = 'info';
  for (const finding of findings) {
    if (finding.isPositive) continue;
    const rank = SEVERITY_RANK[finding.severity];
    if (rank !== undefined && rank < SEVERITY_RANK[highest]) {
      highest = finding.severity;
    }
  }
  return highest;
}

export function clampScore(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.max(0, Math.min(100, Math.round(value)));
}
