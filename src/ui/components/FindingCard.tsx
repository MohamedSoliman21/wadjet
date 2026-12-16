import React from 'react';
import { AlertOctagon, AlertTriangle, CheckCircle2, Info } from 'lucide-react';
import type { TranslationKey } from '@/i18n';
import { useI18n } from '@/i18n/I18nContext';
import { EvidenceBadge, SeverityBadge } from '@/ui/components/StatusBadge';
import type { SecurityFinding } from '@/shared/types';

interface FindingCardProps {
  finding: SecurityFinding;
  compact?: boolean;
}

function getFindingPresentation(
  evidenceType: SecurityFinding['evidenceType'],
  isPositive: boolean
) {
  if (evidenceType === 'confirmed_threat') {
    return {
      Icon: AlertOctagon,
      borderStyle: 'border-red-500/35 bg-red-950/20',
      iconColor: 'text-red-400',
    };
  }
  if (evidenceType === 'heuristic_warning') {
    return {
      Icon: AlertTriangle,
      borderStyle: 'border-amber-500/30 bg-amber-950/15',
      iconColor: 'text-amber-400',
    };
  }
  if (isPositive) {
    return {
      Icon: CheckCircle2,
      borderStyle: 'border-emerald-500/25 bg-emerald-950/15',
      iconColor: 'text-emerald-400',
    };
  }
  return {
    Icon: Info,
    borderStyle: 'border-[#1E2D4A] bg-[#111B2E]',
    iconColor: 'text-slate-400',
  };
}

const FINDING_SOURCE_KEYS: Record<string, TranslationKey> = {
  'Wadjet Privacy-First Architecture': 'sources.privacyFirstArch',
  'Local Header Inspector': 'sources.headerInspector',
  'Local Connection Security Analyzer': 'sources.connectionAnalyzer',
  'Local Mixed-Content Inspector': 'sources.mixedContentInspector',
  'Local Domain Reputation Analyzer': 'sources.domainReputationAnalyzer',
  'Local URL Analyzer': 'sources.urlAnalyzer',
  'RDAP Registration Lookup': 'sources.rdapLookup',
  'Local Lookalike Analyzer': 'sources.lookalikeAnalyzer',
  'Local Lookalike & Homograph Analyzer': 'sources.lookalikeHomographAnalyzer',
  'Local IDN & Punycode Analyzer': 'sources.idnPunycodeAnalyzer',
  'Local Credential Protection Heuristics': 'sources.credentialHeuristics',
  'Google Safe Browsing API': 'sources.safeBrowsingApi',
  'URLhaus Threat Intelligence': 'sources.urlhausIntel',
  'Local Static Script Analyzer': 'sources.staticScriptAnalyzer',
  'Local DOM Analyzer': 'sources.domAnalyzer',
  'Local Redirect Monitor': 'sources.redirectMonitor',
  'Chrome Navigation Monitor': 'sources.chromeNavMonitor',
  'Local Form Destination Inspector': 'sources.formDestinationInspector',
  'Local Form Mutation Monitor': 'sources.formMutationMonitor',
  'Local Form Structure Inspector': 'sources.formStructureInspector',
  'Local Privacy Scanner': 'sources.privacyScanner',
  'Local Cookie Name Inspector': 'sources.cookieNameInspector',
  'Local Privacy Policy Inspector': 'sources.privacyPolicyInspector',
};

const COMMON_FINDING_KEYS: Record<
  string,
  {
    title: TranslationKey;
    description: TranslationKey;
    whyItMatters: TranslationKey;
    recommendation: TranslationKey;
  }
> = {
  'rep-external-intel-not-queried': {
    title: 'report.findingLocalOnlyTitle',
    description: 'report.findingLocalOnlyDesc',
    whyItMatters: 'report.findingLocalOnlyWhy',
    recommendation: 'report.findingLocalOnlyRec',
  },
  'transport-https-active': {
    title: 'report.findingHttpsTitle',
    description: 'report.findingHttpsDesc',
    whyItMatters: 'report.findingHttpsWhy',
    recommendation: 'report.findingHttpsRec',
  },
  'transport-headers-unavailable': {
    title: 'report.findingHeadersTitle',
    description: 'report.findingHeadersDesc',
    whyItMatters: 'report.findingHeadersWhy',
    recommendation: 'report.findingHeadersRec',
  },
  'privacy-no-known-trackers': {
    title: 'report.findingNoTrackersTitle',
    description: 'report.findingNoTrackersDesc',
    whyItMatters: 'report.findingNoTrackersWhy',
    recommendation: 'report.findingNoTrackersRec',
  },
};

export function getLocalizedFindingRecommendation(
  finding: SecurityFinding,
  t: (key: TranslationKey) => string
): string {
  const mapped = COMMON_FINDING_KEYS[finding.id];
  return mapped ? t(mapped.recommendation) : finding.recommendation;
}

export const FindingCard: React.FC<FindingCardProps> = ({ finding, compact = false }) => {
  const { t } = useI18n();
  const isPositive = Boolean(finding.isPositive);
  const { Icon, borderStyle, iconColor } = getFindingPresentation(finding.evidenceType, isPositive);
  const mapped = COMMON_FINDING_KEYS[finding.id];
  const title = mapped ? t(mapped.title) : finding.title;
  const description = mapped ? t(mapped.description) : finding.description;
  const whyItMatters = mapped ? t(mapped.whyItMatters) : finding.whyItMatters;
  const recommendation = mapped ? t(mapped.recommendation) : finding.recommendation;
  const sourceKey = FINDING_SOURCE_KEYS[finding.source];
  const sourceLabel = sourceKey ? t(sourceKey) : finding.source;

  return (
    <article className={`rounded-xl border p-3.5 ${borderStyle}`}>
      <div className="flex items-start gap-2.5">
        <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${iconColor}`} aria-hidden="true" />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <EvidenceBadge evidenceType={finding.evidenceType} isPositive={isPositive} />
            {!isPositive && <SeverityBadge severity={finding.severity} />}
            <span className="ms-auto text-[10px] text-slate-400">{sourceLabel}</span>
          </div>
          <h4 className="mt-1.5 text-sm font-semibold text-slate-100">{title}</h4>
          <p className="mt-1 text-xs leading-relaxed text-slate-300">{description}</p>

          {!compact && (
            <div className="mt-3 grid gap-2 border-t border-white/5 pt-2.5 text-xs sm:grid-cols-2">
              <div>
                <span className="font-semibold text-slate-400">{t('finding.whyItMatters')} </span>
                <span className="text-slate-300">{whyItMatters}</span>
              </div>
              <div>
                <span className="font-semibold text-emerald-400/90">
                  {t('finding.recommendedAction')}{' '}
                </span>
                <span className="text-slate-200">{recommendation}</span>
              </div>
            </div>
          )}
        </div>
      </div>
    </article>
  );
};
