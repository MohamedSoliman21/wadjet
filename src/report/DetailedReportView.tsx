import React, { useEffect } from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  CreditCard,
  Eye,
  FileWarning,
  Globe,
  Info,
  KeyRound,
  Lock,
  LockOpen,
  Mail,
  MapPin,
  Phone,
  Server,
  Shield,
  ShieldAlert,
  Upload,
  UserCheck,
} from 'lucide-react';
import type { TranslationKey, TranslationParams } from '@/i18n';
import { useI18n } from '@/i18n/I18nContext';
import { buildOverallSummary, explainCategoryScore } from '@/scoring/explanations';
import { FindingCard, getLocalizedFindingRecommendation } from '@/ui/components/FindingCard';
import { RiskScoreRing } from '@/ui/components/RiskScoreRing';
import { RiskLevelBadge } from '@/ui/components/StatusBadge';
import type {
  NavigationMechanism,
  SensitiveFieldType,
  SiteScanReport,
  ThreatIntelStatus,
} from '@/shared/types';

type TranslateFn = (key: TranslationKey, params?: TranslationParams) => string;

interface DetailedReportViewProps {
  report: SiteScanReport;
  initialSection?: string | null;
  onOpenPrivacyDashboard: () => void;
  onOpenSettings: () => void;
}

function formatIntelStatus(
  status: ThreatIntelStatus | 'available',
  t: TranslateFn
): { label: string; cls: string } {
  switch (status) {
    case 'threat_detected':
      return {
        label: t('intel.threatDetected'),
        cls: 'bg-red-500/20 text-red-300 border-red-500/40',
      };
    case 'clean':
    case 'available':
      return {
        label: t('intel.clean'),
        cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35',
      };
    case 'disabled':
      return {
        label: t('intel.disabled'),
        cls: 'bg-slate-800 text-slate-300 border-slate-700',
      };
    case 'not_configured':
      return {
        label: t('intel.keyRequired'),
        cls: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
      };
    case 'timeout':
      return {
        label: t('intel.timeout'),
        cls: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
      };
    case 'rate_limited':
      return {
        label: t('intel.rateLimited'),
        cls: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
      };
    case 'error':
    case 'unavailable':
      return {
        label: t('intel.unavailable'),
        cls: 'bg-slate-800 text-slate-400 border-slate-700',
      };
  }
}

function getNavMechanismLabel(mechanism: NavigationMechanism, t: TranslateFn): string {
  switch (mechanism) {
    case 'direct':
      return t('nav.direct');
    case 'http_redirect':
      return t('nav.httpRedirect');
    case 'js_redirect':
      return t('nav.jsRedirect');
    case 'meta_refresh':
      return t('nav.metaRefresh');
    case 'spa_navigation':
      return t('nav.spaNavigation');
  }
}

function translateConfidence(
  confidence: SiteScanReport['riskAssessment']['confidence'],
  t: TranslateFn
): string {
  switch (confidence) {
    case 'full':
      return t('report.confFull');
    case 'partial':
      return t('report.confPartial');
    case 'limited':
      return t('report.confLimited');
  }
}

function translateCoverageStatus(
  status: SiteScanReport['riskAssessment']['scanCoverage']['status'],
  t: TranslateFn
): string {
  switch (status) {
    case 'complete':
      return t('report.covComplete');
    case 'partial':
      return t('report.covPartial');
    case 'incomplete':
      return t('report.covIncomplete');
  }
}

function translateModuleStatus(status: string, t: TranslateFn): string {
  switch (status) {
    case 'completed':
      return t('report.modCompleted');
    case 'unavailable':
      return t('report.modUnavailable');
    case 'skipped':
      return t('report.modSkipped');
    case 'failed':
      return t('report.modFailed');
    default:
      return status;
  }
}

function translateCoverageModule(moduleName: string, t: TranslateFn): string {
  switch (moduleName) {
    case 'URL & Phishing Analysis':
      return t('coverage.urlModule');
    case 'Page DOM, Forms & Scripts':
      return t('coverage.domModule');
    case 'HTTP Security Headers':
      return t('coverage.headersModule');
    case 'RDAP Domain Lookup':
      return t('coverage.rdapModule');
    case 'URLhaus Malware Lookup':
      return t('coverage.urlhausModule');
    case 'Google Safe Browsing':
      return t('coverage.safeBrowsingModule');
    default:
      return moduleName;
  }
}

function translateCoverageDetail(
  item: SiteScanReport['riskAssessment']['scanCoverage']['items'][number],
  t: TranslateFn
): string {
  if (item.status === 'skipped' && item.detail === 'Disabled (Local-Only default).') {
    return t('coverage.externalDisabled');
  }
  switch (item.module) {
    case 'URL & Phishing Analysis':
      return item.status === 'completed' ? t('coverage.urlCompleted') : t('coverage.urlSkipped');
    case 'Page DOM, Forms & Scripts':
      return item.status === 'completed'
        ? t('coverage.domCompleted')
        : t('coverage.domUnavailable');
    case 'HTTP Security Headers':
      return item.status === 'completed'
        ? t('coverage.headersCompleted')
        : t('coverage.headersUnavailable');
    default:
      return item.detail;
  }
}

function translateSensitiveFieldType(field: SensitiveFieldType, t: TranslateFn): string {
  switch (field) {
    case 'password':
      return t('report.fieldPassword');
    case 'payment_card':
      return t('report.fieldPaymentCard');
    case 'email':
      return t('report.fieldEmail');
    case 'phone':
      return t('report.fieldPhone');
    case 'address':
      return t('report.fieldAddress');
    case 'personal_id':
      return t('report.fieldPersonalId');
    case 'file_upload':
      return t('report.fieldFileUpload');
  }
}

function translateHeaderName(name: string, t: TranslateFn): string {
  if (name === 'Clickjacking Protection (X-Frame-Options / frame-ancestors)') {
    return t('headers.clickjackingName');
  }
  return name;
}

function getCategoryBarColor(score: number | null): string {
  if (score === null) return 'bg-slate-600';
  if (score >= 80) return 'bg-emerald-500';
  if (score >= 50) return 'bg-amber-500';
  return 'bg-red-500';
}

function getCoverageItemCls(status: string): string {
  if (status === 'completed') {
    return 'border-emerald-500/30 bg-emerald-950/15 text-emerald-300';
  }
  if (status === 'failed') {
    return 'border-red-500/35 bg-red-950/20 text-red-300';
  }
  if (status === 'unavailable') {
    return 'border-amber-500/30 bg-amber-950/15 text-amber-300';
  }
  return 'border-[#1A2742] bg-[#0D1627] text-slate-400';
}

function renderIdnHomographRisk(
  urlInfo: SiteScanReport['urlInfo'],
  t: TranslateFn
): React.ReactNode {
  if (urlInfo.hasMixedScripts) {
    return (
      <span className="text-red-400">
        {t('report.idnMixedScripts', { scripts: urlInfo.scriptsDetected.join(' + ') })}
      </span>
    );
  }
  if (urlInfo.hasUnicodeNormalizationAnomaly) {
    return <span className="text-amber-400">{t('report.idnUnicodeAnomaly')}</span>;
  }
  if (urlInfo.isPunycode) {
    return <span className="text-amber-400">{t('report.idnPunycode')}</span>;
  }
  return <span className="text-emerald-400">{t('report.idnStandardAscii')}</span>;
}

function formatSafeBrowsingDetail(
  sb: SiteScanReport['malware']['safeBrowsing'],
  t: TranslateFn
): string {
  if (sb.status === 'disabled') return t('intelDetail.sbDisabled');
  if (sb.status === 'not_configured') return t('intelDetail.sbNotConfigured');
  if (sb.status === 'clean') return t('intelDetail.sbClean');
  if (sb.status === 'timeout') return t('intelDetail.sbTimeout');
  return sb.detail;
}

function formatUrlhausDetail(uh: SiteScanReport['malware']['urlhaus'], t: TranslateFn): string {
  if (uh.status === 'disabled') return t('intelDetail.uhDisabled');
  if (uh.status === 'not_configured') return t('intelDetail.uhAuthRequired');
  if (uh.status === 'clean') return t('intelDetail.uhClean');
  if (uh.status === 'timeout') return t('intelDetail.uhTimeout');
  return uh.detail;
}

function formatRdapSummary(
  rdap: SiteScanReport['domainReputation']['rdap'],
  t: TranslateFn
): string {
  if (rdap.status === 'available') {
    return rdap.createdDate
      ? `${rdap.createdDate} (${t('report.daysShort', { days: rdap.domainAgeDays ?? '?' })})`
      : t('intel.clean');
  }
  return formatIntelStatus(rdap.status, t).label;
}

function getLocalFlagsSummary(
  phishing: SiteScanReport['phishing'],
  malware: SiteScanReport['malware'],
  t: TranslateFn
): string {
  if (phishing.lookalikeTarget) {
    return t('report.mimicsBrand', { brand: phishing.lookalikeTarget });
  }
  if (malware.suspiciousScriptIndicators.length > 0) {
    return t('report.indicatorsCount', {
      count: malware.suspiciousScriptIndicators.length,
    });
  }
  return t('report.noLocalFlags');
}

function getNavMechanismSubtitle(redirects: SiteScanReport['redirects'], t: TranslateFn): string {
  if (redirects.spaNavigationDetected) return t('nav.spaSubtitle');
  if (redirects.jsRedirectDetected) return t('nav.jsSubtitle');
  if (redirects.metaRefreshDetected) return t('nav.metaSubtitle');
  return t('nav.standardSubtitle');
}

function translateFormRiskLevel(level: string, t: TranslateFn): string {
  if (level === 'high') return t('report.formRiskHigh');
  if (level === 'caution') return t('report.formRiskCaution');
  return t('report.formRiskSafe');
}

function translateHeaderStatus(status: string, t: TranslateFn): string {
  if (status === 'strong') return t('report.headerStrong');
  if (status === 'weak') return t('report.headerWeak');
  return t('report.headerMissing');
}

function getHeaderStatusCls(status: string): string {
  if (status === 'strong') return 'bg-emerald-500/15 text-emerald-300';
  if (status === 'weak') return 'bg-amber-500/15 text-amber-300';
  return 'bg-slate-800 text-slate-400';
}

function getFormRiskPresentation(riskLevel: string): { cls: string; icon: React.ReactNode } {
  if (riskLevel === 'high') {
    return {
      cls: 'bg-red-500/20 text-red-300',
      icon: <AlertTriangle className="h-3 w-3" />,
    };
  }
  if (riskLevel === 'caution') {
    return {
      cls: 'bg-amber-500/15 text-amber-300',
      icon: <Info className="h-3 w-3" />,
    };
  }
  return {
    cls: 'bg-emerald-500/15 text-emerald-300',
    icon: <CheckCircle2 className="h-3 w-3" />,
  };
}

function buildLocalizedRecommendations(
  riskAssessment: SiteScanReport['riskAssessment'],
  t: TranslateFn
): string[] {
  if (riskAssessment.evidenceRecommendations.length > 0) {
    const findingById = new Map(riskAssessment.findings.map((f) => [f.id, f]));
    const seen = new Set<string>();
    const out: string[] = [];
    for (const rec of riskAssessment.evidenceRecommendations) {
      const finding = findingById.get(rec.findingId);
      const text = finding ? getLocalizedFindingRecommendation(finding, t) : rec.text;
      if (text && !seen.has(text)) {
        seen.add(text);
        out.push(text);
      }
    }
    if (out.length > 0) return out;
  }
  return riskAssessment.recommendations;
}

const FormsAnalysisSection: React.FC<{ forms: SiteScanReport['forms'] }> = ({ forms }) => {
  const { t } = useI18n();
  const sensitiveIndicators = [
    { label: t('report.passwordFields'), active: forms.hasPasswordField, icon: KeyRound },
    { label: t('report.paymentCardFields'), active: forms.hasPaymentField, icon: CreditCard },
    { label: t('report.hostedPaymentIframes'), active: forms.hasPaymentIframe, icon: Shield },
    { label: t('report.emailCollection'), active: forms.hasEmailField, icon: Mail },
    { label: t('report.phoneFields'), active: forms.hasPhoneField, icon: Phone },
    { label: t('report.addressFields'), active: forms.hasAddressField, icon: MapPin },
    { label: t('report.personalIdFields'), active: forms.hasPersonalIdField, icon: UserCheck },
    { label: t('report.fileUploadForms'), active: forms.hasFileUploadField, icon: Upload },
  ];

  return (
    <section id="section-forms" className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-5">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1A2742] pb-3">
        <div className="flex items-center gap-2">
          <FileWarning className="h-5 w-5 text-emerald-400" />
          <h2 className="text-base font-bold text-white">{t('report.sensitiveFormsHeading')}</h2>
        </div>
        <span className="rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-0.5 text-[11px] font-medium text-emerald-300">
          {t('report.structureOnlyBadge')}
        </span>
      </div>

      <div className="mt-4 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
        {sensitiveIndicators.map(({ label, active, icon: Icon }) => (
          <div
            key={label}
            className={`flex items-center gap-2 rounded-xl border px-3 py-2.5 text-xs ${
              active
                ? 'border-amber-500/35 bg-amber-950/20 text-amber-200'
                : 'border-[#1A2742] bg-[#0D1627] text-slate-500'
            }`}
          >
            <Icon className={`h-4 w-4 shrink-0 ${active ? 'text-amber-400' : 'text-slate-600'}`} />
            <div className="min-w-0">
              <div className="truncate font-medium">{label}</div>
              <div className="text-[10px]">{active ? t('report.present') : t('common.none')}</div>
            </div>
          </div>
        ))}
      </div>

      <div className="mt-5">
        <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400">
          {t('report.formDestinationsHeading', { count: forms.totalForms })}
        </h3>

        {forms.forms.length === 0 ? (
          <p className="mt-2 rounded-xl border border-[#1A2742] bg-[#0D1627] p-3.5 text-xs text-slate-400">
            {t('report.noFormsDetailed')}
          </p>
        ) : (
          <div className="mt-2 overflow-x-auto rounded-xl border border-[#1A2742]">
            <table className="w-full text-start text-xs">
              <thead className="bg-[#0D1627] text-[11px] uppercase text-slate-400">
                <tr>
                  <th className="px-3.5 py-2.5">{t('report.formsColForm')}</th>
                  <th className="px-3.5 py-2.5">{t('report.formsColFields')}</th>
                  <th className="px-3.5 py-2.5">{t('report.formsColDestinations')}</th>
                  <th className="px-3.5 py-2.5">{t('report.formsColAssessment')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1A2742]">
                {forms.forms.map((form, idx) => {
                  const riskPres = getFormRiskPresentation(form.riskLevel);
                  const displayFormId =
                    form.formId === 'spa-standalone-inputs'
                      ? t('report.spaStandaloneInputs')
                      : form.formId;
                  return (
                    <tr key={`${form.formId}-${idx}`} className="bg-[#111B2E] align-top">
                      <td className="px-3.5 py-3 font-mono text-[11px] text-slate-200">
                        <div>{displayFormId}</div>
                        <span dir="ltr" className="text-[10px] text-slate-500">
                          {form.method}
                        </span>
                      </td>
                      <td className="px-3.5 py-3">
                        {form.sensitiveFields.length > 0 ? (
                          <div className="flex flex-wrap gap-1">
                            {form.sensitiveFields.map((sf) => (
                              <span
                                key={sf}
                                className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] font-medium text-slate-200"
                              >
                                {translateSensitiveFieldType(sf, t)}
                              </span>
                            ))}
                          </div>
                        ) : (
                          <span className="text-slate-500">{t('report.nonSensitive')}</span>
                        )}
                      </td>
                      <td className="px-3.5 py-3 font-mono text-[11px]">
                        <div dir="ltr" className="break-all text-slate-200">
                          {form.actionUrl}
                        </div>
                        {form.alternateDestinations && form.alternateDestinations.length > 0 && (
                          <div className="mt-1 text-[10px] text-amber-300">
                            {t('report.altSubmitTargets')}{' '}
                            <span dir="ltr">{form.alternateDestinations.join(', ')}</span>
                          </div>
                        )}
                        <div className="mt-1 flex flex-wrap gap-1 font-sans">
                          {form.isInsecureHttpSubmission && (
                            <span className="rounded bg-red-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-red-300">
                              {t('report.unencryptedHttp')}
                            </span>
                          )}
                          {form.isCrossDomain && !form.isRecognizedPaymentProcessor && (
                            <span className="rounded bg-amber-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-amber-300">
                              {t('report.externalDomain')}
                            </span>
                          )}
                          {form.isRecognizedPaymentProcessor && (
                            <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-300">
                              {t('report.paymentProvider')} {form.paymentProcessorName}
                            </span>
                          )}
                          {form.destinationMutated && (
                            <span className="rounded bg-red-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-red-200">
                              {t('report.destMutated')}
                            </span>
                          )}
                          {form.hasMultipleSubmitDestinations && (
                            <span className="rounded bg-amber-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-amber-200">
                              {t('report.multipleSubmitTargets')}
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="px-3.5 py-3">
                        <span
                          className={`inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[10px] font-semibold uppercase ${riskPres.cls}`}
                        >
                          {riskPres.icon}
                          {translateFormRiskLevel(form.riskLevel, t)}
                        </span>
                        {form.riskReasons.length > 0 && (
                          <p className="mt-1 text-[11px] text-slate-400">{form.riskReasons[0]}</p>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
};

export const DetailedReportView: React.FC<DetailedReportViewProps> = ({
  report,
  initialSection,
  onOpenPrivacyDashboard,
  onOpenSettings,
}) => {
  const { t } = useI18n();

  useEffect(() => {
    if (initialSection) {
      const el = document.getElementById(`section-${initialSection}`);
      el?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  }, [initialSection]);

  const {
    riskAssessment,
    urlInfo,
    domainReputation,
    phishing,
    malware,
    transport,
    redirects,
    privacy,
    forms,
  } = report;

  const sbBadge = formatIntelStatus(malware.safeBrowsing.status, t);
  const uhBadge = formatIntelStatus(malware.urlhaus.status, t);
  const recommendations = buildLocalizedRecommendations(riskAssessment, t);

  return (
    <div className="space-y-6">
      {/* Confirmed Threat Override Alert */}
      {riskAssessment.confirmedThreatOverride && (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-2xl border border-red-500/50 bg-red-950/35 p-4"
        >
          <AlertOctagon className="mt-0.5 h-5 w-5 shrink-0 text-red-400" />
          <div>
            <h2 className="text-sm font-bold text-red-200">
              {t('report.confirmedOverrideHeading')}
            </h2>
            <p className="mt-1 text-xs leading-relaxed text-red-200/90">
              {riskAssessment.overrideReason}. {t('report.confirmedOverrideDesc')}
            </p>
          </div>
        </div>
      )}

      {/* Section 1: Overall Risk Assessment & Scan Coverage */}
      <section className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-6">
        <div className="flex flex-col gap-6 md:flex-row md:items-center">
          <RiskScoreRing
            score={riskAssessment.overallScore}
            riskLevel={riskAssessment.riskLevel}
            size={112}
          />
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <RiskLevelBadge
                level={riskAssessment.riskLevel}
                verdict={riskAssessment.finalVerdict}
                large
              />
              <span className="rounded-full border border-[#24375C] bg-[#0B1221] px-2.5 py-0.5 text-[11px] font-medium text-slate-300">
                {t('report.confidenceLabel')}{' '}
                <span className="text-white">
                  {translateConfidence(riskAssessment.confidence, t)}
                </span>
              </span>
              <span className="rounded-full border border-[#24375C] bg-[#0B1221] px-2.5 py-0.5 text-[11px] font-medium text-slate-300">
                {t('report.coverageLabel')}{' '}
                <span className="text-white">
                  {translateCoverageStatus(riskAssessment.scanCoverage.status, t)} (
                  {riskAssessment.scanCoverage.completedCount}/
                  {riskAssessment.scanCoverage.totalCount})
                </span>
              </span>
              <span className="rounded-full border border-[#24375C] bg-[#0B1221] px-2.5 py-0.5 text-[11px] font-medium text-slate-400">
                {t('report.peakSeverityLabel')}{' '}
                <span className="uppercase text-slate-200">
                  {t(`severity.${riskAssessment.evidenceSeverity}`)}
                </span>
              </span>
            </div>
            <h2 className="mt-2.5 text-lg font-bold text-white">
              {t('report.overallRiskAssessment')}
            </h2>
            <p className="mt-1 text-sm leading-relaxed text-slate-300">
              {buildOverallSummary({
                riskLevel: riskAssessment.riskLevel,
                finalVerdict: riskAssessment.finalVerdict,
                overallScore: riskAssessment.overallScore,
                confidence: riskAssessment.confidence,
                scanCoverage: riskAssessment.scanCoverage,
                confirmedThreatOverride: riskAssessment.confirmedThreatOverride,
                overrideReason: riskAssessment.overrideReason,
                categories: riskAssessment.categories,
              })}
            </p>
            <p className="mt-2.5 text-[11px] leading-relaxed text-slate-400">
              {t('explain.disclaimer')}
            </p>
          </div>
        </div>

        {/* Weighted Category Score Breakdown */}
        <div className="mt-6 grid gap-3 border-t border-[#1A2742] pt-5 md:grid-cols-5">
          {riskAssessment.categories.map((cat) => {
            const barColor = getCategoryBarColor(cat.score);
            return (
              <div
                key={cat.category}
                className="flex flex-col justify-between rounded-xl border border-[#1E2D4A] bg-[#0D1627] p-3.5"
              >
                <div>
                  <div className="flex items-center justify-between gap-1 text-[11px] text-slate-400">
                    <span className="font-semibold text-slate-200">
                      {t(`category.${cat.category}`)}
                    </span>
                    <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                      {Math.round(cat.weight * 100)}%
                    </span>
                  </div>
                  <div className="mt-2 flex items-baseline gap-1">
                    <span className="text-xl font-bold tabular-nums text-white">
                      {cat.score ?? '—'}
                    </span>
                    <span dir="ltr" className="text-[10px] text-slate-500">
                      / 100
                    </span>
                  </div>
                  <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-[#1C2A45]">
                    <div
                      className={`h-full rounded-full ${barColor}`}
                      style={{ width: `${cat.score ?? 0}%` }}
                    />
                  </div>
                </div>
                <p className="mt-2.5 text-[11px] leading-snug text-slate-400">
                  {explainCategoryScore(
                    cat.category,
                    cat.score,
                    riskAssessment.findings.filter((f) => f.category === cat.category),
                    cat.confidence,
                    {
                      isHttps: urlInfo.isHttps,
                      isLocalhost: urlInfo.isLocalhost,
                    }
                  )}
                </p>
              </div>
            );
          })}
        </div>

        {/* Scan Coverage Detail Strip */}
        <div className="mt-5 border-t border-[#1A2742] pt-4">
          <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400">
            {t('report.scanCoverageHeading')}
          </h3>
          <div className="mt-2.5 grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {riskAssessment.scanCoverage.items.map((item) => {
              const cls = getCoverageItemCls(item.status);
              return (
                <div key={item.module} className={`rounded-xl border px-3 py-2 text-[11px] ${cls}`}>
                  <div className="flex items-center justify-between gap-2 font-semibold">
                    <span>{translateCoverageModule(item.module, t)}</span>
                    <span className="uppercase">{translateModuleStatus(item.status, t)}</span>
                  </div>
                  <p className="mt-0.5 text-[10px] text-slate-400">
                    {translateCoverageDetail(item, t)}
                  </p>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* Section 2: Domain Reputation & Section 3: Phishing & Malware Checks */}
      <div className="grid gap-6 lg:grid-cols-2">
        <section
          id="section-reputation"
          className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-5"
        >
          <div className="flex items-center gap-2 border-b border-[#1A2742] pb-3">
            <Globe className="h-5 w-5 text-emerald-400" />
            <h2 className="text-base font-bold text-white">
              {t('report.domainReputationHeading')}
            </h2>
          </div>

          <dl className="mt-4 grid grid-cols-2 gap-3 text-xs">
            <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3">
              <dt className="text-slate-400">{t('report.hostname')}</dt>
              <dd dir="ltr" className="mt-1 break-all font-mono font-semibold text-white">
                {urlInfo.hostname}
              </dd>
              {urlInfo.decodedHostname !== urlInfo.hostname && (
                <dd className="mt-0.5 break-all font-mono text-[11px] text-amber-300">
                  {t('report.decodedPrefix')} <span dir="ltr">{urlInfo.decodedHostname}</span>
                </dd>
              )}
            </div>
            <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3">
              <dt className="text-slate-400">{t('report.registrableDomain')}</dt>
              <dd dir="ltr" className="mt-1 break-all font-mono font-semibold text-emerald-300">
                {urlInfo.registrableDomain || t('ring.na')}
              </dd>
              {urlInfo.isPrivateSuffixHost && (
                <dd className="mt-0.5 text-[10px] text-sky-300">{t('report.multiTenantSuffix')}</dd>
              )}
            </div>
            <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3">
              <dt className="text-slate-400">{t('report.idnHomographRisk')}</dt>
              <dd className="mt-1 font-semibold text-slate-100">
                {renderIdnHomographRisk(urlInfo, t)}
              </dd>
            </div>
            <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3">
              <dt className="text-slate-400">{t('report.rdapRegistration')}</dt>
              <dd className="mt-1 font-semibold text-slate-100">
                {formatRdapSummary(domainReputation.rdap, t)}
              </dd>
            </div>
          </dl>

          {domainReputation.rdap.registrar && (
            <p className="mt-3 text-xs text-slate-300">
              <span className="text-slate-400">{t('report.registrarLabel')} </span>
              {domainReputation.rdap.registrar}
            </p>
          )}

          {urlInfo.suspiciousPatterns.length > 0 ? (
            <div className="mt-3 rounded-xl border border-amber-500/30 bg-amber-950/15 p-3">
              <h3 className="text-xs font-semibold text-amber-300">
                {t('report.suspiciousUrlHeading')}
              </h3>
              <ul className="mt-1.5 list-disc space-y-1 ps-4 text-xs text-amber-100/90">
                {urlInfo.suspiciousPatterns.map((p) => (
                  <li key={p}>{p}</li>
                ))}
              </ul>
            </div>
          ) : (
            <p className="mt-3 text-xs text-slate-400">{t('report.noSuspiciousUrl')}</p>
          )}
        </section>

        <section
          id="section-phishing"
          className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-5"
        >
          <div className="flex items-center justify-between border-b border-[#1A2742] pb-3">
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-5 w-5 text-emerald-400" />
              <h2 className="text-base font-bold text-white">
                {t('report.phishingMalwareHeading')}
              </h2>
            </div>
            <button
              type="button"
              onClick={onOpenSettings}
              className="text-[11px] font-medium text-emerald-400 hover:text-emerald-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
            >
              {t('report.configureIntel')}
            </button>
          </div>

          <div className="mt-4 space-y-3">
            <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-white">
                  {t('report.safeBrowsingV4')}
                </span>
                <span
                  className={`rounded-md border px-2 py-0.5 text-[10px] font-semibold ${sbBadge.cls}`}
                >
                  {sbBadge.label}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-300">
                {formatSafeBrowsingDetail(malware.safeBrowsing, t)}
              </p>
            </div>

            <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-white">
                  {t('report.abuseChUrlhaus')}
                </span>
                <span
                  className={`rounded-md border px-2 py-0.5 text-[10px] font-semibold ${uhBadge.cls}`}
                >
                  {uhBadge.label}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-300">
                {formatUrlhausDetail(malware.urlhaus, t)}
              </p>
            </div>

            <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3.5 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-white">{t('report.localLookalikeTitle')}</span>
                <span
                  className={
                    phishing.lookalikeTarget || malware.suspiciousScriptIndicators.length > 0
                      ? 'font-semibold text-amber-400'
                      : 'font-semibold text-emerald-400'
                  }
                >
                  {getLocalFlagsSummary(phishing, malware, t)}
                </span>
              </div>
              {phishing.impersonationSignals.length > 0 && (
                <ul className="mt-2 list-disc space-y-1 ps-4 text-amber-200">
                  {phishing.impersonationSignals.map((sig) => (
                    <li key={sig}>{sig}</li>
                  ))}
                </ul>
              )}
              {malware.suspiciousScriptIndicators.length > 0 && (
                <ul className="mt-2 list-disc space-y-1 ps-4 text-amber-200">
                  {malware.suspiciousScriptIndicators.map((sig) => (
                    <li key={sig}>{sig}</li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </section>
      </div>

      {/* Section 4: Connection Security, Headers & Redirects */}
      <section
        id="section-connection"
        className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1A2742] pb-3">
          <div className="flex items-center gap-2">
            {transport.isHttps ? (
              <Lock className="h-5 w-5 text-emerald-400" />
            ) : (
              <LockOpen className="h-5 w-5 text-red-400" />
            )}
            <h2 className="text-base font-bold text-white">
              {t('report.connectionSectionHeading')}
            </h2>
          </div>
          <span
            className={`rounded-full border px-2.5 py-0.5 text-xs font-semibold ${
              transport.isHttps
                ? 'border-emerald-500/35 bg-emerald-500/15 text-emerald-300'
                : 'border-red-500/40 bg-red-500/20 text-red-300'
            }`}
          >
            {transport.isHttps ? t('report.httpsEncrypted') : t('report.unencryptedHttp')}
          </span>
        </div>

        <div className="mt-4 grid gap-4 md:grid-cols-4">
          <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3.5 text-xs">
            <div className="text-slate-400">{t('report.mixedActiveContent')}</div>
            <div
              className={`mt-1 text-lg font-bold ${
                transport.mixedActiveContentCount > 0 ? 'text-red-400' : 'text-emerald-400'
              }`}
            >
              {transport.mixedActiveContentCount}
            </div>
            <p className="mt-0.5 text-[11px] text-slate-400">{t('report.mixedActiveSub')}</p>
          </div>
          <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3.5 text-xs">
            <div className="text-slate-400">{t('report.mixedPassiveContent')}</div>
            <div
              className={`mt-1 text-lg font-bold ${
                transport.mixedPassiveContentCount > 0 ? 'text-amber-400' : 'text-emerald-400'
              }`}
            >
              {transport.mixedPassiveContentCount}
            </div>
            <p className="mt-0.5 text-[11px] text-slate-400">{t('report.mixedPassiveSub')}</p>
          </div>
          <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3.5 text-xs">
            <div className="text-slate-400">{t('report.redirectHopsObserved')}</div>
            <div className="mt-1 text-lg font-bold text-white">
              {redirects.totalHops}{' '}
              <span className="text-xs font-normal text-slate-400">
                ({t('report.crossDomainCount', { count: redirects.crossDomainHops })})
              </span>
            </div>
            <p className="mt-0.5 text-[11px] text-slate-400">
              {redirects.hasProtocolDowngrade
                ? t('report.downgradeWarning')
                : t('report.noDowngrade')}
            </p>
          </div>
          <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3.5 text-xs">
            <div className="text-slate-400">{t('report.navigationMechanism')}</div>
            <div className="mt-1 text-sm font-bold text-white">
              {getNavMechanismLabel(redirects.navigationMechanism, t)}
            </div>
            <p className="mt-0.5 text-[11px] text-slate-400">
              {getNavMechanismSubtitle(redirects, t)}
            </p>
          </div>
        </div>

        {/* Security Headers Table */}
        <div className="mt-4">
          <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400">
            {t('report.headersSectionTitle')}
          </h3>
          {transport.headersCaptured ? (
            <div className="mt-2 overflow-x-auto rounded-xl border border-[#1A2742]">
              <table className="w-full text-start text-xs">
                <thead className="bg-[#0D1627] text-[11px] uppercase text-slate-400">
                  <tr>
                    <th className="px-3.5 py-2.5">{t('report.headersColHeader')}</th>
                    <th className="px-3.5 py-2.5">{t('report.headersColStatus')}</th>
                    <th className="px-3.5 py-2.5">{t('report.headersColExplanation')}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1A2742]">
                  {transport.securityHeaders.map((h) => (
                    <tr key={h.name} className="bg-[#111B2E]">
                      <td className="px-3.5 py-2.5 font-mono text-[11px] font-semibold text-slate-200">
                        {translateHeaderName(h.name, t)}
                      </td>
                      <td className="px-3.5 py-2.5">
                        <span
                          className={`inline-flex rounded px-2 py-0.5 text-[10px] font-semibold uppercase ${getHeaderStatusCls(h.status)}`}
                        >
                          {translateHeaderStatus(h.status, t)}
                        </span>
                      </td>
                      <td className="px-3.5 py-2.5 text-slate-300">{h.explanation}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="mt-2 rounded-xl border border-[#1A2742] bg-[#0D1627] p-3 text-xs text-slate-400">
              {t('report.headersPassiveNote')}
            </p>
          )}
        </div>

        {/* Redirect Chain Details */}
        {redirects.hops.length > 0 && (
          <div className="mt-4">
            <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400">
              {t('report.observedRedirectsHeading')}
            </h3>
            <div className="mt-2 space-y-1.5">
              {redirects.hops.map((hop, idx) => (
                <div
                  key={`${hop.timestamp}-${idx}`}
                  className="flex flex-wrap items-center gap-2 rounded-lg border border-[#1A2742] bg-[#0D1627] px-3 py-2 font-mono text-[11px]"
                >
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 text-slate-300">
                    {t('report.httpStatus', { code: hop.statusCode })}
                  </span>
                  <span dir="ltr" className="text-slate-300">
                    {hop.fromDomain || hop.fromUrl}
                  </span>
                  <ArrowRight className="h-3 w-3 text-slate-500 rtl:rotate-180" />
                  <span
                    dir="ltr"
                    className={hop.isCrossDomain ? 'text-amber-300' : 'text-emerald-300'}
                  >
                    {hop.toDomain || hop.toUrl}
                  </span>
                  {hop.isProtocolDowngrade && (
                    <span className="rounded bg-red-500/20 px-1.5 py-0.5 font-sans text-[10px] font-semibold text-red-300">
                      {t('report.downgradeBadge')}
                    </span>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Extension Capability Transparency Box */}
        <div className="mt-4 rounded-xl border border-[#24375C] bg-[#0D1627] p-3.5 text-xs text-slate-300">
          <div className="flex items-center gap-2 font-semibold text-emerald-300">
            <Server className="h-4 w-4" />
            <span>{t('report.localVsExternal')}</span>
          </div>
          <p className="mt-1.5 text-[11px] leading-relaxed text-slate-400">
            {t('report.browserTlsNote')}
          </p>
          <p className="mt-1 text-[11px] leading-relaxed text-slate-400">
            {t('report.externalTlsNote')}
          </p>
        </div>
      </section>

      {/* Sections 5 & 6: Privacy Summary */}
      <section className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-5">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1A2742] pb-3">
          <div className="flex items-center gap-2">
            <Eye className="h-5 w-5 text-emerald-400" />
            <h2 className="text-base font-bold text-white">{t('report.privacySectionHeading')}</h2>
          </div>
          <button
            type="button"
            onClick={onOpenPrivacyDashboard}
            className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs font-semibold text-emerald-300 transition hover:bg-emerald-500/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
          >
            {t('report.openFullPrivacy')}
            <ArrowRight className="h-3.5 w-3.5 rtl:rotate-180" />
          </button>
        </div>

        <div className="mt-4 grid gap-3 sm:grid-cols-4">
          <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3">
            <div className="text-[11px] text-slate-400">{t('privacy.statTrackers')}</div>
            <div className="mt-1 text-xl font-bold text-white">{privacy.trackerCount}</div>
          </div>
          <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3">
            <div className="text-[11px] text-slate-400">{t('privacy.statThirdParty')}</div>
            <div className="mt-1 text-xl font-bold text-white">
              {privacy.thirdPartyServices.length}
            </div>
          </div>
          <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3">
            <div className="text-[11px] text-slate-400">{t('report.trackingCookiesNames')}</div>
            <div className="mt-1 text-xl font-bold text-white">
              {privacy.trackingCookies.length}
            </div>
          </div>
          <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3">
            <div className="text-[11px] text-slate-400">{t('report.dnrTrackerBlocking')}</div>
            <div
              className={`mt-1 text-base font-bold ${
                privacy.dnrBlockingEnabled ? 'text-emerald-400' : 'text-slate-300'
              }`}
            >
              {privacy.dnrBlockingEnabled ? t('report.dnrActive') : t('common.disabled')}
            </div>
          </div>
        </div>
      </section>

      {/* Sections 7 & 8: Sensitive Forms & Submission Destinations */}
      <FormsAnalysisSection forms={forms} />

      {/* Section 9: Evidence-Linked Recommendations & Complete Findings */}
      <section className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-5">
        <div className="flex items-center gap-2 border-b border-[#1A2742] pb-3">
          <CheckCircle2 className="h-5 w-5 text-emerald-400" />
          <h2 className="text-base font-bold text-white">{t('report.recommendationsHeading')}</h2>
        </div>

        {recommendations.length > 0 && (
          <div className="mt-4 rounded-xl border border-emerald-500/25 bg-emerald-950/15 p-4">
            <h3 className="text-xs font-bold uppercase tracking-wider text-emerald-300">
              {t('report.recommendedActionsSub')}
            </h3>
            <ul className="mt-2 list-disc space-y-1.5 ps-4 text-xs text-slate-200">
              {recommendations.map((rec) => (
                <li key={rec}>{rec}</li>
              ))}
            </ul>
          </div>
        )}

        <div className="mt-4 space-y-3">
          {riskAssessment.findings.map((finding) => (
            <FindingCard key={finding.id} finding={finding} />
          ))}
        </div>
      </section>
    </div>
  );
};
