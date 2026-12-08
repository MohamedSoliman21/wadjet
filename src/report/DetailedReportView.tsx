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
import { FindingCard } from '@/ui/components/FindingCard';
import { RiskScoreRing } from '@/ui/components/RiskScoreRing';
import { RiskLevelBadge } from '@/ui/components/StatusBadge';
import type { NavigationMechanism, SiteScanReport, ThreatIntelStatus } from '@/shared/types';

interface DetailedReportViewProps {
  report: SiteScanReport;
  initialSection?: string | null;
  onOpenPrivacyDashboard: () => void;
  onOpenSettings: () => void;
}

function formatIntelStatus(status: ThreatIntelStatus): { label: string; cls: string } {
  switch (status) {
    case 'threat_detected':
      return { label: 'Threat Detected', cls: 'bg-red-500/20 text-red-300 border-red-500/40' };
    case 'clean':
      return {
        label: 'No Match Found',
        cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35',
      };
    case 'disabled':
      return { label: 'Disabled (Opt-In)', cls: 'bg-slate-800 text-slate-300 border-slate-700' };
    case 'not_configured':
      return { label: 'Key Required', cls: 'bg-amber-500/15 text-amber-300 border-amber-500/35' };
    case 'timeout':
      return { label: 'Timed Out', cls: 'bg-amber-500/15 text-amber-300 border-amber-500/35' };
    case 'rate_limited':
      return { label: 'Rate Limited', cls: 'bg-amber-500/15 text-amber-300 border-amber-500/35' };
    case 'error':
    case 'unavailable':
      return { label: 'Unavailable', cls: 'bg-slate-800 text-slate-400 border-slate-700' };
  }
}

const NAV_MECHANISM_LABELS: Record<NavigationMechanism, string> = {
  direct: 'Direct Navigation',
  http_redirect: 'HTTP 3xx Redirect',
  js_redirect: 'JavaScript / Client Redirect',
  meta_refresh: 'HTML Meta-Refresh',
  spa_navigation: 'SPA History Navigation',
};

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

function renderIdnHomographRisk(urlInfo: SiteScanReport['urlInfo']): React.ReactNode {
  if (urlInfo.hasMixedScripts) {
    return (
      <span className="text-red-400">Mixed scripts ({urlInfo.scriptsDetected.join(' + ')})</span>
    );
  }
  if (urlInfo.hasUnicodeNormalizationAnomaly) {
    return <span className="text-amber-400">Unicode normalization anomaly</span>;
  }
  if (urlInfo.isPunycode) {
    return <span className="text-amber-400">Punycode (xn--)</span>;
  }
  return <span className="text-emerald-400">Standard ASCII</span>;
}

function formatRdapSummary(rdap: SiteScanReport['domainReputation']['rdap']): string {
  if (rdap.status === 'available') {
    return rdap.createdDate
      ? `${rdap.createdDate} (${rdap.domainAgeDays ?? '?'}d)`
      : 'Available (no date)';
  }
  if (rdap.status === 'disabled') {
    return 'Not enabled (Opt-In)';
  }
  return rdap.status.replaceAll('_', ' ');
}

function getLocalFlagsSummary(
  phishing: SiteScanReport['phishing'],
  malware: SiteScanReport['malware']
): string {
  if (phishing.lookalikeTarget) {
    return `Mimics ${phishing.lookalikeTarget}`;
  }
  if (malware.suspiciousScriptIndicators.length > 0) {
    return `${malware.suspiciousScriptIndicators.length} indicator(s)`;
  }
  return 'No local flags';
}

function getNavMechanismSubtitle(redirects: SiteScanReport['redirects']): string {
  if (redirects.spaNavigationDetected) return 'SPA route update observed';
  if (redirects.jsRedirectDetected) return 'Client-side redirect qualifier';
  if (redirects.metaRefreshDetected) return 'Meta-refresh tag detected';
  return 'Standard document load';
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

const FormsAnalysisSection: React.FC<{ forms: SiteScanReport['forms'] }> = ({ forms }) => {
  const sensitiveIndicators = [
    { label: 'Password Fields', active: forms.hasPasswordField, icon: KeyRound },
    { label: 'Payment Card Fields', active: forms.hasPaymentField, icon: CreditCard },
    { label: 'Hosted Payment Iframes', active: forms.hasPaymentIframe, icon: Shield },
    { label: 'Email Collection', active: forms.hasEmailField, icon: Mail },
    { label: 'Phone Fields', active: forms.hasPhoneField, icon: Phone },
    { label: 'Address Fields', active: forms.hasAddressField, icon: MapPin },
    { label: 'Personal ID Fields', active: forms.hasPersonalIdField, icon: UserCheck },
    { label: 'File Upload Forms', active: forms.hasFileUploadField, icon: Upload },
  ];

  return (
    <section id="section-forms" className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-5">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1A2742] pb-3">
        <div className="flex items-center gap-2">
          <FileWarning className="h-5 w-5 text-emerald-400" />
          <h2 className="text-base font-bold text-white">
            Sensitive Forms &amp; Submission Destinations
          </h2>
        </div>
        <span className="rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-0.5 text-[11px] font-medium text-emerald-300">
          Structure Only — Zero Input Values Read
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
              <div className="text-[10px]">{active ? 'Present' : 'None'}</div>
            </div>
          </div>
        ))}
      </div>

      <div className="mt-5">
        <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400">
          Form Submission Destinations ({forms.totalForms} form{forms.totalForms === 1 ? '' : 's'})
        </h3>

        {forms.forms.length === 0 ? (
          <p className="mt-2 rounded-xl border border-[#1A2742] bg-[#0D1627] p-3.5 text-xs text-slate-400">
            No HTML forms or standalone sensitive input fields were detected on this page.
          </p>
        ) : (
          <div className="mt-2 overflow-x-auto rounded-xl border border-[#1A2742]">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#0D1627] text-[11px] uppercase text-slate-400">
                <tr>
                  <th className="px-3.5 py-2.5">Form</th>
                  <th className="px-3.5 py-2.5">Detected Field Types</th>
                  <th className="px-3.5 py-2.5">Destination(s)</th>
                  <th className="px-3.5 py-2.5">Assessment</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1A2742]">
                {forms.forms.map((form, idx) => {
                  const riskPres = getFormRiskPresentation(form.riskLevel);
                  return (
                    <tr key={`${form.formId}-${idx}`} className="bg-[#111B2E] align-top">
                      <td className="px-3.5 py-3 font-mono text-[11px] text-slate-200">
                        <div>{form.formId}</div>
                        <span className="text-[10px] text-slate-500">{form.method}</span>
                      </td>
                      <td className="px-3.5 py-3">
                        {form.sensitiveFields.length > 0 ? (
                          <div className="flex flex-wrap gap-1">
                            {form.sensitiveFields.map((sf) => (
                              <span
                                key={sf}
                                className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] font-medium text-slate-200"
                              >
                                {sf.replaceAll('_', ' ')}
                              </span>
                            ))}
                          </div>
                        ) : (
                          <span className="text-slate-500">Non-sensitive</span>
                        )}
                      </td>
                      <td className="px-3.5 py-3 font-mono text-[11px]">
                        <div className="break-all text-slate-200">{form.actionUrl}</div>
                        {form.alternateDestinations && form.alternateDestinations.length > 0 && (
                          <div className="mt-1 text-[10px] text-amber-300">
                            Alt submit target(s): {form.alternateDestinations.join(', ')}
                          </div>
                        )}
                        <div className="mt-1 flex flex-wrap gap-1 font-sans">
                          {form.isInsecureHttpSubmission && (
                            <span className="rounded bg-red-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-red-300">
                              Unencrypted HTTP
                            </span>
                          )}
                          {form.isCrossDomain && !form.isRecognizedPaymentProcessor && (
                            <span className="rounded bg-amber-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-amber-300">
                              External Domain
                            </span>
                          )}
                          {form.isRecognizedPaymentProcessor && (
                            <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-300">
                              Payment Provider: {form.paymentProcessorName}
                            </span>
                          )}
                          {form.destinationMutated && (
                            <span className="rounded bg-red-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-red-200">
                              Destination Mutated After Load
                            </span>
                          )}
                          {form.hasMultipleSubmitDestinations && (
                            <span className="rounded bg-amber-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-amber-200">
                              Multiple Submit Targets
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="px-3.5 py-3">
                        <span
                          className={`inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[10px] font-semibold uppercase ${riskPres.cls}`}
                        >
                          {riskPres.icon}
                          {form.riskLevel}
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

  const sbBadge = formatIntelStatus(malware.safeBrowsing.status);
  const uhBadge = formatIntelStatus(malware.urlhaus.status);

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
              Confirmed Critical Threat Override Applied
            </h2>
            <p className="mt-1 text-xs leading-relaxed text-red-200/90">
              {riskAssessment.overrideReason}. Confirmed critical threats automatically override
              favorable numerical scores across other categories so dangerous sites are never
              misclassified as safe.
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
                Confidence:{' '}
                <span className="capitalize text-white">{riskAssessment.confidence}</span>
              </span>
              <span className="rounded-full border border-[#24375C] bg-[#0B1221] px-2.5 py-0.5 text-[11px] font-medium text-slate-300">
                Coverage:{' '}
                <span className="capitalize text-white">
                  {riskAssessment.scanCoverage.status} ({riskAssessment.scanCoverage.completedCount}
                  /{riskAssessment.scanCoverage.totalCount})
                </span>
              </span>
              <span className="rounded-full border border-[#24375C] bg-[#0B1221] px-2.5 py-0.5 text-[11px] font-medium text-slate-400">
                Peak Severity:{' '}
                <span className="uppercase text-slate-200">{riskAssessment.evidenceSeverity}</span>
              </span>
            </div>
            <h2 className="mt-2.5 text-lg font-bold text-white">Overall Risk Assessment</h2>
            <p className="mt-1 text-sm leading-relaxed text-slate-300">{riskAssessment.summary}</p>
            <p className="mt-2.5 text-[11px] leading-relaxed text-slate-400">
              {riskAssessment.disclaimer}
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
                    <span className="font-semibold text-slate-200">{cat.label}</span>
                    <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                      {Math.round(cat.weight * 100)}%
                    </span>
                  </div>
                  <div className="mt-2 flex items-baseline gap-1">
                    <span className="text-xl font-bold tabular-nums text-white">
                      {cat.score ?? '—'}
                    </span>
                    <span className="text-[10px] text-slate-500">/ 100</span>
                  </div>
                  <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-[#1C2A45]">
                    <div
                      className={`h-full rounded-full ${barColor}`}
                      style={{ width: `${cat.score ?? 0}%` }}
                    />
                  </div>
                </div>
                <p className="mt-2.5 text-[11px] leading-snug text-slate-400">{cat.summary}</p>
              </div>
            );
          })}
        </div>

        {/* Scan Coverage Detail Strip */}
        <div className="mt-5 border-t border-[#1A2742] pt-4">
          <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400">
            Scan Coverage &amp; Module Status
          </h3>
          <div className="mt-2.5 grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {riskAssessment.scanCoverage.items.map((item) => {
              const cls = getCoverageItemCls(item.status);
              return (
                <div key={item.module} className={`rounded-xl border px-3 py-2 text-[11px] ${cls}`}>
                  <div className="flex items-center justify-between gap-2 font-semibold">
                    <span>{item.module}</span>
                    <span className="uppercase">{item.status}</span>
                  </div>
                  <p className="mt-0.5 text-[10px] text-slate-400">{item.detail}</p>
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
            <h2 className="text-base font-bold text-white">Domain Reputation</h2>
          </div>

          <dl className="mt-4 grid grid-cols-2 gap-3 text-xs">
            <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3">
              <dt className="text-slate-400">Hostname</dt>
              <dd className="mt-1 break-all font-mono font-semibold text-white">
                {urlInfo.hostname}
              </dd>
              {urlInfo.decodedHostname !== urlInfo.hostname && (
                <dd className="mt-0.5 break-all font-mono text-[11px] text-amber-300">
                  Decoded: {urlInfo.decodedHostname}
                </dd>
              )}
            </div>
            <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3">
              <dt className="text-slate-400">Registrable Domain (PSL)</dt>
              <dd className="mt-1 break-all font-mono font-semibold text-emerald-300">
                {urlInfo.registrableDomain || 'N/A'}
              </dd>
              {urlInfo.isPrivateSuffixHost && (
                <dd className="mt-0.5 text-[10px] text-sky-300">Multi-tenant shared suffix</dd>
              )}
            </div>
            <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3">
              <dt className="text-slate-400">IDN / Homograph Risk</dt>
              <dd className="mt-1 font-semibold text-slate-100">
                {renderIdnHomographRisk(urlInfo)}
              </dd>
            </div>
            <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3">
              <dt className="text-slate-400">RDAP Domain Registration</dt>
              <dd className="mt-1 font-semibold text-slate-100">
                {formatRdapSummary(domainReputation.rdap)}
              </dd>
            </div>
          </dl>

          {domainReputation.rdap.registrar && (
            <p className="mt-3 text-xs text-slate-300">
              <span className="text-slate-400">Registrar: </span>
              {domainReputation.rdap.registrar}
            </p>
          )}

          {urlInfo.suspiciousPatterns.length > 0 ? (
            <div className="mt-3 rounded-xl border border-amber-500/30 bg-amber-950/15 p-3">
              <h3 className="text-xs font-semibold text-amber-300">
                Suspicious URL Patterns Detected
              </h3>
              <ul className="mt-1.5 list-disc space-y-1 pl-4 text-xs text-amber-100/90">
                {urlInfo.suspiciousPatterns.map((p) => (
                  <li key={p}>{p}</li>
                ))}
              </ul>
            </div>
          ) : (
            <p className="mt-3 text-xs text-slate-400">
              No suspicious URL syntax patterns detected locally.
            </p>
          )}
        </section>

        <section
          id="section-phishing"
          className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-5"
        >
          <div className="flex items-center justify-between border-b border-[#1A2742] pb-3">
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-5 w-5 text-emerald-400" />
              <h2 className="text-base font-bold text-white">Phishing &amp; Malware Checks</h2>
            </div>
            <button
              type="button"
              onClick={onOpenSettings}
              className="text-[11px] font-medium text-emerald-400 hover:text-emerald-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
            >
              Configure Intel
            </button>
          </div>

          <div className="mt-4 space-y-3">
            <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-white">Google Safe Browsing v4</span>
                <span
                  className={`rounded-md border px-2 py-0.5 text-[10px] font-semibold ${sbBadge.cls}`}
                >
                  {sbBadge.label}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-300">{malware.safeBrowsing.detail}</p>
            </div>

            <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-white">Abuse.ch URLhaus</span>
                <span
                  className={`rounded-md border px-2 py-0.5 text-[10px] font-semibold ${uhBadge.cls}`}
                >
                  {uhBadge.label}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-300">{malware.urlhaus.detail}</p>
            </div>

            <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3.5 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-white">
                  Local Lookalike &amp; Script Analysis
                </span>
                <span
                  className={
                    phishing.lookalikeTarget || malware.suspiciousScriptIndicators.length > 0
                      ? 'font-semibold text-amber-400'
                      : 'font-semibold text-emerald-400'
                  }
                >
                  {getLocalFlagsSummary(phishing, malware)}
                </span>
              </div>
              {phishing.impersonationSignals.length > 0 && (
                <ul className="mt-2 list-disc space-y-1 pl-4 text-amber-200">
                  {phishing.impersonationSignals.map((sig) => (
                    <li key={sig}>{sig}</li>
                  ))}
                </ul>
              )}
              {malware.suspiciousScriptIndicators.length > 0 && (
                <ul className="mt-2 list-disc space-y-1 pl-4 text-amber-200">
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
              Connection Security, Headers &amp; Redirects
            </h2>
          </div>
          <span
            className={`rounded-full border px-2.5 py-0.5 text-xs font-semibold ${
              transport.isHttps
                ? 'border-emerald-500/35 bg-emerald-500/15 text-emerald-300'
                : 'border-red-500/40 bg-red-500/20 text-red-300'
            }`}
          >
            {transport.isHttps ? 'HTTPS Encrypted' : 'Unencrypted HTTP'}
          </span>
        </div>

        <div className="mt-4 grid gap-4 md:grid-cols-4">
          <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3.5 text-xs">
            <div className="text-slate-400">Mixed Active Content</div>
            <div
              className={`mt-1 text-lg font-bold ${
                transport.mixedActiveContentCount > 0 ? 'text-red-400' : 'text-emerald-400'
              }`}
            >
              {transport.mixedActiveContentCount}
            </div>
            <p className="mt-0.5 text-[11px] text-slate-400">
              HTTP scripts, iframes, or stylesheets on HTTPS pages
            </p>
          </div>
          <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3.5 text-xs">
            <div className="text-slate-400">Mixed Passive Content</div>
            <div
              className={`mt-1 text-lg font-bold ${
                transport.mixedPassiveContentCount > 0 ? 'text-amber-400' : 'text-emerald-400'
              }`}
            >
              {transport.mixedPassiveContentCount}
            </div>
            <p className="mt-0.5 text-[11px] text-slate-400">
              HTTP images or media resources loaded on HTTPS pages
            </p>
          </div>
          <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3.5 text-xs">
            <div className="text-slate-400">Redirect Hops Observed</div>
            <div className="mt-1 text-lg font-bold text-white">
              {redirects.totalHops}{' '}
              <span className="text-xs font-normal text-slate-400">
                ({redirects.crossDomainHops} cross-domain)
              </span>
            </div>
            <p className="mt-0.5 text-[11px] text-slate-400">
              {redirects.hasProtocolDowngrade
                ? 'Warning: HTTPS-to-HTTP downgrade occurred'
                : 'No protocol downgrade detected'}
            </p>
          </div>
          <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3.5 text-xs">
            <div className="text-slate-400">Navigation Mechanism</div>
            <div className="mt-1 text-sm font-bold text-white">
              {NAV_MECHANISM_LABELS[redirects.navigationMechanism]}
            </div>
            <p className="mt-0.5 text-[11px] text-slate-400">
              {getNavMechanismSubtitle(redirects)}
            </p>
          </div>
        </div>

        {/* Security Headers Table */}
        <div className="mt-4">
          <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400">
            HTTP Security Headers
          </h3>
          {transport.headersCaptured ? (
            <div className="mt-2 overflow-x-auto rounded-xl border border-[#1A2742]">
              <table className="w-full text-left text-xs">
                <thead className="bg-[#0D1627] text-[11px] uppercase text-slate-400">
                  <tr>
                    <th className="px-3.5 py-2.5">Header</th>
                    <th className="px-3.5 py-2.5">Status</th>
                    <th className="px-3.5 py-2.5">Explanation</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1A2742]">
                  {transport.securityHeaders.map((h) => (
                    <tr key={h.name} className="bg-[#111B2E]">
                      <td className="px-3.5 py-2.5 font-mono text-[11px] font-semibold text-slate-200">
                        {h.name}
                      </td>
                      <td className="px-3.5 py-2.5">
                        <span
                          className={`inline-flex rounded px-2 py-0.5 text-[10px] font-semibold uppercase ${getHeaderStatusCls(h.status)}`}
                        >
                          {h.status}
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
              Response headers are captured passively during page loads. Refresh the tab if you
              opened Wadjet on an already-loaded tab and want to inspect live HTTP security headers.
            </p>
          )}
        </div>

        {/* Redirect Chain Details */}
        {redirects.hops.length > 0 && (
          <div className="mt-4">
            <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400">
              Observed Redirect Chain
            </h3>
            <div className="mt-2 space-y-1.5">
              {redirects.hops.map((hop, idx) => (
                <div
                  key={`${hop.timestamp}-${idx}`}
                  className="flex flex-wrap items-center gap-2 rounded-lg border border-[#1A2742] bg-[#0D1627] px-3 py-2 font-mono text-[11px]"
                >
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 text-slate-300">
                    HTTP {hop.statusCode}
                  </span>
                  <span className="text-slate-300">{hop.fromDomain || hop.fromUrl}</span>
                  <ArrowRight className="h-3 w-3 text-slate-500" />
                  <span className={hop.isCrossDomain ? 'text-amber-300' : 'text-emerald-300'}>
                    {hop.toDomain || hop.toUrl}
                  </span>
                  {hop.isProtocolDowngrade && (
                    <span className="rounded bg-red-500/20 px-1.5 py-0.5 font-sans text-[10px] font-semibold text-red-300">
                      HTTPS → HTTP Downgrade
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
            <span>Extension Local Checks vs. External Infrastructure</span>
          </div>
          <p className="mt-1.5 text-[11px] leading-relaxed text-slate-400">
            {transport.browserTlsNote}
          </p>
          <p className="mt-1 text-[11px] leading-relaxed text-slate-400">
            {transport.externalChecksRequiredNote}
          </p>
        </div>
      </section>

      {/* Sections 5 & 6: Privacy Summary */}
      <section className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-5">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1A2742] pb-3">
          <div className="flex items-center gap-2">
            <Eye className="h-5 w-5 text-emerald-400" />
            <h2 className="text-base font-bold text-white">
              Privacy, Trackers &amp; Third-Party Services
            </h2>
          </div>
          <button
            type="button"
            onClick={onOpenPrivacyDashboard}
            className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs font-semibold text-emerald-300 transition hover:bg-emerald-500/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
          >
            Open Full Privacy Dashboard
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>

        <div className="mt-4 grid gap-3 sm:grid-cols-4">
          <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3">
            <div className="text-[11px] text-slate-400">Trackers Detected</div>
            <div className="mt-1 text-xl font-bold text-white">{privacy.trackerCount}</div>
          </div>
          <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3">
            <div className="text-[11px] text-slate-400">Third-Party Services</div>
            <div className="mt-1 text-xl font-bold text-white">
              {privacy.thirdPartyServices.length}
            </div>
          </div>
          <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3">
            <div className="text-[11px] text-slate-400">Tracking Cookies (Names)</div>
            <div className="mt-1 text-xl font-bold text-white">
              {privacy.trackingCookies.length}
            </div>
          </div>
          <div className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3">
            <div className="text-[11px] text-slate-400">DNR Tracker Blocking</div>
            <div
              className={`mt-1 text-base font-bold ${
                privacy.dnrBlockingEnabled ? 'text-emerald-400' : 'text-slate-300'
              }`}
            >
              {privacy.dnrBlockingEnabled ? 'Active' : 'Disabled'}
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
          <h2 className="text-base font-bold text-white">
            Evidence-Linked Recommendations &amp; Detailed Findings
          </h2>
        </div>

        {riskAssessment.recommendations.length > 0 && (
          <div className="mt-4 rounded-xl border border-emerald-500/25 bg-emerald-950/15 p-4">
            <h3 className="text-xs font-bold uppercase tracking-wider text-emerald-300">
              Recommended Actions
            </h3>
            <ul className="mt-2 list-disc space-y-1.5 pl-4 text-xs text-slate-200">
              {riskAssessment.recommendations.map((rec) => (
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
