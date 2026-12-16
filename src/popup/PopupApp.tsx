import React, { useState } from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  Clock,
  CreditCard,
  Eye,
  FileText,
  Globe,
  KeyRound,
  Lock,
  LockOpen,
  RefreshCw,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Upload,
} from 'lucide-react';
import { t as translate } from '@/i18n';
import { useI18n } from '@/i18n/I18nContext';
import { FindingCard } from '@/ui/components/FindingCard';
import { WadjetLogo } from '@/ui/components/WadjetLogo';
import { RiskScoreRing } from '@/ui/components/RiskScoreRing';
import { RiskLevelBadge } from '@/ui/components/StatusBadge';
import { useSettings } from '@/ui/hooks/useSettings';
import { useTabScan } from '@/ui/hooks/useTabScan';
import { openReportPage } from '@/shared/runtime-client';

import type { SiteScanReport } from '@/shared/types';

function formatScanTime(timestamp: number): string {
  try {
    return new Date(timestamp).toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  } catch {
    return translate('popup.justNow');
  }
}

function getReputationLabel(report: SiteScanReport | null): string {
  if (!report) return translate('popup.repPending');
  switch (report.domainReputation.status) {
    case 'established':
      return translate('popup.repEstablished');
    case 'caution':
      return translate('popup.repCaution');
    case 'suspicious':
      return translate('popup.repSuspicious');
    case 'malicious':
      return translate('risk.confirmedThreat');
    default:
      return report.domainReputation.externalChecksPerformed === 0
        ? translate('popup.repLocalOnly')
        : translate('common.unknown');
  }
}

function getReputationTone(report: SiteScanReport | null): string {
  if (!report) return 'text-slate-300';
  switch (report.domainReputation.status) {
    case 'established':
      return 'text-emerald-400';
    case 'caution':
      return 'text-amber-400';
    case 'suspicious':
    case 'malicious':
      return 'text-red-400';
    default:
      return 'text-slate-300';
  }
}

function getScanStatusLabel(
  loading: boolean,
  rescanning: boolean,
  report: SiteScanReport | null,
  error: string | null
): string {
  if (loading || rescanning) return translate('common.rescanning');
  if (report?.status === 'complete') {
    return report.riskAssessment.scanCoverage.status === 'incomplete'
      ? translate('popup.statusPartial')
      : translate('popup.statusComplete');
  }
  if (report?.status === 'unsupported') return translate('popup.statusInternal');
  if (error) return translate('popup.statusError');
  return translate('popup.statusReady');
}

function getConnectionPresentation(transport: SiteScanReport['transport']): {
  tone: string;
  label: string;
} {
  if (!transport.isHttps) {
    return { tone: 'text-red-400', label: translate('popup.connNotEncrypted') };
  }
  if (transport.mixedActiveContentCount > 0) {
    return { tone: 'text-amber-400', label: translate('popup.connHttpsMixed') };
  }
  return { tone: 'text-emerald-400', label: translate('popup.connHttpsActive') };
}

function getTrackerTone(trackerCount: number): string {
  if (trackerCount >= 8) return 'text-amber-400';
  if (trackerCount > 0) return 'text-slate-100';
  return 'text-emerald-400';
}

function getFormsTone(forms: SiteScanReport['forms']): string {
  if (forms.insecureFormCount > 0 || forms.mutatedFormCount > 0) return 'text-red-400';
  if (forms.sensitiveFormCount > 0) return 'text-amber-300';
  return 'text-emerald-400';
}

const PopupMetricTiles: React.FC<{ report: SiteScanReport }> = ({ report }) => {
  const { t } = useI18n();
  const connection = getConnectionPresentation(report.transport);
  const trackerTone = getTrackerTone(report.privacy.trackerCount);
  const formsTone = getFormsTone(report.forms);
  const hasAnySensitiveChip =
    report.forms.hasPasswordField ||
    report.forms.hasPaymentField ||
    report.forms.hasPaymentIframe ||
    report.forms.hasFileUploadField;

  return (
    <div className="grid grid-cols-2 gap-2.5">
      <button
        type="button"
        onClick={() => openReportPage('report', report.tabId, 'reputation')}
        className="flex flex-col items-start rounded-xl border border-[#1E2D4A] bg-[#111B2E] p-3 text-left transition hover:border-emerald-500/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
      >
        <div className="flex w-full items-center justify-between text-[11px] text-slate-400">
          <span>{t('popup.tileReputation')}</span>
          <ShieldAlert className="h-3.5 w-3.5 text-slate-400" />
        </div>
        <span className={`mt-1.5 text-sm font-semibold ${getReputationTone(report)}`}>
          {getReputationLabel(report)}
        </span>
        <span className="mt-0.5 text-[10px] text-slate-500">
          {report.domainReputation.externalChecksPerformed > 0
            ? t('popup.intelSources', { count: report.domainReputation.externalChecksPerformed })
            : t('popup.onDeviceOnly')}
        </span>
      </button>

      <button
        type="button"
        onClick={() => openReportPage('report', report.tabId, 'connection')}
        className="flex flex-col items-start rounded-xl border border-[#1E2D4A] bg-[#111B2E] p-3 text-start transition hover:border-emerald-500/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
      >
        <div className="flex w-full items-center justify-between text-[11px] text-slate-400">
          <span>{t('popup.tileConnection')}</span>
          {report.transport.isHttps ? (
            <Lock className="h-3.5 w-3.5 text-emerald-400" />
          ) : (
            <LockOpen className="h-3.5 w-3.5 text-red-400" />
          )}
        </div>
        <span className={`mt-1.5 text-sm font-semibold ${connection.tone}`}>
          {connection.label}
        </span>
        <span className="mt-0.5 text-[10px] text-slate-500">
          {report.transport.isHttps ? t('popup.connEncryptsTransit') : t('popup.connPlainHttp')}
        </span>
      </button>

      <button
        type="button"
        onClick={() => openReportPage('privacy', report.tabId)}
        className="flex flex-col items-start rounded-xl border border-[#1E2D4A] bg-[#111B2E] p-3 text-start transition hover:border-emerald-500/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
      >
        <div className="flex w-full items-center justify-between text-[11px] text-slate-400">
          <span>{t('popup.trackers')}</span>
          <Eye className="h-3.5 w-3.5 text-slate-400" />
        </div>
        <span className={`mt-1.5 text-sm font-semibold tabular-nums ${trackerTone}`}>
          {t('popup.detectedCount', { count: report.privacy.trackerCount })}
        </span>
        <span className="mt-0.5 text-[10px] text-slate-500">
          {t('popup.thirdPartyHosts', { count: report.privacy.thirdPartyServices.length })}
        </span>
      </button>

      <button
        type="button"
        onClick={() => openReportPage('report', report.tabId, 'forms')}
        className="flex flex-col items-start rounded-xl border border-[#1E2D4A] bg-[#111B2E] p-3 text-start transition hover:border-emerald-500/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
      >
        <div className="flex w-full items-center justify-between text-[11px] text-slate-400">
          <span>{t('popup.forms')}</span>
          <KeyRound className="h-3.5 w-3.5 text-slate-400" />
        </div>
        <span className={`mt-1.5 text-sm font-semibold ${formsTone}`}>
          {report.forms.sensitiveFormCount > 0
            ? t('popup.formsCount', { count: report.forms.sensitiveFormCount })
            : t('popup.noneDetected')}
        </span>
        <div className="mt-1 flex items-center gap-1.5 text-[10px] text-slate-400">
          {report.forms.hasPasswordField && (
            <span className="inline-flex items-center gap-0.5 rounded bg-slate-800 px-1 py-0.5">
              <KeyRound className="h-2.5 w-2.5" /> PW
            </span>
          )}
          {(report.forms.hasPaymentField || report.forms.hasPaymentIframe) && (
            <span className="inline-flex items-center gap-0.5 rounded bg-slate-800 px-1 py-0.5">
              <CreditCard className="h-2.5 w-2.5" /> Pay
            </span>
          )}
          {report.forms.hasFileUploadField && (
            <span className="inline-flex items-center gap-0.5 rounded bg-slate-800 px-1 py-0.5">
              <Upload className="h-2.5 w-2.5" /> File
            </span>
          )}
          {!hasAnySensitiveChip && (
            <span className="text-slate-500">{t('popup.valuesNeverRead')}</span>
          )}
        </div>
      </button>
    </div>
  );
};

export const PopupApp: React.FC = () => {
  const { t } = useI18n();
  const { report, loading, rescanning, error, rescan } = useTabScan();
  const { settings, update, clearTempData } = useSettings();
  const [quickStatus, setQuickStatus] = useState<string | null>(null);

  const scanStatusLabel = getScanStatusLabel(loading, rescanning, report, error);

  const confirmedCount =
    report?.riskAssessment.findings.filter((f) => f.evidenceType === 'confirmed_threat').length ??
    0;
  const heuristicCount =
    report?.riskAssessment.findings.filter((f) => f.evidenceType === 'heuristic_warning').length ??
    0;
  const privacyFindingsCount = report?.privacy.findings.filter((f) => !f.isPositive).length ?? 0;

  const topFindings =
    report?.riskAssessment.findings.filter((f) => !f.isPositive).slice(0, 2) ?? [];

  const handleToggleDnr = async () => {
    const next = !settings.enableDnrTrackerBlocking;
    const ok = await update({ enableDnrTrackerBlocking: next });

    let status: string;

    if (!ok) {
      status = t('popup.dnrUpdateError');
    } else if (next) {
      status = t('popup.dnrEnabled');
    } else {
      status = t('popup.dnrDisabled');
    }

    setQuickStatus(status);
  };

  const handleToggleFormGuard = async () => {
    const next = !settings.sensitiveFormWarnings;
    const ok = await update({ sensitiveFormWarnings: next });

    let status: string;

    if (!ok) {
      status = t('popup.formGuardError');
    } else if (next) {
      status = t('popup.formGuardEnabled');
    } else {
      status = t('popup.formGuardPaused');
    }

    setQuickStatus(status);
  };

  const handleQuickClear = async () => {
    const cleared = await clearTempData();
    setQuickStatus(cleared ? t('popup.quickClearSuccess') : t('popup.quickClearError'));
  };

  return (
    <div className="w-[412px] bg-[#0B1221] text-slate-100">
      {/* Header */}
      <header className="flex items-center justify-between border-b border-[#1B2A47] bg-[#0E172A] px-4 py-3">
        <div className="flex items-center gap-2.5">
          <WadjetLogo size={32} />
          <div>
            <div className="flex items-center gap-1.5">
              <h1 className="text-base font-bold tracking-tight text-white">{t('app.name')}</h1>
              <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wider text-emerald-300">
                {t('app.privacyFirst')}
              </span>
            </div>
            <p className="text-[11px] text-slate-400">{t('app.tagline')}</p>
          </div>
        </div>

        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => rescan()}
            disabled={loading || rescanning}
            aria-label={t('common.rescan')}
            title={t('common.rescan')}
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-[#1E2D4A] bg-[#131F36] text-slate-300 transition hover:border-emerald-500/40 hover:text-emerald-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${rescanning ? 'animate-spin' : ''}`} />
          </button>
          <button
            type="button"
            onClick={() => openReportPage('settings', report?.tabId)}
            aria-label={t('common.openSettings')}
            title={t('common.openSettings')}
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-[#1E2D4A] bg-[#131F36] text-slate-300 transition hover:border-emerald-500/40 hover:text-emerald-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
          >
            <Settings className="h-3.5 w-3.5" />
          </button>
        </div>
      </header>

      {/* Main Content */}
      <main className="space-y-3 p-4">
        {/* Domain + Scan Status Row */}
        <div className="flex items-center justify-between gap-2 rounded-xl border border-[#1E2D4A] bg-[#111B2E] px-3 py-2.5">
          <div className="flex min-w-0 items-center gap-2">
            <Globe className="h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
            <div className="min-w-0">
              <p dir="ltr" className="truncate font-mono text-xs font-semibold text-white">
                {report?.urlInfo.hostname ||
                  report?.urlInfo.originalProtocol ||
                  t('popup.detectingWebsite')}
              </p>
              {report?.urlInfo.isPunycode && (
                <span className="block truncate text-[10px] font-medium text-amber-400">
                  {t('popup.punycodeWarning', { decoded: report.urlInfo.decodedHostname })}
                </span>
              )}
            </div>
          </div>
          <span
            aria-live="polite"
            className="shrink-0 rounded-full border border-[#24375C] bg-[#0B1221] px-2 py-0.5 text-[10px] font-medium text-slate-300"
          >
            {scanStatusLabel}
          </span>
        </div>

        {/* Loading State */}
        {loading && (
          <div
            role="status"
            aria-live="polite"
            className="flex flex-col items-center justify-center rounded-xl border border-[#1E2D4A] bg-[#111B2E] py-10 text-center"
          >
            <RefreshCw className="h-6 w-6 animate-spin text-emerald-400" />
            <p className="mt-2.5 text-xs font-medium text-slate-300">{t('popup.scanning')}</p>
            <p className="mt-1 text-[11px] text-slate-500">{t('popup.noHistoryCollected')}</p>
          </div>
        )}

        {/* Error State */}
        {!loading && error && (
          <div
            role="alert"
            className="rounded-xl border border-red-500/35 bg-red-950/20 p-3.5 text-xs text-red-200"
          >
            <p className="font-semibold">{t('popup.errorTitle')}</p>
            <p className="mt-1 text-red-300/90">{error}</p>
          </div>
        )}

        {/* Unavailable / Empty Report Fallback */}
        {!loading && !error && !report && (
          <output className="block rounded-xl border border-[#1E2D4A] bg-[#111B2E] p-4 text-center">
            <p className="text-xs font-semibold text-slate-200">
              {t('popup.scanUnavailableTitle')}
            </p>
            <p className="mt-1 text-[11px] leading-relaxed text-slate-400">
              {t('popup.scanUnavailableBody')}
            </p>
            <button
              type="button"
              onClick={() => rescan()}
              className="mt-3 inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-emerald-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
            >
              <RefreshCw className="h-3 w-3" />
              {t('popup.rescanPage')}
            </button>
          </output>
        )}

        {/* Unsupported Page State */}
        {!loading && report?.status === 'unsupported' && (
          <div className="rounded-xl border border-[#1E2D4A] bg-[#111B2E] p-4 text-center">
            <ShieldCheck className="mx-auto h-8 w-8 text-slate-400" />
            <h2 className="mt-2 text-sm font-semibold text-slate-100">
              {t('popup.unsupportedTitle')}
            </h2>
            <p className="mt-1 text-xs leading-relaxed text-slate-400">
              {t('popup.unsupportedBody')}
            </p>
          </div>
        )}

        {/* Complete Scan Summary */}
        {!loading && report?.status === 'complete' && (
          <>
            {/* Confirmed Threat Override Banner */}
            {report.riskAssessment.confirmedThreatOverride && (
              <div
                role="alert"
                className="flex items-start gap-2.5 rounded-xl border border-red-500/50 bg-red-950/40 p-3 text-xs text-red-100"
              >
                <AlertOctagon className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
                <div>
                  <p className="font-bold text-red-200">{t('popup.confirmedOverrideTitle')}</p>
                  <p className="mt-0.5 text-[11px] text-red-200/90">
                    {report.riskAssessment.overrideReason}
                  </p>
                </div>
              </div>
            )}

            {/* Incomplete Scan Coverage Notice */}
            {report.riskAssessment.scanCoverage.status === 'incomplete' && (
              <div className="flex items-start gap-2 rounded-xl border border-amber-500/35 bg-amber-950/20 px-3 py-2 text-[11px] text-amber-200">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
                <span>
                  {t('popup.incompleteBanner', {
                    completed: report.riskAssessment.scanCoverage.completedCount,
                    total: report.riskAssessment.scanCoverage.totalCount,
                  })}
                </span>
              </div>
            )}

            {/* Risk Score Hero Card */}
            <div className="flex items-center gap-4 rounded-xl border border-[#1E2D4A] bg-gradient-to-br from-[#13203A] to-[#0E172A] p-4">
              <RiskScoreRing
                score={report.riskAssessment.overallScore}
                riskLevel={report.riskAssessment.riskLevel}
                size={84}
              />
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-1.5">
                  <RiskLevelBadge
                    level={report.riskAssessment.riskLevel}
                    verdict={report.riskAssessment.finalVerdict}
                    large
                  />
                </div>
                <p className="mt-2 text-xs leading-relaxed text-slate-300">
                  {report.riskAssessment.summary}
                </p>
              </div>
            </div>

            {/* Evidence Tally Strip */}
            <div className="grid grid-cols-3 gap-2 text-center">
              <div className="rounded-lg border border-[#1E2D4A] bg-[#111B2E] px-2 py-1.5">
                <div
                  className={`text-sm font-bold tabular-nums ${confirmedCount > 0 ? 'text-red-400' : 'text-slate-300'}`}
                >
                  {confirmedCount}
                </div>
                <div className="text-[10px] text-slate-400">{t('popup.tallyConfirmed')}</div>
              </div>
              <div className="rounded-lg border border-[#1E2D4A] bg-[#111B2E] px-2 py-1.5">
                <div
                  className={`text-sm font-bold tabular-nums ${heuristicCount > 0 ? 'text-amber-400' : 'text-slate-300'}`}
                >
                  {heuristicCount}
                </div>
                <div className="text-[10px] text-slate-400">{t('popup.tallyWarnings')}</div>
              </div>
              <div className="rounded-lg border border-[#1E2D4A] bg-[#111B2E] px-2 py-1.5">
                <div
                  className={`text-sm font-bold tabular-nums ${privacyFindingsCount > 0 ? 'text-sky-300' : 'text-emerald-400'}`}
                >
                  {privacyFindingsCount}
                </div>
                <div className="text-[10px] text-slate-400">{t('popup.tallyPrivacy')}</div>
              </div>
            </div>

            {/* 4 Key Security & Privacy Metric Tiles */}
            <PopupMetricTiles report={report} />

            {/* Quick Protection Actions */}
            <div className="rounded-xl border border-[#1E2D4A] bg-[#111B2E] p-2.5">
              <div className="mb-2 flex items-center justify-between">
                <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  {t('popup.quickActions')}
                </span>
                {quickStatus && (
                  <span aria-live="polite" className="text-[10px] text-emerald-300">
                    {quickStatus}
                  </span>
                )}
              </div>
              <div className="grid grid-cols-3 gap-1.5">
                <button
                  type="button"
                  onClick={handleToggleDnr}
                  aria-pressed={settings.enableDnrTrackerBlocking}
                  className={`inline-flex items-center justify-center gap-1 rounded-lg border px-2 py-1.5 text-[10px] font-semibold transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 ${
                    settings.enableDnrTrackerBlocking
                      ? 'border-emerald-500/45 bg-emerald-500/15 text-emerald-200'
                      : 'border-[#24375C] bg-[#0B1221] text-slate-300 hover:border-emerald-500/40'
                  }`}
                >
                  <Shield className="h-3 w-3" />
                  {settings.enableDnrTrackerBlocking ? t('popup.dnrOn') : t('popup.dnrOff')}
                </button>
                <button
                  type="button"
                  onClick={handleToggleFormGuard}
                  aria-pressed={settings.sensitiveFormWarnings}
                  className={`inline-flex items-center justify-center gap-1 rounded-lg border px-2 py-1.5 text-[10px] font-semibold transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 ${
                    settings.sensitiveFormWarnings
                      ? 'border-emerald-500/45 bg-emerald-500/15 text-emerald-200'
                      : 'border-[#24375C] bg-[#0B1221] text-slate-300 hover:border-emerald-500/40'
                  }`}
                >
                  <Lock className="h-3 w-3" />
                  {settings.sensitiveFormWarnings ? t('popup.formsOn') : t('popup.formsOff')}
                </button>
                <button
                  type="button"
                  onClick={handleQuickClear}
                  className="inline-flex items-center justify-center gap-1 rounded-lg border border-[#24375C] bg-[#0B1221] px-2 py-1.5 text-[10px] font-semibold text-amber-200 transition hover:border-amber-500/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
                >
                  <Trash2 className="h-3 w-3" />
                  {t('popup.clearData')}
                </button>
              </div>
            </div>

            {/* Key Findings Preview */}
            {topFindings.length > 0 && (
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <h2 className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    {t('popup.topFindings')}
                  </h2>
                  <span className="text-[10px] text-slate-500">
                    {t('popup.totalCount', { count: report.riskAssessment.findings.length })}
                  </span>
                </div>
                {topFindings.map((finding) => (
                  <FindingCard key={finding.id} finding={finding} compact />
                ))}
              </div>
            )}

            {/* Action Buttons */}
            <div className="flex gap-2 pt-1">
              <button
                type="button"
                onClick={() => openReportPage('report', report.tabId)}
                className="flex flex-1 items-center justify-center gap-1.5 rounded-xl bg-emerald-600 px-3.5 py-2.5 text-xs font-semibold text-white shadow-sm transition hover:bg-emerald-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
              >
                <FileText className="h-3.5 w-3.5" />
                {t('popup.viewDetailedReport')}
              </button>
              <button
                type="button"
                onClick={() => openReportPage('privacy', report.tabId)}
                className="flex items-center justify-center gap-1.5 rounded-xl border border-[#24375C] bg-[#131F36] px-3 py-2.5 text-xs font-semibold text-slate-200 transition hover:border-emerald-500/40 hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
              >
                <Eye className="h-3.5 w-3.5 text-emerald-400" />
                {t('popup.privacyShort')}
              </button>
            </div>
          </>
        )}
      </main>

      {/* Footer */}
      <footer className="flex items-center justify-between border-t border-[#1B2A47] bg-[#0E172A] px-4 py-2 text-[10px] text-slate-400">
        <span className="inline-flex items-center gap-1">
          <Clock className="h-3 w-3 text-slate-500" />
          {report
            ? t('popup.lastScan', { time: formatScanTime(report.scannedAt) })
            : t('popup.waitingForScan')}
        </span>
        <span className="text-emerald-400/80">{t('popup.inMemoryOnly')}</span>
      </footer>
    </div>
  );
};
