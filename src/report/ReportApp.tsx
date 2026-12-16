import React, { useEffect, useMemo, useState } from 'react';
import { Eye, FileText, Globe, RefreshCw, Settings, ShieldCheck } from 'lucide-react';
import type { TranslationKey, TranslationParams } from '@/i18n';
import { useI18n } from '@/i18n/I18nContext';
import { WadjetLogo } from '@/ui/components/WadjetLogo';
import { useTabScan } from '@/ui/hooks/useTabScan';
import { DetailedReportView } from '@/report/DetailedReportView';
import { PrivacyDashboardView } from '@/report/PrivacyDashboardView';
import { SettingsView } from '@/settings/SettingsView';

type ActiveView = 'report' | 'privacy' | 'settings';

function parseQuery(): {
  view: ActiveView;
  tabId?: number;
  section?: string;
  warningToken?: string;
} {
  const params = new URLSearchParams(window.location.search);
  const rawView = params.get('view');
  const view: ActiveView = rawView === 'privacy' || rawView === 'settings' ? rawView : 'report';
  const rawTabId = params.get('tabId');
  const parsedTabId = rawTabId ? Number(rawTabId) : undefined;
  const tabId =
    parsedTabId !== undefined && Number.isInteger(parsedTabId) && parsedTabId >= 0
      ? parsedTabId
      : undefined;
  const section = params.get('section') ?? undefined;
  const rawToken = params.get('warningToken') ?? undefined;
  const warningToken = rawToken && /^[a-zA-Z0-9_-]{8,128}$/.test(rawToken) ? rawToken : undefined;
  return { view, tabId, section, warningToken };
}

import type { SiteScanReport } from '@/shared/types';

function renderReportBody(params: {
  activeView: ActiveView;
  loading: boolean;
  error: string | null;
  report: SiteScanReport | null;
  initialSection?: string;
  switchView: (next: ActiveView) => void;
  t: (key: TranslationKey, params?: TranslationParams) => string;
}): React.ReactNode {
  const { activeView, loading, error, report, initialSection, switchView, t } = params;
  if (activeView === 'settings') {
    return <SettingsView />;
  }
  if (loading) {
    return (
      <div
        role="status"
        aria-live="polite"
        className="flex flex-col items-center justify-center rounded-2xl border border-[#1E2D4A] bg-[#111B2E] py-16 text-center"
      >
        <RefreshCw className="h-7 w-7 animate-spin text-emerald-400" />
        <p className="mt-3 text-sm font-medium text-slate-200">{t('report.generating')}</p>
        <p className="mt-1 text-xs text-slate-500">{t('report.volatileNote')}</p>
      </div>
    );
  }
  if (error) {
    return (
      <div
        role="alert"
        className="rounded-2xl border border-red-500/35 bg-red-950/20 p-6 text-sm text-red-200"
      >
        {error}
      </div>
    );
  }
  if (!report || report.status === 'unsupported') {
    return (
      <div className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-10 text-center">
        <ShieldCheck className="mx-auto h-10 w-10 text-slate-400" />
        <h2 className="mt-3 text-base font-bold text-white">{t('report.noActiveScanTitle')}</h2>
        <p className="mx-auto mt-1.5 max-w-md text-xs leading-relaxed text-slate-400">
          {t('report.noActiveScanBody')}
        </p>
      </div>
    );
  }
  if (activeView === 'privacy') {
    return <PrivacyDashboardView report={report} />;
  }
  return (
    <DetailedReportView
      report={report}
      initialSection={initialSection}
      onOpenPrivacyDashboard={() => switchView('privacy')}
      onOpenSettings={() => switchView('settings')}
    />
  );
}

export const ReportApp: React.FC = () => {
  const { t } = useI18n();

  useEffect(() => {
    document.title = `${t('app.name')} — ${t('report.title')}`;
  }, [t]);
  const initial = useMemo(() => parseQuery(), []);
  const [activeView, setActiveView] = useState<ActiveView>(initial.view);
  const { report, loading, rescanning, error, rescan } = useTabScan(
    initial.tabId,
    initial.warningToken
  );

  const switchView = (next: ActiveView) => {
    setActiveView(next);
    const params = new URLSearchParams(window.location.search);
    params.set('view', next);
    params.delete('section');
    window.history.replaceState(null, '', `?${params.toString()}`);
  };

  return (
    <div className="min-h-screen bg-[#0B1221] text-slate-100">
      {/* Persistent Top Navigation */}
      <header className="sticky top-0 z-20 border-b border-[#1B2A47] bg-[#0E172A]/95 backdrop-blur">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-6 py-3.5">
          <div className="flex items-center gap-3">
            <WadjetLogo size={36} />
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-lg font-bold tracking-tight text-white">{t('app.name')}</h1>
                <span className="rounded bg-emerald-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-emerald-300">
                  {t('app.tagline')}
                </span>
              </div>
              {report?.urlInfo.hostname && (
                <div className="mt-0.5 flex items-center gap-1.5 text-xs text-slate-400">
                  <Globe className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                  <span dir="ltr" className="font-mono text-slate-200">
                    {report.urlInfo.hostname}
                  </span>
                  {report.urlInfo.decodedHostname !== report.urlInfo.hostname && (
                    <span dir="ltr" className="text-[11px] text-amber-300">
                      ({report.urlInfo.decodedHostname})
                    </span>
                  )}
                </div>
              )}
            </div>
          </div>

          <nav className="flex items-center gap-1.5" aria-label={t('report.navAriaLabel')}>
            <button
              type="button"
              aria-current={activeView === 'report' ? 'page' : undefined}
              onClick={() => switchView('report')}
              className={`inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-semibold transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 ${
                activeView === 'report'
                  ? 'bg-emerald-600 text-white'
                  : 'border border-[#1E2D4A] bg-[#131F36] text-slate-300 hover:border-emerald-500/40 hover:text-white'
              }`}
            >
              <FileText className="h-3.5 w-3.5" />
              {t('report.tabOverview')}
            </button>
            <button
              type="button"
              aria-current={activeView === 'privacy' ? 'page' : undefined}
              onClick={() => switchView('privacy')}
              className={`inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-semibold transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 ${
                activeView === 'privacy'
                  ? 'bg-emerald-600 text-white'
                  : 'border border-[#1E2D4A] bg-[#131F36] text-slate-300 hover:border-emerald-500/40 hover:text-white'
              }`}
            >
              <Eye className="h-3.5 w-3.5" />
              {t('report.tabPrivacy')}
            </button>
            <button
              type="button"
              aria-current={activeView === 'settings' ? 'page' : undefined}
              onClick={() => switchView('settings')}
              className={`inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-semibold transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 ${
                activeView === 'settings'
                  ? 'bg-emerald-600 text-white'
                  : 'border border-[#1E2D4A] bg-[#131F36] text-slate-300 hover:border-emerald-500/40 hover:text-white'
              }`}
            >
              <Settings className="h-3.5 w-3.5" />
              {t('report.tabSettings')}
            </button>

            {activeView !== 'settings' && !initial.warningToken && (
              <button
                type="button"
                onClick={() => rescan()}
                disabled={loading || rescanning}
                title={t('common.rescan')}
                className="ms-1 inline-flex items-center gap-1.5 rounded-xl border border-[#24375C] bg-[#0D1627] px-3 py-2 text-xs font-semibold text-slate-200 transition hover:border-emerald-500/40 hover:text-emerald-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 disabled:opacity-50"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${rescanning ? 'animate-spin' : ''}`} />
                {t('common.rescan')}
              </button>
            )}
          </nav>
        </div>
      </header>

      {/* Active View Body */}
      <main className="mx-auto max-w-6xl px-6 py-6">
        {renderReportBody({
          activeView,
          loading,
          error,
          report,
          initialSection: initial.section,
          switchView,
          t,
        })}
      </main>
    </div>
  );
};
