import React, { useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Cookie,
  ExternalLink,
  Eye,
  FileCheck2,
  FileX2,
  Globe,
  Info,
  Layers,
  Shield,
  ShieldCheck,
} from 'lucide-react';
import type { TranslationKey, TranslationParams } from '@/i18n';
import { useI18n } from '@/i18n/I18nContext';
import { useSettings } from '@/ui/hooks/useSettings';
import { WADJET_DNR_RULESET_VERSION } from '@/shared/constants';
import { sanitizeSafeHttpUrl } from '@/shared/message-validation';
import type {
  CookieCategory,
  SiteScanReport,
  ThirdPartyCategory,
  TrackerCategory,
} from '@/shared/types';

interface PrivacyDashboardViewProps {
  report: SiteScanReport;
}

type TranslateFn = (key: TranslationKey, params?: TranslationParams) => string;

function getTrackerCategoryLabel(category: TrackerCategory | 'all', t: TranslateFn): string {
  switch (category) {
    case 'all':
      return t('privacy.allTrackers');
    case 'advertising':
      return t('privacy.advertising');
    case 'analytics':
      return t('privacy.analytics');
    case 'session_replay':
      return t('privacy.sessionReplay');
    case 'fingerprinting':
      return t('privacy.fingerprinting');
    case 'social_tracker':
      return t('privacy.socialTrackers');
    case 'tag_manager':
      return t('privacy.tagManagers');
    case 'error_telemetry':
      return t('privacy.errorTelemetry');
  }
}

function getThirdPartyBadge(
  category: ThirdPartyCategory,
  t: TranslateFn
): { label: string; cls: string } {
  switch (category) {
    case 'advertising':
      return {
        label: t('privacy.advertising'),
        cls: 'bg-red-500/15 text-red-300 border-red-500/35',
      };
    case 'session_replay':
      return {
        label: t('privacy.sessionReplay'),
        cls: 'bg-amber-500/20 text-amber-200 border-amber-500/40',
      };
    case 'tracker':
      return {
        label: t('privacy.tracker'),
        cls: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
      };
    case 'analytics':
      return {
        label: t('privacy.analytics'),
        cls: 'bg-sky-500/15 text-sky-300 border-sky-500/35',
      };
    case 'cdn_infrastructure':
      return {
        label: t('privacy.cdn'),
        cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35',
      };
    case 'font_provider':
      return {
        label: t('privacy.fontProvider'),
        cls: 'bg-teal-500/15 text-teal-300 border-teal-500/35',
      };
    case 'payment_processor':
      return {
        label: t('privacy.paymentProcessor'),
        cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35',
      };
    case 'auth_service':
      return {
        label: t('privacy.authService'),
        cls: 'bg-violet-500/15 text-violet-300 border-violet-500/35',
      };
    case 'functional_embed':
      return {
        label: t('privacy.functionalEmbed'),
        cls: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/35',
      };
    case 'unclassified':
      return {
        label: t('privacy.externalHost'),
        cls: 'bg-slate-800 text-slate-300 border-slate-700',
      };
  }
}

function getCookieCategoryBadge(
  category: CookieCategory,
  t: TranslateFn
): { label: string; cls: string } {
  switch (category) {
    case 'advertising':
      return {
        label: t('privacy.advertising'),
        cls: 'bg-red-500/15 text-red-300 border-red-500/35',
      };
    case 'session_replay':
      return {
        label: t('privacy.sessionReplay'),
        cls: 'bg-amber-500/20 text-amber-200 border-amber-500/40',
      };
    case 'social':
      return {
        label: t('privacy.social'),
        cls: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
      };
    case 'analytics':
      return {
        label: t('privacy.analytics'),
        cls: 'bg-sky-500/15 text-sky-300 border-sky-500/35',
      };
    case 'functional':
      return {
        label: t('privacy.functional'),
        cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35',
      };
    case 'unclassified':
      return {
        label: t('privacy.siteCookie'),
        cls: 'bg-slate-800 text-slate-300 border-slate-700',
      };
  }
}

const DnrStatusBanner: React.FC<{
  dnrActive: boolean;
  saving: boolean;
  onToggle: () => void;
}> = ({ dnrActive, saving, onToggle }) => {
  const { t } = useI18n();
  return (
    <section className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-4">
      <div className="flex items-start gap-3">
        <div
          className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border ${
            dnrActive
              ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-400'
              : 'border-[#24375C] bg-[#0D1627] text-slate-400'
          }`}
        >
          <Shield className="h-5 w-5" />
        </div>
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-sm font-bold text-white">
              {t('privacy.dnrHeading', { version: WADJET_DNR_RULESET_VERSION })}
            </h2>
            <span
              className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase ${
                dnrActive
                  ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                  : 'border-slate-700 bg-slate-800 text-slate-300'
              }`}
            >
              {dnrActive ? t('privacy.dnrActiveBadge') : t('privacy.dnrDisabledBadge')}
            </span>
          </div>
          <p className="mt-1 text-xs text-slate-400">
            {dnrActive ? t('privacy.dnrActiveDesc') : t('privacy.dnrDisabledDesc')}
          </p>
        </div>
      </div>
      <button
        type="button"
        disabled={saving}
        onClick={onToggle}
        className={`rounded-xl px-4 py-2 text-xs font-semibold transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 disabled:opacity-50 ${
          dnrActive
            ? 'border border-amber-500/40 bg-amber-500/10 text-amber-200 hover:bg-amber-500/20'
            : 'bg-emerald-600 text-white hover:bg-emerald-500'
        }`}
      >
        {dnrActive ? t('privacy.dnrDisableBtn') : t('privacy.dnrEnableBtn')}
      </button>
    </section>
  );
};

const PrivacyPolicyInsightsCard: React.FC<{
  privacyPolicy: SiteScanReport['privacy']['privacyPolicy'];
}> = ({ privacyPolicy }) => {
  const { t } = useI18n();
  const primary =
    privacyPolicy.links.find((l) => l.type === 'privacy_policy' && l.isHttps) ??
    privacyPolicy.links.find((l) => l.type === 'privacy_policy');
  let localizedSummary: string;
  if (primary) {
    if (!primary.isHttps) {
      localizedSummary = t('privacy.policySummaryHttp');
    } else if (!primary.isSameSite) {
      localizedSummary = privacyPolicy.hasOptOutLink
        ? t('privacy.policySummaryExternalOptOut')
        : t('privacy.policySummaryExternal');
    } else {
      localizedSummary = privacyPolicy.hasOptOutLink
        ? t('privacy.policySummarySameSiteOptOut')
        : t('privacy.policySummarySameSite');
    }
  } else {
    localizedSummary = t('privacy.policySummaryMissing');
  }
  return (
    <section className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-5">
      <div className="flex items-center gap-2 border-b border-[#1A2742] pb-3">
        <FileCheck2 className="h-5 w-5 text-emerald-400" />
        <h2 className="text-base font-bold text-white">{t('privacy.policyHeading')}</h2>
      </div>

      <p className="mt-3 text-xs leading-relaxed text-slate-300">{localizedSummary}</p>

      <div className="mt-3 flex flex-wrap gap-2 text-[11px]">
        <span
          className={`rounded-md border px-2 py-1 font-medium ${
            privacyPolicy.found
              ? 'border-emerald-500/35 bg-emerald-500/15 text-emerald-300'
              : 'border-amber-500/35 bg-amber-500/15 text-amber-300'
          }`}
        >
          {t('privacy.policyLabel')}{' '}
          {privacyPolicy.found ? t('privacy.detected') : t('privacy.notDetected')}
        </span>
        <span
          className={`rounded-md border px-2 py-1 font-medium ${
            privacyPolicy.hasCookieControlsLink
              ? 'border-emerald-500/35 bg-emerald-500/15 text-emerald-300'
              : 'border-slate-700 bg-slate-800 text-slate-400'
          }`}
        >
          {t('privacy.cookiePolicyLabel')}{' '}
          {privacyPolicy.hasCookieControlsLink ? t('privacy.detected') : t('privacy.notFound')}
        </span>
        <span
          className={`rounded-md border px-2 py-1 font-medium ${
            privacyPolicy.hasOptOutLink
              ? 'border-emerald-500/35 bg-emerald-500/15 text-emerald-300'
              : 'border-slate-700 bg-slate-800 text-slate-400'
          }`}
        >
          {t('privacy.optOutLabel')}{' '}
          {privacyPolicy.hasOptOutLink ? t('privacy.detected') : t('privacy.notFound')}
        </span>
      </div>

      {privacyPolicy.links.length > 0 && (
        <div className="mt-4 space-y-2">
          {privacyPolicy.links.map((link) => {
            const safeHref = sanitizeSafeHttpUrl(link.href);
            if (!safeHref) return null;
            return (
              <a
                key={safeHref}
                href={safeHref}
                target="_blank"
                rel="noopener noreferrer"
                className="flex items-center justify-between gap-2 rounded-xl border border-[#1A2742] bg-[#0D1627] px-3.5 py-2.5 text-xs transition hover:border-emerald-500/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
              >
                <div className="min-w-0">
                  <div className="truncate font-semibold text-slate-100">{link.text}</div>
                  <div className="truncate font-mono text-[10px] text-slate-400">{safeHref}</div>
                </div>
                <div className="flex shrink-0 items-center gap-1.5">
                  <span
                    className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${
                      link.isHttps
                        ? 'bg-emerald-500/15 text-emerald-300'
                        : 'bg-red-500/20 text-red-300'
                    }`}
                  >
                    {link.isHttps ? 'HTTPS' : 'HTTP'}
                  </span>
                  <ExternalLink className="h-3.5 w-3.5 text-slate-400" />
                </div>
              </a>
            );
          })}
        </div>
      )}
    </section>
  );
};

export const PrivacyDashboardView: React.FC<PrivacyDashboardViewProps> = ({ report }) => {
  const { t } = useI18n();
  const { privacy } = report;
  const { settings, update, saving } = useSettings();
  const [selectedCategory, setSelectedCategory] = useState<TrackerCategory | 'all'>('all');

  const dnrActive = settings.enableDnrTrackerBlocking;

  const filteredTrackers = useMemo(() => {
    if (selectedCategory === 'all') return privacy.trackers;
    return privacy.trackers.filter((tr) => tr.category === selectedCategory);
  }, [privacy.trackers, selectedCategory]);

  const requestTypeEntries = useMemo(() => {
    return Object.entries(privacy.requestsByType).sort((a, b) => b[1] - a[1]);
  }, [privacy.requestsByType]);

  const maxRequestCount = Math.max(1, ...requestTypeEntries.map(([, count]) => count));

  const displayedCookies =
    privacy.accessibleCookies && privacy.accessibleCookies.length > 0
      ? privacy.accessibleCookies
      : privacy.trackingCookies;

  return (
    <div className="space-y-6">
      {/* DNR Tracker Blocking Status Banner */}
      <DnrStatusBanner
        dnrActive={dnrActive}
        saving={saving}
        onToggle={() => update({ enableDnrTrackerBlocking: !dnrActive })}
      />

      {/* Top Privacy Metrics */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
        <div className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>{t('privacy.statTrackers')}</span>
            <Eye className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-white">{privacy.trackerCount}</div>
          <div className="mt-0.5 text-[11px] text-slate-500">{t('privacy.knownVendorsSub')}</div>
        </div>

        <div className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>{t('privacy.statThirdParty')}</span>
            <Globe className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-white">
            {privacy.thirdPartyServices.length}
          </div>
          <div className="mt-0.5 text-[11px] text-slate-500">
            {t('privacy.categorizedRolesSub')}
          </div>
        </div>

        <div className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>{t('privacy.statExternalRequests')}</span>
            <Activity className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-white">{privacy.totalExternalRequests}</div>
          <div className="mt-0.5 text-[11px] text-slate-500">
            {t('privacy.crossSiteResourcesSub')}
          </div>
        </div>

        <div className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>{t('privacy.statTrackingCookies')}</span>
            <Cookie className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-white">{privacy.trackingCookies.length}</div>
          <div className="mt-0.5 text-[11px] text-slate-500">
            {t('privacy.ofAccessibleNames', { count: privacy.accessibleCookieCount })}
          </div>
        </div>

        <div className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>{t('privacy.statPrivacyPolicy')}</span>
            {privacy.privacyPolicy.found ? (
              <FileCheck2 className="h-4 w-4 text-emerald-400" />
            ) : (
              <FileX2 className="h-4 w-4 text-amber-400" />
            )}
          </div>
          <div
            className={`mt-2 text-xl font-bold ${
              privacy.privacyPolicy.found ? 'text-emerald-400' : 'text-amber-400'
            }`}
          >
            {privacy.privacyPolicy.found ? t('privacy.available') : t('privacy.notFound')}
          </div>
          <div className="mt-0.5 text-[11px] text-slate-500">
            {privacy.privacyPolicy.hasOptOutLink
              ? t('privacy.optOutPresent')
              : t('privacy.checkedVisibleLinks')}
          </div>
        </div>
      </div>

      {/* Trackers Detected Table with Category Filter */}
      <section className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-5">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1A2742] pb-3.5">
          <div>
            <h2 className="text-base font-bold text-white">{t('privacy.trackersHeading')}</h2>
            <p className="text-xs text-slate-400">{t('privacy.trackersSubtitle')}</p>
          </div>
          <fieldset
            className="flex flex-wrap gap-1.5 border-0 p-0"
            aria-label={t('privacy.filterTrackersAria')}
          >
            {(
              [
                'all',
                'advertising',
                'analytics',
                'session_replay',
                'social_tracker',
                'fingerprinting',
                'tag_manager',
                'error_telemetry',
              ] as const
            ).map((cat) => (
              <button
                key={cat}
                type="button"
                aria-pressed={selectedCategory === cat}
                onClick={() => setSelectedCategory(cat)}
                className={`rounded-lg px-2.5 py-1 text-[11px] font-medium transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 ${
                  selectedCategory === cat
                    ? 'bg-emerald-600 text-white'
                    : 'border border-[#24375C] bg-[#0D1627] text-slate-300 hover:border-emerald-500/40'
                }`}
              >
                {getTrackerCategoryLabel(cat, t)}
              </button>
            ))}
          </fieldset>
        </div>

        {filteredTrackers.length === 0 ? (
          <div className="mt-4 flex items-center gap-2.5 rounded-xl border border-emerald-500/25 bg-emerald-950/15 p-4 text-xs text-emerald-200">
            <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-400" />
            <span>
              {privacy.trackerCount === 0
                ? t('privacy.noTrackersObserved')
                : t('privacy.noTrackersCategory')}
            </span>
          </div>
        ) : (
          <div className="mt-4 overflow-x-auto rounded-xl border border-[#1A2742]">
            <table className="w-full text-start text-xs">
              <thead className="bg-[#0D1627] text-[11px] uppercase text-slate-400">
                <tr>
                  <th className="px-3.5 py-2.5">{t('privacy.colTrackerVendor')}</th>
                  <th className="px-3.5 py-2.5">{t('privacy.colCategory')}</th>
                  <th className="px-3.5 py-2.5">{t('privacy.colRequests')}</th>
                  <th className="px-3.5 py-2.5">{t('privacy.colImplication')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1A2742]">
                {filteredTrackers.map((tr) => (
                  <tr key={tr.id} className="bg-[#111B2E]">
                    <td className="px-3.5 py-3">
                      <div className="font-semibold text-white">{tr.name}</div>
                      <div dir="ltr" className="font-mono text-[11px] text-slate-400">
                        {tr.domain}
                      </div>
                    </td>
                    <td className="px-3.5 py-3">
                      <span className="rounded-md border border-[#26385B] bg-[#0D1627] px-2 py-0.5 text-[10px] font-semibold uppercase text-slate-200">
                        {getTrackerCategoryLabel(tr.category, t)}
                      </span>
                    </td>
                    <td className="px-3.5 py-3 font-mono text-slate-200">
                      {tr.requestCount}{' '}
                      <span className="text-[10px] text-slate-500">
                        ({tr.resourceTypes.join(', ')})
                      </span>
                    </td>
                    <td className="px-3.5 py-3 text-slate-300">{tr.privacyImplication}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Third-Party Services + External Requests Breakdown */}
      <div className="grid gap-6 lg:grid-cols-3">
        <section className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-5 lg:col-span-2">
          <div className="flex items-center gap-2 border-b border-[#1A2742] pb-3">
            <Layers className="h-5 w-5 text-emerald-400" />
            <div>
              <h2 className="text-base font-bold text-white">{t('privacy.thirdPartyHeading')}</h2>
              <p className="text-xs text-slate-400">{t('privacy.thirdPartySubtitle')}</p>
            </div>
          </div>

          {privacy.thirdPartyServices.length === 0 ? (
            <p className="mt-4 text-xs text-slate-400">{t('privacy.noThirdPartyDetailed')}</p>
          ) : (
            <div className="mt-4 max-h-96 space-y-2.5 overflow-y-auto pe-1">
              {privacy.thirdPartyServices.map((svc) => {
                const badge = getThirdPartyBadge(svc.category, t);
                return (
                  <div
                    key={`${svc.domain}-${svc.category}`}
                    className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <span className="text-xs font-semibold text-white">{svc.serviceName}</span>
                        <span dir="ltr" className="ms-2 font-mono text-[11px] text-slate-400">
                          {svc.domain}
                        </span>
                      </div>
                      <div className="flex items-center gap-2">
                        <span className="text-[11px] text-slate-400">
                          {t('privacy.reqCount', { count: svc.requestCount })}
                        </span>
                        <span
                          className={`rounded-md border px-2 py-0.5 text-[10px] font-semibold ${badge.cls}`}
                        >
                          {badge.label}
                        </span>
                      </div>
                    </div>
                    <p className="mt-1.5 text-[11px] leading-relaxed text-slate-400">
                      {svc.explanation}
                    </p>
                  </div>
                );
              })}
            </div>
          )}
        </section>

        {/* External Requests Breakdown + Data-Sharing Indicators */}
        <div className="space-y-6">
          <section className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-5">
            <h2 className="text-sm font-bold text-white">{t('privacy.requestsByTypeHeading')}</h2>
            {requestTypeEntries.length === 0 ? (
              <p className="mt-3 text-xs text-slate-400">{t('privacy.noExternalRequests')}</p>
            ) : (
              <div className="mt-3 space-y-2.5">
                {requestTypeEntries.map(([type, count]) => (
                  <div key={type}>
                    <div className="flex justify-between text-xs">
                      <span className="font-mono text-slate-300">{type}</span>
                      <span className="font-semibold text-white">{count}</span>
                    </div>
                    <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-[#1C2A45]">
                      <div
                        className="h-full rounded-full bg-emerald-500"
                        style={{ width: `${Math.round((count / maxRequestCount) * 100)}%` }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-5">
            <h2 className="text-sm font-bold text-white">{t('privacy.dataSharingHeading')}</h2>
            {privacy.dataSharingIndicators.length === 0 ? (
              <p className="mt-3 text-xs text-emerald-300">{t('privacy.noDataSharing')}</p>
            ) : (
              <ul className="mt-3 space-y-2">
                {privacy.dataSharingIndicators.map((indicator) => (
                  <li
                    key={indicator}
                    className="flex items-start gap-2 rounded-lg border border-amber-500/25 bg-amber-950/15 p-2.5 text-xs text-amber-100"
                  >
                    <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
                    <span>{indicator}</span>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>
      </div>

      {/* Cookies (Names & Categories Only) & Privacy Policy Insights */}
      <div className="grid gap-6 lg:grid-cols-2">
        <section className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-5">
          <div className="flex items-center gap-2 border-b border-[#1A2742] pb-3">
            <Cookie className="h-5 w-5 text-emerald-400" />
            <h2 className="text-base font-bold text-white">{t('privacy.cookiesHeading')}</h2>
          </div>

          <div className="mt-3 flex items-start gap-2 rounded-xl border border-[#24375C] bg-[#0D1627] p-3 text-[11px] text-slate-300">
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
            <span>{t('privacy.httpOnlyNote')}</span>
          </div>

          {displayedCookies.length === 0 ? (
            <p className="mt-3 text-xs text-slate-400">{t('privacy.noCookiesDetailed')}</p>
          ) : (
            <div className="mt-3 max-h-72 space-y-2 overflow-y-auto pe-1">
              {displayedCookies.map((c) => {
                const catBadge = getCookieCategoryBadge(c.category ?? 'unclassified', t);
                return (
                  <div
                    key={c.name}
                    className="rounded-xl border border-[#1A2742] bg-[#0D1627] p-3 text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span
                        dir="ltr"
                        className={`font-mono font-semibold ${c.isKnownTracker ? 'text-amber-300' : 'text-slate-200'}`}
                      >
                        {c.name}
                      </span>
                      <div className="flex items-center gap-1.5">
                        {c.trackerVendor && (
                          <span className="rounded bg-slate-800 px-2 py-0.5 text-[10px] font-medium text-slate-200">
                            {c.trackerVendor}
                          </span>
                        )}
                        <span
                          className={`rounded-md border px-2 py-0.5 text-[10px] font-semibold ${catBadge.cls}`}
                        >
                          {catBadge.label}
                        </span>
                      </div>
                    </div>
                    <p className="mt-1 text-[11px] text-slate-400">{c.purpose}</p>
                  </div>
                );
              })}
            </div>
          )}
        </section>

        <PrivacyPolicyInsightsCard privacyPolicy={privacy.privacyPolicy} />
      </div>
    </div>
  );
};
