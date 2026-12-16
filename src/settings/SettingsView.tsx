import React, { useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  Eye,
  EyeOff,
  Globe,
  Info,
  Key,
  Languages,
  Lock,
  RotateCcw,
  Shield,
  ShieldCheck,
  Trash2,
  WifiOff,
} from 'lucide-react';
import { type LanguageSetting } from '@/i18n';
import { useI18n } from '@/i18n/I18nContext';
import { LanguageDropdown } from '@/ui/components/LanguageDropdown';
import { useSettings } from '@/ui/hooks/useSettings';
import { WADJET_DNR_RULESET_VERSION, WADJET_VERSION } from '@/shared/constants';

interface ToggleRowProps {
  label: string;
  description: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
  badge?: string;
}

const ToggleRow: React.FC<ToggleRowProps> = ({ label, description, checked, onChange, badge }) => (
  <div className="flex items-start justify-between gap-4 border-b border-[#1A2742] py-3.5 last:border-b-0">
    <div className="min-w-0 flex-1">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm font-semibold text-slate-100">{label}</span>
        {badge && (
          <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-medium text-emerald-300">
            {badge}
          </span>
        )}
      </div>
      <p className="mt-0.5 text-xs leading-relaxed text-slate-400">{description}</p>
    </div>
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      onClick={() => onChange(!checked)}
      className={`relative mt-0.5 inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full border transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 ${
        checked ? 'border-emerald-400/50 bg-emerald-600' : 'border-[#2A3D63] bg-[#0B1221]'
      }`}
    >
      <span
        className={`inline-block h-4 w-4 transform rounded-full bg-white shadow transition ${
          checked ? 'translate-x-5 rtl:-translate-x-5' : 'translate-x-1 rtl:-translate-x-1'
        }`}
      />
    </button>
  </div>
);

export const SettingsView: React.FC = () => {
  const { t, setLanguage } = useI18n();
  const { settings, loading, saving, statusMessage, update, reset, clearTempData } = useSettings();

  const [sbDraft, setSbDraft] = useState<string | null>(null);
  const [uhDraft, setUhDraft] = useState<string | null>(null);
  const [showSbKey, setShowSbKey] = useState(false);
  const [showUhKey, setShowUhKey] = useState(false);

  const sbKeyInput = sbDraft ?? settings.safeBrowsingApiKey;
  const uhKeyInput = uhDraft ?? settings.urlhausAuthKey;

  const isLocalOnlyMode =
    !settings.enableRdapLookup &&
    !settings.enableUrlhausLookup &&
    !settings.enableSafeBrowsingLookup;

  const enforceLocalOnlyMode = async () => {
    await update({
      enableRdapLookup: false,
      enableUrlhausLookup: false,
      enableSafeBrowsingLookup: false,
    });
  };

  if (loading) {
    return (
      <div
        role="status"
        aria-live="polite"
        className="rounded-xl border border-[#1E2D4A] bg-[#111B2E] p-8 text-center text-sm text-slate-400"
      >
        {t('common.loading')}
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {statusMessage && (
        <div
          role="status"
          aria-live="polite"
          className="flex items-center gap-2 rounded-xl border border-emerald-500/35 bg-emerald-950/30 px-4 py-3 text-xs font-medium text-emerald-200"
        >
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
          <span>{statusMessage}</span>
        </div>
      )}

      {/* Language & Display */}
      <section className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-5">
        <div className="mb-3 flex items-center gap-2">
          <Languages className="h-4 w-4 text-emerald-400" />
          <h2 className="text-sm font-bold uppercase tracking-wider text-slate-200">
            {t('settings.languageSection')}
          </h2>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="min-w-0 flex-1">
            <label
              htmlFor="wadjet-language-select"
              className="text-sm font-semibold text-slate-100"
            >
              {t('settings.languageLabel')}
            </label>
            <p className="mt-0.5 text-xs leading-relaxed text-slate-400">
              {t('settings.languageDesc')}
            </p>
          </div>
          <LanguageDropdown
            value={settings.language}
            disabled={saving}
            onChange={(next: LanguageSetting) => {
              void setLanguage(next);
              void update({ language: next });
            }}
          />
        </div>
      </section>

      {/* Local-Only Mode Banner */}
      <section className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <div
              className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border ${
                isLocalOnlyMode
                  ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-400'
                  : 'border-amber-500/40 bg-amber-500/15 text-amber-300'
              }`}
            >
              <WifiOff className="h-5 w-5" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-base font-bold text-white">{t('settings.localOnlyTitle')}</h2>
                <span
                  className={`rounded-full border px-2.5 py-0.5 text-[10px] font-semibold uppercase ${
                    isLocalOnlyMode
                      ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                      : 'border-amber-500/40 bg-amber-500/15 text-amber-200'
                  }`}
                >
                  {isLocalOnlyMode
                    ? t('settings.localOnlyActive')
                    : t('settings.localOnlyExternal')}
                </span>
              </div>
              <p className="mt-1 text-xs leading-relaxed text-slate-400">
                {isLocalOnlyMode
                  ? t('settings.localOnlyActiveDesc')
                  : t('settings.localOnlyExternalDesc')}
              </p>
            </div>
          </div>
          {!isLocalOnlyMode && (
            <button
              type="button"
              disabled={saving}
              onClick={enforceLocalOnlyMode}
              className="rounded-xl bg-emerald-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-emerald-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 disabled:opacity-50"
            >
              {t('settings.enforceLocalOnly')}
            </button>
          )}
        </div>
      </section>

      {/* Protection Preferences */}
      <section className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-5">
        <div className="flex items-center gap-2.5 border-b border-[#1A2742] pb-3.5">
          <Shield className="h-5 w-5 text-emerald-400" />
          <div>
            <h2 className="text-base font-bold text-white">{t('settings.protectionSection')}</h2>
            <p className="text-xs text-slate-400">{t('settings.protectionSubtitle')}</p>
          </div>
        </div>

        <div className="divide-y divide-[#1A2742]">
          <ToggleRow
            label={t('settings.autoScan')}
            description={t('settings.autoScanDesc')}
            checked={settings.autoScan}
            onChange={(val) => update({ autoScan: val })}
          />
          <ToggleRow
            label={t('settings.sensitiveFormWarnings')}
            description={t('settings.sensitiveFormWarningsDesc')}
            checked={settings.sensitiveFormWarnings}
            onChange={(val) => update({ sensitiveFormWarnings: val })}
            badge={t('settings.badgeZeroCapture')}
          />
          <ToggleRow
            label={t('settings.showWarningInterstitial')}
            description={t('settings.showWarningInterstitialDesc')}
            checked={settings.showWarningInterstitial}
            onChange={(val) => update({ showWarningInterstitial: val })}
          />
          <ToggleRow
            label={t('settings.highRiskNotifications')}
            description={t('settings.highRiskNotificationsDesc')}
            checked={settings.highRiskNotifications}
            onChange={(val) => update({ highRiskNotifications: val })}
          />
          <ToggleRow
            label={t('settings.trackerNotifications')}
            description={t('settings.trackerNotificationsDesc')}
            checked={settings.trackerNotifications}
            onChange={(val) => update({ trackerNotifications: val })}
          />

          {settings.trackerNotifications && (
            <div className="flex flex-wrap items-center justify-between gap-3 py-3.5 ps-4">
              <div>
                <label htmlFor="tracker-threshold" className="text-xs font-semibold text-slate-200">
                  {t('settings.trackerThreshold')}
                </label>
                <p className="text-[11px] text-slate-400">
                  {t('settings.trackerNotificationsDesc')}
                </p>
              </div>
              <div className="flex items-center gap-2">
                <input
                  id="tracker-threshold"
                  type="number"
                  min={1}
                  max={100}
                  value={settings.trackerNotificationThreshold}
                  onChange={(e) => {
                    const num = Number(e.target.value);
                    if (Number.isFinite(num) && num >= 1 && num <= 100) {
                      void update({ trackerNotificationThreshold: num });
                    }
                  }}
                  className="w-20 rounded-lg border border-[#24375C] bg-[#0B1221] px-2.5 py-1.5 text-center text-xs font-semibold text-white focus:border-emerald-500 focus:outline-none"
                />
                <span className="text-xs text-slate-400">{t('settings.trackersUnit')}</span>
              </div>
            </div>
          )}

          <ToggleRow
            label={`${t('settings.dnrBlocking')} (v${WADJET_DNR_RULESET_VERSION})`}
            description={t('settings.dnrBlockingDesc')}
            checked={settings.enableDnrTrackerBlocking}
            onChange={(val) => update({ enableDnrTrackerBlocking: val })}
            badge={t('settings.badgeOptInDnr')}
          />
        </div>
      </section>

      {/* Optional External Threat Intelligence */}
      <section className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-5">
        <div className="flex items-center gap-2.5 border-b border-[#1A2742] pb-3.5">
          <Globe className="h-5 w-5 text-emerald-400" />
          <div>
            <h2 className="text-base font-bold text-white">{t('settings.threatIntelSection')}</h2>
            <p className="text-xs text-slate-400">{t('settings.threatIntelNote')}</p>
          </div>
        </div>

        <div className="mt-4 space-y-4">
          {/* RDAP */}
          <div className="rounded-xl border border-[#1E2D4A] bg-[#0D1627] p-4">
            <ToggleRow
              label={t('settings.enableRdap')}
              description={t('settings.enableRdapDesc')}
              checked={settings.enableRdapLookup}
              onChange={(val) => update({ enableRdapLookup: val })}
            />
            <p className="mt-2 text-[11px] text-slate-400">
              <span className="font-semibold text-slate-300">{t('settings.dataSentLabel')}</span>{' '}
              <code className="text-emerald-300">example.com</code> →{' '}
              <code className="text-slate-300">rdap.org</code>
            </p>
          </div>

          {/* URLhaus */}
          <div className="rounded-xl border border-[#1E2D4A] bg-[#0D1627] p-4">
            <ToggleRow
              label={t('settings.enableUrlhaus')}
              description={t('settings.enableUrlhausDesc')}
              checked={settings.enableUrlhausLookup}
              onChange={(val) => update({ enableUrlhausLookup: val })}
            />
            <p className="mt-2 text-[11px] text-slate-400">
              <span className="font-semibold text-slate-300">{t('settings.dataSentLabel')}</span>{' '}
              <code className="text-slate-300">urlhaus-api.abuse.ch</code>
            </p>
            <a
              href="https://auth.abuse.ch/"
              target="_blank"
              rel="noopener noreferrer"
              className="mt-1.5 inline-flex items-center gap-1 text-[11px] font-medium text-emerald-400 transition hover:text-emerald-300 hover:underline"
            >
              <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
              <span>{t('settings.getUrlhausKey')}</span>
            </a>
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <div className="relative min-w-[220px] flex-1">
                <Key className="pointer-events-none absolute start-3 top-2.5 h-3.5 w-3.5 text-slate-500" />
                <input
                  type={showUhKey ? 'text' : 'password'}
                  value={uhKeyInput}
                  onChange={(e) => setUhDraft(e.target.value)}
                  aria-label={t('settings.urlhausAuthKey')}
                  placeholder={t('settings.urlhausAuthKeyPlaceholder')}
                  className="w-full rounded-lg border border-[#24375C] bg-[#0B1221] py-2 pe-9 ps-8 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => setShowUhKey((s) => !s)}
                  aria-label={t('settings.urlhausAuthKey')}
                  className="absolute end-2.5 top-2 text-slate-400 hover:text-slate-200"
                >
                  {showUhKey ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                </button>
              </div>
              <button
                type="button"
                disabled={saving}
                onClick={() => {
                  void update({ urlhausAuthKey: uhKeyInput }).then((ok) => {
                    if (ok) setUhDraft(null);
                  });
                }}
                className="rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-emerald-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 disabled:opacity-50"
              >
                {t('settings.saveKey')}
              </button>
              {settings.urlhausAuthKey && (
                <button
                  type="button"
                  disabled={saving}
                  onClick={() => {
                    void update({ urlhausAuthKey: '' }).then((ok) => {
                      if (ok) setUhDraft(null);
                    });
                  }}
                  className="rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs font-semibold text-red-200 transition hover:bg-red-500/20 disabled:opacity-50"
                >
                  {t('settings.removeKey')}
                </button>
              )}
            </div>
          </div>

          {/* Google Safe Browsing */}
          <div className="rounded-xl border border-[#1E2D4A] bg-[#0D1627] p-4">
            <ToggleRow
              label={t('settings.enableSafeBrowsing')}
              description={t('settings.enableSafeBrowsingDesc')}
              checked={settings.enableSafeBrowsingLookup}
              onChange={(val) => update({ enableSafeBrowsingLookup: val })}
            />
            <p className="mt-2 text-[11px] text-slate-400">
              <span className="font-semibold text-slate-300">{t('settings.dataSentLabel')}</span>{' '}
              <code className="text-slate-300">safebrowsing.googleapis.com</code> (
              <code className="text-slate-300">X-Goog-Api-Key</code>)
            </p>
            <a
              href="https://console.cloud.google.com/apis/library/safebrowsing.googleapis.com"
              target="_blank"
              rel="noopener noreferrer"
              className="mt-1.5 inline-flex items-center gap-1 text-[11px] font-medium text-emerald-400 transition hover:text-emerald-300 hover:underline"
            >
              <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
              <span>{t('settings.getSafeBrowsingKey')}</span>
            </a>
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <div className="relative min-w-[220px] flex-1">
                <Key className="pointer-events-none absolute start-3 top-2.5 h-3.5 w-3.5 text-slate-500" />
                <input
                  type={showSbKey ? 'text' : 'password'}
                  value={sbKeyInput}
                  onChange={(e) => setSbDraft(e.target.value)}
                  aria-label={t('settings.safeBrowsingApiKey')}
                  placeholder={t('settings.safeBrowsingApiKeyPlaceholder')}
                  className="w-full rounded-lg border border-[#24375C] bg-[#0B1221] py-2 pe-9 ps-8 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => setShowSbKey((s) => !s)}
                  aria-label={t('settings.safeBrowsingApiKey')}
                  className="absolute end-2.5 top-2 text-slate-400 hover:text-slate-200"
                >
                  {showSbKey ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                </button>
              </div>
              <button
                type="button"
                disabled={saving}
                onClick={() => {
                  void update({ safeBrowsingApiKey: sbKeyInput }).then((ok) => {
                    if (ok) setSbDraft(null);
                  });
                }}
                className="rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-emerald-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 disabled:opacity-50"
              >
                {t('settings.saveKey')}
              </button>
              {settings.safeBrowsingApiKey && (
                <button
                  type="button"
                  disabled={saving}
                  onClick={() => {
                    void update({ safeBrowsingApiKey: '' }).then((ok) => {
                      if (ok) setSbDraft(null);
                    });
                  }}
                  className="rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs font-semibold text-red-200 transition hover:bg-red-500/20 disabled:opacity-50"
                >
                  {t('settings.removeKey')}
                </button>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* Temporary Data & Reset */}
      <section className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-5">
        <div className="flex items-center gap-2.5 border-b border-[#1A2742] pb-3.5">
          <Lock className="h-5 w-5 text-emerald-400" />
          <div>
            <h2 className="text-base font-bold text-white">{t('settings.dataArchTitle')}</h2>
            <p className="text-xs text-slate-400">{t('settings.dataArchDesc')}</p>
          </div>
        </div>

        <div className="mt-4 grid gap-3 sm:grid-cols-2">
          <div className="rounded-xl border border-[#1E2D4A] bg-[#0D1627] p-4">
            <h3 className="text-xs font-bold uppercase tracking-wider text-emerald-400">
              {t('settings.neverCollectedTitle')}
            </h3>
            <ul className="mt-2 list-disc space-y-1 ps-4 text-xs text-slate-300">
              <li>{t('settings.neverCollected1')}</li>
              <li>{t('settings.neverCollected2')}</li>
              <li>{t('settings.neverCollected3')}</li>
              <li>{t('settings.neverCollected4')}</li>
              <li>{t('settings.neverCollected5')}</li>
            </ul>
          </div>
          <div className="rounded-xl border border-[#1E2D4A] bg-[#0D1627] p-4">
            <h3 className="text-xs font-bold uppercase tracking-wider text-slate-300">
              {t('settings.volatileTitle')}
            </h3>
            <ul className="mt-2 list-disc space-y-1 ps-4 text-xs text-slate-300">
              <li>{t('settings.volatile1')}</li>
              <li>{t('settings.volatile2')}</li>
              <li>{t('settings.volatile3')}</li>
              <li>{t('settings.volatile4')}</li>
            </ul>
          </div>
        </div>

        <div className="mt-4 flex flex-wrap gap-3">
          <button
            type="button"
            onClick={() => clearTempData()}
            className="inline-flex items-center gap-2 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-2.5 text-xs font-semibold text-amber-200 transition hover:bg-amber-500/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-400"
          >
            <Trash2 className="h-3.5 w-3.5" />
            {t('settings.clearTempData')}
          </button>
          <button
            type="button"
            onClick={() => reset()}
            className="inline-flex items-center gap-2 rounded-xl border border-[#24375C] bg-[#0D1627] px-4 py-2.5 text-xs font-semibold text-slate-200 transition hover:border-slate-500 hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            {t('settings.resetDefaults')}
          </button>
        </div>
      </section>

      {/* Security Limitations */}
      <section className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-5">
        <div className="flex items-center gap-2.5 border-b border-[#1A2742] pb-3.5">
          <AlertTriangle className="h-5 w-5 text-amber-400" />
          <div>
            <h2 className="text-base font-bold text-white">{t('settings.limitationsTitle')}</h2>
            <p className="text-xs text-slate-400">{t('settings.limitationsDesc')}</p>
          </div>
        </div>
        <ul className="mt-3 list-disc space-y-1.5 ps-5 text-xs leading-relaxed text-slate-300">
          <li>
            <strong>{t('settings.limitTlsTitle')}</strong> {t('settings.limitTlsBody')}
          </li>
          <li>
            <strong>{t('settings.limitHttpsTitle')}</strong> {t('settings.limitHttpsBody')}
          </li>
          <li>
            <strong>{t('settings.limitJsTitle')}</strong> {t('settings.limitJsBody')}
          </li>
          <li>
            <strong>{t('settings.limitZeroDayTitle')}</strong> {t('settings.limitZeroDayBody')}
          </li>
        </ul>
      </section>

      {/* About Wadjet */}
      <section className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-5">
        <div className="flex items-center gap-2.5">
          <ShieldCheck className="h-5 w-5 text-emerald-400" />
          <h2 className="text-base font-bold text-white">{t('settings.aboutTitle')}</h2>
          <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-300">
            v{WADJET_VERSION}
          </span>
        </div>
        <p className="mt-2.5 text-xs leading-relaxed text-slate-300">{t('settings.aboutBody')}</p>
        <div className="mt-3 flex items-start gap-2 rounded-xl border border-[#1E2D4A] bg-[#0D1627] p-3 text-[11px] text-slate-400">
          <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
          <span>{t('settings.aboutNote')}</span>
        </div>
      </section>
    </div>
  );
};
