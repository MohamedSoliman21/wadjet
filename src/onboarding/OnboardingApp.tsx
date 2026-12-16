import React, { useState } from 'react';
import {
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  Cpu,
  ExternalLink,
  Eye,
  EyeOff,
  Globe,
  Key,
  Lock,
  Pin,
  Settings,
  ShieldCheck,
} from 'lucide-react';
import { type LanguageSetting } from '@/i18n';
import { useI18n } from '@/i18n/I18nContext';
import { openReportPage } from '@/shared/runtime-client';
import { LanguageDropdown } from '@/ui/components/LanguageDropdown';
import { WadjetLogo } from '@/ui/components/WadjetLogo';
import { useSettings } from '@/ui/hooks/useSettings';

const TOTAL_STEPS = 5;

interface OnboardingToggleProps {
  label: string;
  description: string;
  checked: boolean;
  onChange: (next: boolean) => void;
}

const OnboardingToggle: React.FC<OnboardingToggleProps> = ({
  label,
  description,
  checked,
  onChange,
}) => (
  <div className="flex items-start justify-between gap-4 rounded-xl border border-[#1E2D4A] bg-[#0D1627] p-4">
    <div className="min-w-0 flex-1">
      <div className="text-sm font-semibold text-slate-100">{label}</div>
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

export const OnboardingApp: React.FC = () => {
  const { t, setLanguage } = useI18n();
  const { settings, saving, update } = useSettings();
  const [step, setStep] = useState(1);
  const [uhDraft, setUhDraft] = useState<string | null>(null);
  const [sbDraft, setSbDraft] = useState<string | null>(null);
  const [showUhKey, setShowUhKey] = useState(false);
  const [showSbKey, setShowSbKey] = useState(false);

  const uhKeyInput = uhDraft ?? settings.urlhausAuthKey;
  const sbKeyInput = sbDraft ?? settings.safeBrowsingApiKey;

  const completeOnboarding = async (openSettingsAfter = false) => {
    await update({ onboardingCompleted: true });
    if (openSettingsAfter) {
      openReportPage('settings');
      return;
    }
    window.close();
  };

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-gradient-to-b from-[#0E182D] via-[#0B1221] to-[#080E1B] px-4 py-10 text-slate-100">
      <main className="w-full max-w-2xl">
        {/* Top Progress Header */}
        <div className="mb-5 flex items-center justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <WadjetLogo size={32} />
            <span className="text-sm font-bold tracking-tight text-white">{t('app.name')}</span>
          </div>
          <div className="flex items-center gap-3">
            <span className="text-xs font-medium text-slate-400">
              {t('onboarding.stepOf', { current: step, total: TOTAL_STEPS })}
            </span>
            {step < TOTAL_STEPS && (
              <button
                type="button"
                onClick={() => {
                  void completeOnboarding(false);
                }}
                className="text-xs font-medium text-slate-400 transition hover:text-emerald-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
              >
                {t('onboarding.skip')}
              </button>
            )}
          </div>
        </div>

        {/* Step Progress Bar */}
        <div className="mb-6 grid grid-cols-5 gap-2" aria-hidden="true">
          {[1, 2, 3, 4, 5].map((idx) => (
            <div
              key={idx}
              className={`h-1.5 rounded-full transition-colors ${
                idx <= step ? 'bg-emerald-500' : 'bg-[#1B2A47]'
              }`}
            />
          ))}
        </div>

        {/* Main Card */}
        <div className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-6 shadow-2xl sm:p-8">
          {/* Step 1: Welcome & Language */}
          {step === 1 && (
            <div className="space-y-6 text-center">
              <div className="mx-auto flex h-16 w-16 items-center justify-center rounded-2xl border border-emerald-500/35 bg-emerald-500/10">
                <WadjetLogo size={42} />
              </div>
              <div>
                <span className="inline-block rounded-full border border-emerald-500/35 bg-emerald-500/15 px-3 py-1 text-[11px] font-semibold uppercase tracking-wider text-emerald-300">
                  {t('onboarding.welcomeBadge')}
                </span>
                <h1 className="mt-3 text-2xl font-bold tracking-tight text-white sm:text-3xl">
                  {t('onboarding.welcomeTitle')}
                </h1>
                <p className="mx-auto mt-2.5 max-w-lg text-sm leading-relaxed text-slate-300">
                  {t('onboarding.welcomeDesc')}
                </p>
              </div>

              <div className="mx-auto max-w-sm rounded-xl border border-[#1E2D4A] bg-[#0D1627] p-4 text-start">
                <label
                  htmlFor="wadjet-language-select"
                  className="mb-2 block text-xs font-semibold uppercase tracking-wider text-slate-300"
                >
                  {t('onboarding.chooseLanguage')}
                </label>
                <LanguageDropdown
                  value={settings.language}
                  disabled={saving}
                  onChange={(next: LanguageSetting) => {
                    void setLanguage(next);
                    void update({ language: next });
                  }}
                />
              </div>
            </div>
          )}

          {/* Step 2: Privacy-First Pillars */}
          {step === 2 && (
            <div className="space-y-5">
              <div>
                <h1 className="text-xl font-bold text-white sm:text-2xl">
                  {t('onboarding.privacyTitle')}
                </h1>
                <p className="mt-1 text-xs text-slate-400 sm:text-sm">
                  {t('onboarding.privacySubtitle')}
                </p>
              </div>

              <div className="grid gap-3">
                <div className="flex items-start gap-3.5 rounded-xl border border-[#1E2D4A] bg-[#0D1627] p-4">
                  <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-emerald-500/35 bg-emerald-500/15 text-emerald-400">
                    <Cpu className="h-5 w-5" />
                  </div>
                  <div>
                    <h2 className="text-sm font-bold text-white">{t('onboarding.pillar1Title')}</h2>
                    <p className="mt-1 text-xs leading-relaxed text-slate-400">
                      {t('onboarding.pillar1Desc')}
                    </p>
                  </div>
                </div>

                <div className="flex items-start gap-3.5 rounded-xl border border-[#1E2D4A] bg-[#0D1627] p-4">
                  <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-emerald-500/35 bg-emerald-500/15 text-emerald-400">
                    <EyeOff className="h-5 w-5" />
                  </div>
                  <div>
                    <h2 className="text-sm font-bold text-white">{t('onboarding.pillar2Title')}</h2>
                    <p className="mt-1 text-xs leading-relaxed text-slate-400">
                      {t('onboarding.pillar2Desc')}
                    </p>
                  </div>
                </div>

                <div className="flex items-start gap-3.5 rounded-xl border border-[#1E2D4A] bg-[#0D1627] p-4">
                  <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-emerald-500/35 bg-emerald-500/15 text-emerald-400">
                    <Lock className="h-5 w-5" />
                  </div>
                  <div>
                    <h2 className="text-sm font-bold text-white">{t('onboarding.pillar3Title')}</h2>
                    <p className="mt-1 text-xs leading-relaxed text-slate-400">
                      {t('onboarding.pillar3Desc')}
                    </p>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* Step 3: Protection Preferences */}
          {step === 3 && (
            <div className="space-y-5">
              <div>
                <h1 className="text-xl font-bold text-white sm:text-2xl">
                  {t('onboarding.protectTitle')}
                </h1>
                <p className="mt-1 text-xs text-slate-400 sm:text-sm">
                  {t('onboarding.protectSubtitle')}
                </p>
              </div>

              <div className="space-y-3">
                <OnboardingToggle
                  label={t('settings.autoScan')}
                  description={t('settings.autoScanDesc')}
                  checked={settings.autoScan}
                  onChange={(val) => {
                    void update({ autoScan: val });
                  }}
                />
                <OnboardingToggle
                  label={t('settings.sensitiveFormWarnings')}
                  description={t('settings.sensitiveFormWarningsDesc')}
                  checked={settings.sensitiveFormWarnings}
                  onChange={(val) => {
                    void update({ sensitiveFormWarnings: val });
                  }}
                />
                <OnboardingToggle
                  label={t('settings.showWarningInterstitial')}
                  description={t('settings.showWarningInterstitialDesc')}
                  checked={settings.showWarningInterstitial}
                  onChange={(val) => {
                    void update({ showWarningInterstitial: val });
                  }}
                />
                <OnboardingToggle
                  label={t('settings.dnrBlocking')}
                  description={t('settings.dnrBlockingDesc')}
                  checked={settings.enableDnrTrackerBlocking}
                  onChange={(val) => {
                    void update({ enableDnrTrackerBlocking: val });
                  }}
                />
              </div>
            </div>
          )}

          {/* Step 4: Optional Threat Intelligence */}
          {step === 4 && (
            <div className="space-y-5">
              <div className="flex items-start gap-3">
                <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-emerald-500/35 bg-emerald-500/15 text-emerald-400">
                  <Globe className="h-5 w-5" />
                </div>
                <div>
                  <h1 className="text-xl font-bold text-white sm:text-2xl">
                    {t('settings.threatIntelSection')}
                  </h1>
                  <p className="mt-1 text-xs leading-relaxed text-slate-400">
                    {t('settings.threatIntelNote')}
                  </p>
                </div>
              </div>

              <div className="space-y-3">
                <OnboardingToggle
                  label={t('settings.enableRdap')}
                  description={t('settings.enableRdapDesc')}
                  checked={settings.enableRdapLookup}
                  onChange={(val) => {
                    void update({ enableRdapLookup: val });
                  }}
                />

                <div className="space-y-2.5 rounded-xl border border-[#1E2D4A] bg-[#0D1627] p-4">
                  <div className="flex items-start justify-between gap-4">
                    <div className="min-w-0 flex-1">
                      <div className="text-sm font-semibold text-slate-100">
                        {t('settings.enableUrlhaus')}
                      </div>
                      <p className="mt-0.5 text-xs leading-relaxed text-slate-400">
                        {t('settings.enableUrlhausDesc')}
                      </p>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={settings.enableUrlhausLookup}
                      aria-label={t('settings.enableUrlhaus')}
                      onClick={() => {
                        void update({ enableUrlhausLookup: !settings.enableUrlhausLookup });
                      }}
                      className={`relative mt-0.5 inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full border transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 ${
                        settings.enableUrlhausLookup
                          ? 'border-emerald-400/50 bg-emerald-600'
                          : 'border-[#2A3D63] bg-[#0B1221]'
                      }`}
                    >
                      <span
                        className={`inline-block h-4 w-4 transform rounded-full bg-white shadow transition ${
                          settings.enableUrlhausLookup
                            ? 'translate-x-5 rtl:-translate-x-5'
                            : 'translate-x-1 rtl:-translate-x-1'
                        }`}
                      />
                    </button>
                  </div>
                  {settings.enableUrlhausLookup && (
                    <div className="flex flex-wrap items-center gap-2 pt-1">
                      <div className="relative min-w-[200px] flex-1">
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
                          {showUhKey ? (
                            <EyeOff className="h-3.5 w-3.5" />
                          ) : (
                            <Eye className="h-3.5 w-3.5" />
                          )}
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
                        className="rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-emerald-500 disabled:opacity-50"
                      >
                        {t('settings.saveKey')}
                      </button>
                      <a
                        href="https://auth.abuse.ch/"
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex w-full items-center gap-1 pt-0.5 text-[11px] font-medium text-emerald-400 transition hover:text-emerald-300 hover:underline"
                      >
                        <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
                        <span>{t('settings.getUrlhausKey')}</span>
                      </a>
                    </div>
                  )}
                </div>

                <div className="space-y-2.5 rounded-xl border border-[#1E2D4A] bg-[#0D1627] p-4">
                  <div className="flex items-start justify-between gap-4">
                    <div className="min-w-0 flex-1">
                      <div className="text-sm font-semibold text-slate-100">
                        {t('settings.enableSafeBrowsing')}
                      </div>
                      <p className="mt-0.5 text-xs leading-relaxed text-slate-400">
                        {t('settings.enableSafeBrowsingDesc')}
                      </p>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={settings.enableSafeBrowsingLookup}
                      aria-label={t('settings.enableSafeBrowsing')}
                      onClick={() => {
                        void update({
                          enableSafeBrowsingLookup: !settings.enableSafeBrowsingLookup,
                        });
                      }}
                      className={`relative mt-0.5 inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full border transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 ${
                        settings.enableSafeBrowsingLookup
                          ? 'border-emerald-400/50 bg-emerald-600'
                          : 'border-[#2A3D63] bg-[#0B1221]'
                      }`}
                    >
                      <span
                        className={`inline-block h-4 w-4 transform rounded-full bg-white shadow transition ${
                          settings.enableSafeBrowsingLookup
                            ? 'translate-x-5 rtl:-translate-x-5'
                            : 'translate-x-1 rtl:-translate-x-1'
                        }`}
                      />
                    </button>
                  </div>
                  {settings.enableSafeBrowsingLookup && (
                    <div className="flex flex-wrap items-center gap-2 pt-1">
                      <div className="relative min-w-[200px] flex-1">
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
                          {showSbKey ? (
                            <EyeOff className="h-3.5 w-3.5" />
                          ) : (
                            <Eye className="h-3.5 w-3.5" />
                          )}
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
                        className="rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-emerald-500 disabled:opacity-50"
                      >
                        {t('settings.saveKey')}
                      </button>
                      <a
                        href="https://console.cloud.google.com/apis/library/safebrowsing.googleapis.com"
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex w-full items-center gap-1 pt-0.5 text-[11px] font-medium text-emerald-400 transition hover:text-emerald-300 hover:underline"
                      >
                        <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
                        <span>{t('settings.getSafeBrowsingKey')}</span>
                      </a>
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* Step 5: Ready */}
          {step === 5 && (
            <div className="space-y-6 text-center">
              <div className="mx-auto flex h-16 w-16 items-center justify-center rounded-2xl border border-emerald-500/40 bg-emerald-500/15 text-emerald-400">
                <CheckCircle2 className="h-9 w-9" />
              </div>
              <div>
                <h1 className="text-2xl font-bold text-white">{t('onboarding.readyTitle')}</h1>
                <p className="mt-1.5 text-sm text-slate-300">{t('onboarding.readySubtitle')}</p>
              </div>

              <div className="flex items-start gap-3 rounded-xl border border-emerald-500/30 bg-emerald-950/20 p-4 text-start">
                <Pin className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" />
                <div>
                  <h2 className="text-xs font-bold uppercase tracking-wider text-emerald-300">
                    {t('onboarding.pinTipTitle')}
                  </h2>
                  <p className="mt-1 text-xs leading-relaxed text-slate-300">
                    {t('onboarding.pinTipDesc')}
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-center gap-3 pt-2">
                <button
                  type="button"
                  disabled={saving}
                  onClick={() => {
                    void completeOnboarding(false);
                  }}
                  className="inline-flex items-center gap-2 rounded-xl bg-emerald-600 px-6 py-3 text-sm font-semibold text-white shadow-lg shadow-emerald-950/40 transition hover:bg-emerald-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 disabled:opacity-50"
                >
                  <ShieldCheck className="h-4 w-4" />
                  {t('onboarding.finish')}
                </button>
                <button
                  type="button"
                  disabled={saving}
                  onClick={() => {
                    void completeOnboarding(true);
                  }}
                  className="inline-flex items-center gap-2 rounded-xl border border-[#24375C] bg-[#0D1627] px-5 py-3 text-sm font-semibold text-slate-200 transition hover:border-emerald-500/40 hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 disabled:opacity-50"
                >
                  <Settings className="h-4 w-4 text-emerald-400" />
                  {t('onboarding.openSettings')}
                </button>
              </div>
            </div>
          )}

          {/* Footer Navigation (Steps 1–3) */}
          {step < TOTAL_STEPS && (
            <div className="mt-8 flex items-center justify-between border-t border-[#1A2742] pt-5">
              {step > 1 ? (
                <button
                  type="button"
                  onClick={() => setStep((s) => Math.max(1, s - 1))}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-[#24375C] bg-[#0D1627] px-4 py-2.5 text-xs font-semibold text-slate-200 transition hover:border-slate-500 hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
                >
                  <ArrowLeft className="h-3.5 w-3.5 rtl:rotate-180" />
                  {t('onboarding.back')}
                </button>
              ) : (
                <span />
              )}
              <button
                type="button"
                onClick={() => setStep((s) => Math.min(TOTAL_STEPS, s + 1))}
                className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-600 px-5 py-2.5 text-xs font-semibold text-white transition hover:bg-emerald-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
              >
                {t('onboarding.next')}
                <ArrowRight className="h-3.5 w-3.5 rtl:rotate-180" />
              </button>
            </div>
          )}
        </div>
      </main>
    </div>
  );
};
