import React from 'react';
import ReactDOM from 'react-dom/client';
import { I18nProvider, useI18n } from '@/i18n/I18nContext';
import { WadjetLogo } from '@/ui/components/WadjetLogo';
import { SettingsView } from '@/settings/SettingsView';
import { ErrorBoundary } from '@/shared/ErrorBoundary';
import '@/styles/index.css';

const OptionsPage: React.FC = () => {
  const { t } = useI18n();
  return (
    <div className="min-h-screen bg-[#0B1221] text-slate-100">
      <header className="border-b border-[#1B2A47] bg-[#0E172A]">
        <div className="mx-auto flex max-w-4xl items-center gap-3 px-6 py-4">
          <WadjetLogo size={36} />
          <div>
            <h1 className="text-lg font-bold text-white">{t('settings.title')}</h1>
            <p className="text-xs text-slate-400">{t('settings.subtitle')}</p>
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-4xl px-6 py-6">
        <SettingsView />
      </main>
    </div>
  );
};

const rootEl = document.getElementById('root');
if (rootEl) {
  ReactDOM.createRoot(rootEl).render(
    <React.StrictMode>
      <I18nProvider>
        <ErrorBoundary scope="settings">
          <OptionsPage />
        </ErrorBoundary>
      </I18nProvider>
    </React.StrictMode>
  );
}
