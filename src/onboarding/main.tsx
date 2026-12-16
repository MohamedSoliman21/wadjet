import React from 'react';
import ReactDOM from 'react-dom/client';
import { I18nProvider } from '@/i18n/I18nContext';
import { OnboardingApp } from '@/onboarding/OnboardingApp';
import { ErrorBoundary } from '@/shared/ErrorBoundary';
import '@/styles/index.css';

const rootEl = document.getElementById('root');
if (rootEl) {
  ReactDOM.createRoot(rootEl).render(
    <React.StrictMode>
      <I18nProvider>
        <ErrorBoundary scope="onboarding">
          <OnboardingApp />
        </ErrorBoundary>
      </I18nProvider>
    </React.StrictMode>
  );
}
