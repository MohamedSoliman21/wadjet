import React from 'react';
import ReactDOM from 'react-dom/client';
import { I18nProvider } from '@/i18n/I18nContext';
import { ReportApp } from '@/report/ReportApp';
import { ErrorBoundary } from '@/shared/ErrorBoundary';
import '@/styles/index.css';

const rootEl = document.getElementById('root');
if (rootEl) {
  ReactDOM.createRoot(rootEl).render(
    <React.StrictMode>
      <I18nProvider>
        <ErrorBoundary scope="report">
          <ReportApp />
        </ErrorBoundary>
      </I18nProvider>
    </React.StrictMode>
  );
}
