import React from 'react';
import ReactDOM from 'react-dom/client';
import { I18nProvider } from '@/i18n/I18nContext';
import { PopupApp } from '@/popup/PopupApp';
import { ErrorBoundary } from '@/shared/ErrorBoundary';
import '@/styles/index.css';

const rootEl = document.getElementById('root');
if (rootEl) {
  ReactDOM.createRoot(rootEl).render(
    <React.StrictMode>
      <I18nProvider>
        <ErrorBoundary scope="popup">
          <PopupApp />
        </ErrorBoundary>
      </I18nProvider>
    </React.StrictMode>
  );
}
