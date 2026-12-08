import React from 'react';
import ReactDOM from 'react-dom/client';
import { ErrorBoundary } from '@/shared/ErrorBoundary';
import { WarningApp } from '@/warning/WarningApp';
import '@/styles/index.css';

const rootEl = document.getElementById('root');
if (rootEl) {
  ReactDOM.createRoot(rootEl).render(
    <React.StrictMode>
      <ErrorBoundary scope="warning">
        <WarningApp />
      </ErrorBoundary>
    </React.StrictMode>
  );
}
