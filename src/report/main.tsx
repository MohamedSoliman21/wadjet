import React from 'react';
import ReactDOM from 'react-dom/client';
import { ReportApp } from '@/report/ReportApp';
import { ErrorBoundary } from '@/shared/ErrorBoundary';
import '@/styles/index.css';

const rootEl = document.getElementById('root');
if (rootEl) {
  ReactDOM.createRoot(rootEl).render(
    <React.StrictMode>
      <ErrorBoundary scope="report">
        <ReportApp />
      </ErrorBoundary>
    </React.StrictMode>
  );
}
