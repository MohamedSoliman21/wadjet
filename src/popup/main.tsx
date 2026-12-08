import React from 'react';
import ReactDOM from 'react-dom/client';
import { PopupApp } from '@/popup/PopupApp';
import { ErrorBoundary } from '@/shared/ErrorBoundary';
import '@/styles/index.css';

const rootEl = document.getElementById('root');
if (rootEl) {
  ReactDOM.createRoot(rootEl).render(
    <React.StrictMode>
      <ErrorBoundary scope="popup">
        <PopupApp />
      </ErrorBoundary>
    </React.StrictMode>
  );
}
