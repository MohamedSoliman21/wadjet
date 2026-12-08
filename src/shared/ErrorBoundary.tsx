import React from 'react';
import { safeLogger } from '@/shared/logger';

interface ErrorBoundaryProps {
  children: React.ReactNode;
  scope: string;
}

interface ErrorBoundaryState {
  hasError: boolean;
}

/**
 * Shared React ErrorBoundary ensuring UI rendering errors degrade gracefully
 * without exposing raw stack traces or sensitive webpage strings.
 */
export class ErrorBoundary extends React.Component<ErrorBoundaryProps, ErrorBoundaryState> {
  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = { hasError: false };
  }

  static getDerivedStateFromError(): ErrorBoundaryState {
    return { hasError: true };
  }

  componentDidCatch(error: Error): void {
    safeLogger.error(`ui:${this.props.scope}`, 'Unhandled UI rendering error', error);
  }

  render(): React.ReactNode {
    if (this.state.hasError) {
      return (
        <div
          role="alert"
          className="flex min-h-[200px] items-center justify-center bg-[#0B1221] p-6 text-slate-200"
        >
          <div className="max-w-md rounded-xl border border-red-500/40 bg-[#111B2E] p-5 text-center">
            <h1 className="text-sm font-bold text-white">Wadjet Interface Error</h1>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
              An unexpected error occurred while rendering this view. Reload the extension view to
              recover cleanly.
            </p>
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="mt-4 rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-emerald-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
            >
              Reload View
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
