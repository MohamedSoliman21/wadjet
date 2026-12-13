import React, { useEffect, useState } from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  ArrowLeft,
  ChevronDown,
  ChevronUp,
  FileText,
  Info,
  ShieldAlert,
} from 'lucide-react';
import { WadjetLogo } from '@/ui/components/WadjetLogo';
import { EvidenceBadge } from '@/ui/components/StatusBadge';
import { navigateTabToSafety } from '@/shared/browser-api';
import { sanitizeSafeHttpUrl } from '@/shared/message-validation';
import {
  fetchWarningInterstitial,
  openReportPage,
  requestProceedAnyway,
  requestReturnToSafety,
} from '@/shared/runtime-client';
import type { WarningInterstitialData } from '@/shared/types';

export const WarningApp: React.FC = () => {
  const token = new URLSearchParams(window.location.search).get('token') ?? '';
  const [warning, setWarning] = useState<WarningInterstitialData | null>(null);
  const [loading, setLoading] = useState(Boolean(token));
  const [showProceedPanel, setShowProceedPanel] = useState(false);
  const [proceeding, setProceeding] = useState(false);
  const [proceedError, setProceedError] = useState<string | null>(null);

  useEffect(() => {
    if (!token) {
      return;
    }
    let active = true;
    void fetchWarningInterstitial(token)
      .then((data) => {
        if (active) setWarning(data);
      })
      .catch(() => {
        // Ignore transient warning fetch errors
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [token]);

  const handleReturnToSafety = async () => {
    try {
      await requestReturnToSafety(token, warning?.tabId);
    } catch {
      window.location.replace('about:blank');
    }
  };

  const handleProceedAnyway = async () => {
    if (!token || proceeding) return;
    setProceeding(true);
    setProceedError(null);
    try {
      const targetUrl = await requestProceedAnyway(token);
      const safeUrl = targetUrl ? sanitizeSafeHttpUrl(targetUrl) : null;
      if (safeUrl) {
        window.location.replace(safeUrl);
        return;
      }
      setProceedError(
        'This warning session has expired or could not be verified. Return to safety or reload the page.'
      );
    } finally {
      setProceeding(false);
    }
  };

  if (loading) {
    return (
      <div
        role="status"
        aria-live="polite"
        className="flex min-h-screen items-center justify-center bg-[#0B1221] text-slate-300"
      >
        Loading Wadjet security warning...
      </div>
    );
  }

  if (!warning) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#0B1221] p-6">
        <main className="w-full max-w-lg rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-8 text-center">
          <WadjetLogo size={48} className="mx-auto" />
          <h1 className="mt-4 text-xl font-bold text-white">Security Warning Expired</h1>
          <p className="mt-2 text-sm text-slate-400">
            Wadjet keeps security warning records strictly in volatile memory and discards them
            automatically. This warning token is no longer active.
          </p>
          <button
            type="button"
            onClick={() => {
              void navigateTabToSafety();
            }}
            className="mt-6 inline-flex items-center gap-2 rounded-xl bg-emerald-600 px-5 py-2.5 text-sm font-semibold text-white hover:bg-emerald-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
          >
            <ArrowLeft className="h-4 w-4" />
            Open Safe New Tab
          </button>
        </main>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-gradient-to-b from-[#1A0D16] via-[#0B1221] to-[#0B1221] px-4 py-10 text-slate-100">
      <main className="mx-auto max-w-3xl" role="alert">
        {/* Top Brand Bar */}
        <header className="mb-6 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <WadjetLogo size={36} />
            <div>
              <div className="text-base font-bold text-white">Wadjet Website Protection</div>
              <div className="text-xs text-slate-400">Know before you share.</div>
            </div>
          </div>
          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-bold uppercase tracking-wider ${
              warning.isConfirmedThreat
                ? 'border-red-500/60 bg-red-500/20 text-red-200'
                : 'border-amber-500/50 bg-amber-500/20 text-amber-200'
            }`}
          >
            {warning.isConfirmedThreat ? (
              <AlertOctagon className="h-3.5 w-3.5 text-red-400" />
            ) : (
              <AlertTriangle className="h-3.5 w-3.5 text-amber-400" />
            )}
            {warning.isConfirmedThreat ? 'Critical Confirmed Threat' : 'High-Risk Warning'}
          </span>
        </header>

        {/* Main Warning Card */}
        <div className="overflow-hidden rounded-2xl border border-red-500/40 bg-[#111B2E] shadow-2xl">
          <div className="border-b border-red-500/30 bg-gradient-to-r from-red-950/60 to-[#111B2E] px-6 py-6">
            <div className="flex items-start gap-4">
              <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl border border-red-500/40 bg-red-500/15">
                <ShieldAlert className="h-7 w-7 text-red-400" />
              </div>
              <div className="min-w-0 flex-1">
                <h1 className="text-2xl font-bold tracking-tight text-white">
                  {warning.isConfirmedThreat
                    ? 'Dangerous Website Detected'
                    : 'High-Risk Website Detected'}
                </h1>
                <p className="mt-1.5 text-sm text-slate-300">
                  Wadjet interrupted your visit to{' '}
                  <span className="rounded bg-red-500/15 px-2 py-0.5 font-mono text-sm font-semibold text-red-200">
                    {warning.domain}
                  </span>
                  {warning.decodedDomain && (
                    <span className="ml-2 rounded bg-amber-500/20 px-2 py-0.5 font-mono text-xs text-amber-200">
                      Decoded: {warning.decodedDomain}
                    </span>
                  )}
                  {warning.isPunycode && (
                    <span className="ml-2 rounded bg-amber-500/20 px-2 py-0.5 text-xs font-semibold text-amber-300">
                      IDN / Punycode
                    </span>
                  )}
                </p>
                {warning.riskScore !== null && (
                  <p className="mt-2 text-xs text-slate-400">
                    Assessed Risk Score:{' '}
                    <span className="font-semibold text-red-300">{warning.riskScore} / 100</span>
                  </p>
                )}
              </div>
            </div>
          </div>

          <div className="space-y-6 p-6">
            {/* Detected Issues */}
            <section>
              <h2 className="text-xs font-bold uppercase tracking-wider text-slate-400">
                Threat Evidence &amp; Reasons for Warning
              </h2>
              <div className="mt-3 space-y-3">
                {warning.issues.map((issue) => (
                  <div
                    key={issue.title}
                    className="rounded-xl border border-red-500/25 bg-[#0D1627] p-4"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <EvidenceBadge evidenceType={issue.evidenceType} />
                      <h3 className="text-sm font-semibold text-white">{issue.title}</h3>
                    </div>
                    <p className="mt-1.5 text-xs leading-relaxed text-slate-300">
                      {issue.description}
                    </p>
                    <p className="mt-2 text-xs text-slate-400">
                      <span className="font-semibold text-slate-300">Why it matters: </span>
                      {issue.whyItMatters}
                    </p>
                  </div>
                ))}
              </div>
            </section>

            {/* Potential Info at Risk + Recommended Action */}
            <div className="grid gap-4 md:grid-cols-2">
              <section className="rounded-xl border border-[#1E2D4A] bg-[#0D1627] p-4">
                <h2 className="text-xs font-bold uppercase tracking-wider text-amber-300">
                  Potential Information at Risk
                </h2>
                <ul className="mt-2.5 list-disc space-y-1.5 pl-4 text-xs text-slate-300">
                  {warning.atRiskInformation.map((item) => (
                    <li key={item}>{item}</li>
                  ))}
                </ul>
              </section>

              <section className="rounded-xl border border-emerald-500/30 bg-emerald-950/20 p-4">
                <h2 className="text-xs font-bold uppercase tracking-wider text-emerald-300">
                  Recommended Safe Action
                </h2>
                <p className="mt-2.5 text-xs leading-relaxed text-slate-200">
                  {warning.recommendedAction}
                </p>
              </section>
            </div>

            {/* Deliberate Navigation Choices */}
            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[#1E2D4A] pt-5">
              <div className="flex flex-wrap items-center gap-2.5">
                <button
                  type="button"
                  onClick={handleReturnToSafety}
                  className="inline-flex items-center gap-2 rounded-xl bg-emerald-600 px-6 py-3 text-sm font-semibold text-white shadow-lg shadow-emerald-950/40 transition hover:bg-emerald-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
                >
                  <ArrowLeft className="h-4 w-4" />
                  Return to Safety (Recommended)
                </button>
                <button
                  type="button"
                  onClick={() => openReportPage('report', undefined, undefined, token)}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-[#24375C] bg-[#0D1627] px-4 py-3 text-xs font-semibold text-slate-200 transition hover:border-emerald-500/40 hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
                >
                  <FileText className="h-3.5 w-3.5 text-emerald-400" />
                  Inspect Full Report
                </button>
              </div>

              <button
                type="button"
                aria-expanded={showProceedPanel}
                onClick={() => setShowProceedPanel((prev) => !prev)}
                className="inline-flex items-center gap-1.5 rounded-xl border border-[#24375C] bg-[#0D1627] px-4 py-2.5 text-xs font-medium text-slate-300 transition hover:border-slate-500 hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
              >
                Advanced Options
                {showProceedPanel ? (
                  <ChevronUp className="h-3.5 w-3.5" />
                ) : (
                  <ChevronDown className="h-3.5 w-3.5" />
                )}
              </button>
            </div>

            {showProceedPanel && (
              <div className="rounded-xl border border-red-500/30 bg-red-950/20 p-4 text-xs text-slate-300">
                <p className="font-semibold text-red-200">
                  Proceeding may put your accounts or personal information at risk.
                </p>
                <p className="mt-1 leading-relaxed text-slate-400">
                  If you are certain this warning is a false positive and you trust{' '}
                  <span className="font-mono text-slate-200">{warning.domain}</span>, you can allow
                  this domain temporarily for the current browser session. This bypass is kept only
                  in volatile memory and is never written to browsing history.
                </p>
                <button
                  type="button"
                  onClick={handleProceedAnyway}
                  disabled={proceeding}
                  className="mt-3 rounded-lg border border-red-500/50 bg-red-500/15 px-4 py-2 text-xs font-semibold text-red-200 transition hover:bg-red-500/25 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-400 disabled:opacity-50"
                >
                  {proceeding ? 'Continuing...' : `Proceed to ${warning.domain} Anyway (Unsafe)`}
                </button>
                {proceedError && (
                  <p role="alert" className="mt-2.5 text-xs font-medium text-amber-300">
                    {proceedError}
                  </p>
                )}
              </div>
            )}

            <div className="flex items-center gap-2 text-[11px] text-slate-500">
              <Info className="h-3.5 w-3.5 shrink-0" />
              <span>
                Privacy note: Wadjet generated this warning locally without storing your browsing
                history. Wadjet never silently redirects you without presenting explicit choices.
              </span>
            </div>
          </div>
        </div>
      </main>
    </div>
  );
};
