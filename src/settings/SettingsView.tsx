import React, { useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  EyeOff,
  Globe,
  Info,
  Key,
  Lock,
  RotateCcw,
  Shield,
  ShieldCheck,
  Trash2,
  WifiOff,
} from 'lucide-react';
import { useSettings } from '@/ui/hooks/useSettings';
import { WADJET_DNR_RULESET_VERSION, WADJET_VERSION } from '@/shared/constants';

interface ToggleRowProps {
  label: string;
  description: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
  badge?: string;
}

const ToggleRow: React.FC<ToggleRowProps> = ({ label, description, checked, onChange, badge }) => (
  <div className="flex items-start justify-between gap-4 border-b border-[#1A2742] py-3.5 last:border-b-0">
    <div className="min-w-0 flex-1">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm font-semibold text-slate-100">{label}</span>
        {badge && (
          <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-medium text-emerald-300">
            {badge}
          </span>
        )}
      </div>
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
          checked ? 'translate-x-5' : 'translate-x-1'
        }`}
      />
    </button>
  </div>
);

export const SettingsView: React.FC = () => {
  const { settings, loading, saving, statusMessage, update, reset, clearTempData } = useSettings();

  const [sbDraft, setSbDraft] = useState<string | null>(null);
  const [uhDraft, setUhDraft] = useState<string | null>(null);
  const [showSbKey, setShowSbKey] = useState(false);
  const [showUhKey, setShowUhKey] = useState(false);

  const sbKeyInput = sbDraft ?? settings.safeBrowsingApiKey;
  const uhKeyInput = uhDraft ?? settings.urlhausAuthKey;

  const isLocalOnlyMode =
    !settings.enableRdapLookup &&
    !settings.enableUrlhausLookup &&
    !settings.enableSafeBrowsingLookup;

  const enforceLocalOnlyMode = async () => {
    await update({
      enableRdapLookup: false,
      enableUrlhausLookup: false,
      enableSafeBrowsingLookup: false,
    });
  };

  if (loading) {
    return (
      <div
        role="status"
        aria-live="polite"
        className="rounded-xl border border-[#1E2D4A] bg-[#111B2E] p-8 text-center text-sm text-slate-400"
      >
        Loading Wadjet settings...
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {statusMessage && (
        <div
          role="status"
          aria-live="polite"
          className="flex items-center gap-2 rounded-xl border border-emerald-500/35 bg-emerald-950/30 px-4 py-3 text-xs font-medium text-emerald-200"
        >
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
          <span>{statusMessage}</span>
        </div>
      )}

      {/* Local-Only Mode Banner */}
      <section className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <div
              className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border ${
                isLocalOnlyMode
                  ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-400'
                  : 'border-amber-500/40 bg-amber-500/15 text-amber-300'
              }`}
            >
              <WifiOff className="h-5 w-5" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-base font-bold text-white">Local-Only Privacy Mode</h2>
                <span
                  className={`rounded-full border px-2.5 py-0.5 text-[10px] font-semibold uppercase ${
                    isLocalOnlyMode
                      ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                      : 'border-amber-500/40 bg-amber-500/15 text-amber-200'
                  }`}
                >
                  {isLocalOnlyMode ? 'Active · Zero Outbound Requests' : 'External Intel Enabled'}
                </span>
              </div>
              <p className="mt-1 text-xs leading-relaxed text-slate-400">
                {isLocalOnlyMode
                  ? 'All analysis runs 100% locally inside your browser. Zero domains, hostnames, or URLs leave your device.'
                  : 'One or more optional threat-intelligence lookups are enabled below. Click Enforce Local-Only Mode at any time to disable all outbound requests immediately.'}
              </p>
            </div>
          </div>
          {!isLocalOnlyMode && (
            <button
              type="button"
              disabled={saving}
              onClick={enforceLocalOnlyMode}
              className="rounded-xl bg-emerald-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-emerald-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 disabled:opacity-50"
            >
              Enforce Local-Only Mode
            </button>
          )}
        </div>
      </section>

      {/* Protection Preferences */}
      <section className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-5">
        <div className="flex items-center gap-2.5 border-b border-[#1A2742] pb-3.5">
          <Shield className="h-5 w-5 text-emerald-400" />
          <div>
            <h2 className="text-base font-bold text-white">Real-Time Protection Preferences</h2>
            <p className="text-xs text-slate-400">All core analysis runs locally on your device.</p>
          </div>
        </div>

        <div className="divide-y divide-[#1A2742]">
          <ToggleRow
            label="Automatic website scanning"
            description="Automatically inspect websites, forms, headers, redirects, and trackers as you navigate."
            checked={settings.autoScan}
            onChange={(val) => update({ autoScan: val })}
          />
          <ToggleRow
            label="Sensitive form destination warnings"
            description="Pause and warn before password, payment, personal ID, or file-upload forms submit over HTTP, to unexpected external domains, or after dynamic destination hijacking. Never reads form values."
            checked={settings.sensitiveFormWarnings}
            onChange={(val) => update({ sensitiveFormWarnings: val })}
            badge="Zero Value Capture"
          />
          <ToggleRow
            label="Security warning page for confirmed / critical threats"
            description="Show a full-page warning interstitial before interacting with confirmed malicious sites or critical lookalike phishing sites."
            checked={settings.showWarningInterstitial}
            onChange={(val) => update({ showWarningInterstitial: val })}
          />
          <ToggleRow
            label="High-risk security notifications"
            description="Display a browser notification when navigating to a website classified as High Risk."
            checked={settings.highRiskNotifications}
            onChange={(val) => update({ highRiskNotifications: val })}
          />
          <ToggleRow
            label="Tracker notifications"
            description="Notify you when a website exceeds your chosen third-party tracker count threshold."
            checked={settings.trackerNotifications}
            onChange={(val) => update({ trackerNotifications: val })}
          />

          {settings.trackerNotifications && (
            <div className="flex flex-wrap items-center justify-between gap-3 py-3.5 pl-4">
              <div>
                <label htmlFor="tracker-threshold" className="text-xs font-semibold text-slate-200">
                  Tracker notification threshold
                </label>
                <p className="text-[11px] text-slate-400">
                  Notify when detected trackers reach or exceed this count.
                </p>
              </div>
              <div className="flex items-center gap-2">
                <input
                  id="tracker-threshold"
                  type="number"
                  min={1}
                  max={100}
                  value={settings.trackerNotificationThreshold}
                  onChange={(e) => {
                    const num = Number(e.target.value);
                    if (Number.isFinite(num) && num >= 1 && num <= 100) {
                      void update({ trackerNotificationThreshold: num });
                    }
                  }}
                  className="w-20 rounded-lg border border-[#24375C] bg-[#0B1221] px-2.5 py-1.5 text-center text-xs font-semibold text-white focus:border-emerald-500 focus:outline-none"
                />
                <span className="text-xs text-slate-400">trackers</span>
              </div>
            </div>
          )}

          <ToggleRow
            label={`Block known third-party trackers (DNR Ruleset v${WADJET_DNR_RULESET_VERSION})`}
            description="Uses your browser’s native Declarative Net Request static ruleset locally to block major cross-site advertising, fingerprinting, and session-replay scripts without inspecting request bodies or interfering with CDNs, auth, or payment processors."
            checked={settings.enableDnrTrackerBlocking}
            onChange={(val) => update({ enableDnrTrackerBlocking: val })}
            badge="Opt-In DNR"
          />
        </div>
      </section>

      {/* Optional External Threat Intelligence */}
      <section className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-5">
        <div className="flex items-center gap-2.5 border-b border-[#1A2742] pb-3.5">
          <Globe className="h-5 w-5 text-emerald-400" />
          <div>
            <h2 className="text-base font-bold text-white">
              Optional External Threat Intelligence
            </h2>
            <p className="text-xs text-slate-400">
              Disabled by default so zero browsing data leaves your device unless you explicitly opt
              in below. Every request uses HTTPS-only host allowlists, rate limits, and 5s timeouts;
              API keys are never sent to webpage content scripts.
            </p>
          </div>
        </div>

        <div className="mt-4 space-y-4">
          {/* RDAP */}
          <div className="rounded-xl border border-[#1E2D4A] bg-[#0D1627] p-4">
            <ToggleRow
              label="RDAP Domain Registration Lookup"
              description="Checks domain creation date and registrar to flag newly registered domains (< 30 days) often used in phishing."
              checked={settings.enableRdapLookup}
              onChange={(val) => update({ enableRdapLookup: val })}
            />
            <p className="mt-2 text-[11px] text-slate-400">
              <span className="font-semibold text-slate-300">Data sent when enabled:</span> Only the
              registrable domain (e.g., <code className="text-emerald-300">example.com</code>) is
              queried at <code className="text-slate-300">rdap.org</code>. Subdomains, paths, and
              queries are never sent.
            </p>
          </div>

          {/* URLhaus */}
          <div className="rounded-xl border border-[#1E2D4A] bg-[#0D1627] p-4">
            <ToggleRow
              label="Abuse.ch URLhaus Malware Host Lookup"
              description="Checks whether the current hostname is listed as a known malware distribution host."
              checked={settings.enableUrlhausLookup}
              onChange={(val) => update({ enableUrlhausLookup: val })}
            />
            <p className="mt-2 text-[11px] text-slate-400">
              <span className="font-semibold text-slate-300">Data sent when enabled:</span> Only the
              hostname is sent to <code className="text-slate-300">urlhaus-api.abuse.ch</code>{' '}
              (never paths, query parameters, or page contents).
            </p>
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <div className="relative min-w-[220px] flex-1">
                <Key className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-slate-500" />
                <input
                  type={showUhKey ? 'text' : 'password'}
                  value={uhKeyInput}
                  onChange={(e) => setUhDraft(e.target.value)}
                  aria-label="URLhaus Auth-Key"
                  placeholder="Optional URLhaus Auth-Key (stored locally only)"
                  className="w-full rounded-lg border border-[#24375C] bg-[#0B1221] py-2 pl-8 pr-9 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => setShowUhKey((s) => !s)}
                  aria-label="Toggle URLhaus key visibility"
                  className="absolute right-2.5 top-2 text-slate-400 hover:text-slate-200"
                >
                  {showUhKey ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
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
                className="rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-emerald-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 disabled:opacity-50"
              >
                Save Key
              </button>
              {settings.urlhausAuthKey && (
                <button
                  type="button"
                  disabled={saving}
                  onClick={() => {
                    void update({ urlhausAuthKey: '' }).then((ok) => {
                      if (ok) setUhDraft(null);
                    });
                  }}
                  className="rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs font-semibold text-red-200 transition hover:bg-red-500/20 disabled:opacity-50"
                >
                  Remove
                </button>
              )}
            </div>
          </div>

          {/* Google Safe Browsing */}
          <div className="rounded-xl border border-[#1E2D4A] bg-[#0D1627] p-4">
            <ToggleRow
              label="Google Safe Browsing Lookup API v4"
              description="Checks URLs against Google’s phishing, malware, and unwanted-software threat lists using your own API key."
              checked={settings.enableSafeBrowsingLookup}
              onChange={(val) => update({ enableSafeBrowsingLookup: val })}
            />
            <p className="mt-2 text-[11px] text-slate-400">
              <span className="font-semibold text-slate-300">Data sent when enabled:</span> The
              inspected URL including path and query parameters (fragment &amp; embedded credentials
              stripped) is sent to{' '}
              <code className="text-slate-300">safebrowsing.googleapis.com</code> with your key sent
              via the <code className="text-slate-300">X-Goog-Api-Key</code> header.
            </p>
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <div className="relative min-w-[220px] flex-1">
                <Key className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-slate-500" />
                <input
                  type={showSbKey ? 'text' : 'password'}
                  value={sbKeyInput}
                  onChange={(e) => setSbDraft(e.target.value)}
                  aria-label="Google Safe Browsing v4 API key"
                  placeholder="Google Safe Browsing v4 API key (stored locally only)"
                  className="w-full rounded-lg border border-[#24375C] bg-[#0B1221] py-2 pl-8 pr-9 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => setShowSbKey((s) => !s)}
                  aria-label="Toggle Safe Browsing key visibility"
                  className="absolute right-2.5 top-2 text-slate-400 hover:text-slate-200"
                >
                  {showSbKey ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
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
                className="rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-emerald-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 disabled:opacity-50"
              >
                Save Key
              </button>
              {settings.safeBrowsingApiKey && (
                <button
                  type="button"
                  disabled={saving}
                  onClick={() => {
                    void update({ safeBrowsingApiKey: '' }).then((ok) => {
                      if (ok) setSbDraft(null);
                    });
                  }}
                  className="rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs font-semibold text-red-200 transition hover:bg-red-500/20 disabled:opacity-50"
                >
                  Remove
                </button>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* Temporary Data & Reset */}
      <section className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-5">
        <div className="flex items-center gap-2.5 border-b border-[#1A2742] pb-3.5">
          <Lock className="h-5 w-5 text-emerald-400" />
          <div>
            <h2 className="text-base font-bold text-white">
              Data Control &amp; Privacy Architecture
            </h2>
            <p className="text-xs text-slate-400">
              Scan reports live strictly in volatile RAM and are never persisted to disk.
            </p>
          </div>
        </div>

        <div className="mt-4 grid gap-3 sm:grid-cols-2">
          <div className="rounded-xl border border-[#1E2D4A] bg-[#0D1627] p-4">
            <h3 className="text-xs font-bold uppercase tracking-wider text-emerald-400">
              Never Collected or Stored
            </h3>
            <ul className="mt-2 list-disc space-y-1 pl-4 text-xs text-slate-300">
              <li>No user accounts, login, or telemetry SDKs</li>
              <li>No browsing history or scanned URL logs on disk</li>
              <li>Never reads, captures, or transmits passwords or card values</li>
              <li>Never reads cookie values or HttpOnly session cookies</li>
              <li>Never exposes API keys to webpage content scripts</li>
            </ul>
          </div>
          <div className="rounded-xl border border-[#1E2D4A] bg-[#0D1627] p-4">
            <h3 className="text-xs font-bold uppercase tracking-wider text-slate-300">
              Volatile Temporary Lifecycle
            </h3>
            <ul className="mt-2 list-disc space-y-1 pl-4 text-xs text-slate-300">
              <li>Only preferences &amp; optional API keys persist in browser local storage</li>
              <li>Active tab scans live exclusively in RAM / volatile session memory</li>
              <li>Purged immediately on tab close, navigation away, or Clear Data</li>
              <li>Cleared completely when the browser exits</li>
            </ul>
          </div>
        </div>

        <div className="mt-4 flex flex-wrap gap-3">
          <button
            type="button"
            onClick={() => clearTempData()}
            className="inline-flex items-center gap-2 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-2.5 text-xs font-semibold text-amber-200 transition hover:bg-amber-500/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-400"
          >
            <Trash2 className="h-3.5 w-3.5" />
            Clear Temporary Data
          </button>
          <button
            type="button"
            onClick={() => reset()}
            className="inline-flex items-center gap-2 rounded-xl border border-[#24375C] bg-[#0D1627] px-4 py-2.5 text-xs font-semibold text-slate-200 transition hover:border-slate-500 hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            Reset Preferences to Defaults
          </button>
        </div>
      </section>

      {/* Security Limitations */}
      <section className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-5">
        <div className="flex items-center gap-2.5 border-b border-[#1A2742] pb-3.5">
          <AlertTriangle className="h-5 w-5 text-amber-400" />
          <div>
            <h2 className="text-base font-bold text-white">Security &amp; MV3 Limitations</h2>
            <p className="text-xs text-slate-400">
              Transparent scope of what Manifest V3 browser extensions can and cannot verify.
            </p>
          </div>
        </div>
        <ul className="mt-3 list-disc space-y-1.5 pl-5 text-xs leading-relaxed text-slate-300">
          <li>
            <strong>TLS Certificates:</strong> Your browser validates certificates natively, but MV3
            does not expose raw X.509 issuer, expiry, or cipher fields to extensions.
          </li>
          <li>
            <strong>HTTPS ≠ Trustworthy:</strong> Phishing sites frequently use valid HTTPS; Wadjet
            never treats HTTPS alone as proof of safety.
          </li>
          <li>
            <strong>JavaScript Exfiltration &amp; Programmatic Submit:</strong> Pre-submission
            dialogs intercept standard form submits and <code>requestSubmit()</code>, whereas direct{' '}
            <code>form.submit()</code> or custom <code>fetch()/XHR</code> exfiltration cannot be
            universally paused without reading request bodies (which Wadjet forbids for privacy).
          </li>
          <li>
            <strong>Zero-Day &amp; Compromised Sites:</strong> No browser extension guarantees 100%
            threat detection; always verify sensitive destinations independently.
          </li>
        </ul>
      </section>

      {/* About Wadjet */}
      <section className="rounded-2xl border border-[#1E2D4A] bg-[#111B2E] p-5">
        <div className="flex items-center gap-2.5">
          <ShieldCheck className="h-5 w-5 text-emerald-400" />
          <h2 className="text-base font-bold text-white">About Wadjet</h2>
          <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-300">
            v{WADJET_VERSION}
          </span>
        </div>
        <p className="mt-2.5 text-xs leading-relaxed text-slate-300">
          Wadjet — <em>&ldquo;Know before you share.&rdquo;</em> — is a privacy-first website
          security and privacy protection extension built for Manifest V3 browsers (Chrome, Edge,
          Brave, Firefox, Safari, Opera, and Vivaldi). Named after the ancient protectors, Wadjet
          helps you assess website trustworthiness, third-party trackers, and sensitive form
          destinations without collecting or monetizing your browsing data.
        </p>
        <div className="mt-3 flex items-start gap-2 rounded-xl border border-[#1E2D4A] bg-[#0D1627] p-3 text-[11px] text-slate-400">
          <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
          <span>
            Wadjet clearly distinguishes Confirmed Threats, Heuristic Warnings, and Informational
            Findings, and never substitutes missing or failed checks for a clean verdict.
          </span>
        </div>
      </section>
    </div>
  );
};
