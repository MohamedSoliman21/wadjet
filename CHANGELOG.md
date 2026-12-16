# Changelog

All notable changes to **Wadjet** are documented in this file.

---

## [1.1.0] — 2026-12-16

### Localization & Internationalization

- Added full multi-language i18n support across extension UI pages, content scripts, and Chrome `_locales` (`en`, `ar`, `de`, `es`, `fr`, `hi`, `ja`, `ko`, `zh`), including RTL layout support for Arabic.
- Added `LanguageDropdown` component and `I18nContext` for runtime language switching.
- Added unit tests for i18n locale coverage and translation helpers (`tests/i18n.test.ts`).

### Onboarding

- Added an interactive onboarding flow (`onboarding.html`, `src/onboarding/`) to guide new users through initial setup and protection preferences.

### Threat Intelligence & Scoring

- Filtered out offline URLhaus entries (`url_status !== 'online'`) in `src/integrations/urlhaus.ts` and required a domain blacklist match before treating host-level URLhaus hits as `confirmed_threat` in `src/security/malware-detector.ts`, preventing false-positive high-risk scores on major platforms like `google.com` and `github.com`.

---

## [1.0.0] — 2026-12-04

### Security Hardening & Architecture

- Enforced strict privilege separation between extension UI pages and untrusted webpage content scripts; replaced content-script settings access with strictly scoped `WADJET_GET_CONTENT_PREFS` (`autoScan`, `sensitiveFormWarnings` only — **zero API key exposure**).
- Added strict sender/frame/URL validation (`sender.id`, `sender.frameId === 0`, `doesSnapshotMatchSenderUrl`), prototype-pollution key rejection, and BiDi/control-character sanitization (`sanitizeDisplayText`, `sanitizeSafeHttpUrl`).
- Hardened navigation lifecycle with monotonic per-tab navigation epochs and `AbortController` cancellation so stale async scans can never overwrite reports, badges, or warnings for a newly navigated document.
- Added MV3 service-worker restart resilience using Chrome's RAM-only `chrome.storage.session` locked to `TRUSTED_CONTEXTS`, purged immediately on tab close, navigation away, browser shutdown, and **Clear Temporary Data**.
- Fixed warning-interstitial "Return to Safety" navigation to route deliberately to `chrome://newtab` instead of looping back onto the warned URL, and added safe "Inspect Full Report" access via warning tokens.
- Hardened Manifest V3 extension CSP (`default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'none'; connect-src 'self' https:;`).

### Detection Engines & Form Protection

- Integrated offline maintained Public Suffix List (`tldts`) supporting both ICANN and private multi-tenant suffixes (`github.io`, `pages.dev`, `vercel.app`, etc.) and eliminated shared-host brand-impersonation bypasses.
- Implemented pure TypeScript RFC 3492 Punycode decoding (`decodePunycodeLabel`) with per-label multi-script detection, Unicode NFC/NFKC normalization anomaly checks, and decoded brand homograph matching.
- Migrated transport security module to `src/security/connection-security-analyzer.ts`, fixed zero-header server misclassification, and tightened HSTS/CSP/`X-Frame-Options`/`Referrer-Policy` grading.
- Scoped payment-processor trust strictly to verified HTTPS dedicated payment endpoints on payment forms (preventing arbitrary merchant subdomains or password exfiltration from bypassing warnings) and fixed monotonic form risk elevation.
- Upgraded content script to `document_start` with immediate initial form-action recording, HTML5 external `form="id"` control support, multiple `formaction` destination detection, pinned `(actionUrl, method)` pre-submission approval, accessible closed Shadow DOM dialog (Escape/focus-trap, no static targetable host ID), and throttled form warning notifications.
- Upgraded static malware heuristics (single-script `eval(atob(...))` chains, inline cryptominer patterns, expanded executable download detection) and redirect analysis (HTTP 3xx, JS `client_redirect`, meta-refresh, SPA navigation, protocol-relative open redirects).
- Expanded privacy scanner with distinct **Font Provider** and **Authentication Service** third-party categories, full accessible cookie name categorization (names only), domain-locking fix, and versioned DNR ruleset (`wadjet_tracker_protection_v1`).

### Risk Scoring & Optional Threat Intelligence

- Aligned scoring engine with the 3-category evidence taxonomy (`confirmed_threat`, `heuristic_warning`, `informational`), separated `overallScore`, `riskLevel`, `finalVerdict`, `confidence`, `evidenceSeverity`, and `scanCoverage`, and linked recommendations directly to findings.
- Added per-provider sliding-window rate limiting and caller `AbortSignal` composition in `src/integrations/api-guard.ts`, migrated Google Safe Browsing key transmission to the `X-Goog-Api-Key` header, and ensured provider failures produce explicit incomplete-scan coverage rather than clean verdicts.

### Interfaces, Tooling, Testing & Release Verification

- Upgraded all five interfaces (Popup, Detailed Security Report, Security Warning, Privacy Dashboard, Settings) with Quick Protection Actions, Scan Coverage breakdown, DNR Blocking Status, Local-Only Mode controls, Security Limitations panel, and WCAG/keyboard accessibility improvements.
- Configured ESLint (with security rules prohibiting `innerHTML`, `eval`, `new Function`, and `any`), Prettier, Vitest (unit, integration, privacy verification, adversarial, and performance suites), Playwright real Chromium MV3 browser E2E suite, and automated post-build manifest/CSP/bundle verification.
