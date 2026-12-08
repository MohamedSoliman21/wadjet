# Wadjet Security & Privacy Testing Guide

**Last Updated:** 2026-12-04  
**Test Frameworks:** Vitest + jsdom (unit, integration, privacy, adversarial, performance) and Playwright + Chromium MV3 (real browser extension E2E).

> **Principle:** Test quantity alone is not proof of security. Every test suite targets concrete security invariants, trust boundaries, privacy guarantees, and realistic adversarial web patterns.

---

## 1. Automated Test Suites

### A. Unit & Detection Tests
- `tests/url-and-phishing.test.ts` — URL normalization, fragment stripping, multi-part PSL extraction, IDN/Punycode, mixed-script, IP literal, `@` userinfo, lookalike/typosquatting, brand-in-subdomain, and credential-harvesting patterns.
- `tests/privacy-and-trackers.test.ts` — Tracker detection, CDN/payment vs. tracker distinction, strict name-only cookie parsing, session-replay escalation on sensitive forms.
- `tests/forms-and-redirects.test.ts` — Legitimate payment processor recognition, cross-domain/HTTP form flagging, post-load `action` mutation hijacking, SPA standalone inputs, HTTP redirect chains, downgrades, shorteners, open redirects, meta-refresh.
- `tests/domain-reputation-and-integrations.test.ts` — `api-guard.ts` HTTPS allowlist enforcement, Safe Browsing, URLhaus, and RDAP parsing & failure degradation.
- `tests/risk-scoring.test.ts` — Configurable 30/25/15/15/15 weights, conservative local-only ceilings, confirmed critical threat overrides, HTTPS non-trustworthiness invariant, unknown status on insufficient data.
- `tests/scenarios.test.ts` — Seven end-to-end risk scenarios across legitimate HTTPS, phishing + Safe Browsing, heavy trackers, Stripe e-commerce, downgrade redirects, SPA login forms, and hijacked checkout forms.

### B. Adversarial & Detection Hardening Tests
- `tests/adversarial-and-detection.test.ts` —
  - Real-world Chrome RFC 3492 Punycode homograph decoding (`https://xn--pple-43d.com` -> Cyrillic `аpple.com` -> `critical` mixed-script + Apple lookalike).
  - Maintained PSL (`tldts`) multi-tenant isolation (`victim.github.io` vs. `evil.github.io`) and shared-host brand spoofing (`chase-verify.github.io`, `stripe-billing.pages.dev`).
  - Malformed URL safety (`javascript:`, `data:`, invalid brackets).
  - Zero-header server detection (`{ captured: true, headers: {} }`) vs. uncaptured headers, and strict CSP/`X-Frame-Options: ALLOWALL`/`Referrer-Policy` grading.
  - Payment processor spoofing (`attacker-store.shopify.com`, `stripe.com.evil.test`, password exfiltration to Stripe) and monotonic form risk elevation.
  - HTML5 external `form="id"` controls, multiple `formaction` submit destinations, closed Shadow DOM isolation (`shadowRoot === null`, no predictable static ID).
  - Single-script `eval(atob(...))` static detection (strictly `heuristic_warning`, never confirmed malware), JS `client_redirect` & SPA redirect classification, protocol-relative open redirects (`//evil.test`), font/auth third-party categories, full name-only cookie categorization, BiDi RLO stripping, and prototype-pollution rejection (`__proto__`).

### C. Integration, MV3 Lifecycle & Privacy Verification Tests
- `tests/privacy-safeguards-and-security.test.ts` —
  - Spy-verified proof that `.value` and `.files` getters are called **0 times** during DOM inspection and submission interception.
  - Log sanitizer redaction of URLs, emails, API keys, card numbers, JWTs, Bearer tokens, and IPs.
  - Allowlisted settings storage filtering and Manifest V3 forbidden-permission/CSP checks.
- `tests/integration-lifecycle-and-privacy.test.ts` —
  - **Zero API Keys in Content Scripts:** Proves `WADJET_GET_SETTINGS` is rejected from `content_script` and `WADJET_GET_CONTENT_PREFS` returns strictly `{ autoScan, sensitiveFormWarnings }`.
  - **Sender/Frame/URL Verification:** Rejects foreign extension IDs, sub-frame (`frameId !== 0`) messages, and URL-mismatched snapshots.
  - **Navigation Race Cancellation:** Proves mid-flight async scans are aborted and discarded when a tab navigates away.
  - **MV3 Service Worker Restart Recovery:** Simulates full JS memory wipe and verifies pending warnings, full reports, and session bypasses recover from RAM-only `chrome.storage.session`, while **Return to Safety** navigates cleanly to `chrome://newtab` without redirect loops.
  - **Zero Network in Local-Only Mode & Header Auth:** Confirms 0 `fetch` calls by default and confirms Safe Browsing sends `X-Goog-Api-Key` header (never `?key=` in URL).
  - **Per-Provider Rate Limiting & Incomplete Coverage:** Verifies 30 req/min rate limit and proves failed external providers degrade `scanCoverage.status` to `incomplete` (never clean).
  - **DNR Sync & Notification Throttling:** Verifies `wadjet_tracker_protection_v1` enable/disable and form warning rate limiting.

### D. Performance & Bounded Memory Tests
- `tests/performance.test.ts` —
  - Large DOM stress test (3,000+ nodes, 70 forms, 600 third-party resources) asserting fast completion and strict resource/form caps.
  - Threat-intel LRU cache eviction test confirming max 250 entries.

### E. Real Chromium Manifest V3 Browser Tests (Playwright)
- `e2e/wadjet-extension.spec.ts` —
  - Loads unpacked `dist/` in real Chromium with active MV3 service worker.
  - Verifies Popup, Detailed Security Report, Privacy Dashboard, Security Warning, and Settings render with **zero console or CSP errors**.
  - Tests live normal form submission, `form.requestSubmit()`, closed Shadow DOM isolation, Escape dismissal, dynamic post-load `action` hijacking, hosted Stripe iframe, and zero credential/cookie-value leakage in rendered UI.
  - Tests live SPA `history.pushState` navigation, concurrent tab isolation, tab-close volatile cleanup in `chrome.storage.session`, zero browsing history in `chrome.storage.local`, offline operation, DNR toggling, and zero unauthorized external network requests.

---

## 2. Running All Verification Gates

```bash
npm run typecheck      # TypeScript strict check
npm run lint           # ESLint (forbids innerHTML, eval, new Function, any)
npm run test           # Vitest unit, integration, privacy, adversarial & performance suites
npm run build          # Deterministic MV3 build + automated post-build manifest/CSP/secret audit
npm run test:e2e       # Playwright real Chromium MV3 browser tests
```
