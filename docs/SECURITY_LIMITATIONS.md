# Wadjet Security Limitations & Scope

Wadjet is engineered to be transparent and accurate. A trustworthy security product clearly distinguishes **what it verifies locally**, **what requires optional external services**, and **what Chrome Manifest V3 browser extensions fundamentally cannot observe**.

---

## 1. Local Extension Checks vs. External Infrastructure

| Capability | Performed Locally in Extension? | Requires External API / Infrastructure? | Notes |
| --- | --- | --- | --- |
| HTTPS vs. HTTP transport | Yes | No | Verifies protocol only; HTTPS encrypts transit and does **not** prove trustworthiness. |
| Raw X.509 TLS certificate fields (Issuer, Expiry, Cipher, CT logs) | **No** | Yes (server-side probe) | Chrome MV3 provides no extension API to inspect raw TLS certificate chains. Chrome itself validates certificate trust before loading HTTPS pages; Wadjet never fabricates certificate fields. |
| Mixed active & passive content | Yes | No | Inspects `PerformanceResourceTiming` and DOM resource elements on HTTPS pages. |
| HTTP Security Headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`) | Yes (passively via `webRequest.onHeadersReceived`) | No | Captured on `main_frame` loads (including detecting servers that omit all security headers); already-open tabs prior to extension load require a page refresh. |
| Redirect & Navigation Analysis (HTTP 3xx, JS `client_redirect`, Meta-Refresh, SPA) | Yes (`webRequest.onBeforeRedirect` + `webNavigation.onCommitted` + `onHistoryStateUpdated` + DOM) | No | Distinguishes HTTP redirects, client-side JS redirects, meta-refresh, SPA transitions, downgrades, shorteners, and open-redirect query parameters. |
| PSL Domain Extraction, Punycode Decoding & Homograph / Lookalike Analysis | Yes (offline `tldts` PSL + RFC 3492 decoder) | No | Decodes `xn--` Punycode labels, checks multi-script/NFKC anomalies, and covers curated high-target brands; cannot know every regional or niche brand globally. |
| Known Phishing / Malware Threat Feeds | No (static feeds go stale) | Yes (opt-in Safe Browsing / URLhaus) | Local-Only Mode cannot match newly reported threat-feed URLs unless the user opts in via Settings. |
| Domain Registration Age / Registrar | No | Yes (opt-in RDAP) | Some ccTLD registries do not publish creation dates via public RDAP. |
| Third-Party Trackers & Categorization | Yes | No | Categorizes CDNs, font providers, payment processors, auth services, embeds, ads, analytics, session replay, and fingerprinting locally; server-side or CNAME-cloaked first-party tracking cannot be observed from the browser. |
| Accessible Cookie Names & Categories | Yes (names only) | No | `HttpOnly` cookies are intentionally inaccessible (Wadjet does not request the `cookies` API). |
| Sensitive Form Structure, Destination & Pre-Submit Guard | Yes | No | Inspects `<form>`, external `form="id"` controls, standalone SPA inputs, `action`, `formaction`, multiple submit destinations, and post-load `action` mutations without reading input values. |

---

## 2. Specific Technical & Platform Limitations

### A. HTTPS Is Not Proof of Trustworthiness
Phishing websites routinely obtain valid TLS certificates and serve over HTTPS. Wadjet weights Connection Security at 15% and prevents HTTPS from elevating lookalike domains, confirmed threats, or suspicious form destinations into Low Risk.

### B. Zero-Day Phishing & Compromised Legitimate Websites
- Brand-new phishing domains that do not impersonate curated brands and are not yet listed in Safe Browsing/URLhaus may not trigger warnings.
- Compromised legitimate websites may retain established domain age while serving malicious scripts.

### C. Form Interception Scope (Programmatic `form.submit()`, Iframes & JS Fetch/XHR Exfiltration)
- Wadjet's pre-submission closed Shadow DOM guard intercepts normal HTML form submissions (submit button clicks, Enter key, `formaction` buttons, external `form="id"` submitters) and `HTMLFormElement.prototype.requestSubmit()`, and pins user approval to the reviewed `(actionUrl, method)`.
- **Top-Level Frame Scope (`all_frames: false`):** Content scripts run in top-level documents only. Forms embedded inside third-party or same-origin `<iframe>` elements are not inspected or intercepted by the pre-submission guard (hosted payment iframes such as Stripe Elements are recognized by `iframe[src]`).
- **Known HTML/MV3 Limitation:** Per the HTML specification, calling `HTMLFormElement.prototype.submit()` directly does **not** dispatch a DOM `submit` event in isolated worlds, and scripts that read keystrokes directly and transmit them via `fetch()`, `XMLHttpRequest`, `navigator.sendBeacon()`, or WebSockets bypass `<form>` submission entirely. Intercepting raw network request bodies would violate Wadjet's strict zero-value-capture privacy guarantee.
- **Post-Load Interstitial Timing:** Because Chrome MV3 removes blocking `webRequest`, full-page security warning interstitials redirect tabs after initial navigation/scan completion rather than blocking the HTTP connection pre-flight.
- Wadjet mitigates this through early `document_start` mutation monitoring, static eval-chain/obfuscation heuristics, session-replay co-location warnings, third-party visibility, and optional threat intelligence.

### D. Shared DOM Host Element Limitation
Although the pre-submission warning UI lives inside an isolated **closed** Shadow DOM (preventing host-page JS from reading or clicking inside it) and avoids predictable static IDs, any DOM element attached to the page's `documentElement` technically resides in the shared DOM tree and could be targeted by aggressive host-page DOM-wiping scripts. Wadjet additionally surfaces form risks in the privileged extension badge, popup, detailed report, and throttled Chrome notifications outside page control.

### E. Restricted Chrome Pages
Chrome prohibits extensions from injecting content scripts into privileged surfaces (`chrome://`, `chrome-extension://`, Chrome Web Store pages, PDF internals, and `file://` unless explicitly permitted). Wadjet transparently labels these as `unsupported` rather than fabricating scan results.

### F. Service Worker Volatility (Manifest V3)
Chrome MV3 suspends idle background service workers after ~30 seconds. Wadjet preserves strictly volatile active-tab state, short-TTL warning tokens, and session bypasses in Chrome's RAM-only `chrome.storage.session` (locked to `TRUSTED_CONTEXTS`, never written to disk, destroyed on browser shutdown). If volatile state is absent or cleared, Wadjet cleanly reconstructs local analysis on demand (main-frame HTTP headers require a page reload to observe passively).

### G. External API Availability & Rate Limits
Optional integrations (RDAP, URLhaus, Google Safe Browsing) depend on third-party uptime, rate limits, and valid user keys. Failures (`timeout`, `unavailable`, `rate_limited`, `not_configured`, `error`) **never** produce a clean verdict and always mark `scanCoverage.status` as `incomplete`.
