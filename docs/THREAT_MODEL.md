# Wadjet Threat Model & Security Architecture

**Product:** Wadjet — *"Know before you share."*  
**Platform:** Google Chrome Extension Manifest V3  
**Last Updated:** 2026-12-04  

---

## 1. Security & Privacy Objectives

Wadjet evaluates website trustworthiness, third-party tracking exposure, connection security, and sensitive form submission destinations **before** users share passwords, payment cards, personal identification, or files — while strictly protecting user privacy.

### Non-Negotiable Privacy Invariants

1. **Zero User Accounts & Zero Telemetry**: No registration, user IDs, crash uploads, or analytics SDKs.
2. **Zero Browsing History Persistence**: Visited URLs, scan reports, headers, redirect chains, and warning tokens are never written to `chrome.storage.local`, `chrome.storage.sync`, `IndexedDB`, `localStorage`, or external servers.
3. **Zero Sensitive Value Access**: Form inspection never reads `.value`, `.defaultValue`, `.files`, or `FormData`.
4. **Zero Cookie Value Access**: Cookie inspection operates exclusively on JavaScript-accessible cookie *names*; values are stripped immediately and rejected at message boundaries if `=` appears. Wadjet never requests the `cookies` Chrome permission and cannot read `HttpOnly` session cookies.
5. **Local-Only by Default**: Zero external network requests occur unless the user explicitly opts in to RDAP, URLhaus, or Google Safe Browsing in Settings.
6. **Zero Credential Exposure to Untrusted Contexts**: Threat-intelligence API keys stored in `chrome.storage.local` are strictly confined to the privileged background service worker and extension settings UI, and are **never** returned to webpage content scripts.
7. **Deterministic Volatile Data Lifecycle**: All temporary per-tab data lives strictly in volatile memory (service-worker RAM + `chrome.storage.session` locked to `TRUSTED_CONTEXTS`) and is purged immediately upon tab close, main-frame navigation away, scan invalidation, browser shutdown, or user invocation of **Clear Temporary Data**.

---

## 2. Trust Boundaries & Module Architecture

Wadjet enforces strict privilege separation across four execution zones:

| Zone | Modules | Trust Level | Permitted Capabilities |
| --- | --- | --- | --- |
| **1. Hostile Webpage Main World** | Third-party page JS & DOM | **Untrusted / Potentially Hostile** | Cannot access Chrome APIs or extension internals; can mutate DOM, dispatch synthetic events, spoof UI, or attempt clickjacking. |
| **2. Isolated-World Content Script** | `src/content/*` (`index.ts`, `page-analyzer.ts`, `form-analyzer.ts`, `tracker-analyzer.ts`, `submission-monitor.ts`) | **Semi-Trusted (Untrusted Input Surface)** | Inspects DOM structure only; renders closed Shadow DOM pre-submit dialog; can ONLY send `WADJET_PAGE_SNAPSHOT`, `WADJET_GET_CONTENT_PREFS`, and `WADJET_FORM_SUBMIT_WARNING_TRIGGERED`. Never receives API keys or invokes privileged state changes. |
| **3. Privileged Background Service Worker** | `src/background/*`, `src/security/*`, `src/privacy/*`, `src/scoring/*`, `src/integrations/*`, `src/shared/*` | **Trusted** | Validates every runtime message & sender (`id`, `url`/`origin`, `tab.id`, `frameId === 0`, `documentId`), orchestrates local + opt-in scans, manages `chrome.storage.session` + `chrome.storage.local`, enforces API allowlist/rate limits/timeouts, updates DNR rulesets. |
| **4. Privileged Extension UI Pages** | `src/popup/*`, `src/report/*`, `src/warning/*`, `src/settings/*` | **Trusted (`script-src 'self'`)** | Strict CSP (`object-src 'none'`, `frame-ancestors 'none'`, `form-action 'none'`, `connect-src 'self' https:`); sanitizes all untrusted webpage strings before display; never uses `innerHTML`. |

### Module Layout & Responsibilities

```text
src/
├── background/
│   ├── service-worker.ts              # Synchronous MV3 listener registration & lifecycle hooks
│   ├── navigation-monitor.ts          # Volatile tab/session state, navigation epochs, AbortControllers, headers, redirects, DNR sync
│   ├── message-handler.ts             # Sender identity/context verification & privilege-enforced dispatch
│   └── scan-orchestrator.ts           # Deterministic local + optional external threat-intel orchestration
├── content/
│   ├── index.ts                       # Isolated-world lifecycle, SPA & MutationObserver hooks
│   ├── page-analyzer.ts               # Zero-value structural page snapshot builder
│   ├── form-analyzer.ts               # Structural form classification, form="id" & formaction inspection, mutation tracking
│   ├── tracker-analyzer.ts            # Resource timing, cookie names only, privacy links, static script indicators
│   └── submission-monitor.ts          # Pre-submit guard with pinned approval & accessible closed Shadow DOM dialog
├── security/
│   ├── url-analyzer.ts                # Normalization, fragment strip, tldts PSL, RFC 3492 Punycode decode, NFKC, mixed-script
│   ├── domain-reputation.ts           # Structural domain checks + opt-in RDAP & threat-intel synthesis
│   ├── phishing-detector.ts           # Decoded Unicode homograph, confusable skeleton, typosquat, brand impersonation
│   ├── malware-detector.ts            # Confirmed threat-intel + static obfuscation/miner/iframe/download heuristics
│   ├── redirect-analyzer.ts           # HTTP 3xx, JS/client redirects, meta-refresh, SPA transitions, downgrades, shorteners
│   ├── connection-security-analyzer.ts # HTTPS, mixed active/passive content, strict security header parsing
│   └── form-evaluator.ts              # Pure destination risk evaluation, verified payment-provider scoping
├── privacy/
│   ├── tracker-detector.ts            # Categorized local tracker signatures
│   ├── third-party-analyzer.ts        # CDN, font, payment, auth, functional embed, ad, analytics classification
│   ├── cookie-analyzer.ts             # Strictly name-only cookie categorization
│   ├── privacy-policy-analyzer.ts     # Policy, cookie notice, and opt-out / Do Not Sell link analysis
│   └── privacy-scanner.ts             # Unified local privacy assessment
├── scoring/
│   ├── risk-engine.ts                 # Weighted 30/25/15/15/15 scoring, coverage, confidence, critical override verdict
│   ├── risk-rules.ts                  # Configurable weights, penalties, clamping
│   └── explanations.ts                # Evidence-linked explanations, recommendations & honest disclaimers
├── integrations/
│   ├── api-guard.ts                   # HTTPS host allowlist, per-provider rate limiter, AbortSignal, bounded RAM cache
│   ├── safe-browsing.ts               # Google Safe Browsing v4 (X-Goog-Api-Key header, schema validation)
│   ├── urlhaus.ts                     # Abuse.ch URLhaus hostname-only lookup
│   └── rdap.ts                        # rdap.org registrable-domain-only lookup
├── shared/
│   ├── constants.ts                   # Defaults, allowlists, scoring weights, versioned DNR ruleset ID
│   ├── logger.ts                      # Privacy-redacting logger (URLs, emails, keys, JWTs, cards, IPs)
│   ├── storage.ts                     # Allowlisted chrome.storage.local + RAM-only chrome.storage.session helpers
│   ├── message-validation.ts          # Strict runtime schema validation & BiDi/control-char display sanitization
│   ├── runtime-client.ts              # Typed extension UI <-> background RPC client
│   └── types.ts                       # Canonical TypeScript interfaces
└── popup/ | report/ | warning/ | settings/
```

---

## 3. Realistic Threat Scenarios & Mitigations

| # | Threat / Attack Scenario | Target Surface | Concrete Mitigation in Wadjet |
| --- | --- | --- | --- |
| **T-1** | **Compromised Renderer / Content-Script Privilege Escalation** — Attacker leverages renderer compromise to request `WADJET_GET_SETTINGS`, `WADJET_UPDATE_SETTINGS`, or `WADJET_PROCEED_ANYWAY`. | Runtime Messaging (`message-handler.ts`) | Strict `sender.id === chrome.runtime.id` + `extension_page` vs. `content_script` separation. Content scripts cannot read API keys (`WADJET_GET_CONTENT_PREFS` returns 2 booleans only) and cannot mutate settings, clear caches, or approve warning bypasses. |
| **T-2** | **Spoofed / Stale Snapshot Injection & Async Navigation Race** — Malicious iframe or rapidly navigating page triggers a slow scan on Site A that resolves after navigation to Site B. | `navigation-monitor.ts` | Require `sender.frameId === 0` and verify `payload.url` matches live tab/sender URL. Assign monotonic per-tab navigation epoch + `AbortController`; abort in-flight scans on `onBeforeNavigate`/`onRemoved`; re-verify epoch + tab URL before storing reports, updating badges, or showing warnings. |
| **T-3** | **IDN Punycode Homograph Phishing** — Attacker hosts Cyrillic `аpple.com` (`xn--pple-43d.com`) over valid HTTPS with strong security headers. | `url-analyzer.ts`, `phishing-detector.ts`, `risk-engine.ts` | Decode every `xn--` label via RFC 3492 Punycode decoder; detect mixed Unicode scripts, NFKC anomalies, and confusable skeletons against decoded Unicode labels; critical heuristic override prevents HTTPS from classifying the page as Low/Medium Risk. |
| **T-4** | **Shared-Hosting Phishing (GitHub Pages / Cloud Storage)** — Attacker hosts `chase-verify.github.io` or `victim.github.io` posting to `evil.github.io`. | `url-analyzer.ts`, `phishing-detector.ts`, `form-evaluator.ts` | Offline ICANN + Private PSL (`tldts`) treats `github.io`, `pages.dev`, `vercel.app`, `s3.amazonaws.com` as public suffixes so sibling subdomains are cross-domain. Shared hosts are never whitelisted as official brand owners. |
| **T-5** | **Magecart / Checkout Skimmer Form Hijacking** — Post-load script rewrites `<form action>` or injects `<button formaction>` or external `<input form="...">` targeting attacker domain or `evil.shopify.com`. | `form-analyzer.ts`, `form-evaluator.ts`, `submission-monitor.ts` | Capture initial form action immediately on startup & DOM insertion; inspect `form.elements`, `button[formaction]`, and multiple submit destinations; scope payment-processor recognition to HTTPS dedicated payment hosts with payment fields only; pin `(actionUrl, method)` on user approval; render isolated closed Shadow DOM confirmation dialog. |
| **T-6** | **DOM-Derived XSS, BiDi Spoofing, & UI Redressing** — Hostile page puts `<script>`, `javascript:` URLs, or Unicode RLO (`\u202E`) in `document.title`, link text, form IDs, or `action` attributes. | `message-validation.ts`, React UI, `submission-monitor.ts` | Zero `innerHTML` anywhere; strict extension CSP; strip BiDi override & control characters in `sanitizeDisplayText()`; enforce `http:`/`https:` scheme validation on all rendered links and warning navigation targets; use closed Shadow DOM without static targetable IDs. |
| **T-7** | **Notification Flooding / Resource Exhaustion DoS** — Hostile page dispatches thousands of `submit` events, mutates DOM continuously, or injects 10,000 hidden nodes. | `content/index.ts`, `submission-monitor.ts`, `navigation-monitor.ts` | Bounded element/resource/form caps, debounced `MutationObserver` with safe node limits, per-tab notification throttling, and bounded in-memory caches (LRU cap 250) + per-provider API rate limits. |
| **T-8** | **Malformed External Threat-Intel Responses / SSRF** — Compromised proxy or API returns unexpected JSON, redirects, or hangs indefinitely. | `integrations/*` | Strict HTTPS hostname allowlist (`rdap.org`, `urlhaus-api.abuse.ch`, `safebrowsing.googleapis.com`), `credentials: 'omit'`, `cache: 'no-store'`, independent 5s `AbortController` timeouts, strict runtime response schema validation, and explicit incomplete-scan degradation (never a clean verdict on failure). |
| **T-9** | **MV3 Service-Worker Suspension During Active Interstitial** — Worker terminates while user reviews `warning.html`, breaking Return/Proceed actions or session bypasses. | `navigation-monitor.ts`, `storage.ts`, `WarningApp.tsx` | Store strictly volatile active session state in RAM-only `chrome.storage.session` (`TRUSTED_CONTEXTS`); purge on tab close, navigation, browser close, or Clear Temporary Data; ensure "Return to Safety" navigates cleanly without looping onto the blocked URL. |

---

## 4. Chrome Manifest V3 Capability Boundaries

Wadjet never fabricates capabilities that Chrome MV3 does not expose:

- **TLS Certificates**: Chrome validates certificate chains, OCSP/CRL, and expiry natively before loading HTTPS pages, but MV3 exposes **no API** to inspect raw X.509 issuer, subject, expiry date, or cipher suites.
- **Direct JS Exfiltration Outside `<form>`**: Scripts calling `fetch()`, `XMLHttpRequest`, `navigator.sendBeacon()`, or WebSockets directly on keystrokes cannot be reliably blocked without inspecting request payloads, which Wadjet refuses to do to preserve zero-value-capture privacy.
- **Programmatic `HTMLFormElement.prototype.submit()`**: Per the HTML specification, `form.submit()` does **not** dispatch a DOM `submit` event in isolated-world listeners (whereas normal user clicks, Enter key, and `form.requestSubmit()` do). Static/mutation form inspection still detects risky `action` destinations in real time and surfaces warnings in the badge/report.
- **Restricted Origins**: Chrome prevents extensions from inspecting `chrome://`, `chrome-extension://`, Chrome Web Store pages, and `file://` (unless explicitly granted by user). Wadjet classifies these transparently as `unsupported`.
- **Server-Side / CNAME-Cloaked Tracking**: Browser extensions can observe client-side third-party requests and accessible cookie names, not server-to-server data brokers or `HttpOnly` cookies.
