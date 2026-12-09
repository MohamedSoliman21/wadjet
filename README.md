# Wadjet — Privacy-First Website Security & Privacy Browser Extension

> **"Know before you share."**

Wadjet is an enterprise-grade, privacy-first Manifest V3 security and privacy browser extension (supporting **Chromium/Chrome**, **Firefox**, and **Safari**) engineered to help users evaluate website trustworthiness **before** entering passwords, payment details, personal information, or uploading sensitive documents — **without collecting user data or storing browsing history**.

---

## Core Privacy Guarantees

- **Zero accounts, zero telemetry, zero analytics** — works immediately after install.
- **Zero browsing history persistence** — active scan state lives strictly in volatile memory (service-worker RAM + RAM-only `chrome.storage.session` restricted to `TRUSTED_CONTEXTS`) and is purged immediately when tabs close, documents navigate away, the browser closes, or you click **Clear Temporary Data**.
- **Zero form value access** — inspects only structural form metadata (`type`, `name`, `autocomplete`, `action`, `formaction`, `method`, `enctype`); **never** reads `.value`, `.defaultValue`, `.files`, or `FormData`.
- **Zero cookie value access** — inspects JavaScript-accessible cookie *names* only; never requests Chrome's privileged `cookies` permission and cannot access `HttpOnly` session cookies.
- **Local-Only Mode by default** — zero external network requests leave your device unless you explicitly opt in to optional threat intelligence integrations in Settings.
- **Zero API credentials in content scripts** — stored API keys stay strictly inside privileged extension contexts and are never exposed to webpage content scripts.
- **Honest, deterministic risk scoring** — uses three clear evidence categories (**Confirmed Threat**, **Heuristic Warning**, **Informational Finding**), separates score / confidence / peak severity / scan coverage / final verdict, never treats missing or failed checks or HTTPS alone as proof of safety, and overrides favorable scores on confirmed critical threats.

---

## Key Capabilities

### 1. Website Reputation, Phishing & Homograph Detection
- URL normalization, fragment & credential stripping, and offline maintained Public Suffix List (`tldts`) covering both ICANN and private multi-tenant suffixes (`github.io`, `pages.dev`, `vercel.app`, etc.)
- Pure TypeScript **RFC 3492 Punycode decoding**, per-label multi-script detection, Unicode NFC/NFKC normalization anomaly checks, and decoded brand homograph / typosquatting / subdomain impersonation detection
- IP-literal host, deceptive `@` userinfo, excessive subdomain, and double-extension detection
- Local static malware & script heuristics (eval/atob/fromCharCode chains, heavily obfuscated inline scripts, hidden external iframes, cryptominer indicators, direct executable downloads — never executed and never falsely labeled confirmed malware)
- **Optional opt-in threat intelligence** (disabled by default, HTTPS-only host allowlists, 30 req/min rate limiting, 5s timeouts + navigation abort cancellation, strict schema validation):
  - **RDAP (`rdap.org`)** — registrable domain age & registrar
  - **Abuse.ch URLhaus (`urlhaus-api.abuse.ch`)** — hostname-only malware lookup
  - **Google Safe Browsing v4 (`safebrowsing.googleapis.com`)** — fragment-stripped URL check with user API key sent via `X-Goog-Api-Key` header

### 2. Website Privacy Scanner & Privacy Dashboard
- Detects advertising, analytics, session replay, fingerprinting, social tracking, tag managers, and error telemetry locally
- Categorizes third-party services accurately across **CDNs**, **Font Providers**, **Payment Processors**, **Authentication Services**, **Functional Embeds**, **Advertising**, **Analytics**, and **Session Replay**
- Categorizes all JavaScript-accessible cookie **names only** (never values)
- Detects Privacy Policy, Cookie Policy, and Opt-Out / "Do Not Sell or Share" links
- Optional opt-in versioned **Chrome Declarative Net Request (DNR)** static tracker-blocking ruleset (`wadjet_tracker_protection_v1`, disabled by default) with live status & controls in Popup, Privacy Dashboard, and Settings

### 3. Sensitive Information & Pre-Submission Protection
- Detects password, payment card, hosted payment iframe, email, phone, address, personal ID, and file-upload form structures (including HTML5 external `form="id"` controls and standalone SPA inputs)
- Evaluates unencrypted HTTP destinations, unexpected cross-domain destinations (while strictly recognizing verified HTTPS payment endpoints for Stripe, PayPal, Adyen, Square, and Braintree on payment forms), multiple conflicting `formaction` destinations, and post-load `action` mutation hijacking (captured from `document_start`)
- Renders an accessible, isolated **closed Shadow DOM** pre-submission confirmation dialog with pinned `(actionUrl, method)` approval

### 4. Connection Security & Redirect Monitoring
- HTTPS vs. HTTP transport verification, active & passive mixed content detection
- Passive `main_frame` HTTP security header grading (`HSTS`, `CSP`, `X-Frame-Options` / `frame-ancestors`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`) — accurately distinguishing zero-header responses from uncaptured tabs
- Full navigation & redirect analysis distinguishing **HTTP 3xx redirects**, **JavaScript `client_redirect`**, **HTML meta-refresh**, **SPA history navigation**, cross-domain chains, HTTPS-to-HTTP downgrades, URL shorteners, and open-redirect query parameters

### 5. Deterministic Weighted Risk Scoring Engine
Configurable weights: **Domain Reputation (30%)**, **Phishing & Malicious Activity (25%)**, **Connection Security (15%)**, **Privacy & Tracking (15%)**, **Forms & Data-Sharing Risks (15%)**.  
Classifications: **80–100 Low Risk**, **50–79 Medium Risk**, **0–49 High Risk**, **Unknown (Insufficient Information)**, and **Confirmed Threat (Critical Override)**.

---

## Architecture

```text
wadjet/
├── public/
│   ├── manifest.json                       # Hardened Chrome MV3 manifest & strict CSP
│   ├── icons/                              # Deterministic PNG icons (16/32/48/128) + SVG
│   └── rules/tracker-block-rules.json      # Versioned opt-in DNR static tracker ruleset
├── src/
│   ├── background/
│   │   ├── service-worker.ts               # Synchronous MV3 listener init & session lock
│   │   ├── navigation-monitor.ts           # Volatile RAM + chrome.storage.session lifecycle, AbortControllers, headers, redirects, DNR
│   │   ├── message-handler.ts              # Strict sender/frame/URL verification & privilege-separated dispatch
│   │   └── scan-orchestrator.ts            # Local + optional external scan orchestration
│   ├── content/
│   │   ├── index.ts                        # document_start isolated-world hooks & bounded MutationObserver
│   │   ├── page-analyzer.ts                # Zero-value structural page snapshot builder
│   │   ├── form-analyzer.ts                # Form structure, form="id", formaction & mutation tracking
│   │   ├── tracker-analyzer.ts             # Resource timing, cookie names only, policy links, static script indicators
│   │   └── submission-monitor.ts           # Pinned pre-submit guard & accessible closed Shadow DOM dialog
│   ├── security/
│   │   ├── brand-catalog.ts                # Protected brand domains & impersonation targets
│   │   ├── url-analyzer.ts                 # Normalization, tldts PSL, RFC 3492 Punycode, NFKC, multi-script
│   │   ├── domain-reputation.ts            # Local structure + RDAP + threat-intel synthesis
│   │   ├── phishing-detector.ts            # Decoded Unicode homograph, typosquat & brand spoofing
│   │   ├── malware-detector.ts             # Confirmed feeds + static local script/DOM heuristics
│   │   ├── redirect-analyzer.ts            # HTTP/JS/meta-refresh/SPA redirects, downgrades, shorteners
│   │   ├── connection-security-analyzer.ts # HTTPS, mixed content, strict security header grading
│   │   └── form-evaluator.ts               # Pure destination evaluation & verified payment scoping
│   ├── privacy/
│   │   ├── tracker-detector.ts             # Categorized tracker signatures
│   │   ├── third-party-analyzer.ts         # CDN, font, payment, auth, embed, ad & analytics classifier
│   │   ├── cookie-analyzer.ts              # Name-only cookie categorization
│   │   ├── privacy-policy-analyzer.ts
│   │   └── privacy-scanner.ts
│   ├── scoring/
│   │   ├── risk-engine.ts                  # Weighted scoring, coverage, confidence, critical override verdict
│   │   ├── risk-rules.ts                   # Configurable weights, penalties & severity ranking
│   │   └── explanations.ts                 # Evidence-linked recommendations & disclaimers
│   ├── integrations/
│   │   ├── api-guard.ts                    # HTTPS allowlist, 30 req/min rate limit, AbortSignal, bounded RAM cache
│   │   ├── safe-browsing.ts                # Google Safe Browsing v4 (X-Goog-Api-Key header)
│   │   ├── urlhaus.ts                      # Abuse.ch URLhaus hostname-only lookup
│   │   └── rdap.ts                         # rdap.org registrable-domain-only lookup
│   ├── shared/
│   │   ├── browser-api.ts                  # Cross-browser MV3 WebExtension API adapter
│   │   ├── constants.ts                    # Defaults, allowlists, scoring config, versioned DNR ID
│   │   ├── domain-utils.ts                 # Shared registrable-domain & host utilities
│   │   ├── ErrorBoundary.tsx               # React error boundary for extension UI screens
│   │   ├── logger.ts                       # Privacy-redacting logger
│   │   ├── storage.ts                      # Allowlisted chrome.storage.local + TRUSTED_CONTEXTS session helpers
│   │   ├── message-validation.ts           # Runtime schema validation & BiDi/control-char sanitizer
│   │   ├── messaging.ts                    # Typed message channel utilities
│   │   ├── runtime-client.ts               # Typed extension UI RPC client
│   │   └── types.ts                        # Canonical TypeScript interfaces
│   ├── ui/                                 # Shared React UI components & hooks
│   ├── styles/                             # Shared Tailwind CSS styles
│   ├── popup/                              # Screen 1: Main Popup
│   ├── report/                             # Screen 2: Security Report & Screen 4: Privacy Dashboard
│   ├── warning/                            # Screen 3: Security Warning Interstitial
│   └── settings/                           # Screen 5: Settings & Privacy Controls
├── tests/                                  # Vitest unit, integration, privacy, adversarial & performance suites
├── e2e/                                    # Playwright real Chromium MV3 browser E2E suite
├── scripts/
│   ├── build-extension.mjs                 # Multi-browser MV3 build (Chromium, Firefox, Safari) + security/CSP/secret audit
│   └── generate-icons.mjs                  # Pure-Node deterministic PNG icon generator
└── docs/                                   # Enterprise security, privacy, threat model & release docs
```

---

## Build, Verification & Installation

```bash
# Install dependencies
npm install

# TypeScript strict typecheck
npm run typecheck

# ESLint security & code quality checks
npm run lint

# Prettier formatting check
npm run format:check

# Run Vitest unit, integration, privacy, adversarial & performance tests
npm run test

# Regenerate deterministic PNG icons
npm run generate:icons

# Build production MV3 extension (runs post-build bundle audit)
npm run build            # Chromium (dist/)
npm run build:chromium   # Chromium (dist/)
npm run build:firefox    # Firefox 121+ (dist-firefox/)
npm run build:safari     # Safari (dist-safari/)
npm run build:all        # All targets

# Run full verification suite (typecheck, lint, format:check, test, build)
npm run verify

# Run Playwright real Chromium MV3 browser E2E tests
npm run test:e2e
```

### Load Unpacked into a Browser

**Chrome / Chromium (Edge, Brave, Arc)**
1. Navigate to `chrome://extensions` and enable **Developer mode**.
2. Click **Load unpacked** and select the `dist/` directory.
3. Pin **Wadjet** to the browser toolbar.

**Firefox (121+)**
1. Run `npm run build:firefox`.
2. Navigate to `about:debugging#/runtime/this-firefox`.
3. Click **Load Temporary Add-on…** and select `dist-firefox/manifest.json`.

**Safari**
1. Run `npm run build:safari`.
2. Convert the built WebExtension into a Safari Xcode project using `xcrun safari-web-extension-converter dist-safari`, then build and enable it in Safari Settings → Extensions.

---

## Documentation

- [Threat Model & Security Architecture](docs/THREAT_MODEL.md)
- [Privacy Architecture](docs/PRIVACY_ARCHITECTURE.md)
- [Security Limitations & MV3 Scope](docs/SECURITY_LIMITATIONS.md)
- [Security & Privacy Testing Guide](docs/SECURITY_TESTING.md)
- [Optional Threat Intelligence API Integrations](docs/API_INTEGRATIONS.md)
- [RFC: All-Frames Form Inspection](docs/RFC_ALL_FRAMES_FORM_INSPECTION.md)
- [Chrome Web Store Release Guide](docs/CHROME_WEB_STORE.md)
- [Contributing Guidelines](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)
