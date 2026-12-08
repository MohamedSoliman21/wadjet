# Wadjet Privacy Architecture

**Last Updated:** 2026-12-04  
**Core Principle:** *Protect users without collecting their data.*

This document provides complete technical transparency on what data Wadjet processes, where processing happens, what (if anything) leaves the user's device, and the exact lifecycle of every volatile and stored data element.

---

## 1. Data Processing & Retention Matrix

| Data Category | Processed Locally (On-Device) | Leaves Device? | Persisted to Disk? | Volatile Lifecycle |
| --- | --- | --- | --- | --- |
| Active tab URL & hostname | Yes (RAM + `chrome.storage.session`) | **No** by default; see §2 if external intel enabled | **Never** | Fragments (`#...`) & credentials stripped. Purged immediately on tab close, main-frame navigation away, browser shutdown, or **Clear Temporary Data**. |
| HTTP Redirect Chain (`main_frame`) | Yes (RAM + `chrome.storage.session`) | **Never** | **Never** | Query strings & fragments stripped; max 20 hops per tab. Purged on navigation/tab close/clear. |
| HTTP Response Headers (`main_frame`) | Yes (7 allowlisted security headers only) | **Never** | **Never** | Allowlist: `HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `Feature-Policy`. `Set-Cookie` and `Authorization` are never captured. |
| Page Resources (`PerformanceResourceTiming` & DOM URLs) | Yes (volatile memory) | **Never** | **Never** | Query parameters stripped; capped at 450 entries. Used locally for trackers, third-party categories, and mixed content. |
| Form Structure & Action URLs | Yes (volatile memory) | **Never** | **Never** | Only structural attributes (`type`, `name`, `id`, `autocomplete`, `placeholder`, `aria-label`, `action`, `formaction`, `method`, `enctype`) inspected. |
| **Form Field Values (Passwords, Cards, PII, Files)** | **Never accessed** | **Never** | **Never** | Verified by automated spy tests asserting `.value` and `.files` getters are called `0` times. |
| JavaScript-Accessible Cookie Names | Yes (names only) | **Never** | **Never** | Values discarded immediately on `;`/`=` split; message validator explicitly rejects any cookie string containing `=` or `;`. |
| **`HttpOnly` Authentication / Session Cookies** | **Inaccessible by design** | **Never** | **Never** | Wadjet does not request the Chrome `cookies` permission. |
| Page HTML / Text Content | Never stored or exported | **Never** | **Never** | Targeted local structural queries only; full HTML is never serialized or transmitted. |
| User Preferences & Optional API Keys | Yes (privileged contexts only) | **Never** (keys sent strictly to their allowlisted API when enabled) | Yes (`chrome.storage.local`) | Strictly schema-filtered to allowlisted preference keys (`src/shared/storage.ts`). **API keys are never sent to content scripts.** |
| Temporary Warning Tokens & Session Bypasses | Yes (RAM + `chrome.storage.session`) | **Never** | **Never** | `chrome.storage.session` is RAM-only (never written to disk), locked to `TRUSTED_CONTEXTS`, bounded (max 30 warnings / 50 bypasses), 15m warning TTL, cleared on browser exit or **Clear Temporary Data**. |

---

## 2. Optional External Network Requests (Opt-In Only)

By default (`DEFAULT_USER_SETTINGS`), **all external lookups are disabled (Local-Only Mode)**, meaning **zero network requests** leave the browser.

If explicitly enabled in **Wadjet → Settings**, every request passes through `src/integrations/api-guard.ts` enforcing HTTPS-only, `ALLOWED_EXTERNAL_API_HOSTS`, `credentials: 'omit'`, `cache: 'no-store'`, per-provider sliding-window rate limiting (30 req/min), 5-second `AbortController` timeout + navigation abort propagation, and bounded RAM caching (max 250 entries):

1. **RDAP (`https://rdap.org/domain/{registrableDomain}`)** — sends registrable domain (eTLD+1) only.
2. **Abuse.ch URLhaus (`https://urlhaus-api.abuse.ch/v1/host/`)** — sends hostname only + optional user `Auth-Key` header.
3. **Google Safe Browsing v4 (`https://safebrowsing.googleapis.com/v4/threatMatches:find`)** — sends normalized URL (without fragment/credentials) + user API key via `X-Goog-Api-Key` header (never in URL query string).

See [API_INTEGRATIONS.md](API_INTEGRATIONS.md) for full schemas, disclosures, and failure semantics.

---

## 3. Technical Privacy & Security Safeguards

1. **Zero Form Value Access (`src/content/form-analyzer.ts`, `src/content/submission-monitor.ts`):** Reads structural attributes only via `getAttribute(...)`; never touches `.value`, `.defaultValue`, `.files`, or `FormData`.
2. **Zero API Keys in Content Scripts (`src/shared/message-validation.ts`, `src/background/message-handler.ts`):** Content scripts can only call `WADJET_GET_CONTENT_PREFS` (returning `{ autoScan, sensitiveFormWarnings }`); `WADJET_GET_SETTINGS` is strictly restricted to privileged extension pages.
3. **Isolated Pre-Submission Warning UI (`src/content/submission-monitor.ts`):** Closed Shadow DOM (`attachShadow({ mode: 'closed' })`) with `textContent` (zero `innerHTML`), no static predictable host ID, pinned `(actionUrl, method)` approval, and full keyboard accessibility.
4. **Strict Message Validation & Navigation Context Binding (`src/shared/message-validation.ts`, `src/background/navigation-monitor.ts`):** Enforces `sender.id`, `sender.frameId === 0`, `doesSnapshotMatchSenderUrl`, prototype-pollution key rejection, BiDi/control-character sanitization, and monotonic per-tab navigation epochs with `AbortController` cancellation.
5. **Privacy-Preserving Logging (`src/shared/logger.ts`):** Redacts URLs, emails, API keys, Bearer tokens, JWTs, IPv4 addresses, and card-like digit sequences.
6. **Least-Privilege Permissions & Strict CSP (`public/manifest.json`):** Excludes `history`, `cookies`, `bookmarks`, `identity`, `clipboardRead`, `clipboardWrite`, `downloads`, `debugger`, `proxy`, `webRequestBlocking`, `management`, `geolocation`, `<all_urls>`, `file://*/*`, `web_accessible_resources`, and `externally_connectable`. Enforces `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'none'; connect-src 'self' https:;` — blocking plaintext `http:`/`ws:` connections at the browser CSP layer while allowing opt-in HTTPS requests (enforced by `api-guard.ts` exact-host allowlists and `redirect: 'error'` on Safe Browsing/URLhaus, plus HTTPS-only registry redirects on RDAP).
7. **Deterministic Volatile Data Cleanup:** Active-tab volatile data (both JS RAM Maps and RAM-only `chrome.storage.session`) is purged immediately on `tabs.onRemoved` (including post-SW-restart `warning:*` session sweep), `webNavigation.onBeforeNavigate` (including navigations to `chrome://newtab` or `about:blank`), LRU eviction, scan invalidation, browser shutdown, and **Clear Temporary Data**. Local and RFC 1918 / intranet addresses (`10.x`, `172.16-31.x`, `192.168.x`, `169.254.x`, `::1`, `fc00::/7`, `fe80::/10`, `*.local`, `*.internal`) are never transmitted to external APIs even when opted in.
