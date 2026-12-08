# Chrome Web Store Preparation Guide — Wadjet

This guide covers packaging, permission justifications, Privacy Practices disclosures, and QA verification for submitting **Wadjet** to the Chrome Web Store.

---

## 1. Build & Package the Release Archive

1. Run all automated verification gates before packaging:
   ```bash
   npm run typecheck
   npm run lint
   npm run test
   npm run build
   npm run test:e2e
   ```
   `npm run build` automatically executes a post-build audit verifying manifest v3 schema, referenced asset existence, versioned DNR ruleset default-disabled state, strict CSP, zero `externally_connectable`, zero forbidden permissions, zero remote script tags, and zero hardcoded secrets.
2. Verify `dist/` contains:
   - `manifest.json` (MV3, version matching release tag)
   - `background.js` (single self-contained ES module)
   - `content.js` (single self-contained IIFE)
   - `popup.html`, `report.html`, `warning.html`, `options.html`
   - `assets/` (compiled JS & CSS)
   - `icons/icon16.png`, `icon32.png`, `icon48.png`, `icon128.png`
   - `rules/tracker-block-rules.json`
3. Create the upload ZIP from **inside** `dist/` (so `manifest.json` sits at the ZIP root):
   ```powershell
   Compress-Archive -Path dist\* -DestinationPath wadjet-v1.0.0.zip -Force
   ```

---

## 2. Permission Justification Table (Chrome Web Store Review)

**Single Purpose Description:**
> Wadjet analyzes websites in real time on the user's device to detect security risks, third-party trackers, and risky sensitive form submission destinations before users share passwords, payment details, or personal documents.

| Permission | Reviewer Justification |
| --- | --- |
| `storage` | Stores allowlisted user preferences and optional user-provided threat-intelligence API keys in `chrome.storage.local`, and stores strictly volatile RAM-only active-tab/warning session state in `chrome.storage.session` (`TRUSTED_CONTEXTS`, never written to disk, cleared on tab close, navigation away, browser exit, or Clear Temporary Data). Never stores browsing history or form values. |
| `tabs` | Reads the active tab's URL for live security reports, clears volatile per-tab state immediately when tabs close, and navigates deliberately to a safe page (`chrome://newtab`) from security warning interstitials. |
| `webNavigation` | Detects top-level navigations, client-side redirects (`onCommitted`), and SPA route changes (`onHistoryStateUpdated`) to cancel stale scans, purge previous-document state, and trigger automatic local scans. |
| `webRequest` | Read-only observation of `main_frame` HTTP 3xx redirects (`onBeforeRedirect`) and 7 allowlisted HTTP security headers (`onHeadersReceived`: HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Feature-Policy). Never inspects request bodies, `Set-Cookie`, or `Authorization`. |
| `scripting` | Injects the local structural page analyzer on demand if a user opens Wadjet on a tab loaded prior to extension installation or reload. |
| `notifications` | Displays optional, rate-limited Chrome alerts for High-Risk sites, risky form submission destinations, or tracker thresholds when enabled in Settings. |
| `declarativeNetRequest` | Enables an opt-in versioned static ruleset (`wadjet_tracker_protection_v1`, disabled by default) allowing users to block known third-party advertising, fingerprinting, and session-replay scripts natively in Chrome without touching essential CDNs, fonts, auth, or payment processors. |
| `host_permissions` (`http://*/*`, `https://*/*`) | Required to passively inspect HTTP security headers, redirect chains, third-party trackers, and sensitive form destinations on standard web pages immediately after install. Explicitly excludes `file://*/*`, `chrome://*/*`, and `<all_urls>`. |

**Remote Code Declaration:**
- **Are you using remote code?** **No.** All executable JavaScript and CSS are bundled locally inside the extension package (`default-src 'self'; script-src 'self'; object-src 'none';`).

---

## 3. Privacy Practices / Data Use Certification

- **Does Wadjet collect or sell user data?** **No.**
- **Default Install Mode:** Local-Only Mode; zero outbound network requests leave the device.
- **Opt-In Threat Intelligence Disclosure:** Explicitly disclose in the Store Listing and Privacy Policy that if the user opts in to RDAP (`rdap.org`), URLhaus (`urlhaus-api.abuse.ch`), or Google Safe Browsing (`safebrowsing.googleapis.com`), the corresponding registrable domain, hostname, or fragment-stripped URL is sent directly to that provider with no Wadjet backend intermediary.
- **Limited Use Certification:** Wadjet collects no browsing history, reads no form input values or cookie values, embeds no analytics/ad SDKs, and transfers no user data except explicit user-enabled threat intelligence lookups.

---

## 4. Store Listing Assets & Pre-Submission QA Checklist

- [x] Extension icons (`16x16`, `32x32`, `48x48`, `128x128` PNGs in `public/icons/`)
- [x] Automated Vitest unit, integration, privacy, adversarial & performance suites passing
- [x] Automated Playwright real Chromium MV3 E2E suite passing with zero console/CSP errors
- [x] Automated post-build manifest, CSP, asset, and secret-leak verification passing
- [ ] Store promotional screenshots (`1280x800` PNG/JPEG) covering Popup, Security Report, Privacy Dashboard, Security Warning, and Settings
- [ ] Small promo tile (`440x280`)
- [ ] Hosted public Privacy Policy URL matching `docs/PRIVACY_ARCHITECTURE.md`
