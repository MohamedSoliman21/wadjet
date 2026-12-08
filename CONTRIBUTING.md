# Contributing to Wadjet

Thank you for helping keep Wadjet secure, private, and reliable.

Wadjet is a privacy-first Chrome Manifest V3 security extension. Every contribution must uphold our strict engineering, security, and privacy invariants.

---

## 1. Non-Negotiable Privacy & Security Rules

Before opening a pull request, verify that your change **never**:

- Adds accounts, analytics, telemetry, or default outbound network calls.
- Persists browsing history, visited URLs, scan reports, headers, or redirect chains to `chrome.storage.local`, `chrome.storage.sync`, `IndexedDB`, or `localStorage`.
- Reads `.value`, `.defaultValue`, `.files`, or `FormData` on any webpage form control.
- Requests privileged `cookies`, `history`, `bookmarks`, `<all_urls>`, `file://*/*`, or `webRequestBlocking` permissions.
- Exposes stored API keys or full `UserSettings` to webpage content scripts.
- Uses `innerHTML`, `outerHTML`, `dangerouslySetInnerHTML`, `eval()`, `new Function()`, or remote executable scripts.
- Silently downgrades a security warning or turns a failed threat-intel lookup into a "clean" verdict.

---

## 2. Development Setup

### Prerequisites
- Node.js 20+ (tested on Node 24)
- npm 10+
- Chrome / Chromium (for unpacked extension verification and Playwright E2E tests)

### Common Commands

```bash
# Install dependencies
npm install

# Run TypeScript strict typecheck
npm run typecheck

# Run ESLint security & code quality checks
npm run lint

# Run Vitest unit, integration, privacy, adversarial & performance tests
npm run test

# Build production Chrome MV3 extension in dist/ (includes post-build audit)
npm run build

# Run Playwright real Chromium MV3 browser E2E tests
npm run test:e2e

# Regenerate deterministic PNG icons
npm run generate:icons
```

---

## 3. Code Quality & Review Standards

- **TypeScript strict mode** with zero `any` types and zero unused locals/parameters.
- **Keep modules focused** along existing trust boundaries (`background/`, `content/`, `security/`, `privacy/`, `scoring/`, `integrations/`, `shared/`, UI folders).
- **Test every security-critical change** with meaningful unit, integration, adversarial, or Playwright MV3 tests.
- **Document limitations honestly** in `docs/SECURITY_LIMITATIONS.md` whenever a Chrome MV3 platform boundary applies.
