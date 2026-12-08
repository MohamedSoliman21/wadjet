# Wadjet Optional Threat Intelligence API Integrations

**Last Updated:** 2026-12-04  
**Default State:** **All external integrations are DISABLED by default (Local-Only Mode).**

Wadjet performs all core website security, phishing lookalike, privacy/tracker, connection-header, redirect, and sensitive-form inspections strictly locally inside the browser with **zero outbound network requests**.

If a user explicitly opts in via **Wadjet → Settings**, Wadjet supports three strictly allowlisted, direct-to-provider HTTPS integrations with no Wadjet backend intermediary.

---

## 1. Security & Privacy Guardrails (`src/integrations/api-guard.ts`)

Every outbound request passes through `fetchAllowlistedApi()`, which enforces:

1. **Explicit User Opt-In:** Disabled in `DEFAULT_USER_SETTINGS`; never called unless toggled ON by the user.
2. **HTTPS-Only + Host Allowlist + Redirect Control:** Only exact hostnames in `ALLOWED_EXTERNAL_API_HOSTS` are permitted over default-port HTTPS with no embedded credentials:
   - `rdap.org` (uses bounded manual redirect handling — up to 5 hops — validating HTTPS-only and non-private/non-local hosts before following each hop)
   - `urlhaus-api.abuse.ch` (`redirect: 'error'` — never follows off-host redirects)
   - `safebrowsing.googleapis.com` (`redirect: 'error'` — never follows off-host redirects)
   - Local and private/intranet hosts (`localhost`, `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`, `fc00::/7`, `fe80::/10`, single-label hosts, `*.local`, `*.internal`) are strictly blocked from all outbound lookups.
3. **No Credentials / No Cookies / No Cache:** Always sets `credentials: 'omit'` and `cache: 'no-store'`.
4. **Per-Provider Rate Limiting:** Sliding-window rate limit (max 30 requests / 60s per provider) prevents runaway API exhaustion on rapid navigations.
5. **Independent Timeouts & Navigation Cancellation:** 5-second `AbortController` timeout composed with the active tab's navigation `AbortSignal` (closing or navigating a tab aborts in-flight lookups immediately).
6. **Bounded Volatile RAM Caching:** Max 250 LRU entries (15 min TTL for URLhaus/Safe Browsing, 30 min TTL for RDAP), never written to disk, and immediately purged on **Clear Temporary Data**.
7. **Strict Schema Validation & Honest Failure Degradation:** Malformed JSON, timeouts, HTTP errors, rate limits, or unreachable providers **never** return a clean verdict and **never** improve scores. Instead, they produce an explicit incomplete-scan status (`unavailable`, `timeout`, `rate_limited`, `not_configured`, or `error`) and downgrade `scanCoverage.status` to `incomplete`.
8. **Zero API Keys in Content Scripts:** Stored user keys live only in `chrome.storage.local` and are accessible strictly from the background service worker and extension Settings UI — never returned to webpage content scripts.

---

## 2. Supported Integrations & Exact Data-Sent Disclosures

### A. RDAP Domain Registration Lookup

- **Provider:** `https://rdap.org/domain/{registrableDomain}`
- **Auth Required:** None (public RDAP bootstrap).
- **Purpose:** Retrieve domain creation date, registrar name, and registration status to flag newly registered domains (< 30 days / < 90 days).
- **Exact Data Leaving Device:** **Registrable domain (eTLD+1) only** (e.g., `example.com`). Multi-tenant private-suffix hosts (e.g., `*.github.io`, `*.pages.dev`), subdomains, paths, query strings, IP literals, localhost, and page contents are **never** sent.

### B. Abuse.ch URLhaus Malware Host Lookup

- **Provider:** `https://urlhaus-api.abuse.ch/v1/host/` (`POST application/x-www-form-urlencoded`)
- **Auth Required:** Free user-supplied `Auth-Key` header (configured in Settings; never hardcoded).
- **Purpose:** Identify hosts actively recorded as distributing malware payloads (trojans, ransomware, exploit kits).
- **Exact Data Leaving Device:** **Hostname only** (`host=<hostname>`) plus optional `Auth-Key` header. Paths, query strings, fragments, and page contents are **never** sent.

### C. Google Safe Browsing Lookup API v4

- **Provider:** `https://safebrowsing.googleapis.com/v4/threatMatches:find` (`POST application/json`)
- **Auth Required:** User-supplied Google Cloud Safe Browsing API key sent strictly via the `X-Goog-Api-Key` HTTP request header (never appended to the URL query string).
- **Purpose:** Check URLs against Google's `MALWARE`, `SOCIAL_ENGINEERING`, `UNWANTED_SOFTWARE`, and `POTENTIALLY_HARMFUL_APPLICATION` threat lists.
- **Exact Data Leaving Device:** Normalized page URL including path and query parameters (with `#fragment` and embedded URL credentials stripped), plus `clientId: "wadjet-chrome-extension"` and extension version. Note: query parameters may contain search terms or tokens; leave disabled if you do not want full URLs sent to Google.

---

## 3. Handling Provider Failures

| Provider Status                                      | Impact on Verdict & Coverage                                                                                                               |
| ---------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| `disabled`                                           | Local-Only Mode; conservative baseline ceiling applied (`confidence: 'partial'`).                                                          |
| `not_configured`                                     | Enabled without required key; emits informational incomplete finding; `scanCoverage.status = 'incomplete'`.                                |
| `timeout` / `unavailable` / `rate_limited` / `error` | Emits informational incomplete finding; lowers category baseline/confidence; `scanCoverage.status = 'incomplete'`; **never** marked clean. |
| `clean`                                              | Records "No match found" informational note (explicitly noting absence of listing does not prove trustworthiness).                         |
| `threat_detected`                                    | Emits `critical` `confirmed_threat` finding -> triggers **Confirmed Threat** critical override (score capped <= 25).                       |
