# RFC: Optional Enterprise `all_frames` Form Inspection

**Status:** Proposed (Future Enterprise Enhancement)  
**Audit Reference:** `MED-SEC-003` / `P3-3`  
**Last Updated:** 2026-12-08

---

## 1. Context & Problem Statement

Wadjet's Manifest V3 content script currently runs with `all_frames: false` (top-level document only). This is an intentional privacy and performance boundary:

- Prevents injecting content-script memory overhead into dozens of third-party ad, analytics, and social-widget iframes per tab.
- Keeps the background trust boundary simple (`sender.frameId === 0` strictly enforced in `src/background/message-handler.ts`).

However, some enterprise deployments want form-submission protection inside **embedded cross-origin or same-origin checkout/login iframes** (beyond hosted payment processor allowlist checks).

---

## 2. Proposed Opt-In Architecture

Rather than enabling `all_frames: true` globally in `manifest.json`, frame-level inspection should be an **explicitly opt-in enterprise capability**:

1. **Manifest / Dynamic Registration:**
   - Keep `manifest.json` content script at `all_frames: false` by default.
   - When an enterprise user enables _Inspect Embedded Form Frames_, register a lightweight, form-only content script via `chrome.scripting.registerContentScripts` with `allFrames: true` and `matchOriginAsFallback: false`.

2. **Strict Frame-Scoped Trust Boundary:**
   - Extend `src/background/message-handler.ts` to accept a dedicated `WADJET_SUBFRAME_FORM_ALERT` message type from `sender.frameId > 0`.
   - Never allow subframes (`frameId > 0`) to submit full `ContentPageSnapshot` payloads or overwrite the top-level tab report.
   - Validate `sender.url` and `sender.origin` independently of the top-level tab URL, and tag any resulting finding with `frameOrigin` (sanitized) and `frameId`.

3. **Privacy Invariants (Unchanged):**
   - Subframe inspection MUST obey the exact same ESLint-enforced zero-field-value rules (no `.value`, `.defaultValue`, `.files`, or `FormData`).
   - Subframe origins MUST remain volatile (RAM + `chrome.storage.session` only) and be purged on tab close or top-level navigation.

4. **Performance Guardrails:**
   - Cap inspected subframes per tab (e.g., max 10 frames) and skip frames with `sandbox` attributes lacking `allow-forms`.
   - Use the lightweight `src/shared/domain-utils.ts` fast path (zero `tldts` payload) so subframe injection stays under 20 KB.

---

## 3. Decision

Deferred to a future enterprise release so the default consumer/privacy build retains minimal attack surface (`frameId === 0` only) and minimal per-tab memory footprint.
