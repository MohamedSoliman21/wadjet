import type {
  ContentPageSnapshot,
  ContentScriptPreferences,
  DetectedForm,
  PageResourceRecord,
  PrivacyPolicyLink,
  SensitiveFieldType,
  SiteScanReport,
  TemporaryDataClearResult,
  UserSettings,
  WarningInterstitialData,
} from '@/shared/types';

export type ExtensionMessage =
  | { type: 'WADJET_PAGE_SNAPSHOT'; payload: ContentPageSnapshot }
  | { type: 'WADJET_GET_CONTENT_PREFS' }
  | { type: 'WADJET_GET_TAB_REPORT'; tabId?: number }
  | { type: 'WADJET_RESCAN_TAB'; tabId?: number }
  | { type: 'WADJET_GET_SETTINGS' }
  | { type: 'WADJET_UPDATE_SETTINGS'; settings: Partial<UserSettings> }
  | { type: 'WADJET_RESET_SETTINGS' }
  | { type: 'WADJET_CLEAR_TEMP_DATA' }
  | { type: 'WADJET_GET_WARNING_DATA'; token: string }
  | { type: 'WADJET_GET_WARNING_REPORT'; token: string }
  | { type: 'WADJET_PROCEED_ANYWAY'; token: string }
  | { type: 'WADJET_RETURN_TO_SAFETY'; token: string; tabId?: number }
  | {
      type: 'WADJET_FORM_SUBMIT_WARNING_TRIGGERED';
      payload: {
        actionDomain: string;
        isInsecureHttp: boolean;
        isCrossDomain: boolean;
        destinationMutated: boolean;
        sensitiveFields: SensitiveFieldType[];
      };
    }
  | { type: 'WADJET_REQUEST_SNAPSHOT' }
  | { type: 'WADJET_CONTENT_PREFS_UPDATED'; prefs: ContentScriptPreferences };

export type ExtensionResponse =
  | { ok: true; report?: SiteScanReport | null }
  | { ok: true; settings: UserSettings }
  | { ok: true; contentPrefs: ContentScriptPreferences }
  | { ok: true; cleared: TemporaryDataClearResult }
  | { ok: true; warning: WarningInterstitialData | null }
  | { ok: true; targetUrl?: string }
  | { ok: false; error: string };

const MAX_RESOURCES = 500;
const MAX_COOKIES = 200;
const MAX_PRIVACY_LINKS = 30;
const MAX_FORMS = 50;
const MAX_STRING_LEN = 2048;

const BIDI_AND_CONTROL_PATTERN =
  // eslint-disable-next-line no-control-regex
  /[\u0000-\u001F\u007F-\u009F\u061C\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g;

const VALID_SENSITIVE_FIELDS = new Set<SensitiveFieldType>([
  'password',
  'payment_card',
  'email',
  'phone',
  'address',
  'personal_id',
  'file_upload',
]);

const VALID_PRIVACY_LINK_TYPES = new Set<PrivacyPolicyLink['type']>([
  'privacy_policy',
  'cookie_policy',
  'do_not_sell',
  'terms',
]);

/**
 * Strips BiDi spoofing characters (e.g. RLO \u202E), zero-width chars, and control characters
 * from untrusted website-derived strings before storing or displaying them.
 */
export function sanitizeDisplayText(raw: string, maxLen = 512): string {
  return raw.replace(BIDI_AND_CONTROL_PATTERN, '').replace(/\s+/g, ' ').trim().slice(0, maxLen);
}

/**
 * Validates that a URL strictly uses http: or https: and strips fragments & credentials.
 */
export function sanitizeSafeHttpUrl(rawUrl: string): string | null {
  if (!rawUrl || typeof rawUrl !== 'string') return null;
  const cleaned = rawUrl.replace(BIDI_AND_CONTROL_PATTERN, '').trim();
  try {
    const parsed = new URL(cleaned);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    parsed.hash = '';
    parsed.username = '';
    parsed.password = '';
    return parsed.href.slice(0, MAX_STRING_LEN);
  } catch {
    return null;
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function hasPrototypePollutionKeys(obj: Record<string, unknown>): boolean {
  return (
    Object.hasOwn(obj, '__proto__') ||
    Object.hasOwn(obj, 'constructor') ||
    Object.hasOwn(obj, 'prototype')
  );
}

function safeStr(val: unknown, maxLen = MAX_STRING_LEN): string | null {
  if (typeof val !== 'string') return null;
  return val.replace(BIDI_AND_CONTROL_PATTERN, '').slice(0, maxLen);
}

function safeFiniteNum(val: unknown, min = 0, max = Number.MAX_SAFE_INTEGER): number | null {
  if (typeof val !== 'number' || !Number.isFinite(val)) return null;
  if (val < min || val > max) return null;
  return val;
}

function safeFiniteInt(val: unknown, min = 0, max = Number.MAX_SAFE_INTEGER): number | null {
  if (typeof val !== 'number' || !Number.isInteger(val)) return null;
  if (val < min || val > max) return null;
  return val;
}

function hasValidFormBooleans(raw: Record<string, unknown>): boolean {
  return (
    typeof raw.isCrossDomain === 'boolean' &&
    typeof raw.isRecognizedPaymentProcessor === 'boolean' &&
    typeof raw.isInsecureHttpSubmission === 'boolean' &&
    typeof raw.isJavascriptAction === 'boolean' &&
    typeof raw.destinationMutated === 'boolean' &&
    typeof raw.hasFileUpload === 'boolean'
  );
}

function extractValidSensitiveFields(rawFields: unknown[]): SensitiveFieldType[] {
  const sensitiveFields: SensitiveFieldType[] = [];
  for (const field of rawFields.slice(0, 10)) {
    if (
      typeof field === 'string' &&
      VALID_SENSITIVE_FIELDS.has(field as SensitiveFieldType) &&
      !sensitiveFields.includes(field as SensitiveFieldType)
    ) {
      sensitiveFields.push(field as SensitiveFieldType);
    }
  }
  return sensitiveFields;
}

const JS_ACTION_DISPLAY = ['javascript', ':[handler]'].join('');

function sanitizeFormActionUrl(raw: unknown): string | null {
  const str = safeStr(raw, MAX_STRING_LEN);
  if (str === null) return null;
  const trimmed = str.trim();
  if (trimmed === JS_ACTION_DISPLAY) return trimmed;
  if (/^[a-z][a-z0-9+.-]*:\[non-http-destination\]$/i.test(trimmed)) return trimmed.toLowerCase();
  const safeHttp = sanitizeSafeHttpUrl(trimmed);
  if (!safeHttp) return null;
  try {
    const parsed = new URL(safeHttp);
    return `${parsed.origin}${parsed.pathname}`.slice(0, MAX_STRING_LEN);
  } catch {
    return null;
  }
}

function validateDetectedForm(raw: unknown): DetectedForm | null {
  if (!isPlainObject(raw) || hasPrototypePollutionKeys(raw)) return null;
  const formId = safeStr(raw.formId, 128);
  const method = safeStr(raw.method, 16);
  const actionUrl = sanitizeFormActionUrl(raw.actionUrl);
  const actionOrigin = safeStr(raw.actionOrigin, 512);
  const actionDomain = safeStr(raw.actionDomain, 255);
  const enctype = safeStr(raw.enctype, 128);

  if (
    formId === null ||
    method === null ||
    actionUrl === null ||
    actionOrigin === null ||
    actionDomain === null ||
    enctype === null ||
    !hasValidFormBooleans(raw)
  ) {
    return null;
  }

  if (raw.riskLevel !== 'safe' && raw.riskLevel !== 'caution' && raw.riskLevel !== 'high') {
    return null;
  }

  if (!Array.isArray(raw.sensitiveFields) || !Array.isArray(raw.riskReasons)) {
    return null;
  }

  const sensitiveFields = extractValidSensitiveFields(raw.sensitiveFields);
  const riskReasons = raw.riskReasons
    .slice(0, 10)
    .map((r) => safeStr(r, 300))
    .filter((s): s is string => Boolean(s));

  const alternateDestinations = Array.isArray(raw.alternateDestinations)
    ? raw.alternateDestinations
        .slice(0, 10)
        .map((d) => sanitizeFormActionUrl(d))
        .filter((d): d is string => Boolean(d))
    : undefined;

  const previousActionUrl =
    typeof raw.previousActionUrl === 'string'
      ? (sanitizeFormActionUrl(raw.previousActionUrl) ?? undefined)
      : undefined;

  return {
    formId: sanitizeDisplayText(formId, 128) || 'form',
    method: method.toUpperCase(),
    actionUrl,
    actionOrigin,
    actionDomain: sanitizeDisplayText(actionDomain, 255),
    isCrossDomain: raw.isCrossDomain as boolean,
    isRecognizedPaymentProcessor: raw.isRecognizedPaymentProcessor as boolean,
    paymentProcessorName:
      typeof raw.paymentProcessorName === 'string'
        ? sanitizeDisplayText(raw.paymentProcessorName, 100)
        : undefined,
    isInsecureHttpSubmission: raw.isInsecureHttpSubmission as boolean,
    isJavascriptAction: raw.isJavascriptAction as boolean,
    destinationMutated: raw.destinationMutated as boolean,
    previousActionUrl,
    hasMultipleSubmitDestinations:
      typeof raw.hasMultipleSubmitDestinations === 'boolean'
        ? raw.hasMultipleSubmitDestinations
        : undefined,
    alternateDestinations,
    sensitiveFields,
    hasFileUpload: raw.hasFileUpload as boolean,
    enctype,
    riskLevel: raw.riskLevel,
    riskReasons,
  };
}

function validateSnapshotResources(rawResources: unknown[]): PageResourceRecord[] {
  const resources: PageResourceRecord[] = [];
  for (const item of rawResources.slice(0, MAX_RESOURCES)) {
    if (!isPlainObject(item) || hasPrototypePollutionKeys(item)) continue;
    const rawUrl = safeStr(item.url, MAX_STRING_LEN);
    const sanitizedUrl = rawUrl ? sanitizeSafeHttpUrl(rawUrl) : null;
    const initiatorType = safeStr(item.initiatorType, 64);
    if (sanitizedUrl && initiatorType) {
      try {
        const parsed = new URL(sanitizedUrl);
        // Strip query strings at the validation boundary for privacy hygiene
        resources.push({ url: `${parsed.origin}${parsed.pathname}`, initiatorType });
      } catch {
        // Ignore malformed URL
      }
    }
  }
  return resources;
}

function validateSnapshotCookieNames(rawNames: unknown[]): string[] {
  const accessibleCookieNames: string[] = [];
  for (const name of rawNames.slice(0, MAX_COOKIES)) {
    const clean = safeStr(name, 128);
    // Reject anything containing '=' or ';' to strictly guarantee no cookie values pass through
    if (clean && !clean.includes('=') && !clean.includes(';')) {
      accessibleCookieNames.push(clean.trim());
    }
  }
  return accessibleCookieNames;
}

function validateSnapshotPrivacyLinks(rawLinks: unknown[]): PrivacyPolicyLink[] {
  const privacyLinks: PrivacyPolicyLink[] = [];
  for (const link of rawLinks.slice(0, MAX_PRIVACY_LINKS)) {
    if (!isPlainObject(link) || hasPrototypePollutionKeys(link)) continue;
    const text = safeStr(link.text, 120);
    const href = safeStr(link.href, MAX_STRING_LEN);
    const safeHref = href ? sanitizeSafeHttpUrl(href) : null;
    if (
      text &&
      safeHref &&
      typeof link.isHttps === 'boolean' &&
      typeof link.isSameSite === 'boolean' &&
      typeof link.type === 'string' &&
      VALID_PRIVACY_LINK_TYPES.has(link.type as PrivacyPolicyLink['type'])
    ) {
      privacyLinks.push({
        text: sanitizeDisplayText(text, 120),
        href: safeHref,
        isHttps: safeHref.startsWith('https://'),
        isSameSite: link.isSameSite,
        type: link.type as PrivacyPolicyLink['type'],
      });
    }
  }
  return privacyLinks;
}

function validateScriptIndicators(
  rawIndicators: unknown
): ContentPageSnapshot['scriptIndicators'] | null {
  if (!isPlainObject(rawIndicators) || hasPrototypePollutionKeys(rawIndicators)) {
    return null;
  }
  const inlineObfuscationHits = safeFiniteInt(rawIndicators.inlineObfuscationHits, 0, 1000);
  const evalChainHits =
    rawIndicators.evalChainHits === undefined
      ? 0
      : safeFiniteInt(rawIndicators.evalChainHits, 0, 1000);
  const hiddenExternalIframeCount = safeFiniteInt(rawIndicators.hiddenExternalIframeCount, 0, 1000);
  const suspiciousDownloadLinks = safeFiniteInt(rawIndicators.suspiciousDownloadLinks, 0, 1000);
  if (
    inlineObfuscationHits === null ||
    evalChainHits === null ||
    hiddenExternalIframeCount === null ||
    suspiciousDownloadLinks === null ||
    typeof rawIndicators.metaRefreshDetected !== 'boolean'
  ) {
    return null;
  }

  const cryptoMinerMatches: string[] = Array.isArray(rawIndicators.cryptoMinerMatches)
    ? rawIndicators.cryptoMinerMatches
        .slice(0, 20)
        .filter((x): x is string => typeof x === 'string')
        .map((x) => sanitizeDisplayText(x, 128))
        .filter(Boolean)
    : [];

  return {
    inlineObfuscationHits,
    evalChainHits,
    hiddenExternalIframeCount,
    metaRefreshDetected: rawIndicators.metaRefreshDetected,
    suspiciousDownloadLinks,
    cryptoMinerMatches,
  };
}

function sanitizeHttpUrlList(rawList: unknown): string[] {
  if (!Array.isArray(rawList)) return [];
  return rawList
    .slice(0, 100)
    .filter((x): x is string => typeof x === 'string' && x.startsWith('http://'))
    .map((x) => sanitizeSafeHttpUrl(x))
    .filter((x): x is string => Boolean(x));
}

export function validatePageSnapshot(raw: unknown): ContentPageSnapshot | null {
  if (!isPlainObject(raw) || hasPrototypePollutionKeys(raw)) return null;

  const rawUrl = safeStr(raw.url, MAX_STRING_LEN);
  const url = rawUrl ? sanitizeSafeHttpUrl(rawUrl) : null;
  const title = safeStr(raw.title, 300);
  const capturedAt = safeFiniteNum(raw.capturedAt, 0);
  if (!url || title === null || capturedAt === null) {
    return null;
  }
  if (
    typeof raw.isSpaNavigation !== 'boolean' ||
    !Array.isArray(raw.resources) ||
    !Array.isArray(raw.accessibleCookieNames) ||
    !Array.isArray(raw.privacyLinks) ||
    !Array.isArray(raw.forms)
  ) {
    return null;
  }

  const scriptIndicators = validateScriptIndicators(raw.scriptIndicators);
  if (!scriptIndicators) return null;

  const forms = raw.forms
    .slice(0, MAX_FORMS)
    .map((f) => validateDetectedForm(f))
    .filter((f): f is DetectedForm => Boolean(f));

  const paymentIframeProviders = Array.isArray(raw.paymentIframeProviders)
    ? raw.paymentIframeProviders
        .slice(0, 20)
        .filter((x): x is string => typeof x === 'string')
        .map((x) => sanitizeDisplayText(x, 100))
        .filter(Boolean)
    : [];

  return {
    url,
    title: sanitizeDisplayText(title, 200),
    capturedAt,
    isSpaNavigation: raw.isSpaNavigation,
    resources: validateSnapshotResources(raw.resources),
    accessibleCookieNames: validateSnapshotCookieNames(raw.accessibleCookieNames),
    privacyLinks: validateSnapshotPrivacyLinks(raw.privacyLinks),
    forms,
    paymentIframeProviders,
    mixedActiveUrls: sanitizeHttpUrlList(raw.mixedActiveUrls),
    mixedPassiveUrls: sanitizeHttpUrlList(raw.mixedPassiveUrls),
    scriptIndicators,
  };
}

function validateContentScriptMessage(
  type: string,
  raw: Record<string, unknown>
): ExtensionMessage | null {
  if (type === 'WADJET_PAGE_SNAPSHOT') {
    const payload = validatePageSnapshot(raw.payload);
    return payload ? { type, payload } : null;
  }
  if (type === 'WADJET_GET_CONTENT_PREFS') {
    return { type };
  }
  if (type !== 'WADJET_FORM_SUBMIT_WARNING_TRIGGERED') {
    return null;
  }
  if (!isPlainObject(raw.payload) || hasPrototypePollutionKeys(raw.payload)) return null;
  const actionDomain = safeStr(raw.payload.actionDomain, 255);
  if (
    actionDomain === null ||
    typeof raw.payload.isInsecureHttp !== 'boolean' ||
    typeof raw.payload.isCrossDomain !== 'boolean' ||
    typeof raw.payload.destinationMutated !== 'boolean' ||
    !Array.isArray(raw.payload.sensitiveFields)
  ) {
    return null;
  }
  const sensitiveFields = raw.payload.sensitiveFields
    .slice(0, 10)
    .filter(
      (f): f is SensitiveFieldType =>
        typeof f === 'string' && VALID_SENSITIVE_FIELDS.has(f as SensitiveFieldType)
    );
  return {
    type,
    payload: {
      actionDomain: sanitizeDisplayText(actionDomain, 255),
      isInsecureHttp: raw.payload.isInsecureHttp,
      isCrossDomain: raw.payload.isCrossDomain,
      destinationMutated: raw.payload.destinationMutated,
      sensitiveFields,
    },
  };
}

function validateOptionalTabId(rawTabId: unknown): { ok: boolean; tabId?: number } {
  if (rawTabId === undefined) return { ok: true, tabId: undefined };
  const tabId = safeFiniteInt(rawTabId, 0, 2147483647);
  return tabId === null ? { ok: false } : { ok: true, tabId };
}

function validateWarningToken(rawToken: unknown): string | null {
  const token = safeStr(rawToken, 128);
  return token && /^[a-zA-Z0-9_-]{8,128}$/.test(token) ? token : null;
}

/**
 * Runtime message validator enforcing strict message schemas and sender boundaries.
 *
 * Security invariants:
 * - Untrusted content scripts can NEVER read full settings (containing API keys),
 *   modify settings, clear caches, inspect reports, or approve warning bypasses.
 * - Rejects non-plain objects and prototype pollution keys.
 */
export function validateIncomingMessage(
  raw: unknown,
  senderContext: 'extension_page' | 'content_script'
): ExtensionMessage | null {
  if (!isPlainObject(raw) || hasPrototypePollutionKeys(raw)) return null;
  const type = raw.type;
  if (typeof type !== 'string') return null;

  if (senderContext === 'content_script') {
    return validateContentScriptMessage(type, raw);
  }

  // Privileged extension pages (popup, report, warning, options)
  switch (type) {
    case 'WADJET_GET_TAB_REPORT':
    case 'WADJET_RESCAN_TAB': {
      const res = validateOptionalTabId(raw.tabId);
      return res.ok ? { type, tabId: res.tabId } : null;
    }
    case 'WADJET_GET_SETTINGS':
    case 'WADJET_GET_CONTENT_PREFS':
    case 'WADJET_RESET_SETTINGS':
    case 'WADJET_CLEAR_TEMP_DATA':
      return { type };
    case 'WADJET_UPDATE_SETTINGS':
      if (!isPlainObject(raw.settings) || hasPrototypePollutionKeys(raw.settings)) return null;
      return { type, settings: raw.settings as Partial<UserSettings> };
    case 'WADJET_GET_WARNING_DATA':
    case 'WADJET_GET_WARNING_REPORT':
    case 'WADJET_PROCEED_ANYWAY': {
      const token = validateWarningToken(raw.token);
      return token ? { type, token } : null;
    }
    case 'WADJET_RETURN_TO_SAFETY': {
      const token = validateWarningToken(raw.token);
      const tabRes = validateOptionalTabId(raw.tabId);
      return token && tabRes.ok ? { type, token, tabId: tabRes.tabId } : null;
    }
    default:
      return null;
  }
}

/**
 * Classifies whether a runtime message originated from a privileged extension page
 * (popup, report, warning, options) or an untrusted webpage top-level content script.
 */
export function resolveSenderContext(
  sender: chrome.runtime.MessageSender,
  runtimeId: string,
  extensionOrigin: string
): 'extension_page' | 'content_script' | null {
  if (!runtimeId || sender.id !== runtimeId) {
    return null;
  }

  if (sender.url) {
    try {
      const parsed = new URL(sender.url);
      const extParsed = new URL(extensionOrigin);
      if (parsed.origin === extParsed.origin) {
        return 'extension_page';
      }
    } catch {
      return null;
    }
  }

  if (sender.tab?.id !== undefined) {
    // Reject messages originating from non-top frames (all_frames is false, defense in depth)
    if (sender.frameId !== undefined && sender.frameId !== 0) {
      return null;
    }
    return 'content_script';
  }

  return null;
}

function sameOriginPathAndQuery(urlA: string, urlB: string): boolean {
  const cleanA = sanitizeSafeHttpUrl(urlA);
  const cleanB = sanitizeSafeHttpUrl(urlB);
  if (!cleanA || !cleanB) return false;
  try {
    const parsedA = new URL(cleanA);
    const parsedB = new URL(cleanB);
    return (
      parsedA.origin === parsedB.origin &&
      parsedA.pathname === parsedB.pathname &&
      parsedA.search === parsedB.search
    );
  } catch {
    return false;
  }
}

/**
 * Verifies that a content-script snapshot URL actually belongs to the sender tab/frame
 * (same origin, path, and query string ignoring fragment) so stale or spoofed messages
 * cannot overwrite reports or strip malicious query parameters.
 */
export function doesSnapshotMatchSenderUrl(
  snapshotUrl: string,
  senderUrl?: string,
  tabUrl?: string
): boolean {
  if (!senderUrl && !tabUrl) return false;
  if (senderUrl && !sameOriginPathAndQuery(snapshotUrl, senderUrl)) {
    return false;
  }
  if (tabUrl && !sameOriginPathAndQuery(snapshotUrl, tabUrl)) {
    return false;
  }
  return true;
}
