import { syncLocaleFromSetting, t } from '@/i18n';
import { clearThreatIntelCache } from '@/integrations/api-guard';
import {
  buildWarningInterstitialData,
  runSiteScan,
  shouldTriggerWarningInterstitial,
  type NavigationMetadata,
} from '@/background/scan-orchestrator';
import type {
  CapturedHeadersState,
  ResponseHeaderMap,
} from '@/security/connection-security-analyzer';
import { buildRedirectHop } from '@/security/redirect-analyzer';
import { analyzeUrl } from '@/security/url-analyzer';
import { getBrowserApi, navigateTabToSafety } from '@/shared/browser-api';
import {
  MAX_PENDING_WARNINGS,
  MAX_SESSION_BYPASSES,
  MAX_TRACKED_TABS,
  SESSION_STATE_KEY_PREFIX,
  WADJET_DNR_RULESET_ID,
  WARNING_TOKEN_TTL_MS,
} from '@/shared/constants';
import { safeLogger } from '@/shared/logger';
import {
  doesSnapshotMatchSenderUrl,
  sanitizeDisplayText,
  sanitizeSafeHttpUrl,
  validatePageSnapshot,
  type ExtensionMessage,
} from '@/shared/message-validation';
import {
  clearAllSessionItems,
  listSessionItemsByPrefix,
  loadUserSettings,
  readSessionItem,
  removeSessionItem,
  writeSessionItem,
} from '@/shared/storage';
import type {
  ContentPageSnapshot,
  ContentScriptPreferences,
  RedirectHop,
  SensitiveFieldType,
  SiteScanReport,
  TemporaryDataClearResult,
  UserSettings,
  WarningInterstitialData,
} from '@/shared/types';

/**
 * STRICT PRIVACY ALLOWLIST FOR RESPONSE HEADERS:
 * Only security posture headers are retained transiently in volatile memory per tab.
 * Set-Cookie, Authorization, and any identifying/session headers are NEVER captured.
 */
const ALLOWED_SECURITY_HEADERS = new Set<string>([
  'strict-transport-security',
  'content-security-policy',
  'x-frame-options',
  'x-content-type-options',
  'referrer-policy',
  'permissions-policy',
  'feature-policy',
]);

// Chrome match patterns to inspect both HTTP (for downgrade/plaintext warnings) and HTTPS tabs
const WEB_URL_MATCH_PATTERNS = ['http://*/*', 'https://*/*']; // NOSONAR

const HTTP_REDIRECT_STATUS_CODES = new Set([301, 302, 303, 307, 308]);

function isPrerenderOrNonOutermost(details: object): boolean {
  const rec = details as { documentLifecycle?: string; frameType?: string };
  if (rec.documentLifecycle === 'prerender') return true;
  if (rec.frameType && rec.frameType !== 'outermost_frame') return true;
  return false;
}

interface StoredWarningRecord {
  warning: WarningInterstitialData;
  report: SiteScanReport;
}

interface SessionTabRecord {
  report: SiteScanReport;
  headers?: CapturedHeadersState;
  redirects?: RedirectHop[];
  navMeta?: NavigationMetadata;
}

// Volatile in-memory state (mirrored selectively to RAM-only chrome.storage.session for MV3 restart resilience)
const tabReports = new Map<number, SiteScanReport>();
const tabSnapshots = new Map<number, ContentPageSnapshot>();
const tabHeaders = new Map<number, CapturedHeadersState>();
const tabRedirects = new Map<number, RedirectHop[]>();
const tabNavMeta = new Map<number, NavigationMetadata>();
const tabNavEpochs = new Map<number, number>();
const tabAbortControllers = new Map<number, AbortController>();
const tabDocumentIds = new Map<number, string>();
const inFlightScans = new Map<string, Promise<SiteScanReport>>();
const sessionBypassDomains = new Set<string>();
const pendingWarnings = new Map<string, StoredWarningRecord>();
const notifiedOrigins = new Map<number, string>();
const formWarningTimestamps = new Map<string, number>();

let bypassHydrated = false;
const FORM_WARNING_THROTTLE_MS = 15_000;

function setBounded<K, V>(
  map: Map<K, V>,
  key: K,
  value: V,
  maxSize: number,
  onEvict?: (evictedKey: K, evictedValue: V) => void
): void {
  if (map.has(key)) {
    map.delete(key);
  } else if (map.size >= maxSize) {
    const oldest = map.keys().next().value;
    if (oldest !== undefined) {
      const evictedValue = map.get(oldest);
      map.delete(oldest);
      if (evictedValue !== undefined) {
        onEvict?.(oldest, evictedValue);
      }
    }
  }
  map.set(key, value);
}

function generateToken(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function ensureBypassesHydrated(): Promise<void> {
  if (bypassHydrated) return;
  bypassHydrated = true;
  const stored = await readSessionItem<string[]>('bypasses');
  if (Array.isArray(stored)) {
    for (const domain of stored.slice(0, MAX_SESSION_BYPASSES)) {
      if (typeof domain === 'string' && domain) {
        sessionBypassDomains.add(domain);
      }
    }
  }
}

async function persistBypassesToSession(): Promise<void> {
  const list = Array.from(sessionBypassDomains).slice(-MAX_SESSION_BYPASSES);
  await writeSessionItem('bypasses', list);
}

function bumpTabEpoch(tabId: number): number {
  const prevController = tabAbortControllers.get(tabId);
  if (prevController) {
    prevController.abort();
    tabAbortControllers.delete(tabId);
  }
  const nextEpoch = (tabNavEpochs.get(tabId) ?? 0) + 1;
  setBounded(tabNavEpochs, tabId, nextEpoch, MAX_TRACKED_TABS);
  return nextEpoch;
}

/**
 * Immediately purges all volatile per-tab state on navigation away or tab closure.
 */
export function invalidateTabState(
  tabId: number,
  options: {
    keepHeadersAndRedirects?: boolean;
    clearBadge?: boolean;
    deferSessionCleanup?: boolean;
  } = {}
): number {
  const epoch = bumpTabEpoch(tabId);
  tabReports.delete(tabId);
  tabSnapshots.delete(tabId);
  tabDocumentIds.delete(tabId);
  if (!options.keepHeadersAndRedirects) {
    tabHeaders.delete(tabId);
    tabRedirects.delete(tabId);
    tabNavMeta.delete(tabId);
  }
  if (options.clearBadge) {
    updateActionBadge(tabId, null, false);
  }
  if (!options.deferSessionCleanup) {
    void removeSessionItem(`tab:${tabId}`);
  }
  return epoch;
}

function updateActionBadge(tabId: number, report: SiteScanReport | null, isScanning = false): void {
  const api = getBrowserApi();
  if (!api?.action) return;

  if (isScanning) {
    api.action.setBadgeText({ tabId, text: '...' }).catch(() => {});
    api.action.setBadgeBackgroundColor({ tabId, color: '#0F766E' }).catch(() => {});
    return;
  }

  if (!report || report.status === 'unsupported' || report.riskAssessment.riskLevel === 'unknown') {
    api.action.setBadgeText({ tabId, text: '' }).catch(() => {});
    return;
  }

  const score = report.riskAssessment.overallScore;
  const verdict = report.riskAssessment.finalVerdict;

  if (verdict === 'confirmed_threat' || verdict === 'high_risk') {
    api.action.setBadgeText({ tabId, text: '!' }).catch(() => {});
    api.action.setBadgeBackgroundColor({ tabId, color: '#DC2626' }).catch(() => {});
  } else if (verdict === 'medium_risk') {
    api.action.setBadgeText({ tabId, text: score !== null ? String(score) : '!' }).catch(() => {});
    api.action.setBadgeBackgroundColor({ tabId, color: '#D97706' }).catch(() => {});
  } else {
    api.action.setBadgeText({ tabId, text: score !== null ? String(score) : 'OK' }).catch(() => {});
    api.action.setBadgeBackgroundColor({ tabId, color: '#059669' }).catch(() => {});
  }
}

function notifyUser(id: string, title: string, message: string): void {
  const api = getBrowserApi();
  if (!api?.notifications?.create || !api.runtime?.getURL) return;
  try {
    const result = api.notifications.create(id, {
      type: 'basic',
      iconUrl: api.runtime.getURL('icons/icon128.png'),
      title: sanitizeDisplayText(title, 120),
      message: sanitizeDisplayText(message, 240),
      priority: 1,
    }) as unknown;
    if (result && typeof (result as Promise<unknown>).catch === 'function') {
      (result as Promise<unknown>).catch((error: unknown) => {
        safeLogger.warn('notifications', 'Could not display notification', error);
      });
    }
  } catch (error) {
    safeLogger.warn('notifications', 'Could not display notification', error);
  }
}

export async function syncDnrTrackerBlocking(enabled: boolean): Promise<boolean> {
  const api = getBrowserApi();
  if (!api?.declarativeNetRequest?.updateEnabledRulesets) {
    return true;
  }
  try {
    await api.declarativeNetRequest.updateEnabledRulesets(
      enabled
        ? { enableRulesetIds: [WADJET_DNR_RULESET_ID] }
        : { disableRulesetIds: [WADJET_DNR_RULESET_ID] }
    );
    if (typeof api.declarativeNetRequest.getEnabledRulesets === 'function') {
      const activeRulesets = await api.declarativeNetRequest.getEnabledRulesets();
      return activeRulesets.includes(WADJET_DNR_RULESET_ID) === enabled;
    }
    return true;
  } catch (error) {
    safeLogger.warn('dnr', 'Failed to update DNR tracker ruleset state', error);
    return false;
  }
}

export async function broadcastContentPrefsToOpenTabs(
  prefs: ContentScriptPreferences
): Promise<void> {
  const api = getBrowserApi();
  if (!api?.tabs?.query) return;
  try {
    const tabs = await api.tabs.query({ url: WEB_URL_MATCH_PATTERNS });
    const msg: ExtensionMessage = { type: 'WADJET_CONTENT_PREFS_UPDATED', prefs };
    for (const tab of tabs) {
      if (tab.id !== undefined) {
        api.tabs.sendMessage(tab.id, msg).catch(() => {
          // Tab may not have content script loaded; ignore cleanly
        });
      }
    }
  } catch {
    // Non-critical broadcast failure
  }
}

async function isTabStillOnSameDocument(
  tabId: number,
  expectedUrl: string,
  expectedEpoch: number
): Promise<boolean> {
  if ((tabNavEpochs.get(tabId) ?? 0) !== expectedEpoch) {
    return false;
  }
  const api = getBrowserApi();
  if (!api?.tabs?.get) {
    return true;
  }
  try {
    const liveTab = await api.tabs.get(tabId);
    if (!liveTab?.url) return false;
    const expectedInfo = analyzeUrl(expectedUrl);
    const liveInfo = analyzeUrl(liveTab.url);
    if (!expectedInfo.isWebUrl || !liveInfo.isWebUrl) {
      return expectedInfo.originalProtocol === liveInfo.originalProtocol;
    }
    return expectedInfo.origin === liveInfo.origin && expectedInfo.pathname === liveInfo.pathname;
  } catch {
    // Tab was closed
    return false;
  }
}

async function sendSnapshotRequest(
  tabId: number,
  expectedUrl: string
): Promise<ContentPageSnapshot | undefined> {
  const api = getBrowserApi();
  if (!api?.tabs?.sendMessage) return undefined;
  const response = await api.tabs.sendMessage(tabId, {
    type: 'WADJET_REQUEST_SNAPSHOT',
  });
  if (!response?.ok) return undefined;
  const validated = validatePageSnapshot(response.payload);
  if (!validated) return undefined;
  if (!doesSnapshotMatchSenderUrl(validated.url, expectedUrl)) {
    // Allow legitimate post-load query updates (e.g. history.replaceState on search/SPA pages)
    // ONLY when the snapshot strictly matches Chrome's authoritative live tab URL on the same document.
    if (!api.tabs.get) return undefined;
    try {
      const liveTab = await api.tabs.get(tabId);
      const expectedInfo = analyzeUrl(expectedUrl);
      const liveInfo = liveTab?.url ? analyzeUrl(liveTab.url) : null;
      if (
        !liveTab?.url ||
        !liveInfo?.isWebUrl ||
        liveInfo.origin !== expectedInfo.origin ||
        liveInfo.pathname !== expectedInfo.pathname ||
        !doesSnapshotMatchSenderUrl(validated.url, liveTab.url)
      ) {
        return undefined;
      }
    } catch {
      return undefined;
    }
  }
  setBounded(tabSnapshots, tabId, validated, MAX_TRACKED_TABS);
  return validated;
}

/**
 * Attempts to collect a fresh structural snapshot from a tab's content script.
 * If the content script isn't loaded yet (e.g., tab opened before install), injects it cleanly.
 */
async function requestTabSnapshot(
  tabId: number,
  tabUrl: string
): Promise<ContentPageSnapshot | undefined> {
  if (!tabUrl.startsWith('http://') && !tabUrl.startsWith('https://')) {
    return undefined;
  }
  const api = getBrowserApi();
  if (!api?.tabs?.sendMessage) {
    return tabSnapshots.get(tabId);
  }

  try {
    const snapshot = await sendSnapshotRequest(tabId, tabUrl);
    if (snapshot) return snapshot;
  } catch {
    try {
      if (api.scripting?.executeScript) {
        await api.scripting.executeScript({
          target: { tabId },
          files: ['content.js'],
        });
        const retrySnapshot = await sendSnapshotRequest(tabId, tabUrl);
        if (retrySnapshot) return retrySnapshot;
      }
    } catch {
      // Restricted pages (e.g. extension stores) reject scripting; degrade gracefully
    }
  }
  return tabSnapshots.get(tabId);
}

/**
 * Deduplicated, cancellation-safe, stale-document-proof scan runner for a specific tab.
 */
export async function scanTab(
  tabId: number,
  url: string,
  options: {
    forceRefreshSnapshot?: boolean;
    hasUpdatedSnapshot?: boolean;
    settingsOverride?: UserSettings;
    isSpaNavigation?: boolean;
    fetchImpl?: typeof fetch;
  } = {}
): Promise<SiteScanReport> {
  // Capture navigation epoch and register AbortController SYNCHRONOUSLY before any `await`
  // so rapid navigations during settings/snapshot reads immediately cancel this scan.
  const startEpoch = tabNavEpochs.get(tabId) ?? 0;
  const targetInfo = analyzeUrl(url);
  const normalizedTarget = targetInfo.normalizedUrl || url;
  const baseDedupKey = `${tabId}:${startEpoch}:${normalizedTarget}`;
  const dedupKey = `${baseDedupKey}:${options.forceRefreshSnapshot ? 'fresh' : 'cached'}`;
  const existingFlight =
    inFlightScans.get(dedupKey) ??
    (!options.forceRefreshSnapshot && !options.hasUpdatedSnapshot
      ? inFlightScans.get(`${baseDedupKey}:fresh`)
      : undefined);
  if (existingFlight) {
    return existingFlight;
  }

  const prevController = tabAbortControllers.get(tabId);
  if (prevController) {
    prevController.abort();
  }
  const controller = new AbortController();
  setBounded(tabAbortControllers, tabId, controller, MAX_TRACKED_TABS);

  const runPromise = (async () => {
    await ensureBypassesHydrated();
    const settings = options.settingsOverride ?? (await loadUserSettings());
    if (controller.signal.aborted || (tabNavEpochs.get(tabId) ?? 0) !== startEpoch) {
      return await runSiteScan({
        tabId,
        url,
        settings: {
          ...settings,
          enableRdapLookup: false,
          enableUrlhausLookup: false,
          enableSafeBrowsingLookup: false,
        },
      });
    }

    updateActionBadge(tabId, null, true);

    try {
      let effectiveUrl = url;
      let effectiveNormalized = normalizedTarget;
      let snapshot = tabSnapshots.get(tabId);
      const snapshotMatches =
        snapshot &&
        (analyzeUrl(snapshot.url).normalizedUrl === normalizedTarget || snapshot.url === url);

      if (options.forceRefreshSnapshot || !snapshotMatches) {
        const fresh = await requestTabSnapshot(tabId, url);
        if (fresh) {
          snapshot = fresh;
          const freshInfo = analyzeUrl(fresh.url);
          if (
            freshInfo.isWebUrl &&
            freshInfo.origin === targetInfo.origin &&
            freshInfo.pathname === targetInfo.pathname &&
            freshInfo.normalizedUrl
          ) {
            effectiveUrl = fresh.url;
            effectiveNormalized = freshInfo.normalizedUrl;
          }
        }
      }

      if (controller.signal.aborted || (tabNavEpochs.get(tabId) ?? 0) !== startEpoch) {
        return await runSiteScan({
          tabId,
          url: effectiveUrl,
          settings: {
            ...settings,
            enableRdapLookup: false,
            enableUrlhausLookup: false,
            enableSafeBrowsingLookup: false,
          },
        });
      }

      const validSnapshot =
        snapshot &&
        (analyzeUrl(snapshot.url).normalizedUrl === effectiveNormalized ||
          snapshot.url === effectiveUrl)
          ? snapshot
          : undefined;

      const navMeta: NavigationMetadata = {
        ...(tabNavMeta.get(tabId) ?? { transitionQualifiers: [] }),
        isSpaNavigation: Boolean(options.isSpaNavigation || validSnapshot?.isSpaNavigation),
      };

      const targetOrigin = analyzeUrl(effectiveUrl).origin;
      const capturedHeaders = tabHeaders.get(tabId);
      const matchingHeaders =
        capturedHeaders && (!capturedHeaders.origin || capturedHeaders.origin === targetOrigin)
          ? capturedHeaders
          : undefined;

      const report = await runSiteScan({
        tabId,
        url: effectiveUrl,
        settings,
        snapshot: validSnapshot,
        responseHeaders: matchingHeaders,
        redirectHops: tabRedirects.get(tabId) ?? [],
        navigationMeta: navMeta,
        signal: controller.signal,
        fetchImpl: options.fetchImpl,
      });

      // STRICT STALE-NAVIGATION GUARD: never commit a scan for a document the user already left!
      const stillCurrent =
        !controller.signal.aborted &&
        (await isTabStillOnSameDocument(tabId, effectiveUrl, startEpoch));

      if (
        !stillCurrent ||
        controller.signal.aborted ||
        (tabNavEpochs.get(tabId) ?? 0) !== startEpoch
      ) {
        safeLogger.info('navigation', 'Discarded stale async scan after tab navigated away');
        return report;
      }

      setBounded(tabReports, tabId, report, MAX_TRACKED_TABS, (evictedTabId) => {
        void removeSessionItem(`tab:${evictedTabId}`);
      });
      updateActionBadge(tabId, report, false);

      // Mirror strictly ephemeral active tab state to RAM-only chrome.storage.session
      const sessionRec: SessionTabRecord = {
        report,
        headers: matchingHeaders,
        redirects: tabRedirects.get(tabId),
        navMeta,
      };
      await writeSessionItem(`tab:${tabId}`, sessionRec);

      // Re-verify epoch after async session write so a tab close/navigation during write never leaves stale data
      if (controller.signal.aborted || (tabNavEpochs.get(tabId) ?? 0) !== startEpoch) {
        tabReports.delete(tabId);
        void removeSessionItem(`tab:${tabId}`);
        return report;
      }

      await handleRealTimeAlerts(tabId, report, settings);
      return report;
    } finally {
      if (tabAbortControllers.get(tabId) === controller) {
        tabAbortControllers.delete(tabId);
      }
      inFlightScans.delete(dedupKey);
    }
  })();

  inFlightScans.set(dedupKey, runPromise);
  return runPromise;
}

async function handleRealTimeAlerts(
  tabId: number,
  report: SiteScanReport,
  settings: UserSettings
): Promise<void> {
  if (report.status !== 'complete' || report.urlInfo.isLocalhost) return;
  await ensureBypassesHydrated();

  const originKey = report.urlInfo.origin;
  const bypassHost = report.urlInfo.hostname.toLowerCase();

  // 1. Full-page Security Warning Interstitial for confirmed threats / critical high-confidence risks
  if (
    settings.showWarningInterstitial &&
    shouldTriggerWarningInterstitial(report) &&
    !sessionBypassDomains.has(bypassHost)
  ) {
    const token = generateToken();
    const warningData = buildWarningInterstitialData(report, token);
    const record: StoredWarningRecord = { warning: warningData, report };

    setBounded(pendingWarnings, token, record, MAX_PENDING_WARNINGS, (evictedToken) => {
      void removeSessionItem(`warning:${evictedToken}`);
    });
    await writeSessionItem(`warning:${token}`, record);

    const api = getBrowserApi();
    if (api?.tabs?.update && api.runtime?.getURL) {
      const warningUrl = api.runtime.getURL(`warning.html?token=${encodeURIComponent(token)}`);
      api.tabs.update(tabId, { url: warningUrl }).catch((err) => {
        safeLogger.warn('warning', 'Failed to open security warning page', err);
      });
    }
    return;
  }

  // Prevent repeated notifications on the same origin in the same tab
  if (notifiedOrigins.get(tabId) === originKey) return;

  // 2. High-risk browser notification
  if (
    settings.highRiskNotifications &&
    (report.riskAssessment.riskLevel === 'high' ||
      report.riskAssessment.finalVerdict === 'confirmed_threat')
  ) {
    syncLocaleFromSetting(settings.language);
    setBounded(notifiedOrigins, tabId, originKey, MAX_TRACKED_TABS);
    const isConfirmed = report.riskAssessment.finalVerdict === 'confirmed_threat';
    const domain = report.urlInfo.registrableDomain;
    const score = report.riskAssessment.overallScore ?? 0;
    notifyUser(
      `wadjet-risk-${tabId}`,
      isConfirmed ? t('notify.confirmedThreatTitle') : t('notify.highRiskTitle'),
      isConfirmed
        ? t('notify.confirmedThreatBody', { domain })
        : t('notify.highRiskBody', { domain, score })
    );
    return;
  }

  // 3. Tracker threshold notification (if opted in)
  if (
    settings.trackerNotifications &&
    report.privacy.trackerCount >= settings.trackerNotificationThreshold
  ) {
    syncLocaleFromSetting(settings.language);
    setBounded(notifiedOrigins, tabId, originKey, MAX_TRACKED_TABS);
    notifyUser(
      `wadjet-trackers-${tabId}`,
      t('notify.trackersTitle'),
      t('notify.trackersBody', {
        domain: report.urlInfo.registrableDomain,
        count: report.privacy.trackerCount,
      })
    );
  }
}

export async function handleContentSnapshot(
  tabId: number,
  snapshot: ContentPageSnapshot,
  documentId?: string
): Promise<SiteScanReport> {
  if (documentId) {
    const recordedDocId = tabDocumentIds.get(tabId);
    if (recordedDocId && recordedDocId !== documentId && !snapshot.isSpaNavigation) {
      invalidateTabState(tabId, { keepHeadersAndRedirects: true });
    }
    setBounded(tabDocumentIds, tabId, documentId, MAX_TRACKED_TABS);
  }

  setBounded(tabSnapshots, tabId, snapshot, MAX_TRACKED_TABS);
  const settings = await loadUserSettings();
  return scanTab(tabId, snapshot.url, {
    hasUpdatedSnapshot: true,
    settingsOverride: settings,
    isSpaNavigation: snapshot.isSpaNavigation,
  });
}

export async function handleFormSubmitWarning(
  tabId: number,
  payload: {
    actionDomain: string;
    isInsecureHttp: boolean;
    isCrossDomain: boolean;
    destinationMutated: boolean;
    sensitiveFields: SensitiveFieldType[];
  }
): Promise<void> {
  const settings = await loadUserSettings();
  if (!settings.sensitiveFormWarnings) return;

  // Throttle strictly per tabId so rotating actionDomain values cannot bypass rate limits
  const throttleKey = String(tabId);
  const now = Date.now();
  const lastAt = formWarningTimestamps.get(throttleKey) ?? 0;
  if (now - lastAt < FORM_WARNING_THROTTLE_MS) {
    return;
  }
  setBounded(formWarningTimestamps, throttleKey, now, MAX_TRACKED_TABS);

  const fieldsText =
    payload.sensitiveFields.map((f) => f.replaceAll('_', ' ')).join(', ') || 'sensitive fields';
  const safeDomain = sanitizeDisplayText(payload.actionDomain, 128);
  let reason: string;
  if (payload.isInsecureHttp) {
    reason = 'attempts to submit over unencrypted HTTP';
  } else if (payload.destinationMutated) {
    reason = 'changed its destination dynamically after page load';
  } else {
    reason = `submits externally to ${safeDomain}`;
  }

  notifyUser(
    `wadjet-form-${tabId}`,
    'Wadjet Form Protection Warning',
    `A form containing ${fieldsText} ${reason}. Review the warning dialog before continuing.`
  );
}

async function resolveTargetTab(
  requestedTabId?: number
): Promise<{ tabId: number; url: string } | null> {
  const api = getBrowserApi();
  if (!api?.tabs) return null;

  let tabId = requestedTabId;
  let tab: chrome.tabs.Tab | undefined;

  if (tabId !== undefined) {
    try {
      tab = await api.tabs.get(tabId);
    } catch {
      return null;
    }
  } else {
    const [activeTab] = await api.tabs.query({ active: true, lastFocusedWindow: true });
    tab = activeTab;
    tabId = activeTab?.id;
  }

  if (tabId === undefined || !tab?.url) {
    return null;
  }
  return { tabId, url: tab.url };
}

async function recoverTabReportFromSession(tabId: number): Promise<SiteScanReport | undefined> {
  const sessionRec = await readSessionItem<SessionTabRecord>(`tab:${tabId}`);
  if (!sessionRec?.report) return undefined;

  if (sessionRec.headers && !tabHeaders.has(tabId)) {
    setBounded(tabHeaders, tabId, sessionRec.headers, MAX_TRACKED_TABS);
  }
  if (sessionRec.redirects && !tabRedirects.has(tabId)) {
    setBounded(tabRedirects, tabId, sessionRec.redirects, MAX_TRACKED_TABS);
  }
  if (sessionRec.navMeta && !tabNavMeta.has(tabId)) {
    setBounded(tabNavMeta, tabId, sessionRec.navMeta, MAX_TRACKED_TABS);
  }
  setBounded(tabReports, tabId, sessionRec.report, MAX_TRACKED_TABS);
  return sessionRec.report;
}

export async function getOrCreateTabReport(
  requestedTabId?: number,
  forceRescan = false
): Promise<SiteScanReport | null> {
  const target = await resolveTargetTab(requestedTabId);
  if (!target) return null;

  const { tabId, url } = target;
  const currentNormalized = analyzeUrl(url).normalizedUrl;

  if (!forceRescan) {
    const existing = tabReports.get(tabId) ?? (await recoverTabReportFromSession(tabId));
    if (existing && currentNormalized && existing.urlInfo.normalizedUrl === currentNormalized) {
      return existing;
    }
  }

  return scanTab(tabId, url, { forceRefreshSnapshot: forceRescan });
}

async function resolveStoredWarning(token: string): Promise<StoredWarningRecord | null> {
  let record = pendingWarnings.get(token) ?? null;
  if (!record) {
    record = await readSessionItem<StoredWarningRecord>(`warning:${token}`);
    if (record) {
      setBounded(pendingWarnings, token, record, MAX_PENDING_WARNINGS);
    }
  }
  if (!record) return null;

  if (Date.now() - record.warning.createdAt > WARNING_TOKEN_TTL_MS) {
    pendingWarnings.delete(token);
    await removeSessionItem(`warning:${token}`);
    return null;
  }
  return record;
}

export async function getWarningData(token: string): Promise<WarningInterstitialData | null> {
  const record = await resolveStoredWarning(token);
  return record?.warning ?? null;
}

export async function getWarningReport(token: string): Promise<SiteScanReport | null> {
  const record = await resolveStoredWarning(token);
  return record?.report ?? null;
}

export async function approveSessionBypass(token: string): Promise<string | null> {
  await ensureBypassesHydrated();
  const record = await resolveStoredWarning(token);
  if (!record) return null;

  const safeTarget = sanitizeSafeHttpUrl(record.warning.targetUrl);
  if (!safeTarget) {
    pendingWarnings.delete(token);
    await removeSessionItem(`warning:${token}`);
    return null;
  }

  const bypassHost = record.warning.domain.toLowerCase().trim();
  if (bypassHost) {
    if (sessionBypassDomains.size >= MAX_SESSION_BYPASSES) {
      const oldest = sessionBypassDomains.values().next().value;
      if (oldest) sessionBypassDomains.delete(oldest);
    }
    sessionBypassDomains.add(bypassHost);
    await persistBypassesToSession();
  }

  pendingWarnings.delete(token);
  await removeSessionItem(`warning:${token}`);
  return safeTarget;
}

/**
 * Deliberately navigates the user to a guaranteed safe page (e.g. new tab / about:blank)
 * instead of calling tabs.goBack(), which would loop directly back onto
 * the blocked malicious URL that triggered the interstitial.
 */
export async function returnTabToSafety(token: string, fallbackTabId?: number): Promise<void> {
  const record = await resolveStoredWarning(token);
  const tabId = record?.warning.tabId ?? fallbackTabId;
  pendingWarnings.delete(token);
  await removeSessionItem(`warning:${token}`);

  if (tabId === undefined) return;
  invalidateTabState(tabId);
  await navigateTabToSafety(tabId);
}

export async function clearAllTemporaryData(): Promise<TemporaryDataClearResult> {
  await ensureBypassesHydrated();

  // Abort all in-flight scans
  for (const controller of tabAbortControllers.values()) {
    controller.abort();
  }
  tabAbortControllers.clear();

  let sessionTabReportCount = 0;
  let sessionWarningCount = 0;
  try {
    const api = getBrowserApi();
    if (api?.storage?.session?.get) {
      const allSession = await api.storage.session.get(null);
      if (allSession && typeof allSession === 'object') {
        const tabPrefix = `${SESSION_STATE_KEY_PREFIX}tab:`;
        const warningPrefix = `${SESSION_STATE_KEY_PREFIX}warning:`;
        for (const key of Object.keys(allSession)) {
          if (key.startsWith(tabPrefix) || key.startsWith('tab:')) sessionTabReportCount += 1;
          else if (key.startsWith(warningPrefix) || key.startsWith('warning:')) {
            sessionWarningCount += 1;
          }
        }
      }
    }
  } catch {
    // Ignore session enumeration errors
  }

  const result: TemporaryDataClearResult = {
    clearedScanReports: Math.max(tabReports.size, sessionTabReportCount),
    clearedRedirectChains: tabRedirects.size,
    clearedHeaderCaches: tabHeaders.size,
    clearedThreatIntelEntries: clearThreatIntelCache(),
    clearedSessionBypasses: sessionBypassDomains.size,
    clearedPendingWarnings: Math.max(pendingWarnings.size, sessionWarningCount),
  };

  tabReports.clear();
  tabSnapshots.clear();
  tabHeaders.clear();
  tabRedirects.clear();
  tabNavMeta.clear();
  tabNavEpochs.clear();
  tabDocumentIds.clear();
  inFlightScans.clear();
  pendingWarnings.clear();
  sessionBypassDomains.clear();
  notifiedOrigins.clear();
  formWarningTimestamps.clear();
  bypassHydrated = false;

  await clearAllSessionItems();
  return result;
}

/**
 * Exported helper for unit/integration tests to simulate MV3 service-worker memory wipe
 * while leaving RAM-only chrome.storage.session intact (or vice versa).
 */
export function __resetInMemoryVolatileStateForTests(): void {
  for (const controller of tabAbortControllers.values()) {
    controller.abort();
  }
  tabAbortControllers.clear();
  tabReports.clear();
  tabSnapshots.clear();
  tabHeaders.clear();
  tabRedirects.clear();
  tabNavMeta.clear();
  tabNavEpochs.clear();
  tabDocumentIds.clear();
  inFlightScans.clear();
  pendingWarnings.clear();
  sessionBypassDomains.clear();
  notifiedOrigins.clear();
  formWarningTimestamps.clear();
  bypassHydrated = false;
}

function extractAllowedResponseHeaders(
  responseHeaders: Array<{ name: string; value?: string }>
): ResponseHeaderMap {
  const filtered: ResponseHeaderMap = {};
  for (const h of responseHeaders) {
    const lowerName = h.name.toLowerCase();
    if (!ALLOWED_SECURITY_HEADERS.has(lowerName) || typeof h.value !== 'string') continue;
    const isCsp = lowerName === 'content-security-policy';
    const val = h.value.slice(0, isCsp ? 8192 : 512);
    const existing = filtered[lowerName];
    const endIdx = isCsp ? 16384 : 1024;
    filtered[lowerName] = existing ? `${existing}, ${val}`.slice(0, endIdx) : val;
  }
  return filtered;
}

export function __getVolatileStateSizesForTests(): {
  reports: number;
  snapshots: number;
  headers: number;
  redirects: number;
  warnings: number;
  bypasses: number;
} {
  return {
    reports: tabReports.size,
    snapshots: tabSnapshots.size,
    headers: tabHeaders.size,
    redirects: tabRedirects.size,
    warnings: pendingWarnings.size,
    bypasses: sessionBypassDomains.size,
  };
}

export function registerNavigationListeners(): void {
  const api = getBrowserApi();
  if (!api) return;

  // 1. Capture HTTP 3xx main_frame redirect chains (transiently in memory only)
  api.webRequest?.onBeforeRedirect.addListener(
    (details) => {
      if (details.tabId < 0 || details.type !== 'main_frame') return;
      if (isPrerenderOrNonOutermost(details)) return;
      if (!details.redirectUrl) return;
      const list = tabRedirects.get(details.tabId) ?? [];
      if (list.length < 20) {
        list.push(buildRedirectHop(details.url, details.redirectUrl, details.statusCode));
        setBounded(tabRedirects, details.tabId, list, MAX_TRACKED_TABS);
      }
    },
    { urls: WEB_URL_MATCH_PATTERNS, types: ['main_frame'] }
  );

  // 2. Capture ONLY allowlisted security response headers from main_frame (skip 3xx redirect responses, keep 304)
  api.webRequest?.onHeadersReceived.addListener(
    (details) => {
      if (details.tabId < 0 || details.type !== 'main_frame' || !details.responseHeaders) return;
      if (isPrerenderOrNonOutermost(details)) return;
      if (HTTP_REDIRECT_STATUS_CODES.has(details.statusCode)) return;
      const filtered = extractAllowedResponseHeaders(details.responseHeaders);
      const responseOrigin = analyzeUrl(details.url).origin || undefined;
      // Preserve previously captured same-origin headers if a 304 Not Modified response omits them
      if (details.statusCode === 304 && Object.keys(filtered).length === 0) {
        const existing = tabHeaders.get(details.tabId);
        if (existing?.captured && existing.origin && existing.origin === responseOrigin) {
          return;
        }
      }
      // Explicitly record captured: true even if the server returned zero security headers!
      setBounded(
        tabHeaders,
        details.tabId,
        { captured: true, headers: filtered, origin: responseOrigin },
        MAX_TRACKED_TABS
      );
    },
    { urls: WEB_URL_MATCH_PATTERNS, types: ['main_frame'] },
    ['responseHeaders']
  );

  // 3. Reset transient per-navigation state & cancel in-flight scans on ANY top-level navigation
  //    (including navigating from a website to chrome://newtab, about:blank, or file://)
  api.webNavigation?.onBeforeNavigate.addListener((details) => {
    if (details.frameId !== 0 || isPrerenderOrNonOutermost(details)) return;
    const isWebTarget = details.url.startsWith('http://') || details.url.startsWith('https://');
    const targetOrigin = isWebTarget ? analyzeUrl(details.url).origin : '';
    const existingHeaders = tabHeaders.get(details.tabId);
    const preserveSameOriginHeaders = Boolean(
      targetOrigin && existingHeaders?.captured && existingHeaders.origin === targetOrigin
    );
    invalidateTabState(details.tabId, {
      keepHeadersAndRedirects: preserveSameOriginHeaders,
      clearBadge: !isWebTarget,
    });
    if (preserveSameOriginHeaders) {
      tabRedirects.delete(details.tabId);
      tabNavMeta.delete(details.tabId);
    }
  });

  // 4. Record browser navigation transition qualifiers (client/JS redirect vs server redirect)
  api.webNavigation?.onCommitted.addListener((details) => {
    if (details.frameId !== 0 || isPrerenderOrNonOutermost(details)) return;
    if (!details.url.startsWith('http://') && !details.url.startsWith('https://')) {
      invalidateTabState(details.tabId, { clearBadge: true });
      return;
    }
    setBounded(
      tabNavMeta,
      details.tabId,
      {
        transitionType: details.transitionType,
        transitionQualifiers: Array.isArray(details.transitionQualifiers)
          ? details.transitionQualifiers
          : [],
        isSpaNavigation: false,
      },
      MAX_TRACKED_TABS
    );
  });

  // 5. Trigger automatic scan when page load completes
  api.webNavigation?.onCompleted.addListener((details) => {
    if (details.frameId !== 0 || isPrerenderOrNonOutermost(details)) return;
    if (!details.url.startsWith('http://') && !details.url.startsWith('https://')) return;
    void (async () => {
      try {
        const settings = await loadUserSettings();
        if (!settings.autoScan) return;
        await scanTab(details.tabId, details.url, { settingsOverride: settings });
      } catch (error) {
        safeLogger.warn('navigation', 'Automatic scan failed on navigation completion', error);
      }
    })();
  });

  // 6. Handle Single-Page Application (SPA) history.pushState / replaceState navigations
  api.webNavigation?.onHistoryStateUpdated.addListener((details) => {
    if (details.frameId !== 0 || isPrerenderOrNonOutermost(details)) return;
    if (!details.url.startsWith('http://') && !details.url.startsWith('https://')) return;
    const spaEpoch = invalidateTabState(details.tabId, {
      keepHeadersAndRedirects: true,
      deferSessionCleanup: true,
    });
    // Clear stale landing HTTP redirect hops and client_redirect qualifiers on SPA route changes
    tabRedirects.delete(details.tabId);
    tabNavMeta.delete(details.tabId);
    void (async () => {
      try {
        // Recover same-origin headers from volatile session storage if the MV3 service worker restarted while idle
        if (!tabHeaders.has(details.tabId)) {
          const sessionRec = await readSessionItem<SessionTabRecord>(`tab:${details.tabId}`);
          const targetOrigin = analyzeUrl(details.url).origin;
          if (
            (tabNavEpochs.get(details.tabId) ?? 0) === spaEpoch &&
            sessionRec?.headers?.captured &&
            sessionRec.headers.origin === targetOrigin
          ) {
            setBounded(tabHeaders, details.tabId, sessionRec.headers, MAX_TRACKED_TABS);
          }
        }
        await removeSessionItem(`tab:${details.tabId}`);
        if ((tabNavEpochs.get(details.tabId) ?? 0) !== spaEpoch) return;
        const settings = await loadUserSettings();
        if (!settings.autoScan) return;
        await scanTab(details.tabId, details.url, {
          forceRefreshSnapshot: true,
          settingsOverride: settings,
          isSpaNavigation: true,
        });
      } catch (error) {
        safeLogger.warn('navigation', 'Automatic SPA scan failed', error);
      }
    })();
  });

  // 7. Immediately discard all volatile data (RAM + storage.session) when a tab is closed or replaced
  const purgeClosedTab = (tabId: number) => {
    invalidateTabState(tabId);
    notifiedOrigins.delete(tabId);
    formWarningTimestamps.delete(String(tabId));
    for (const [token, record] of pendingWarnings.entries()) {
      if (record.warning.tabId === tabId) {
        pendingWarnings.delete(token);
        void removeSessionItem(`warning:${token}`);
      }
    }
    // Also purge any warning records surviving in chrome.storage.session from before an SW restart
    void purgeSessionWarningsForTab(tabId);
  };

  api.tabs?.onRemoved.addListener(purgeClosedTab);
  api.tabs?.onReplaced?.addListener((_addedTabId, removedTabId) => {
    purgeClosedTab(removedTabId);
  });
}

export async function purgeSessionWarningsForTab(tabId: number): Promise<void> {
  const sessionWarnings = await listSessionItemsByPrefix<StoredWarningRecord>('warning:');

  const entriesToRemove = sessionWarnings.filter((entry) => entry.value?.warning?.tabId === tabId);

  await Promise.all(
    entriesToRemove.map((entry) => {
      const token = entry.key.slice('warning:'.length);
      pendingWarnings.delete(token);
      return removeSessionItem(entry.key);
    })
  );
}
