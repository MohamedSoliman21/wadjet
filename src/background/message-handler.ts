import {
  approveSessionBypass,
  broadcastContentPrefsToOpenTabs,
  clearAllTemporaryData,
  getOrCreateTabReport,
  getWarningData,
  getWarningReport,
  handleContentSnapshot,
  handleFormSubmitWarning,
  returnTabToSafety,
  syncDnrTrackerBlocking,
} from '@/background/navigation-monitor';
import { syncLocaleFromSetting } from '@/i18n';
import { getBrowserApi } from '@/shared/browser-api';
import { safeLogger } from '@/shared/logger';
import {
  doesSnapshotMatchSenderUrl,
  resolveSenderContext,
  validateIncomingMessage,
  type ExtensionMessage,
  type ExtensionResponse,
} from '@/shared/message-validation';
import {
  extractContentScriptPreferences,
  loadUserSettings,
  resetUserSettings,
  saveUserSettings,
} from '@/shared/storage';

async function handlePageSnapshotMessage(
  message: Extract<ExtensionMessage, { type: 'WADJET_PAGE_SNAPSHOT' }>,
  sender: chrome.runtime.MessageSender
): Promise<ExtensionResponse> {
  const tabId = sender.tab?.id;
  if (tabId === undefined) {
    return { ok: false, error: 'Missing tab context' };
  }
  if (!doesSnapshotMatchSenderUrl(message.payload.url, sender.url, sender.tab?.url)) {
    safeLogger.warn('messaging', 'Rejected stale or URL-mismatched content snapshot');
    return { ok: false, error: 'Snapshot URL does not match active sender context' };
  }
  const authoritativeUrl = sender.tab?.url ?? sender.url ?? message.payload.url;
  const report = await handleContentSnapshot(
    tabId,
    { ...message.payload, url: authoritativeUrl },
    sender.documentId
  );
  return { ok: true, report };
}

async function handleSettingsMessage(
  message: Extract<
    ExtensionMessage,
    {
      type:
        | 'WADJET_GET_SETTINGS'
        | 'WADJET_UPDATE_SETTINGS'
        | 'WADJET_RESET_SETTINGS'
        | 'WADJET_CLEAR_TEMP_DATA';
    }
  >,
  senderContext: NonNullable<ReturnType<typeof resolveSenderContext>>
): Promise<ExtensionResponse> {
  if (senderContext !== 'extension_page') {
    return { ok: false, error: 'Forbidden' };
  }
  if (message.type === 'WADJET_GET_SETTINGS') {
    const settings = await loadUserSettings();
    return { ok: true, settings };
  }
  if (message.type === 'WADJET_UPDATE_SETTINGS') {
    const previous = await loadUserSettings();
    const settings = await saveUserSettings(message.settings);
    syncLocaleFromSetting(settings.language);
    if (
      message.settings.language !== undefined &&
      message.settings.language !== previous.language
    ) {
      await clearAllTemporaryData();
    }
    if (message.settings.enableDnrTrackerBlocking !== undefined) {
      const synced = await syncDnrTrackerBlocking(settings.enableDnrTrackerBlocking);
      if (!synced) {
        await saveUserSettings({
          enableDnrTrackerBlocking: previous.enableDnrTrackerBlocking,
        });
        return {
          ok: false,
          error: 'Could not update Declarative Net Request tracker blocking ruleset',
        };
      }
    }
    if (
      message.settings.autoScan !== undefined ||
      message.settings.sensitiveFormWarnings !== undefined
    ) {
      await broadcastContentPrefsToOpenTabs(extractContentScriptPreferences(settings));
    }
    return { ok: true, settings };
  }
  if (message.type === 'WADJET_RESET_SETTINGS') {
    const settings = await resetUserSettings();
    syncLocaleFromSetting(settings.language);
    const synced = await syncDnrTrackerBlocking(settings.enableDnrTrackerBlocking);
    if (!synced) {
      safeLogger.warn('messaging', 'DNR ruleset sync failed during settings reset');
    }
    await broadcastContentPrefsToOpenTabs(extractContentScriptPreferences(settings));
    return { ok: true, settings };
  }
  const cleared = await clearAllTemporaryData();
  return { ok: true, cleared };
}

export async function dispatchRuntimeMessage(
  rawMessage: unknown,
  sender: chrome.runtime.MessageSender
): Promise<ExtensionResponse> {
  const api = getBrowserApi();
  const runtimeId = api?.runtime?.id ?? '';
  const extensionOrigin = typeof api?.runtime?.getURL === 'function' ? api.runtime.getURL('') : '';

  const senderContext = resolveSenderContext(sender, runtimeId, extensionOrigin);
  if (!senderContext) {
    return { ok: false, error: 'Unauthorized message sender' };
  }

  const message = validateIncomingMessage(rawMessage, senderContext);
  if (!message) {
    safeLogger.warn('messaging', `Rejected invalid message from ${senderContext}`);
    return { ok: false, error: 'Invalid or disallowed message payload' };
  }

  switch (message.type) {
    case 'WADJET_GET_CONTENT_PREFS': {
      const settings = await loadUserSettings();
      // STRICT BOUNDARY: Only non-sensitive booleans are ever returned to content scripts!
      return { ok: true, contentPrefs: extractContentScriptPreferences(settings) };
    }
    case 'WADJET_PAGE_SNAPSHOT':
      return handlePageSnapshotMessage(message, sender);
    case 'WADJET_FORM_SUBMIT_WARNING_TRIGGERED': {
      const tabId = sender.tab?.id;
      if (tabId !== undefined && sender.tab?.active !== false) {
        await handleFormSubmitWarning(tabId, message.payload);
      }
      return { ok: true, report: null };
    }
    case 'WADJET_GET_TAB_REPORT':
      return { ok: true, report: await getOrCreateTabReport(message.tabId, false) };
    case 'WADJET_RESCAN_TAB':
      return { ok: true, report: await getOrCreateTabReport(message.tabId, true) };
    case 'WADJET_GET_SETTINGS':
    case 'WADJET_UPDATE_SETTINGS':
    case 'WADJET_RESET_SETTINGS':
    case 'WADJET_CLEAR_TEMP_DATA':
      return handleSettingsMessage(message, senderContext);
    case 'WADJET_GET_WARNING_DATA':
      return { ok: true, warning: await getWarningData(message.token) };
    case 'WADJET_GET_WARNING_REPORT':
      return { ok: true, report: await getWarningReport(message.token) };
    case 'WADJET_PROCEED_ANYWAY': {
      const targetUrl = await approveSessionBypass(message.token);
      return targetUrl ? { ok: true, targetUrl } : { ok: false, error: 'Warning session expired' };
    }
    case 'WADJET_RETURN_TO_SAFETY':
      await returnTabToSafety(message.token, message.tabId ?? sender.tab?.id);
      return { ok: true, report: null };
    default:
      return { ok: false, error: 'Unsupported message type' };
  }
}

export function registerMessageHandler(): void {
  const api = getBrowserApi();
  api?.runtime.onMessage.addListener(
    (
      rawMessage: unknown,
      sender: chrome.runtime.MessageSender,
      sendResponse: (response: ExtensionResponse) => void
    ) => {
      dispatchRuntimeMessage(rawMessage, sender)
        .then(sendResponse)
        .catch((error) => {
          safeLogger.error('messaging', 'Failed handling runtime message', error);
          sendResponse({ ok: false, error: 'Internal processing error' });
        });

      return true; // Keep message channel open for async response
    }
  );
}
