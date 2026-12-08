import { getBrowserApi } from '@/shared/browser-api';
import type { ExtensionMessage, ExtensionResponse } from '@/shared/message-validation';
import { safeLogger } from '@/shared/logger';
import type {
  SiteScanReport,
  TemporaryDataClearResult,
  UserSettings,
  WarningInterstitialData,
} from '@/shared/types';

async function sendRuntimeMessage(message: ExtensionMessage): Promise<ExtensionResponse> {
  const api = getBrowserApi();
  if (!api?.runtime?.sendMessage) {
    return { ok: false, error: 'Browser extension runtime unavailable' };
  }
  try {
    const raw: unknown = await api.runtime.sendMessage(message);
    if (!raw || typeof raw !== 'object' || typeof (raw as { ok?: unknown }).ok !== 'boolean') {
      return { ok: false, error: 'Extension background worker returned an invalid response' };
    }
    return raw as ExtensionResponse;
  } catch (error) {
    safeLogger.warn('runtime-client', 'Failed communicating with background service worker', error);
    return { ok: false, error: 'Extension background worker is temporarily unavailable' };
  }
}

export async function fetchTabReport(tabId?: number): Promise<SiteScanReport | null> {
  const res = await sendRuntimeMessage({ type: 'WADJET_GET_TAB_REPORT', tabId });
  if (res.ok && 'report' in res) {
    return res.report ?? null;
  }
  return null;
}

export async function rescanTabReport(tabId?: number): Promise<SiteScanReport | null> {
  const res = await sendRuntimeMessage({ type: 'WADJET_RESCAN_TAB', tabId });
  if (res.ok && 'report' in res) {
    return res.report ?? null;
  }
  return null;
}

export async function fetchUserSettings(): Promise<UserSettings | null> {
  const res = await sendRuntimeMessage({ type: 'WADJET_GET_SETTINGS' });
  if (res.ok && 'settings' in res) {
    return res.settings;
  }
  return null;
}

export async function persistUserSettings(
  settings: Partial<UserSettings>
): Promise<UserSettings | null> {
  const res = await sendRuntimeMessage({ type: 'WADJET_UPDATE_SETTINGS', settings });
  if (res.ok && 'settings' in res) {
    return res.settings;
  }
  return null;
}

export async function resetAllUserSettings(): Promise<UserSettings | null> {
  const res = await sendRuntimeMessage({ type: 'WADJET_RESET_SETTINGS' });
  if (res.ok && 'settings' in res) {
    return res.settings;
  }
  return null;
}

export async function requestClearTemporaryData(): Promise<TemporaryDataClearResult | null> {
  const res = await sendRuntimeMessage({ type: 'WADJET_CLEAR_TEMP_DATA' });
  if (res.ok && 'cleared' in res) {
    return res.cleared;
  }
  return null;
}

export async function fetchWarningInterstitial(
  token: string
): Promise<WarningInterstitialData | null> {
  const res = await sendRuntimeMessage({ type: 'WADJET_GET_WARNING_DATA', token });
  if (res.ok && 'warning' in res) {
    return res.warning;
  }
  return null;
}

export async function fetchWarningReport(token: string): Promise<SiteScanReport | null> {
  const res = await sendRuntimeMessage({ type: 'WADJET_GET_WARNING_REPORT', token });
  if (res.ok && 'report' in res) {
    return res.report ?? null;
  }
  return null;
}

export async function requestProceedAnyway(token: string): Promise<string | null> {
  const res = await sendRuntimeMessage({ type: 'WADJET_PROCEED_ANYWAY', token });
  if (res.ok && 'targetUrl' in res && res.targetUrl) {
    return res.targetUrl;
  }
  return null;
}

export async function requestReturnToSafety(token: string, tabId?: number): Promise<void> {
  await sendRuntimeMessage({ type: 'WADJET_RETURN_TO_SAFETY', token, tabId });
}

export function openReportPage(
  view: 'report' | 'privacy' | 'settings',
  tabId?: number,
  section?: string,
  warningToken?: string
): void {
  const params = new URLSearchParams({ view });
  if (tabId !== undefined) params.set('tabId', String(tabId));
  if (section) params.set('section', section);
  if (warningToken) params.set('warningToken', warningToken);

  const api = getBrowserApi();
  if (!api?.runtime?.getURL) {
    window.open(`report.html?${params.toString()}`, '_blank', 'noopener,noreferrer');
    return;
  }
  const url = api.runtime.getURL(`report.html?${params.toString()}`);
  if (api.tabs?.create) {
    api.tabs.create({ url }).catch(() => {
      window.open(url, '_blank', 'noopener,noreferrer');
    });
  } else {
    window.open(url, '_blank', 'noopener,noreferrer');
  }
}
