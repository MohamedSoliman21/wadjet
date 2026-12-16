import { isLanguageSetting } from '@/i18n';
import { getBrowserApi } from '@/shared/browser-api';
import {
  DEFAULT_USER_SETTINGS,
  SESSION_STATE_KEY_PREFIX,
  SETTINGS_STORAGE_KEY,
} from '@/shared/constants';
import { safeLogger } from '@/shared/logger';
import type { ContentScriptPreferences, UserSettings } from '@/shared/types';

const ALLOWED_SETTINGS_KEYS: ReadonlyArray<keyof UserSettings> = [
  'language',
  'onboardingCompleted',
  'autoScan',
  'sensitiveFormWarnings',
  'trackerNotifications',
  'trackerNotificationThreshold',
  'highRiskNotifications',
  'showWarningInterstitial',
  'enableDnrTrackerBlocking',
  'enableRdapLookup',
  'enableUrlhausLookup',
  'urlhausAuthKey',
  'enableSafeBrowsingLookup',
  'safeBrowsingApiKey',
];

/**
 * Strictly validates and sanitizes user preferences.
 * Guarantees ONLY allowlisted preference keys are persisted to chrome.storage.local.
 * Never stores browsing history, URLs, scan reports, or form values.
 */
export function sanitizeSettings(raw: unknown): UserSettings {
  const result: UserSettings = { ...DEFAULT_USER_SETTINGS };
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return result;
  }

  const record = raw as Record<string, unknown>;
  for (const key of ALLOWED_SETTINGS_KEYS) {
    const val = record[key];
    switch (key) {
      case 'language':
        if (isLanguageSetting(val)) {
          result.language = val;
        }
        break;
      case 'onboardingCompleted':
      case 'autoScan':
      case 'sensitiveFormWarnings':
      case 'trackerNotifications':
      case 'highRiskNotifications':
      case 'showWarningInterstitial':
      case 'enableDnrTrackerBlocking':
      case 'enableRdapLookup':
      case 'enableUrlhausLookup':
      case 'enableSafeBrowsingLookup':
        if (typeof val === 'boolean') {
          result[key] = val;
        }
        break;
      case 'trackerNotificationThreshold':
        if (typeof val === 'number' && Number.isFinite(val)) {
          result[key] = Math.max(1, Math.min(100, Math.round(val)));
        }
        break;
      case 'urlhausAuthKey':
      case 'safeBrowsingApiKey':
        if (typeof val === 'string') {
          // Strip ASCII control characters (CR/LF/NUL) so header injection/fetch TypeError cannot occur
          // eslint-disable-next-line no-control-regex
          const cleaned = val.replace(/[\u0000-\u001F\u007F]/g, '');
          result[key] = cleaned.trim().slice(0, 256);
        }
        break;
    }
  }

  return result;
}

/**
 * Extracts strictly the non-sensitive subset safe to send to webpage content scripts.
 * Guarantees API keys and threat-intelligence preferences NEVER cross into content scripts.
 */
export function extractContentScriptPreferences(settings: UserSettings): ContentScriptPreferences {
  return {
    autoScan: Boolean(settings.autoScan),
    sensitiveFormWarnings: Boolean(settings.sensitiveFormWarnings),
  };
}

export async function loadUserSettings(): Promise<UserSettings> {
  const api = getBrowserApi();
  if (!api?.storage?.local) {
    return { ...DEFAULT_USER_SETTINGS };
  }
  try {
    const stored = await api.storage.local.get(SETTINGS_STORAGE_KEY);
    return sanitizeSettings(stored?.[SETTINGS_STORAGE_KEY]);
  } catch (error) {
    safeLogger.warn('storage', 'Failed to read user settings; using defaults', error);
    return { ...DEFAULT_USER_SETTINGS };
  }
}

let settingsWriteQueue: Promise<unknown> = Promise.resolve();

export async function saveUserSettings(partial: Partial<UserSettings>): Promise<UserSettings> {
  const run = settingsWriteQueue.then(async () => {
    const current = await loadUserSettings();
    const merged = sanitizeSettings({ ...current, ...partial });

    const api = getBrowserApi();
    if (api?.storage?.local) {
      await api.storage.local.set({ [SETTINGS_STORAGE_KEY]: merged });
    }
    return merged;
  });
  settingsWriteQueue = run.catch(() => {});
  return run;
}

export async function resetUserSettings(): Promise<UserSettings> {
  const defaults = { ...DEFAULT_USER_SETTINGS };
  const api = getBrowserApi();
  if (api?.storage?.local) {
    await api.storage.local.set({ [SETTINGS_STORAGE_KEY]: defaults });
  }
  return defaults;
}

/**
 * Configures MV3 storage.local and storage.session to be accessible ONLY from
 * privileged extension contexts (background worker & extension UI pages), never content scripts.
 * storage.local defaults to TRUSTED_AND_UNTRUSTED_CONTEXTS in Chrome, so locking it is
 * essential to prevent compromised webpage renderers from reading API keys or tampering with settings.
 * storage.session is strictly volatile (RAM-only, never written to disk, cleared on browser exit).
 */
export async function hardenVolatileSessionStorage(): Promise<void> {
  const api = getBrowserApi();
  if (api?.storage?.local && typeof api.storage.local.setAccessLevel === 'function') {
    try {
      await api.storage.local.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' });
    } catch (error) {
      safeLogger.warn('storage', 'Could not lock local storage access level', error);
    }
  }
  if (api?.storage?.session && typeof api.storage.session.setAccessLevel === 'function') {
    try {
      await api.storage.session.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' });
    } catch (error) {
      safeLogger.warn('storage', 'Could not lock session storage access level', error);
    }
  }
}

export async function readSessionItem<T>(key: string): Promise<T | null> {
  const api = getBrowserApi();
  if (!api?.storage?.session) {
    return null;
  }
  try {
    const fullKey = `${SESSION_STATE_KEY_PREFIX}${key}`;
    const res = await api.storage.session.get(fullKey);
    return (res?.[fullKey] as T | undefined) ?? null;
  } catch (error) {
    safeLogger.warn('storage', 'Failed reading volatile session item', error);
    return null;
  }
}

export async function writeSessionItem<T>(key: string, value: T): Promise<void> {
  const api = getBrowserApi();
  if (!api?.storage?.session) {
    return;
  }
  try {
    const fullKey = `${SESSION_STATE_KEY_PREFIX}${key}`;
    await api.storage.session.set({ [fullKey]: value });
  } catch (error) {
    safeLogger.warn('storage', 'Failed writing volatile session item', error);
  }
}

export async function removeSessionItem(key: string): Promise<void> {
  const api = getBrowserApi();
  if (!api?.storage?.session) {
    return;
  }
  try {
    await api.storage.session.remove(`${SESSION_STATE_KEY_PREFIX}${key}`);
  } catch (error) {
    safeLogger.warn('storage', 'Failed removing volatile session item', error);
  }
}

export async function listSessionItemsByPrefix<T>(
  keyPrefix: string
): Promise<Array<{ key: string; value: T }>> {
  const api = getBrowserApi();
  if (!api?.storage?.session) {
    return [];
  }
  try {
    const all = await api.storage.session.get(null);
    const fullPrefix = `${SESSION_STATE_KEY_PREFIX}${keyPrefix}`;
    const matches: Array<{ key: string; value: T }> = [];
    for (const [k, v] of Object.entries(all ?? {})) {
      if (k.startsWith(fullPrefix)) {
        matches.push({ key: k.slice(SESSION_STATE_KEY_PREFIX.length), value: v as T });
      }
    }
    return matches;
  } catch (error) {
    safeLogger.warn('storage', 'Failed listing volatile session items', error);
    return [];
  }
}

export async function clearAllSessionItems(): Promise<void> {
  const api = getBrowserApi();
  if (!api?.storage?.session) {
    return;
  }
  try {
    await api.storage.session.clear();
  } catch (error) {
    safeLogger.warn('storage', 'Failed clearing volatile session storage', error);
  }
}
