import { useCallback, useEffect, useState } from 'react';
import { DEFAULT_USER_SETTINGS } from '@/shared/constants';
import {
  fetchUserSettings,
  persistUserSettings,
  requestClearTemporaryData,
  resetAllUserSettings,
} from '@/shared/runtime-client';
import type { TemporaryDataClearResult, UserSettings } from '@/shared/types';

export function useSettings() {
  const [settings, setSettings] = useState<UserSettings>(DEFAULT_USER_SETTINGS);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    void fetchUserSettings()
      .then((loaded) => {
        if (active && loaded) setSettings(loaded);
      })
      .catch(() => {
        if (active) setStatusMessage('Unable to load settings; showing safe defaults.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const update = useCallback(async (partial: Partial<UserSettings>): Promise<boolean> => {
    setSaving(true);
    setStatusMessage(null);
    try {
      const updated = await persistUserSettings(partial);
      if (updated) {
        setSettings(updated);
        setStatusMessage('Preferences saved locally.');
        return true;
      }
      setStatusMessage('Unable to save preference changes. Please try again.');
      return false;
    } catch {
      setStatusMessage('Unable to save preference changes. Please try again.');
      return false;
    } finally {
      setSaving(false);
    }
  }, []);

  const reset = useCallback(async (): Promise<boolean> => {
    setSaving(true);
    setStatusMessage(null);
    try {
      const defaults = await resetAllUserSettings();
      if (defaults) {
        setSettings(defaults);
        setStatusMessage('Settings restored to privacy-first defaults.');
        return true;
      }
      setStatusMessage('Unable to reset settings. Please try again.');
      return false;
    } catch {
      setStatusMessage('Unable to reset settings. Please try again.');
      return false;
    } finally {
      setSaving(false);
    }
  }, []);

  const clearTempData = useCallback(async (): Promise<TemporaryDataClearResult | null> => {
    try {
      const cleared = await requestClearTemporaryData();
      if (cleared) {
        const total =
          cleared.clearedScanReports +
          cleared.clearedRedirectChains +
          cleared.clearedHeaderCaches +
          cleared.clearedThreatIntelEntries +
          cleared.clearedSessionBypasses +
          cleared.clearedPendingWarnings;
        setStatusMessage(
          `Temporary in-memory data cleared (${total} volatile items purged across scan reports, headers, redirects, warnings, and threat cache).`
        );
      } else {
        setStatusMessage('Unable to clear temporary data right now.');
      }
      return cleared;
    } catch {
      setStatusMessage('Unable to clear temporary data right now.');
      return null;
    }
  }, []);

  return {
    settings,
    loading,
    saving,
    statusMessage,
    update,
    reset,
    clearTempData,
  };
}
