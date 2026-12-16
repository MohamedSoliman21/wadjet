import { useCallback, useEffect, useState } from 'react';
import { t } from '@/i18n';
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
        if (active) setStatusMessage(t('settings.loadError'));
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
        setStatusMessage(t('settings.saved'));
        return true;
      }
      setStatusMessage(t('settings.saveError'));
      return false;
    } catch {
      setStatusMessage(t('settings.saveError'));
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
        setStatusMessage(t('settings.resetSuccess'));
        return true;
      }
      setStatusMessage(t('settings.resetError'));
      return false;
    } catch {
      setStatusMessage(t('settings.resetError'));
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
        setStatusMessage(t('settings.clearSuccess', { total }));
      } else {
        setStatusMessage(t('settings.clearError'));
      }
      return cleared;
    } catch {
      setStatusMessage(t('settings.clearError'));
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
