import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import {
  applyDocumentDirection,
  getActiveLocale,
  isLanguageSetting,
  isRtlLocale,
  resolveLocale,
  setActiveLocale,
  t as translate,
  type LanguageSetting,
  type SupportedLocale,
  type TranslationKey,
  type TranslationParams,
} from '@/i18n';
import { getBrowserApi } from '@/shared/browser-api';
import { SETTINGS_STORAGE_KEY } from '@/shared/constants';
import { fetchUserSettings, persistUserSettings } from '@/shared/runtime-client';

interface I18nContextValue {
  locale: SupportedLocale;
  languageSetting: LanguageSetting;
  isRtl: boolean;
  t: (key: TranslationKey, params?: TranslationParams) => string;
  setLanguage: (setting: LanguageSetting) => Promise<void>;
}

const defaultContextValue: I18nContextValue = {
  locale: getActiveLocale(),
  languageSetting: 'auto',
  isRtl: isRtlLocale(getActiveLocale()),
  t: (key, params) => translate(key, params),
  setLanguage: async () => {},
};

const I18nContext = createContext<I18nContextValue>(defaultContextValue);

export const I18nProvider: React.FC<{
  children: React.ReactNode;
  initialSetting?: LanguageSetting;
}> = ({ children, initialSetting = 'auto' }) => {
  const [languageSetting, setLanguageSetting] = useState<LanguageSetting>(initialSetting);
  const locale = useMemo(() => {
    const resolved = resolveLocale(languageSetting);
    setActiveLocale(resolved);
    return resolved;
  }, [languageSetting]);

  useEffect(() => {
    setActiveLocale(locale);
    applyDocumentDirection(locale);
  }, [locale]);

  useEffect(() => {
    let active = true;
    void fetchUserSettings()
      .then((loaded) => {
        if (active && loaded && isLanguageSetting(loaded.language)) {
          setLanguageSetting(loaded.language);
        }
      })
      .catch(() => {
        // Keep auto-detected locale if settings cannot be fetched
      });

    const api = getBrowserApi();
    const onStorageChanged = (
      changes: Record<string, chrome.storage.StorageChange>,
      areaName: string
    ) => {
      if (areaName !== 'local') return;
      const nextSettings = changes[SETTINGS_STORAGE_KEY]?.newValue as
        { language?: unknown } | undefined;
      if (nextSettings && isLanguageSetting(nextSettings.language)) {
        setLanguageSetting(nextSettings.language);
      }
    };

    if (api?.storage?.onChanged?.addListener) {
      api.storage.onChanged.addListener(onStorageChanged);
    }

    return () => {
      active = false;
      if (api?.storage?.onChanged?.removeListener) {
        api.storage.onChanged.removeListener(onStorageChanged);
      }
    };
  }, []);

  const setLanguage = useCallback(async (setting: LanguageSetting) => {
    setLanguageSetting(setting);
    try {
      await persistUserSettings({ language: setting });
    } catch {
      // Optimistic local state remains active even if storage write fails
    }
  }, []);

  const value = useMemo<I18nContextValue>(
    () => ({
      locale,
      languageSetting,
      isRtl: isRtlLocale(locale),
      t: (key: TranslationKey, params?: TranslationParams) => translate(key, params, locale),
      setLanguage,
    }),
    [locale, languageSetting, setLanguage]
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
};

export function useI18n(): I18nContextValue {
  return useContext(I18nContext);
}
