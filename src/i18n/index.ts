import { getBrowserApi } from '@/shared/browser-api';
import ar from '@/i18n/locales/ar.json';
import de from '@/i18n/locales/de.json';
import en from '@/i18n/locales/en.json';
import es from '@/i18n/locales/es.json';
import fr from '@/i18n/locales/fr.json';
import hi from '@/i18n/locales/hi.json';
import ja from '@/i18n/locales/ja.json';
import ko from '@/i18n/locales/ko.json';
import zh from '@/i18n/locales/zh.json';
import {
  LOCALE_OPTIONS,
  SUPPORTED_LOCALES,
  type LanguageSetting,
  type SupportedLocale,
  type TranslationParams,
} from '@/i18n/types';

export { LOCALE_OPTIONS, SUPPORTED_LOCALES };
export type { LanguageSetting, SupportedLocale, TranslationParams };

type DotPaths<T> = {
  [K in keyof T & string]: T[K] extends Record<string, unknown> ? `${K}.${DotPaths<T[K]>}` : K;
}[keyof T & string];

export type TranslationKey = DotPaths<typeof en>;
export type NestedTranslationDictionary = typeof en;

const DICTIONARIES: Record<SupportedLocale, NestedTranslationDictionary> = {
  en,
  ar,
  es,
  fr,
  de,
  zh,
  ja,
  ko,
  hi,
};

let activeLocale: SupportedLocale = 'en';

function lookupNested(dict: NestedTranslationDictionary, key: string): string | undefined {
  const parts = key.split('.');
  let current: unknown = dict;
  for (const part of parts) {
    if (!current || typeof current !== 'object') return undefined;
    current = (current as Record<string, unknown>)[part];
  }
  return typeof current === 'string' ? current : undefined;
}

export function isSupportedLocale(value: unknown): value is SupportedLocale {
  return typeof value === 'string' && (SUPPORTED_LOCALES as ReadonlyArray<string>).includes(value);
}

export function isLanguageSetting(value: unknown): value is LanguageSetting {
  return value === 'auto' || isSupportedLocale(value);
}

export function normalizeLocale(raw: string | undefined | null): SupportedLocale {
  if (!raw || typeof raw !== 'string') return 'en';
  const base = raw.trim().toLowerCase().split(/[-_]/)[0];
  return isSupportedLocale(base) ? base : 'en';
}

export function detectBrowserLocale(): SupportedLocale {
  try {
    const api = getBrowserApi();
    const uiLang = api?.i18n?.getUILanguage?.();
    if (uiLang) {
      return normalizeLocale(uiLang);
    }
  } catch {
    // Ignore environments without extension i18n API
  }

  if (typeof navigator !== 'undefined') {
    const navLang = navigator.language || navigator.languages?.[0];
    if (navLang) {
      return normalizeLocale(navLang);
    }
  }

  return 'en';
}

export function resolveLocale(setting?: LanguageSetting): SupportedLocale {
  if (!setting || setting === 'auto') {
    return detectBrowserLocale();
  }
  return isSupportedLocale(setting) ? setting : 'en';
}

export function isRtlLocale(locale: SupportedLocale): boolean {
  return locale === 'ar';
}

export function getActiveLocale(): SupportedLocale {
  return activeLocale;
}

export function setActiveLocale(locale: SupportedLocale): void {
  activeLocale = isSupportedLocale(locale) ? locale : 'en';
}

export function syncLocaleFromSetting(setting?: LanguageSetting): SupportedLocale {
  const resolved = resolveLocale(setting);
  setActiveLocale(resolved);
  return resolved;
}

export function applyDocumentDirection(locale: SupportedLocale): void {
  if (typeof document === 'undefined' || !document.documentElement) return;
  document.documentElement.lang = locale;
  document.documentElement.dir = isRtlLocale(locale) ? 'rtl' : 'ltr';
}

export function t(
  key: TranslationKey,
  params?: TranslationParams,
  locale?: SupportedLocale
): string {
  const targetLocale = locale ?? activeLocale;
  const dict = DICTIONARIES[targetLocale] ?? en;
  const template = lookupNested(dict, key) ?? lookupNested(en, key) ?? key;

  if (!params) return template;

  return template.replace(/\{\{(\w+)\}\}/g, (_match, paramName: string) => {
    const val = params[paramName];
    return val !== undefined ? String(val) : '';
  });
}
