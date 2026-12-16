export type SupportedLocale = 'en' | 'ar' | 'es' | 'fr' | 'de' | 'zh' | 'ja' | 'ko' | 'hi';

export type LanguageSetting = 'auto' | SupportedLocale;

export interface LocaleOption {
  code: SupportedLocale;
  nativeName: string;
  englishName: string;
  dir: 'ltr' | 'rtl';
}

export const SUPPORTED_LOCALES: ReadonlyArray<SupportedLocale> = [
  'en',
  'ar',
  'es',
  'fr',
  'de',
  'zh',
  'ja',
  'ko',
  'hi',
];

export const LOCALE_OPTIONS: ReadonlyArray<LocaleOption> = [
  { code: 'en', nativeName: 'English', englishName: 'English', dir: 'ltr' },
  { code: 'ar', nativeName: 'العربية', englishName: 'Arabic', dir: 'rtl' },
  { code: 'es', nativeName: 'Español', englishName: 'Spanish', dir: 'ltr' },
  { code: 'fr', nativeName: 'Français', englishName: 'French', dir: 'ltr' },
  { code: 'de', nativeName: 'Deutsch', englishName: 'German', dir: 'ltr' },
  { code: 'zh', nativeName: '简体中文', englishName: 'Chinese', dir: 'ltr' },
  { code: 'ja', nativeName: '日本語', englishName: 'Japanese', dir: 'ltr' },
  { code: 'ko', nativeName: '한국어', englishName: 'Korean', dir: 'ltr' },
  { code: 'hi', nativeName: 'हिन्दी', englishName: 'Hindi', dir: 'ltr' },
];

export type TranslationParams = Record<string, string | number>;
