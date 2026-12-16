import React, { act } from 'react';
import { createRoot } from 'react-dom/client';
import { afterEach, describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { runSiteScan } from '@/background/scan-orchestrator';
import {
  applyDocumentDirection,
  isRtlLocale,
  normalizeLocale,
  resolveLocale,
  setActiveLocale,
  SUPPORTED_LOCALES,
  t,
} from '@/i18n';
import { I18nProvider } from '@/i18n/I18nContext';
import ar from '@/i18n/locales/ar.json';
import de from '@/i18n/locales/de.json';
import en from '@/i18n/locales/en.json';
import es from '@/i18n/locales/es.json';
import fr from '@/i18n/locales/fr.json';
import hi from '@/i18n/locales/hi.json';
import ja from '@/i18n/locales/ja.json';
import ko from '@/i18n/locales/ko.json';
import zh from '@/i18n/locales/zh.json';
import { DetailedReportView } from '@/report/DetailedReportView';
import { explainCategoryScore } from '@/scoring/explanations';
import { DEFAULT_USER_SETTINGS } from '@/shared/constants';
import { sanitizeSettings } from '@/shared/storage';

function flattenKeys(obj: Record<string, unknown>, prefix = ''): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, val] of Object.entries(obj)) {
    const fullKey = prefix ? `${prefix}.${key}` : key;
    if (val && typeof val === 'object' && !Array.isArray(val)) {
      Object.assign(out, flattenKeys(val as Record<string, unknown>, fullKey));
    } else if (typeof val === 'string') {
      out[fullKey] = val;
    }
  }
  return out;
}

function extractPlaceholders(value: string): string[] {
  return Array.from(value.matchAll(/\{\{(\w+)\}\}/g), (m) => m[1] ?? '').sort();
}

describe('Multi-language (i18n) & RTL Support', () => {
  afterEach(() => {
    setActiveLocale('en');
    applyDocumentDirection('en');
  });

  it('has 100% nested key and placeholder parity across all supported JSON locales', () => {
    const enFlat = flattenKeys(en);
    const enKeys = Object.keys(enFlat).sort();
    const dictionaries = { en, ar, es, fr, de, zh, ja, ko, hi };

    for (const locale of SUPPORTED_LOCALES) {
      const flat = flattenKeys(dictionaries[locale]);
      expect(Object.keys(flat).sort()).toEqual(enKeys);
      for (const [key, value] of Object.entries(flat)) {
        expect(value.trim().length, `Empty translation for ${locale}.${key}`).toBeGreaterThan(0);
        expect(extractPlaceholders(value), `Placeholder mismatch for ${locale}.${key}`).toEqual(
          extractPlaceholders(enFlat[key] ?? '')
        );
      }
    }
  });

  it('normalizes regional browser locales and defaults unknown locales to English', () => {
    expect(normalizeLocale('ar-EG')).toBe('ar');
    expect(normalizeLocale('es_MX')).toBe('es');
    expect(normalizeLocale('fr-CA')).toBe('fr');
    expect(normalizeLocale('de-AT')).toBe('de');
    expect(normalizeLocale('en-US')).toBe('en');
    expect(normalizeLocale('zh-CN')).toBe('zh');
    expect(normalizeLocale('ja-JP')).toBe('ja');
    expect(normalizeLocale('ko-KR')).toBe('ko');
    expect(normalizeLocale('hi-IN')).toBe('hi');
    expect(normalizeLocale('pt-BR')).toBe('en');
    expect(normalizeLocale(undefined)).toBe('en');
  });

  it('detects RTL strictly for Arabic and applies document dir/lang attributes', () => {
    expect(isRtlLocale('ar')).toBe(true);
    expect(isRtlLocale('en')).toBe(false);
    expect(isRtlLocale('es')).toBe(false);
    expect(isRtlLocale('fr')).toBe(false);
    expect(isRtlLocale('de')).toBe(false);

    applyDocumentDirection('ar');
    expect(document.documentElement.dir).toBe('rtl');
    expect(document.documentElement.lang).toBe('ar');

    applyDocumentDirection('fr');
    expect(document.documentElement.dir).toBe('ltr');
    expect(document.documentElement.lang).toBe('fr');
  });

  it('interpolates parameters safely and localizes scoring explanations', () => {
    expect(t('risk.scoreOutOf', { score: 85 }, 'en')).toBe('85/100');
    expect(t('notify.trackersBody', { domain: 'example.com', count: 12 }, 'es')).toContain(
      'example.com'
    );
    expect(t('notify.trackersBody', { domain: 'example.com', count: 12 }, 'es')).toContain('12');

    setActiveLocale('ar');
    const arExplanation = explainCategoryScore('privacyTracking', 95, [], 'partial');
    expect(arExplanation).toBe(ar.explain.privacyClean);

    setActiveLocale('de');
    const deExplanation = explainCategoryScore('formDataSharing', 100, [], 'partial');
    expect(deExplanation).toBe(de.explain.formsClean);
  });

  it('sanitizes language preference in UserSettings and rejects invalid values', () => {
    expect(sanitizeSettings({ language: 'ar' }).language).toBe('ar');
    expect(sanitizeSettings({ language: 'auto' }).language).toBe('auto');
    expect(sanitizeSettings({ language: 'fr' }).language).toBe('fr');
    expect(sanitizeSettings({ language: 'invalid-lang' }).language).toBe('auto');
    expect(resolveLocale('de')).toBe('de');
  });

  it('provides valid Chrome WebExtension _locales messages.json for all supported locales', () => {
    const manifestPath = resolve(process.cwd(), 'public/manifest.json');
    const manifest = JSON.parse(readFileSync(manifestPath, 'utf-8')) as Record<string, unknown>;
    expect(manifest.default_locale).toBe('en');
    expect(manifest.name).toBe('__MSG_extName__');

    for (const locale of SUPPORTED_LOCALES) {
      const msgPath = resolve(process.cwd(), `public/_locales/${locale}/messages.json`);
      const messages = JSON.parse(readFileSync(msgPath, 'utf-8')) as Record<
        string,
        { message: string }
      >;
      expect(messages.extName?.message).toBeTruthy();
      expect(messages.extShortName?.message).toBeTruthy();
      expect(messages.extDescription?.message).toBeTruthy();
      expect(messages.actionTitle?.message).toBeTruthy();
    }
  });

  it('renders the full Security Report in Arabic with zero leaked English UI or finding copy', async () => {
    const report = await runSiteScan({
      tabId: 1,
      url: 'https://shop.example.com/checkout',
      settings: {
        ...DEFAULT_USER_SETTINGS,
        language: 'ar',
        enableSafeBrowsingLookup: true,
        safeBrowsingApiKey: '',
      },
      snapshot: {
        url: 'https://shop.example.com/checkout',
        title: 'Checkout',
        capturedAt: Date.now(),
        forms: [
          {
            formId: 'spa-standalone-inputs',
            method: 'POST',
            actionUrl: 'http://collector.other-domain.test/submit',
            actionOrigin: 'http://collector.other-domain.test',
            actionDomain: 'other-domain.test',
            isCrossDomain: true,
            isRecognizedPaymentProcessor: false,
            isInsecureHttpSubmission: true,
            isJavascriptAction: false,
            destinationMutated: false,
            sensitiveFields: ['password', 'payment_card'],
            hasFileUpload: false,
            enctype: 'application/x-www-form-urlencoded',
            riskLevel: 'high',
            riskReasons: [],
          },
        ],
        paymentIframeProviders: [],
        resources: [],
        accessibleCookieNames: [],
        privacyLinks: [],
        mixedActiveUrls: [],
        mixedPassiveUrls: [],
        scriptIndicators: {
          cryptoMinerMatches: [],
          inlineObfuscationHits: 0,
          evalChainHits: 0,
          hiddenExternalIframeCount: 0,
          suspiciousDownloadLinks: 0,
          metaRefreshDetected: false,
        },
        isSpaNavigation: false,
      },
    });

    (globalThis as Record<string, unknown>).IS_REACT_ACT_ENVIRONMENT = true;
    const container = document.createElement('div');
    document.body.appendChild(container);
    const root = createRoot(container);

    act(() => {
      root.render(
        React.createElement(
          I18nProvider,
          { initialSetting: 'ar', children: null },
          React.createElement(DetailedReportView, {
            report,
            onOpenPrivacyDashboard: () => {},
            onOpenSettings: () => {},
          })
        )
      );
    });

    const text = container.textContent ?? '';
    act(() => {
      root.unmount();
    });
    container.remove();
    expect(text).toContain(ar.report.overallRiskAssessment);
    expect(text).toContain(ar.report.scanCoverageHeading);
    expect(text).toContain(ar.coverage.urlModule);
    expect(text).toContain(ar.sources.formDestinationInspector);
    expect(text).toContain(ar.report.fieldPassword);
    expect(text).toContain(ar.report.fieldPaymentCard);
    expect(text).toContain(ar.report.spaStandaloneInputs);
    expect(text).toContain(ar.findings.formHttpSensitiveTitle);
    expect(text).toContain(ar.intelDetail.sbNotConfigured);

    const forbiddenEnglish = [
      'Overall Risk Assessment',
      'No major security threats were detected',
      'Moderate risk indicators or caution signals',
      'URL & Phishing Analysis',
      'Page DOM, Forms & Scripts',
      'Disabled (Local-Only default)',
      'Local Header Inspector',
      'Local Connection Security Analyzer',
      'Local Form Destination Inspector',
      'Wadjet Privacy-First Architecture',
      'No Google Safe Browsing API key configured',
      'Password or payment form submits over unencrypted HTTP',
      'Submits sensitive form fields over an unencrypted HTTP connection',
      'Encrypted HTTPS connection active',
      'No known third-party tracking scripts detected',
      'Structure Only — Zero Input Values Read',
    ];
    for (const phrase of forbiddenEnglish) {
      expect(text, `Unexpected English phrase leaked into Arabic report: ${phrase}`).not.toContain(
        phrase
      );
    }
  });
});
