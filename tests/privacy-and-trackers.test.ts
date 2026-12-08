import { describe, expect, it } from 'vitest';
import { analyzeCookieNames, extractCookieNamesOnly } from '@/privacy/cookie-analyzer';
import { runPrivacyAnalysis } from '@/privacy/privacy-scanner';
import { analyzeThirdPartyServices } from '@/privacy/third-party-analyzer';
import { detectTrackers } from '@/privacy/tracker-detector';
import { buildFormAnalysisReport } from '@/security/form-evaluator';
import { analyzeUrl } from '@/security/url-analyzer';
import type { ContentPageSnapshot, PageResourceRecord } from '@/types';

describe('Privacy Scanner, Trackers & Cookie Name-Only Analysis', () => {
  it('detects advertising, analytics, session replay, and fingerprinting trackers while distinguishing CDNs and payment providers', () => {
    const resources: PageResourceRecord[] = [
      { url: 'https://shop.example/app.js', initiatorType: 'script' },
      { url: 'https://www.google-analytics.com/g/collect', initiatorType: 'fetch' },
      { url: 'https://googleads.g.doubleclick.net/pagead/id', initiatorType: 'script' },
      { url: 'https://connect.facebook.net/en_US/fbevents.js', initiatorType: 'script' },
      { url: 'https://static.hotjar.com/c/hotjar-123.js', initiatorType: 'script' },
      { url: 'https://fpcdn.io/v3/agent.js', initiatorType: 'script' },
      { url: 'https://cdnjs.cloudflare.com/ajax/libs/lodash.js', initiatorType: 'script' },
      { url: 'https://js.stripe.com/v3/', initiatorType: 'script' },
    ];

    const trackers = detectTrackers(resources, 'shop.example');
    expect(trackers.map((t) => t.id)).toEqual(
      expect.arrayContaining([
        'google-analytics',
        'google-doubleclick',
        'meta-pixel',
        'hotjar',
        'fingerprintjs',
      ])
    );
    // Must NOT classify CDN or Stripe as trackers
    expect(trackers.some((t) => t.domain.includes('cloudflare'))).toBe(false);
    expect(trackers.some((t) => t.domain.includes('stripe'))).toBe(false);

    const thirdParty = analyzeThirdPartyServices(resources, 'shop.example');
    expect(thirdParty.totalExternalRequests).toBe(7); // excludes first-party shop.example
    expect(thirdParty.services.find((s) => s.domain === 'cloudflare.com')?.category).toBe(
      'cdn_infrastructure'
    );
    expect(thirdParty.services.find((s) => s.domain === 'stripe.com')?.category).toBe(
      'payment_processor'
    );
  });

  it('extracts ONLY cookie names and never retains sensitive cookie values', () => {
    const rawCookie =
      '_ga=GA1.1.SECRET_USER_ID_99999; _fbp=fb.1.SENSITIVE_TOKEN; NAMELESS_SECRET_VALUE; =EMPTY_NAME_SECRET; auth_session=SUPER_SECRET_JWT_VALUE; theme=dark';
    const names = extractCookieNamesOnly(rawCookie);

    expect(names).toEqual(['_ga', '_fbp', 'auth_session', 'theme']);
    const serialized = JSON.stringify(names);
    expect(serialized).not.toContain('SECRET_USER_ID_99999');
    expect(serialized).not.toContain('SENSITIVE_TOKEN');
    expect(serialized).not.toContain('NAMELESS_SECRET_VALUE');
    expect(serialized).not.toContain('EMPTY_NAME_SECRET');
    expect(serialized).not.toContain('SUPER_SECRET_JWT_VALUE');

    const analyzed = analyzeCookieNames(names);
    expect(analyzed.accessibleCookieCount).toBe(4);
    expect(analyzed.trackingCookies.map((c) => c.name)).toEqual(['_ga', '_fbp']);
  });

  it('elevates session replay severity when co-located with password or payment forms and flags missing privacy policy', () => {
    const urlInfo = analyzeUrl('https://checkout.merchant.example/pay');
    const forms = buildFormAnalysisReport({
      urlInfo,
      forms: [
        {
          formId: 'checkout',
          method: 'POST',
          actionUrl: 'https://checkout.merchant.example/charge',
          actionOrigin: 'https://checkout.merchant.example',
          actionDomain: 'merchant.example',
          isCrossDomain: false,
          isRecognizedPaymentProcessor: false,
          isInsecureHttpSubmission: false,
          isJavascriptAction: false,
          destinationMutated: false,
          sensitiveFields: ['payment_card', 'email'],
          hasFileUpload: false,
          enctype: 'application/x-www-form-urlencoded',
          riskLevel: 'safe',
          riskReasons: [],
        },
      ],
    });

    const snapshot: ContentPageSnapshot = {
      url: urlInfo.normalizedUrl,
      title: 'Checkout',
      capturedAt: Date.now(),
      isSpaNavigation: false,
      resources: [{ url: 'https://edge.fullstory.com/s/fs.js', initiatorType: 'script' }],
      accessibleCookieNames: ['fs_uid'],
      privacyLinks: [],
      forms: forms.forms,
      paymentIframeProviders: [],
      mixedActiveUrls: [],
      mixedPassiveUrls: [],
      scriptIndicators: {
        inlineObfuscationHits: 0,
        evalChainHits: 0,
        hiddenExternalIframeCount: 0,
        metaRefreshDetected: false,
        suspiciousDownloadLinks: 0,
        cryptoMinerMatches: [],
      },
    };

    const report = runPrivacyAnalysis({ urlInfo, snapshot, formReport: forms });
    const replayFinding = report.findings.find((f) => f.id === 'privacy-session-replay');
    expect(replayFinding?.severity).toBe('high');
    expect(report.findings.some((f) => f.id === 'privacy-missing-policy-with-forms')).toBe(true);
  });
});
