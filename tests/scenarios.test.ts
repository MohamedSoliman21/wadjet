import { describe, expect, it } from 'vitest';
import {
  buildWarningInterstitialData,
  runSiteScan,
  shouldTriggerWarningInterstitial,
} from '@/background/scan-orchestrator';
import { buildRedirectHop } from '@/security/redirect-analyzer';
import { evaluateFormDestination } from '@/security/form-evaluator';
import { DEFAULT_USER_SETTINGS } from '@/shared/constants';
import type { ContentPageSnapshot } from '@/types';

function makeSnapshot(
  url: string,
  overrides: Partial<ContentPageSnapshot> = {}
): ContentPageSnapshot {
  return {
    url,
    title: 'Scenario Page',
    capturedAt: Date.now(),
    isSpaNavigation: false,
    resources: [],
    accessibleCookieNames: [],
    privacyLinks: [
      {
        text: 'Privacy Policy',
        href: `${new URL(url).origin}/privacy`,
        isHttps: url.startsWith('https://'),
        isSameSite: true,
        type: 'privacy_policy',
      },
    ],
    forms: [],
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
    ...overrides,
  };
}

describe('End-to-End Scenario Test Suite', () => {
  it('Scenario 1: Legitimate HTTPS website with strong security headers and minimal trackers', async () => {
    const url = 'https://docs.github.com/en/get-started';
    const report = await runSiteScan({
      tabId: 10,
      url,
      settings: DEFAULT_USER_SETTINGS,
      snapshot: makeSnapshot(url, {
        resources: [{ url: 'https://github.githubassets.com/app.js', initiatorType: 'script' }],
      }),
      responseHeaders: {
        'strict-transport-security': 'max-age=31536000; includeSubDomains; preload',
        'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
        'x-frame-options': 'DENY',
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'strict-origin-when-cross-origin',
        'permissions-policy': 'camera=(), microphone=()',
      },
    });

    expect(report.riskAssessment.riskLevel).toBe('low');
    expect(report.privacy.trackerCount).toBe(0);
    expect(shouldTriggerWarningInterstitial(report)).toBe(false);
  });

  it('Scenario 2: Known phishing dataset (synthetic lookalike + simulated Safe Browsing threat)', async () => {
    const url = 'https://micros0ft-account-verify.xyz/login';
    const form = evaluateFormDestination({
      formId: 'login',
      pageUrl: url,
      rawAction: 'https://micros0ft-account-verify.xyz/collect',
      method: 'POST',
      enctype: 'application/x-www-form-urlencoded',
      sensitiveFields: ['email', 'password'],
    });
    const report = await runSiteScan({
      tabId: 11,
      url,
      settings: {
        ...DEFAULT_USER_SETTINGS,
        enableSafeBrowsingLookup: true,
        safeBrowsingApiKey: 'mock-key',
      },
      snapshot: makeSnapshot(url, { forms: [form], privacyLinks: [] }),
      fetchImpl: (async () =>
        new Response(
          JSON.stringify({
            matches: [{ threatType: 'SOCIAL_ENGINEERING', platformType: 'ANY_PLATFORM' }],
          }),
          { status: 200 }
        )) as unknown as typeof fetch,
    });

    expect(report.riskAssessment.confirmedThreatOverride).toBe(true);
    expect(report.riskAssessment.riskLevel).toBe('high');
    expect(shouldTriggerWarningInterstitial(report)).toBe(true);

    const warning = buildWarningInterstitialData(report, 'tok_12345678');
    expect(warning.isConfirmedThreat).toBe(true);
    expect(warning.atRiskInformation).toContain('Account passwords and login credentials');
  });

  it('Scenario 3: Website with many trackers (advertising, analytics, session replay, social)', async () => {
    const url = 'https://news-portal.example/article';
    const report = await runSiteScan({
      tabId: 12,
      url,
      settings: DEFAULT_USER_SETTINGS,
      snapshot: makeSnapshot(url, {
        resources: [
          { url: 'https://www.google-analytics.com/g/collect', initiatorType: 'fetch' },
          { url: 'https://www.googletagmanager.com/gtm.js', initiatorType: 'script' },
          { url: 'https://securepubads.g.doubleclick.net/tag/js/gpt.js', initiatorType: 'script' },
          { url: 'https://connect.facebook.net/en_US/fbevents.js', initiatorType: 'script' },
          { url: 'https://analytics.tiktok.com/i18n/pixel/events.js', initiatorType: 'script' },
          { url: 'https://static.hotjar.com/c/hotjar.js', initiatorType: 'script' },
          { url: 'https://cdn.taboola.com/libtrc/loader.js', initiatorType: 'script' },
          { url: 'https://widgets.outbrain.com/outbrain.js', initiatorType: 'script' },
          { url: 'https://static.criteo.net/js/ld/ld.js', initiatorType: 'script' },
        ],
        accessibleCookieNames: ['_ga', '_gid', '_fbp', '_hjid', 'cto_bundle'],
      }),
    });

    expect(report.privacy.trackerCount).toBeGreaterThanOrEqual(8);
    expect(report.privacy.trackingCookies.length).toBeGreaterThanOrEqual(5);
    expect(report.privacy.findings.some((f) => f.id === 'privacy-heavy-tracking')).toBe(true);
    // Must NOT falsely trigger malicious warning interstitial just for trackers
    expect(shouldTriggerWarningInterstitial(report)).toBe(false);
  });

  it('Scenario 4: E-commerce website using legitimate external payment provider (Stripe)', async () => {
    const url = 'https://boutique-merchant.example/checkout';
    const stripeForm = evaluateFormDestination({
      formId: 'checkout',
      pageUrl: url,
      rawAction: 'https://checkout.stripe.com/c/pay',
      method: 'POST',
      enctype: 'application/x-www-form-urlencoded',
      sensitiveFields: ['email', 'payment_card'],
    });
    const report = await runSiteScan({
      tabId: 13,
      url,
      settings: DEFAULT_USER_SETTINGS,
      snapshot: makeSnapshot(url, {
        resources: [{ url: 'https://js.stripe.com/v3/', initiatorType: 'script' }],
        forms: [stripeForm],
        paymentIframeProviders: ['Stripe'],
      }),
      responseHeaders: {
        'strict-transport-security': 'max-age=31536000',
        'content-security-policy': "default-src 'self' https://js.stripe.com",
        'x-frame-options': 'SAMEORIGIN',
      },
    });

    expect(report.forms.hasPaymentIframe).toBe(true);
    expect(report.forms.findings.some((f) => f.id === 'form-recognized-payment-provider')).toBe(
      true
    );
    expect(report.forms.findings.some((f) => f.id === 'form-unexpected-cross-domain')).toBe(false);
    expect(report.riskAssessment.riskLevel).toBe('low');
  });

  it('Scenario 5: Website reached through cross-domain redirect chain with HTTPS downgrade', async () => {
    const url = 'http://promo-landing.test/offer';
    const hops = [
      buildRedirectHop('https://bit.ly/deal', 'https://ad-broker.example/bounce', 301),
      buildRedirectHop('https://ad-broker.example/bounce', url, 302),
    ];
    const report = await runSiteScan({
      tabId: 14,
      url,
      settings: DEFAULT_USER_SETTINGS,
      snapshot: makeSnapshot(url),
      redirectHops: hops,
    });

    expect(report.redirects.hasProtocolDowngrade).toBe(true);
    expect(report.redirects.crossDomainHops).toBe(2);
    expect(report.transport.isHttps).toBe(false);
    expect(report.riskAssessment.riskLevel).not.toBe('low');
  });

  it('Scenario 6: Dynamic SPA transition introducing a password form', async () => {
    const url = 'https://app.saas-demo.example/settings/security';
    const spaForm = evaluateFormDestination({
      formId: 'spa-standalone-inputs',
      pageUrl: url,
      rawAction: '',
      method: 'POST',
      enctype: 'application/json',
      sensitiveFields: ['password'],
    });
    const report = await runSiteScan({
      tabId: 15,
      url,
      settings: DEFAULT_USER_SETTINGS,
      snapshot: makeSnapshot(url, { isSpaNavigation: true, forms: [spaForm] }),
      responseHeaders: {
        'strict-transport-security': 'max-age=31536000',
        'content-security-policy': "default-src 'self'",
        'x-frame-options': 'DENY',
      },
    });

    expect(report.forms.hasPasswordField).toBe(true);
    expect(report.riskAssessment.riskLevel).toBe('low');
  });

  it('Scenario 7: Suspicious website with dynamically hijacked external payment form', async () => {
    const url = 'https://merchant-shop.example/pay';
    const hijackedForm = evaluateFormDestination({
      formId: 'payment-form',
      pageUrl: url,
      rawAction: 'https://unknown-drop.test/skimmer',
      method: 'POST',
      enctype: 'application/x-www-form-urlencoded',
      sensitiveFields: ['payment_card', 'address'],
      destinationMutated: true,
      previousActionUrl: 'https://merchant-shop.example/api/pay',
    });
    const report = await runSiteScan({
      tabId: 16,
      url,
      settings: DEFAULT_USER_SETTINGS,
      snapshot: makeSnapshot(url, { forms: [hijackedForm] }),
    });

    expect(report.forms.mutatedFormCount).toBe(1);
    expect(report.forms.crossDomainFormCount).toBe(1);
    expect(report.riskAssessment.riskLevel).toBe('high');
    expect(shouldTriggerWarningInterstitial(report)).toBe(true);
  });
});
