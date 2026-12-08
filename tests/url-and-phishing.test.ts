import { describe, expect, it } from 'vitest';
import {
  analyzePhishingRisk,
  levenshteinDistance,
  normalizeHomoglyphSkeleton,
} from '@/security/phishing-detector';
import {
  analyzeUrl,
  detectMixedScriptHostname,
  extractRegistrableDomain,
} from '@/security/url-analyzer';
import { buildFormAnalysisReport, evaluateFormDestination } from '@/security/form-evaluator';

describe('URL Normalization & Structural Analysis', () => {
  it('normalizes standard HTTPS URLs and strips fragments for privacy hygiene', () => {
    const info = analyzeUrl('https://Docs.GitHub.com:443/en/security?tab=overview#secret-anchor');
    expect(info.isValid).toBe(true);
    expect(info.isWebUrl).toBe(true);
    expect(info.isHttps).toBe(true);
    expect(info.hostname).toBe('docs.github.com');
    expect(info.registrableDomain).toBe('github.com');
    expect(info.subdomain).toBe('docs');
    expect(info.normalizedUrl).toBe('https://docs.github.com/en/security?tab=overview');
    expect(info.normalizedUrl).not.toContain('#secret-anchor');
    expect(info.suspiciousPatterns).toHaveLength(0);
  });

  it('extracts multi-part public suffix registrable domains accurately', () => {
    expect(extractRegistrableDomain('shop.bbc.co.uk')).toBe('bbc.co.uk');
    expect(extractRegistrableDomain('portal.gov.au')).toBe('portal.gov.au');
    expect(extractRegistrableDomain('sub.bank.com.eg')).toBe('bank.com.eg');
    expect(extractRegistrableDomain('api.example.com')).toBe('example.com');
  });

  it('detects punycode, mixed-script homographs, IP literals, and "@" userinfo tricks', () => {
    const puny = analyzeUrl('https://xn--pypal-4ve.example/login');
    expect(puny.isPunycode).toBe(true);
    expect(puny.suspiciousPatterns.some((p) => p.includes('Punycode'))).toBe(true);

    // Cyrillic 'а' (\u0430) mixed with Latin 'pple.com'
    expect(detectMixedScriptHostname('\u0430pple.com')).toBe(true);
    expect(detectMixedScriptHostname('apple.com')).toBe(false);

    const ip = analyzeUrl('http://198.51.100.24/admin/login');
    expect(ip.isIpAddress).toBe(true);
    expect(ip.isHttps).toBe(false);
    expect(ip.suspiciousPatterns.some((p) => p.includes('Direct IP'))).toBe(true);

    const atTrick = analyzeUrl('https://www.paypal.com@evil-login.example/signin');
    expect(atTrick.hasUserInfoAtSymbol).toBe(true);
    expect(atTrick.hostname).toBe('evil-login.example');
    expect(atTrick.suspiciousPatterns.some((p) => p.includes('"@"'))).toBe(true);
  });

  it('marks internal chrome:// and about: URLs as non-web URLs', () => {
    const chromeUrl = analyzeUrl('chrome://extensions');
    expect(chromeUrl.isValid).toBe(true);
    expect(chromeUrl.isWebUrl).toBe(false);
  });
});

describe('Phishing & Lookalike Detection', () => {
  it('does NOT falsely flag legitimate official brand domains and subdomains', () => {
    const legitimateUrls = [
      'https://www.paypal.com/signin',
      'https://accounts.google.com/v3/signin',
      'https://github.com/login',
      'https://checkout.stripe.com/c/pay',
      'https://login.microsoftonline.com/',
      'https://www.amazon.co.uk/gp/cart',
    ];

    for (const url of legitimateUrls) {
      const urlInfo = analyzeUrl(url);
      const result = analyzePhishingRisk(urlInfo);
      expect(result.lookalikeTarget).toBeUndefined();
      expect(result.impersonationSignals).toHaveLength(0);
      expect(result.findings).toHaveLength(0);
    }
  });

  it('detects synthetic phishing lookalikes, homoglyphs, and brand-in-subdomain spoofing', () => {
    expect(normalizeHomoglyphSkeleton('paypa1')).toBe('paypal');
    expect(normalizeHomoglyphSkeleton('rnicrosoft')).toBe('microsoft');
    expect(levenshteinDistance('paypall', 'paypal')).toBe(1);

    // Character-substitution homoglyph lookalike
    const homoglyph = analyzePhishingRisk(analyzeUrl('https://paypa1.test/signin'));
    expect(homoglyph.lookalikeTarget).toBe('PayPal');
    expect(homoglyph.findings.some((f) => f.severity === 'critical')).toBe(true);

    // Typosquatting lookalike
    const typo = analyzePhishingRisk(analyzeUrl('https://paypall.test/login'));
    expect(typo.lookalikeTarget).toBe('PayPal');
    expect(typo.findings.some((f) => f.severity === 'high')).toBe(true);

    // Brand embedded in unrelated subdomain
    const subdomainSpoof = analyzePhishingRisk(
      analyzeUrl('https://paypal.com.account-verify.example/auth')
    );
    expect(subdomainSpoof.lookalikeTarget).toBe('PayPal');
    expect(
      subdomainSpoof.findings.some((f) => f.id === 'phish-brand-subdomain-impersonation')
    ).toBe(true);

    // Compound domain with action token
    const compound = analyzePhishingRisk(analyzeUrl('https://amazon-billing-verify.xyz/update'));
    expect(compound.lookalikeTarget).toBe('Amazon');
  });

  it('flags credential harvesting when password form appears on a suspicious lookalike domain', () => {
    const urlInfo = analyzeUrl('https://paypa1.test/login');
    const loginForm = evaluateFormDestination({
      formId: 'login',
      pageUrl: urlInfo.normalizedUrl,
      rawAction: '/authenticate',
      method: 'POST',
      enctype: 'application/x-www-form-urlencoded',
      sensitiveFields: ['email', 'password'],
    });
    const formReport = buildFormAnalysisReport({ urlInfo, forms: [loginForm] });
    const phishing = analyzePhishingRisk(urlInfo, formReport);

    expect(phishing.credentialHarvestingRisk).toBe(true);
    expect(phishing.findings.some((f) => f.id === 'phish-credential-harvesting-pattern')).toBe(
      true
    );
  });
});
