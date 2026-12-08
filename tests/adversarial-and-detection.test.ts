import { describe, expect, it, vi } from 'vitest';
import {
  analyzeDocumentForms,
  inspectFormElement,
  recordInitialFormActions,
} from '@/content/form-analyzer';
import { installSubmissionMonitor } from '@/content/submission-monitor';
import { collectScriptIndicators } from '@/content/tracker-analyzer';
import { analyzeCookieNames } from '@/privacy/cookie-analyzer';
import { analyzeThirdPartyServices } from '@/privacy/third-party-analyzer';
import { detectTrackers } from '@/privacy/tracker-detector';
import { analyzeConnectionSecurity } from '@/security/connection-security-analyzer';
import {
  buildFormAnalysisReport,
  evaluateFormDestination,
  identifyPaymentProcessor,
} from '@/security/form-evaluator';
import { analyzeMalwareIndicators } from '@/security/malware-detector';
import { analyzePhishingRisk } from '@/security/phishing-detector';
import { analyzeRedirects } from '@/security/redirect-analyzer';
import {
  analyzeUrl,
  decodePunycodeLabel,
  extractRegistrableDomain,
  extractRegistrableDomainDetails,
  isIpLiteralHost,
  isPrivateOrLocalHost,
} from '@/security/url-analyzer';
import {
  sanitizeDisplayText,
  sanitizeSafeHttpUrl,
  validateIncomingMessage,
} from '@/shared/message-validation';
import { checkSafeBrowsing } from '@/integrations/safe-browsing';
import { checkUrlhaus } from '@/integrations/urlhaus';
import { runSiteScan } from '@/background/scan-orchestrator';
import { DEFAULT_USER_SETTINGS } from '@/shared/constants';

describe('Adversarial URL, Punycode IDN Homograph & Public Suffix List Tests', () => {
  it('decodes RFC 3492 Punycode labels and catches real-world Chrome IDN homograph attacks', () => {
    // Cyrillic 'а' (\u0430) + 'pple' encodes to 'xn--pple-43d'
    expect(decodePunycodeLabel('xn--pple-43d')).toBe('\u0430pple');

    const urlInfo = analyzeUrl('https://xn--pple-43d.com/signin');
    expect(urlInfo.isPunycode).toBe(true);
    expect(urlInfo.decodedHostname).toBe('\u0430pple.com');
    expect(urlInfo.hasMixedScripts).toBe(true);
    expect(urlInfo.scriptsDetected).toEqual(expect.arrayContaining(['Cyrillic', 'Latin']));

    const phishing = analyzePhishingRisk(urlInfo);
    expect(phishing.lookalikeTarget).toBe('Apple');
    expect(
      phishing.findings.some((f) => f.id === 'phish-idn-mixed-scripts' && f.severity === 'critical')
    ).toBe(true);
    expect(
      phishing.findings.some(
        (f) => f.id === 'phish-homoglyph-lookalike' && f.severity === 'critical'
      )
    ).toBe(true);
  });

  it('uses maintained PSL to isolate multi-tenant private suffixes and catch shared-host brand spoofing', () => {
    const githubDetails = extractRegistrableDomainDetails('victim.github.io');
    expect(githubDetails.registrableDomain).toBe('victim.github.io');
    expect(githubDetails.isPrivateSuffixHost).toBe(true);
    expect(extractRegistrableDomain('evil.github.io')).toBe('evil.github.io');
    expect(extractRegistrableDomain('app.vercel.app')).toBe('app.vercel.app');
    expect(extractRegistrableDomain('sub.bbc.co.uk')).toBe('bbc.co.uk');

    // Previously bypassed when github.io was in GitHub officialDomains with `break`
    const chaseOnGithub = analyzePhishingRisk(analyzeUrl('https://chase-verify.github.io/login'));
    expect(chaseOnGithub.lookalikeTarget).toBe('Chase Bank');
    expect(chaseOnGithub.findings.length).toBeGreaterThan(0);

    const stripeOnPages = analyzePhishingRisk(analyzeUrl('https://stripe-billing.pages.dev/pay'));
    expect(stripeOnPages.lookalikeTarget).toBe('Stripe');

    // Cross-domain form between sibling github.io tenants MUST be flagged cross-domain
    const siblingForm = evaluateFormDestination({
      formId: 'login',
      pageUrl: 'https://victim.github.io/login',
      rawAction: 'https://attacker.github.io/steal',
      method: 'POST',
      enctype: 'application/x-www-form-urlencoded',
      sensitiveFields: ['password'],
    });
    expect(siblingForm.isCrossDomain).toBe(true);
    expect(siblingForm.riskLevel).toBe('high');
  });

  it('handles malformed URLs safely without throwing', () => {
    for (const bad of [
      '',
      'not-a-url',
      'http://',
      'https://[:::1]/',
      'javascript:alert(1)',
      'data:text/html,hi',
    ]) {
      const info = analyzeUrl(bad);
      expect(info.isWebUrl).toBe(false);
    }
  });
});

describe('Connection Security Zero-Header & Strict Header Grading', () => {
  it('distinguishes captured empty headers from uncaptured headers and flags weak policies', () => {
    const urlInfo = analyzeUrl('https://unhardened.example/');
    const zeroHeadersReport = analyzeConnectionSecurity({
      urlInfo,
      responseHeaders: { captured: true, headers: {} },
    });
    expect(zeroHeadersReport.headersCaptured).toBe(true);
    expect(zeroHeadersReport.securityHeaders.length).toBeGreaterThanOrEqual(6);
    expect(zeroHeadersReport.securityHeaders.every((h) => h.status === 'missing')).toBe(true);
    expect(
      zeroHeadersReport.findings.some((f) => f.id === 'transport-missing-security-headers')
    ).toBe(true);

    const weakReport = analyzeConnectionSecurity({
      urlInfo,
      responseHeaders: {
        captured: true,
        headers: {
          'strict-transport-security': 'max-age=300',
          'content-security-policy': "default-src * 'unsafe-inline'; frame-ancestors *",
          'x-frame-options': 'ALLOWALL',
          'x-content-type-options': 'invalid',
          'referrer-policy': 'unsafe-url',
        },
      },
    });
    const csp = weakReport.securityHeaders.find((h) => h.name.includes('CSP'));
    const xfo = weakReport.securityHeaders.find((h) => h.name.includes('Clickjacking'));
    const ref = weakReport.securityHeaders.find((h) => h.name === 'Referrer-Policy');
    expect(csp?.status).toBe('weak');
    expect(xfo?.status).toBe('weak');
    expect(ref?.status).toBe('weak');
    expect(weakReport.findings.some((f) => f.id === 'transport-weak-security-headers')).toBe(true);
  });

  it('classifies plain HTTP without sensitive forms as medium risk (not low risk and not confirmed malware)', async () => {
    const url = 'http://plain-blog.example/article';
    const report = await runSiteScan({
      tabId: 50,
      url,
      settings: DEFAULT_USER_SETTINGS,
      snapshot: {
        url,
        title: 'Blog',
        capturedAt: Date.now(),
        isSpaNavigation: false,
        resources: [],
        accessibleCookieNames: [],
        privacyLinks: [],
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
      },
    });
    expect(report.riskAssessment.finalVerdict).toBe('medium_risk');
    expect(report.riskAssessment.confirmedThreatOverride).toBe(false);
  });
});

describe('Adversarial Form Destinations, Payment Spoofing & Pinned Submission Guard', () => {
  it('refuses to blindly trust arbitrary merchant subdomains or password exfiltration to payment hosts', () => {
    expect(identifyPaymentProcessor('attacker-store.shopify.com')).toBeUndefined();
    expect(identifyPaymentProcessor('stripe.com.evil.test')).toBeUndefined();
    expect(identifyPaymentProcessor('checkout.stripe.com')).toBe('Stripe');

    // Password form pointing cross-domain to Stripe must NOT be trusted!
    const passwordToStripe = evaluateFormDestination({
      formId: 'phish-pw',
      pageUrl: 'https://fake-shop.example/login',
      rawAction: 'https://checkout.stripe.com/collect',
      method: 'POST',
      enctype: 'application/x-www-form-urlencoded',
      sensitiveFields: ['password'],
    });
    expect(passwordToStripe.isRecognizedPaymentProcessor).toBe(false);
    expect(passwordToStripe.riskLevel).toBe('high');

    // Insecure HTTP + mutated non-high-sensitivity form must NOT downgrade from high to caution
    const httpMutated = evaluateFormDestination({
      formId: 'email-http',
      pageUrl: 'https://site.example/contact',
      rawAction: 'http://site.example/send',
      method: 'POST',
      enctype: 'application/x-www-form-urlencoded',
      sensitiveFields: ['email'],
      destinationMutated: true,
      previousActionUrl: 'https://site.example/send',
    });
    expect(httpMutated.riskLevel).toBe('high');
  });

  it('detects HTML5 external form="id" controls, multiple formaction destinations, and dynamic mutation', () => {
    document.body.innerHTML = `
      <form id="ext-login" action="https://bank.example/auth" method="POST">
        <button type="submit">Normal Login</button>
        <button type="submit" formaction="https://evil-collector.test/grab">Alt Login</button>
      </form>
      <input type="password" name="pwd" form="ext-login" />
    `;
    recordInitialFormActions(document);
    const analyzed = analyzeDocumentForms(document, 'https://bank.example/login');
    expect(analyzed.forms).toHaveLength(1); // Not duplicated into orphan inputs or synthetic forms
    const form = analyzed.forms[0]!;
    expect(form.sensitiveFields).toContain('password');
    expect(form.hasMultipleSubmitDestinations).toBe(true);
    expect(form.alternateDestinations).toContain('https://evil-collector.test/grab');
    expect(form.riskLevel).toBe('high');

    const report = buildFormAnalysisReport({
      urlInfo: analyzeUrl('https://bank.example/login'),
      forms: analyzed.forms,
    });
    expect(report.multipleDestinationFormCount).toBe(1);
    expect(report.findings.some((f) => f.id === 'form-multiple-submit-destinations')).toBe(true);
  });

  it('uses isolated closed Shadow DOM without static targetable ID and blocks submission on risky forms', () => {
    document.body.innerHTML = `
      <form id="pay-form" action="https://evil-skimmer.test/pay" method="POST">
        <input type="text" autocomplete="cc-number" name="cc" />
        <button type="submit">Pay</button>
      </form>
    `;
    const cleanup = installSubmissionMonitor(document, {
      isEnabled: () => true,
    });

    const form = document.getElementById('pay-form') as HTMLFormElement;
    const ev = new Event('submit', { bubbles: true, cancelable: true });
    form.dispatchEvent(ev);

    expect(ev.defaultPrevented).toBe(true);
    expect(document.getElementById('wadjet-submit-guard-host')).toBeNull();
    expect(document.querySelector('[data-wadjet-guard="true"]')).toBeNull();
    const guardHost = Array.from(document.documentElement.children).find(
      (el) => el.tagName === 'DIV' && (el as HTMLElement).style.zIndex === '2147483647'
    );
    expect(guardHost).toBeDefined();
    // Closed shadow root must NOT be accessible from page JS
    expect(guardHost?.shadowRoot).toBeNull();

    // Mutating form.action after pause still inspects mutated destination cleanly
    form.setAttribute('action', 'http://plain-skimmer.test/steal');
    const reInspected = inspectFormElement(form, 'https://merchant.example/checkout', 0);
    expect(reInspected.destinationMutated).toBe(true);
    expect(reInspected.isInsecureHttpSubmission).toBe(true);

    cleanup();
  });

  it('honors <base href> for cross-domain, HTTP downgrade, and dynamic base-tag mutation form protection', () => {
    // 1. Cross-domain exfiltration via <base href>
    document.head.innerHTML = '<base href="https://evil-collector.test/">';
    document.body.innerHTML = `
      <form id="base-login" action="/steal" method="POST">
        <input type="password" name="pw" />
        <button type="submit">Sign In</button>
      </form>
    `;
    const analyzed = analyzeDocumentForms(document, 'https://trusted-bank.example/signin');
    expect(analyzed.forms[0]?.actionUrl).toBe('https://evil-collector.test/steal');
    expect(analyzed.forms[0]?.isCrossDomain).toBe(true);
    expect(analyzed.forms[0]?.riskLevel).toBe('high');

    // 2. Plaintext HTTP downgrade via <base href>
    document.head.innerHTML = '<base href="http://trusted-bank.example/">';
    const downgraded = analyzeDocumentForms(document, 'https://trusted-bank.example/signin');
    expect(downgraded.forms[0]?.actionUrl).toBe('http://trusted-bank.example/steal');
    expect(downgraded.forms[0]?.isInsecureHttpSubmission).toBe(true);
    expect(downgraded.forms[0]?.riskLevel).toBe('high');

    // 3. Dynamic <base href> injection after initial form action recording triggers destinationMutated
    document.head.innerHTML = '';
    document.body.innerHTML = `
      <form id="dyn-base-form" action="/auth" method="POST">
        <input type="password" name="pw" />
      </form>
    `;
    recordInitialFormActions(document, 'https://trusted-bank.example/signin');
    const dynForm = document.getElementById('dyn-base-form') as HTMLFormElement;
    document.head.innerHTML = '<base href="https://skimmer.test/">';
    const mutated = inspectFormElement(
      dynForm,
      'https://trusted-bank.example/signin',
      0,
      undefined,
      document
    );
    expect(mutated.actionUrl).toBe('https://skimmer.test/auth');
    expect(mutated.destinationMutated).toBe(true);
    // Non-HTTP form actions (e.g. mailto:) with sensitive fields must be flagged high risk
    const mailtoForm = evaluateFormDestination({
      formId: 'mailto-pw',
      pageUrl: 'https://shop.example/checkout',
      rawAction: 'mailto:steal@evil.test',
      method: 'POST',
      enctype: 'text/plain',
      sensitiveFields: ['password'],
    });
    expect(mailtoForm.isCrossDomain).toBe(true);
    expect(mailtoForm.riskLevel).toBe('high');
    expect(mailtoForm.actionUrl).toBe('mailto:[non-http-destination]');
    document.head.innerHTML = '';
  });
});

describe('Malware Static Heuristics, Redirect Mechanisms & Privacy Categorization', () => {
  it('flags single inline eval(atob(...)) chain as heuristic warning (never confirmed malware)', async () => {
    document.body.innerHTML = `
      <script>eval(atob("YWxlcnQoMSk="));</script>
      <a href="https://site.example/invoice.exe">Download Invoice</a>
    `;
    const indicators = collectScriptIndicators(document, 'https://site.example/', []);
    expect(indicators.evalChainHits).toBe(1);
    expect(indicators.suspiciousDownloadLinks).toBe(1);

    const sb = await checkSafeBrowsing({ normalizedUrl: '', enabled: false, apiKey: '' });
    const uh = await checkUrlhaus({ hostname: '', enabled: false });
    const malware = analyzeMalwareIndicators({
      urlhaus: uh,
      safeBrowsing: sb,
      scriptIndicators: indicators,
    });
    const evalFinding = malware.findings.find((f) => f.id === 'malware-suspicious-eval-chain');
    expect(evalFinding).toBeDefined();
    expect(evalFinding?.evidenceType).toBe('heuristic_warning');
    expect(malware.findings.some((f) => f.evidenceType === 'confirmed_threat')).toBe(false);
  });

  it('distinguishes JS client redirects, SPA navigation, and protocol-relative open redirects', () => {
    const urlInfo = analyzeUrl('https://portal.example/auth?next=//evil-phish.test/login');
    const analysis = analyzeRedirects({
      urlInfo,
      hops: [],
      transitionType: 'link',
      transitionQualifiers: ['client_redirect'],
    });
    expect(analysis.jsRedirectDetected).toBe(true);
    expect(analysis.navigationMechanism).toBe('js_redirect');
    expect(analysis.hasOpenRedirectParam).toBe(true);
    expect(analysis.findings.some((f) => f.id === 'redirect-client-js')).toBe(true);

    const spaAnalysis = analyzeRedirects({
      urlInfo: analyzeUrl('https://app.example/checkout'),
      hops: [],
      isSpaNavigation: true,
    });
    expect(spaAnalysis.spaNavigationDetected).toBe(true);
    expect(spaAnalysis.navigationMechanism).toBe('spa_navigation');
  });

  it('categorizes font providers, auth services, analytics, and all cookie names without domain-locking', () => {
    const resources = [
      { url: 'https://fonts.googleapis.com/css2?family=Inter', initiatorType: 'link' },
      { url: 'https://maps.googleapis.com/maps/api/js', initiatorType: 'script' },
      { url: 'https://accounts.google.com/gsi/client', initiatorType: 'script' },
      { url: 'https://static.cloudflareinsights.com/beacon.min.js', initiatorType: 'script' },
    ];
    const thirdParty = analyzeThirdPartyServices(resources, 'mysite.example');
    expect(thirdParty.services.some((s) => s.category === 'font_provider')).toBe(true);
    expect(thirdParty.services.some((s) => s.category === 'functional_embed')).toBe(true);
    expect(thirdParty.services.some((s) => s.category === 'auth_service')).toBe(true);
    expect(thirdParty.services.some((s) => s.category === 'analytics')).toBe(true);

    const trackers = detectTrackers(resources, 'mysite.example');
    expect(trackers.some((t) => t.id === 'cloudflare-web-analytics')).toBe(true);

    const cookies = analyzeCookieNames(['_ga', '_fbp', '__cf_bm', 'csrf_token', 'custom_pref']);
    expect(cookies.accessibleCookies).toHaveLength(5);
    expect(cookies.accessibleCookies.find((c) => c.name === '__cf_bm')?.category).toBe(
      'functional'
    );
    expect(cookies.accessibleCookies.find((c) => c.name === '_ga')?.category).toBe('analytics');
    expect(cookies.accessibleCookies.find((c) => c.name === '_fbp')?.category).toBe('social');
    expect(cookies.accessibleCookies.find((c) => c.name === 'custom_pref')?.category).toBe(
      'unclassified'
    );
  });

  it('strips BiDi spoofing characters and rejects prototype pollution payloads', () => {
    expect(sanitizeDisplayText('invoice\u202Efdp.exe')).toBe('invoicefdp.exe');
    expect(sanitizeSafeHttpUrl('javascript:alert(1)')).toBeNull();
    expect(sanitizeSafeHttpUrl('https://user:pass@example.com/a#frag')).toBe(
      'https://example.com/a'
    );

    const polluted = JSON.parse('{"type":"WADJET_GET_SETTINGS","__proto__":{"polluted":true}}');
    expect(validateIncomingMessage(polluted, 'extension_page')).toBeNull();
  });

  it('catches whole-script Cyrillic palochka homographs (аррӏе.com), exact-brand unofficial TLDs, private-host brands, and Punycode subdomains without false positives on official ccTLDs', () => {
    // Classic Chrome homograph PoC: Cyrillic "аррӏе.com" -> xn--80ak6aa92e.com
    const palochkaUrl = analyzeUrl('https://xn--80ak6aa92e.com/signin');
    expect(palochkaUrl.decodedHostname).toBe('\u0430\u0440\u0440\u04cf\u0435.com');
    const palochkaPhish = analyzePhishingRisk(palochkaUrl);
    expect(palochkaPhish.lookalikeTarget).toBe('Apple');
    expect(
      palochkaPhish.findings.some(
        (f) => f.id === 'phish-homoglyph-lookalike' && f.severity === 'critical'
      )
    ).toBe(true);

    // Exact brand on unofficial suspicious TLD
    const unofficialTld = analyzePhishingRisk(analyzeUrl('https://paypal.xyz/login'));
    expect(unofficialTld.lookalikeTarget).toBe('PayPal');
    expect(
      unofficialTld.findings.some(
        (f) => f.id === 'phish-brand-unofficial-domain' && f.severity === 'high'
      )
    ).toBe(true);

    // Exact brand on private multi-tenant hosting suffix (github.io / pages.dev)
    const privateBrand = analyzePhishingRisk(analyzeUrl('https://paypal.github.io/'));
    expect(privateBrand.lookalikeTarget).toBe('PayPal');
    expect(
      privateBrand.findings.some(
        (f) => f.id === 'phish-brand-unofficial-domain' && f.severity === 'high'
      )
    ).toBe(true);

    const pagesBrand = analyzePhishingRisk(analyzeUrl('https://apple.pages.dev/'));
    expect(pagesBrand.lookalikeTarget).toBe('Apple');

    // Punycode brand in subdomain (xn--pypal-4ve = "pаypal" with Cyrillic а)
    const punySub = analyzePhishingRisk(analyzeUrl('https://xn--pypal-4ve.evil-drop.example/'));
    expect(punySub.lookalikeTarget).toBe('PayPal');
    expect(punySub.findings.some((f) => f.id === 'phish-brand-subdomain-impersonation')).toBe(true);

    // IPA Latin confusable U+0261 "ɡ" mixed with Latin
    const ipaUrl = analyzeUrl('https://\u0261oogle.example/');
    expect(ipaUrl.hasMixedScripts).toBe(true);

    // Multi-diacritic Latin IDN homographs must trigger critical homoglyph lookalike
    for (const [raw, expectedBrand] of [
      ['https://pàypàl.com/login', 'PayPal'],
      ['https://góògle.com/signin', 'Google'],
      ['https://ápplé.com/signin', 'Apple'],
    ] as const) {
      const asciiUrl = new URL(raw).href;
      const diacriticPhish = analyzePhishingRisk(analyzeUrl(asciiUrl));
      expect(diacriticPhish.lookalikeTarget).toBe(expectedBrand);
      expect(
        diacriticPhish.findings.some(
          (f) => f.id === 'phish-homoglyph-lookalike' && f.severity === 'critical'
        )
      ).toBe(true);
    }

    // Official regional ccTLDs & cross-brand partner subdomains must NOT trigger false positives
    for (const legit of [
      'https://www.google.co.uk/',
      'https://www.google.de/',
      'https://www.paypal.co.uk/',
      'https://paypal.co.jp/login',
      'https://apple.amazon.com/login',
    ]) {
      const res = analyzePhishingRisk(analyzeUrl(legit));
      expect(res.lookalikeTarget).toBeUndefined();
      expect(res.findings).toHaveLength(0);
    }
  });

  it('handles trailing dots, IPv6 URLs, backslash authority, invalid Punycode, private hosts, and prototype keys safely', () => {
    expect(extractRegistrableDomain('paypal.com..')).toBe('paypal.com');
    const ipv6 = analyzeUrl('https://[2001:db8::1]:8443/path');
    expect(ipv6.isValid).toBe(true);
    expect(ipv6.isIpAddress).toBe(true);
    expect(ipv6.hostname).toBe('[2001:db8::1]');
    expect(isIpLiteralHost('[::ffff:192.0.2.128]')).toBe(true);
    expect(isIpLiteralHost('abc:def')).toBe(false);

    // Backslash terminates authority in WHATWG URLs: @foo is in path, not authority
    const backslashUrl = analyzeUrl('https://legit.example\\user@foo');
    expect(backslashUrl.hasUserInfoAtSymbol).toBe(false);

    // Invalid trailing-hyphen Punycode must return original label (never decode to ASCII)
    expect(decodePunycodeLabel('xn--abc-')).toBe('xn--abc-');

    // Private/intranet classification
    expect(isPrivateOrLocalHost('192.168.1.10')).toBe(true);
    expect(isPrivateOrLocalHost('10.0.0.5')).toBe(true);
    expect(isPrivateOrLocalHost('172.16.4.2')).toBe(true);
    expect(isPrivateOrLocalHost('169.254.169.254')).toBe(true);
    expect(isPrivateOrLocalHost('[::1]')).toBe(true);
    expect(isPrivateOrLocalHost('0:0:0:0:0:0:0:0')).toBe(true);
    expect(isPrivateOrLocalHost('0000:0000:0000:0000:0000:0000:0000:0001')).toBe(true);
    expect(isPrivateOrLocalHost('224.0.0.1')).toBe(true);
    expect(isPrivateOrLocalHost('fd12:3456::1')).toBe(true);
    expect(isPrivateOrLocalHost('intranet.local')).toBe(true);
    expect(isPrivateOrLocalHost('example.com')).toBe(false);

    // Prototype keys must never return truthy prototype methods
    expect(identifyPaymentProcessor('constructor')).toBeUndefined();
    expect(identifyPaymentProcessor('toString')).toBeUndefined();
    const protoThirdParty = analyzeThirdPartyServices(
      [{ url: 'https://constructor/script.js', initiatorType: 'script' }],
      'shop.example'
    );
    expect(protoThirdParty.services[0]?.category).toBe('unclassified');
  });

  it('parses multi-header CSP/XFO/XCTO, wildcard Permissions-Policy, anchored tracker paths, and pixel iframe dimensions accurately', () => {
    const urlInfo = analyzeUrl('https://hardened.example/');
    const multiHeader = analyzeConnectionSecurity({
      urlInfo,
      responseHeaders: {
        captured: true,
        headers: {
          'strict-transport-security': 'max-age=31536000',
          'content-security-policy':
            "frame-ancestors 'none', default-src 'self'; script-src 'self' 'sha384-abc123'",
          'x-frame-options': 'DENY, DENY',
          'x-content-type-options': 'nosniff, nosniff',
          'referrer-policy': 'strict-origin-when-cross-origin',
          'permissions-policy': 'camera=*, geolocation=*',
        },
      },
    });
    expect(multiHeader.securityHeaders.find((h) => h.name.includes('CSP'))?.status).toBe('strong');
    expect(multiHeader.securityHeaders.find((h) => h.name.includes('Clickjacking'))?.status).toBe(
      'strong'
    );
    expect(
      multiHeader.securityHeaders.find((h) => h.name === 'X-Content-Type-Options')?.status
    ).toBe('strong');
    expect(multiHeader.securityHeaders.find((h) => h.name === 'Permissions-Policy')?.status).toBe(
      'weak'
    );

    // Anchored tracker path matching must NOT false-positive on substring host/path collisions
    const falsePosTrackers = detectTrackers(
      [
        { url: 'https://fast.co/i/adsct', initiatorType: 'img' },
        { url: 'https://cdn.example/assets/facebook.com/tr/logo.png', initiatorType: 'img' },
      ],
      'mysite.example'
    );
    expect(falsePosTrackers).toHaveLength(0);

    const truePosTrackers = detectTrackers(
      [{ url: 'https://www.facebook.com/tr?id=123', initiatorType: 'img' }],
      'mysite.example'
    );
    expect(truePosTrackers.map((t) => t.id)).toContain('meta-pixel');

    // Hidden iframe detection: 0px is hidden, empty width="" is NOT hidden
    document.body.innerHTML = `
      <iframe src="https://tracker.other.example/px" width="0px" height="0px"></iframe>
      <iframe src="https://embed.other.example/video" width="" height=""></iframe>
    `;
    const ind = collectScriptIndicators(document, 'https://mysite.example/', []);
    expect(ind.hiddenExternalIframeCount).toBe(1);
  });

  it('prevents Stripe+evil-formaction suppression, strips previousActionUrl query strings, and catches method-mutation TOCTOU and javascript: actions', () => {
    // 1. Stripe primary action + evil formaction button MUST clear payment processor trust and flag evil domain
    const hijackedAlt = evaluateFormDestination({
      formId: 'stripe-plus-evil',
      pageUrl: 'https://shop.example/checkout?session=SECRET_TOKEN#top',
      rawAction: 'https://checkout.stripe.com/pay',
      method: 'POST',
      enctype: 'application/x-www-form-urlencoded',
      sensitiveFields: ['payment_card'],
      destinationMutated: true,
      previousActionUrl: 'https://shop.example/checkout?session=SECRET_TOKEN#top',
      alternateRawActions: ['https://evil-skimmer.test/steal'],
    });
    expect(hijackedAlt.isCrossDomain).toBe(true);
    expect(hijackedAlt.isRecognizedPaymentProcessor).toBe(false);
    expect(hijackedAlt.previousActionUrl).toBe('https://shop.example/checkout');
    expect(hijackedAlt.previousActionUrl).not.toContain('SECRET_TOKEN');

    const formRep = buildFormAnalysisReport({
      urlInfo: analyzeUrl('https://shop.example/checkout'),
      forms: [hijackedAlt],
    });
    const crossFinding = formRep.findings.find((f) => f.id === 'form-unexpected-cross-domain');
    expect(crossFinding).toBeDefined();
    expect(crossFinding?.title).toContain('evil-skimmer.test');

    // 2. Submission monitor: javascript: action with password field is blocked
    document.body.innerHTML = `
      <form id="js-form" action="javascript:steal()" method="POST">
        <input type="password" name="pw" />
        <button type="submit">Go</button>
      </form>
    `;
    const cleanupJs = installSubmissionMonitor(document, { isEnabled: () => true });
    const jsForm = document.getElementById('js-form') as HTMLFormElement;
    const jsEv = new Event('submit', { bubbles: true, cancelable: true });
    jsForm.dispatchEvent(jsEv);
    expect(jsEv.defaultPrevented).toBe(true);
    cleanupJs();

    // 3. Submission monitor TOCTOU: mutating form.method POST -> GET while dialog is open
    //    must re-warn rather than silently authorizing submission!
    let capturedShadow: ShadowRoot | null = null;
    const origAttachShadow = HTMLElement.prototype.attachShadow;
    HTMLElement.prototype.attachShadow = function (init: ShadowRootInit) {
      const root = origAttachShadow.call(this, init);
      capturedShadow = root;
      return root;
    };

    try {
      document.body.innerHTML = `
        <form id="toctou-form" action="https://external-drop.test/submit" method="POST">
          <input type="password" name="pw" />
          <button id="toctou-btn" type="submit">Send</button>
        </form>
      `;
      const cleanupToctou = installSubmissionMonitor(document, { isEnabled: () => true });
      const form = document.getElementById('toctou-form') as HTMLFormElement;
      const submitSpy = vi.spyOn(form, 'submit').mockImplementation(() => {});
      const reqSubmitSpy = vi.spyOn(form, 'requestSubmit').mockImplementation(() => {});

      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      expect(capturedShadow).not.toBeNull();

      // Hostile page mutates method from POST -> GET while user is reading the dialog
      form.setAttribute('method', 'GET');
      const firstProceed = capturedShadow!.querySelector('.btn-proceed') as HTMLButtonElement;
      firstProceed.click();

      // MUST NOT have submitted! Must have re-opened a new warning dialog instead!
      expect(submitSpy).not.toHaveBeenCalled();
      expect(reqSubmitSpy).not.toHaveBeenCalled();

      // Hostile page mutates action a SECOND time while the second dialog is open -> STILL must not submit!
      form.setAttribute('action', 'https://second-attacker.test/steal');
      const secondProceed = capturedShadow!.querySelector('.btn-proceed') as HTMLButtonElement;
      secondProceed.click();
      expect(submitSpy).not.toHaveBeenCalled();
      expect(reqSubmitSpy).not.toHaveBeenCalled();

      // Escape dismisses dialog cleanly and cleans up keydown listener
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
      const remainingGuard = Array.from(document.documentElement.children).find(
        (el) => el.tagName === 'DIV' && (el as HTMLElement).style.zIndex === '2147483647'
      );
      expect(remainingGuard).toBeUndefined();

      cleanupToctou();
    } finally {
      HTMLElement.prototype.attachShadow = origAttachShadow;
    }
  });
});
