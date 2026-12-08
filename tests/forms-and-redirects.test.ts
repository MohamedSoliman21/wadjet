import { describe, expect, it } from 'vitest';
import { analyzeDocumentForms, inspectFormElement } from '@/content/form-analyzer';
import { shouldWarnBeforeSubmit } from '@/content/submission-monitor';
import { buildFormAnalysisReport, evaluateFormDestination } from '@/security/form-evaluator';
import { analyzeRedirects, buildRedirectHop } from '@/security/redirect-analyzer';
import { analyzeUrl } from '@/security/url-analyzer';

describe('Form Destination & Sensitive Field Analysis', () => {
  it('recognizes legitimate external payment providers without false-alarming as attacker exfiltration', () => {
    const form = evaluateFormDestination({
      formId: 'stripe-pay',
      pageUrl: 'https://store.example/checkout',
      rawAction: 'https://checkout.stripe.com/c/pay/cs_test',
      method: 'POST',
      enctype: 'application/x-www-form-urlencoded',
      sensitiveFields: ['payment_card', 'email'],
    });

    expect(form.isCrossDomain).toBe(true);
    expect(form.isRecognizedPaymentProcessor).toBe(true);
    expect(form.paymentProcessorName).toBe('Stripe');
    expect(form.riskLevel).toBe('safe');
    expect(shouldWarnBeforeSubmit(form)).toBe(false);
  });

  it('flags unexpected cross-domain password/payment/upload forms and unencrypted HTTP submissions', () => {
    const crossDomainLogin = evaluateFormDestination({
      formId: 'phish-login',
      pageUrl: 'https://portal.example/signin',
      rawAction: 'https://collector-drop.test/steal',
      method: 'POST',
      enctype: 'application/x-www-form-urlencoded',
      sensitiveFields: ['email', 'password'],
    });
    expect(crossDomainLogin.isCrossDomain).toBe(true);
    expect(crossDomainLogin.riskLevel).toBe('high');
    expect(shouldWarnBeforeSubmit(crossDomainLogin)).toBe(true);

    const httpPayment = evaluateFormDestination({
      formId: 'http-pay',
      pageUrl: 'https://shop.example/checkout',
      rawAction: 'http://shop.example/submit-card',
      method: 'POST',
      enctype: 'application/x-www-form-urlencoded',
      sensitiveFields: ['payment_card'],
    });
    expect(httpPayment.isInsecureHttpSubmission).toBe(true);
    expect(httpPayment.riskLevel).toBe('high');
    expect(shouldWarnBeforeSubmit(httpPayment)).toBe(true);

    const urlInfo = analyzeUrl('https://shop.example/checkout');
    const report = buildFormAnalysisReport({ urlInfo, forms: [httpPayment] });
    expect(
      report.findings.some(
        (f) => f.id === 'form-insecure-http-sensitive' && f.evidenceType === 'confirmed_threat'
      )
    ).toBe(true);
  });

  it('detects dynamic post-load form action hijacking and SPA standalone inputs', () => {
    document.body.innerHTML = `
      <form id="checkout-form" action="https://store.example/pay" method="POST">
        <input type="text" autocomplete="cc-number" name="cardNumber" />
        <input type="file" name="idDocument" />
      </form>
      <div id="spa-widget">
        <input type="password" name="spa_pwd" />
      </div>
      <iframe src="https://js.stripe.com/v3/elements-inner-card.html"></iframe>
    `;

    const firstPass = analyzeDocumentForms(document, 'https://store.example/checkout');
    expect(firstPass.forms).toHaveLength(2);
    expect(firstPass.forms[0]?.sensitiveFields).toEqual(
      expect.arrayContaining(['payment_card', 'file_upload'])
    );
    expect(firstPass.forms[0]?.destinationMutated).toBe(false);
    expect(firstPass.forms[1]?.formId).toBe('spa-standalone-inputs');
    expect(firstPass.forms[1]?.sensitiveFields).toContain('password');
    expect(firstPass.paymentIframeProviders).toContain('Stripe');

    // Simulate Magecart-style skimmer altering form action after load
    const formEl = document.getElementById('checkout-form') as HTMLFormElement;
    formEl.setAttribute('action', 'https://skimmer-drop.test/collect');

    const hijacked = inspectFormElement(formEl, 'https://store.example/checkout', 0);
    expect(hijacked.destinationMutated).toBe(true);
    expect(hijacked.previousActionUrl).toBe('https://store.example/pay');
    expect(hijacked.riskLevel).toBe('high');
    expect(shouldWarnBeforeSubmit(hijacked)).toBe(true);
  });
});

describe('Redirect Chain Analysis', () => {
  it('flags HTTPS-to-HTTP protocol downgrades, multi-hop cross-domain chains, shorteners, and open redirects', () => {
    const hops = [
      buildRedirectHop('https://bit.ly/3xyz', 'https://tracker-hop.example/go', 301),
      buildRedirectHop('https://tracker-hop.example/go', 'http://final-target.test/login', 302),
    ];

    const urlInfo = analyzeUrl(
      'http://final-target.test/login?redirect=https://external-phish.example/steal'
    );
    const analysis = analyzeRedirects({
      urlInfo,
      hops,
      metaRefreshDetected: true,
    });

    expect(analysis.totalHops).toBe(2);
    expect(analysis.crossDomainHops).toBe(2);
    expect(analysis.hasProtocolDowngrade).toBe(true);
    expect(analysis.usedUrlShortener).toBe(true);
    expect(analysis.hasOpenRedirectParam).toBe(true);
    expect(analysis.metaRefreshDetected).toBe(true);

    const ids = analysis.findings.map((f) => f.id);
    expect(ids).toContain('redirect-https-downgrade');
    expect(ids).toContain('redirect-excessive-chain');
    expect(ids).toContain('redirect-url-shortener');
    expect(ids).toContain('redirect-open-redirect-param');
    expect(ids).toContain('redirect-meta-refresh');
  });
});
