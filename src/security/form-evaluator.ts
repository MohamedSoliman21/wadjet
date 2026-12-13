import {
  VERIFIED_PAYMENT_DEDICATED_DOMAINS,
  VERIFIED_PAYMENT_EXACT_HOSTS,
} from '@/shared/constants';
import { extractRegistrableDomainFast, isLocalhostHostFast } from '@/shared/domain-utils';
import type {
  DetectedForm,
  FormAnalysisReport,
  NormalizedUrlInfo,
  SecurityFinding,
  SensitiveFieldType,
} from '@/shared/types';

const RISK_RANK: Record<DetectedForm['riskLevel'], number> = {
  safe: 0,
  caution: 1,
  high: 2,
};

function elevateRisk(
  current: DetectedForm['riskLevel'],
  candidate: DetectedForm['riskLevel']
): DetectedForm['riskLevel'] {
  return RISK_RANK[candidate] > RISK_RANK[current] ? candidate : current;
}

/**
 * Lookup whether an action/iframe hostname belongs to a verified dedicated payment
 * processor endpoint.
 *
 * SECURITY INVARIANT:
 * - Recognizes Stripe, PayPal, Adyen, Square, Braintree, etc. strictly on verified
 *   checkout/payment hosts or dedicated payment-only domains.
 * - Does NOT blindly trust arbitrary third-party merchant subdomains (e.g. `evil.shopify.com`)
 *   or domains merely containing a provider name (e.g. `stripe-checkout.evil.test`).
 */
export function identifyPaymentProcessor(hostname: string): string | undefined {
  let clean = hostname.toLowerCase();

  while (clean.endsWith('.')) {
    clean = clean.slice(0, -1);
  }

  if (!clean) return undefined;

  if (Object.hasOwn(VERIFIED_PAYMENT_EXACT_HOSTS, clean)) {
    return VERIFIED_PAYMENT_EXACT_HOSTS[clean];
  }

  const regDomain = extractRegistrableDomainFast(clean);
  if (Object.hasOwn(VERIFIED_PAYMENT_DEDICATED_DOMAINS, clean)) {
    return VERIFIED_PAYMENT_DEDICATED_DOMAINS[clean];
  }
  if (regDomain && Object.hasOwn(VERIFIED_PAYMENT_DEDICATED_DOMAINS, regDomain)) {
    return VERIFIED_PAYMENT_DEDICATED_DOMAINS[regDomain];
  }
  return undefined;
}

/**
 * Determines whether a recognized payment processor should reduce cross-domain form risk.
 * Only applies over HTTPS when the form involves payment fields (and does NOT carry
 * password, personal_id, or file_upload exfiltration to an external payment host).
 */
function canTrustCrossDomainPaymentProcessor(
  paymentProcessorName: string | undefined,
  isInsecureHttp: boolean,
  sensitiveFields: SensitiveFieldType[]
): boolean {
  if (!paymentProcessorName || isInsecureHttp) return false;
  const hasNonPaymentHighSensitivity =
    sensitiveFields.includes('password') ||
    sensitiveFields.includes('personal_id') ||
    sensitiveFields.includes('file_upload');
  if (hasNonPaymentHighSensitivity) return false;
  return sensitiveFields.includes('payment_card') || sensitiveFields.length === 0;
}

function resolveActionUrl(
  rawAction: string,
  pageParsed: URL
): {
  isJavascript: boolean;
  resolved: URL;
} {
  const trimmed = rawAction.trim();
  const isJavascript = /^javascript:/i.test(trimmed);
  if (!trimmed || isJavascript) {
    return { isJavascript, resolved: pageParsed };
  }
  try {
    return { isJavascript: false, resolved: new URL(trimmed, pageParsed.href) };
  } catch {
    return { isJavascript: false, resolved: pageParsed };
  }
}

function applyCrossDomainRisk(params: {
  isCrossDomain: boolean;
  isRecognizedPaymentProcessor: boolean;
  paymentProcessorName?: string;
  hasHighSensitivity: boolean;
  sensitiveFields: SensitiveFieldType[];
  actionDomain: string;
  pageRegDomain: string;
  riskLevel: DetectedForm['riskLevel'];
  riskReasons: string[];
}): DetectedForm['riskLevel'] {
  const {
    isCrossDomain,
    isRecognizedPaymentProcessor,
    paymentProcessorName,
    hasHighSensitivity,
    sensitiveFields,
    actionDomain,
    pageRegDomain,
    riskReasons,
  } = params;
  let { riskLevel } = params;

  if (!isCrossDomain) return riskLevel;
  if (isRecognizedPaymentProcessor) {
    riskReasons.push(
      `Submits payment fields over HTTPS to recognized payment processor ${paymentProcessorName} (${actionDomain}).`
    );
    return riskLevel;
  }
  if (hasHighSensitivity) {
    riskLevel = elevateRisk(riskLevel, 'high');
    riskReasons.push(
      `Submits sensitive fields (${sensitiveFields.join(', ')}) to an external domain ("${actionDomain}") that does not match the current site ("${pageRegDomain}").`
    );
  } else if (sensitiveFields.length > 0) {
    riskLevel = elevateRisk(riskLevel, 'caution');
    riskReasons.push(`Submits form data to a different domain ("${actionDomain}").`);
  }
  return riskLevel;
}

function evaluatePrimaryDestinationRisk(params: {
  method: string;
  isInsecureHttpSubmission: boolean;
  destinationMutated: boolean;
  previousActionUrl?: string;
  isCrossDomain: boolean;
  isRecognizedPaymentProcessor: boolean;
  paymentProcessorName?: string;
  isJavascriptAction: boolean;
  hasHighSensitivity: boolean;
  sensitiveFields: SensitiveFieldType[];
  actionDomain: string;
  pageRegDomain: string;
}): { riskLevel: DetectedForm['riskLevel']; riskReasons: string[] } {
  const {
    method,
    isInsecureHttpSubmission,
    destinationMutated,
    previousActionUrl,
    isCrossDomain,
    isRecognizedPaymentProcessor,
    paymentProcessorName,
    isJavascriptAction,
    hasHighSensitivity,
    sensitiveFields,
    actionDomain,
    pageRegDomain,
  } = params;

  const riskReasons: string[] = [];
  let riskLevel: DetectedForm['riskLevel'] = 'safe';

  if (isInsecureHttpSubmission && sensitiveFields.length > 0) {
    riskLevel = elevateRisk(riskLevel, 'high');
    riskReasons.push('Submits sensitive form fields over an unencrypted HTTP connection.');
  } else if (isInsecureHttpSubmission) {
    riskLevel = elevateRisk(riskLevel, 'caution');
    riskReasons.push('Form destination uses unencrypted HTTP.');
  }

  const hasCredentialOrPayment =
    sensitiveFields.includes('password') ||
    sensitiveFields.includes('payment_card') ||
    sensitiveFields.includes('personal_id');
  if (method.toUpperCase() === 'GET' && hasCredentialOrPayment) {
    riskLevel = elevateRisk(riskLevel, 'high');
    riskReasons.push(
      'Form uses HTTP GET with sensitive fields, which exposes entered credentials or payment data in the URL query string and browser history.'
    );
  }

  if (destinationMutated) {
    const isRiskyMutation = isCrossDomain || isInsecureHttpSubmission;
    riskLevel = elevateRisk(riskLevel, isRiskyMutation && hasHighSensitivity ? 'high' : 'caution');
    const prevSuffix = previousActionUrl ? ` (was ${previousActionUrl})` : '';
    riskReasons.push(`Form destination changed dynamically after page load${prevSuffix}.`);
  }

  riskLevel = applyCrossDomainRisk({
    isCrossDomain,
    isRecognizedPaymentProcessor,
    paymentProcessorName,
    hasHighSensitivity,
    sensitiveFields,
    actionDomain,
    pageRegDomain,
    riskLevel,
    riskReasons,
  });

  if (isJavascriptAction && hasHighSensitivity) {
    riskLevel = elevateRisk(riskLevel, 'caution');
    riskReasons.push('Form uses a javascript: action attribute alongside sensitive fields.');
  }

  return { riskLevel, riskReasons };
}

function evaluateSingleAlternate(
  altRaw: string,
  pageParsed: URL,
  pageRegDomain: string,
  jsActionDisplay: string,
  sensitiveFields: SensitiveFieldType[],
  hasHighSensitivity: boolean,
  riskReasons: string[]
): {
  altClean: string;
  altInsecure: boolean;
  altUntrustedCrossDomain: boolean;
  elevatedRisk?: DetectedForm['riskLevel'];
} {
  const alt = resolveActionUrl(altRaw, pageParsed);
  const altNonHttp =
    !alt.isJavascript && alt.resolved.protocol !== 'http:' && alt.resolved.protocol !== 'https:';
  const altClean = formatCleanActionUrl(
    alt.resolved,
    alt.isJavascript,
    altNonHttp,
    jsActionDisplay
  );
  const altDomain = altNonHttp
    ? alt.resolved.protocol.replace(/:$/, '')
    : extractRegistrableDomainFast(alt.resolved.hostname);
  const altInsecure =
    !alt.isJavascript &&
    !altNonHttp &&
    alt.resolved.protocol === 'http:' &&
    !isLocalhostHostFast(alt.resolved.hostname);
  const altCrossDomain = Boolean(
    altNonHttp || (!alt.isJavascript && altDomain && pageRegDomain && altDomain !== pageRegDomain)
  );
  const altPayName = altCrossDomain ? identifyPaymentProcessor(alt.resolved.hostname) : undefined;
  const altTrustedPay = canTrustCrossDomainPaymentProcessor(
    altPayName,
    altInsecure,
    sensitiveFields
  );

  let elevatedRisk: DetectedForm['riskLevel'] | undefined;
  if (altInsecure) {
    elevatedRisk = sensitiveFields.length > 0 ? 'high' : 'caution';
    riskReasons.push(`An alternate submit button targets unencrypted HTTP ("${altClean}").`);
  }

  const altUntrustedCrossDomain = altCrossDomain && !altTrustedPay;
  if (altUntrustedCrossDomain && hasHighSensitivity) {
    elevatedRisk = elevateRisk(elevatedRisk ?? 'safe', 'high');
    riskReasons.push(
      `An alternate submit button sends sensitive fields externally to "${altDomain}".`
    );
  } else if (altUntrustedCrossDomain && sensitiveFields.length > 0) {
    elevatedRisk = elevateRisk(elevatedRisk ?? 'safe', 'caution');
    riskReasons.push(`An alternate submit button targets external domain "${altDomain}".`);
  }

  return { altClean, altInsecure, altUntrustedCrossDomain, elevatedRisk };
}

function evaluateAlternateDestinations(params: {
  alternateRawActions: string[];
  pageParsed: URL;
  pageRegDomain: string;
  primaryCleanUrl: string;
  jsActionDisplay: string;
  sensitiveFields: SensitiveFieldType[];
  hasHighSensitivity: boolean;
  riskLevel: DetectedForm['riskLevel'];
  riskReasons: string[];
  isInsecureHttpSubmission: boolean;
  isCrossDomain: boolean;
  isRecognizedPaymentProcessor: boolean;
}): {
  alternateDestinations: string[];
  riskLevel: DetectedForm['riskLevel'];
  isInsecureHttpSubmission: boolean;
  isCrossDomain: boolean;
  isRecognizedPaymentProcessor: boolean;
} {
  const {
    alternateRawActions,
    pageParsed,
    pageRegDomain,
    primaryCleanUrl,
    jsActionDisplay,
    sensitiveFields,
    hasHighSensitivity,
    riskReasons,
  } = params;

  let { riskLevel, isInsecureHttpSubmission, isCrossDomain, isRecognizedPaymentProcessor } = params;
  const alternateDestinations: string[] = [];

  for (const altRaw of alternateRawActions) {
    const res = evaluateSingleAlternate(
      altRaw,
      pageParsed,
      pageRegDomain,
      jsActionDisplay,
      sensitiveFields,
      hasHighSensitivity,
      riskReasons
    );
    if (res.altClean === primaryCleanUrl || alternateDestinations.includes(res.altClean)) continue;
    alternateDestinations.push(res.altClean);
    if (res.altInsecure) isInsecureHttpSubmission = true;
    if (res.altUntrustedCrossDomain) {
      isCrossDomain = true;
      // An untrusted external formaction overrides primary payment-processor trust
      isRecognizedPaymentProcessor = false;
    }
    if (res.elevatedRisk) riskLevel = elevateRisk(riskLevel, res.elevatedRisk);
  }

  return {
    alternateDestinations,
    riskLevel,
    isInsecureHttpSubmission,
    isCrossDomain,
    isRecognizedPaymentProcessor,
  };
}

function parsePageAndBaseUrl(
  pageUrl: string,
  baseUrl?: string
): { pageParsed: URL; baseParsed: URL } {
  let pageParsed: URL;
  try {
    pageParsed = new URL(pageUrl);
  } catch {
    pageParsed = new URL('https://invalid.local/');
  }

  let baseParsed: URL = pageParsed;
  if (baseUrl) {
    try {
      const candidate = new URL(baseUrl, pageParsed.href);
      if (candidate.protocol === 'http:' || candidate.protocol === 'https:') {
        baseParsed = candidate;
      }
    } catch {
      baseParsed = pageParsed;
    }
  }
  return { pageParsed, baseParsed };
}

function formatCleanActionUrl(
  resolvedAction: URL,
  isJavascriptAction: boolean,
  isNonHttpAction: boolean,
  jsActionDisplay: string
): string {
  if (isJavascriptAction) return jsActionDisplay;
  if (isNonHttpAction) return `${resolvedAction.protocol}[non-http-destination]`;
  return resolvedAction.origin + resolvedAction.pathname;
}

/**
 * Evaluates a single form's destination URL (plus any alternate `formaction` submit destinations)
 * and structural metadata (NEVER input values!).
 */
export function evaluateFormDestination(params: {
  formId: string;
  pageUrl: string;
  baseUrl?: string;
  rawAction: string;
  method: string;
  enctype: string;
  sensitiveFields: SensitiveFieldType[];
  destinationMutated?: boolean;
  previousActionUrl?: string;
  alternateRawActions?: string[];
}): DetectedForm {
  const {
    formId,
    pageUrl,
    baseUrl,
    rawAction,
    method,
    enctype,
    sensitiveFields,
    destinationMutated = false,
    previousActionUrl,
    alternateRawActions = [],
  } = params;

  const { pageParsed, baseParsed } = parsePageAndBaseUrl(pageUrl, baseUrl);

  const primary = resolveActionUrl(rawAction, baseParsed);
  const isJavascriptAction = primary.isJavascript;
  const resolvedAction = primary.resolved;
  const isNonHttpAction =
    !isJavascriptAction &&
    resolvedAction.protocol !== 'http:' &&
    resolvedAction.protocol !== 'https:';

  const pageRegDomain = extractRegistrableDomainFast(pageParsed.hostname);
  const actionDomain = isNonHttpAction
    ? resolvedAction.protocol.replace(/:$/, '')
    : extractRegistrableDomainFast(resolvedAction.hostname);
  const initialCrossDomain = Boolean(
    isNonHttpAction ||
    (!isJavascriptAction && actionDomain && pageRegDomain && actionDomain !== pageRegDomain)
  );
  const initialInsecureHttp =
    !isJavascriptAction &&
    !isNonHttpAction &&
    resolvedAction.protocol === 'http:' &&
    !isLocalhostHostFast(resolvedAction.hostname);

  const jsActionDisplay = ['javascript', ':[handler]'].join('');
  let sanitizedPreviousActionUrl: string | undefined;
  if (previousActionUrl) {
    const prevResolved = resolveActionUrl(previousActionUrl, baseParsed);
    sanitizedPreviousActionUrl = prevResolved.isJavascript
      ? jsActionDisplay
      : prevResolved.resolved.origin + prevResolved.resolved.pathname;
  }

  const rawPaymentName = initialCrossDomain
    ? identifyPaymentProcessor(resolvedAction.hostname)
    : undefined;
  const initialRecognizedPayment = canTrustCrossDomainPaymentProcessor(
    rawPaymentName,
    initialInsecureHttp,
    sensitiveFields
  );

  const hasHighSensitivity =
    sensitiveFields.includes('password') ||
    sensitiveFields.includes('payment_card') ||
    sensitiveFields.includes('personal_id') ||
    sensitiveFields.includes('file_upload');

  const primaryRisk = evaluatePrimaryDestinationRisk({
    method,
    isInsecureHttpSubmission: initialInsecureHttp,
    destinationMutated,
    previousActionUrl: sanitizedPreviousActionUrl,
    isCrossDomain: initialCrossDomain,
    isRecognizedPaymentProcessor: initialRecognizedPayment,
    paymentProcessorName: initialRecognizedPayment ? rawPaymentName : undefined,
    isJavascriptAction,
    hasHighSensitivity,
    sensitiveFields,
    actionDomain,
    pageRegDomain,
  });

  const primaryCleanUrl = formatCleanActionUrl(
    resolvedAction,
    isJavascriptAction,
    isNonHttpAction,
    jsActionDisplay
  );

  const altResult = evaluateAlternateDestinations({
    alternateRawActions,
    pageParsed: baseParsed,
    pageRegDomain,
    primaryCleanUrl,
    jsActionDisplay,
    sensitiveFields,
    hasHighSensitivity,
    riskLevel: primaryRisk.riskLevel,
    riskReasons: primaryRisk.riskReasons,
    isInsecureHttpSubmission: initialInsecureHttp,
    isCrossDomain: initialCrossDomain,
    isRecognizedPaymentProcessor: initialRecognizedPayment,
  });

  let { riskLevel } = altResult;
  const {
    alternateDestinations,
    isInsecureHttpSubmission,
    isCrossDomain,
    isRecognizedPaymentProcessor,
  } = altResult;
  const paymentProcessorName = isRecognizedPaymentProcessor ? rawPaymentName : undefined;
  const { riskReasons } = primaryRisk;

  const hasMultipleSubmitDestinations = alternateDestinations.length > 0;
  if (hasMultipleSubmitDestinations && hasHighSensitivity) {
    riskLevel = elevateRisk(riskLevel, 'caution');
    riskReasons.push(
      `Form defines ${alternateDestinations.length + 1} distinct submit destinations via formaction overrides.`
    );
  }

  return {
    formId,
    method: (method || 'GET').toUpperCase(),
    actionUrl: primaryCleanUrl,
    actionOrigin: isJavascriptAction || isNonHttpAction ? pageParsed.origin : resolvedAction.origin,
    actionDomain: isJavascriptAction ? pageRegDomain : actionDomain,
    isCrossDomain,
    isRecognizedPaymentProcessor,
    paymentProcessorName,
    isInsecureHttpSubmission,
    isJavascriptAction,
    destinationMutated,
    previousActionUrl: sanitizedPreviousActionUrl,
    hasMultipleSubmitDestinations,
    alternateDestinations: alternateDestinations.length > 0 ? alternateDestinations : undefined,
    sensitiveFields,
    hasFileUpload: sensitiveFields.includes('file_upload'),
    enctype: enctype || 'application/x-www-form-urlencoded',
    riskLevel,
    riskReasons,
  };
}

function resolveExternalTargetDomain(form: DetectedForm, pageRegDomain: string): string {
  if (
    form.actionDomain &&
    form.actionDomain !== pageRegDomain &&
    !identifyPaymentProcessor(form.actionDomain)
  ) {
    return form.actionDomain;
  }
  for (const altUrl of form.alternateDestinations ?? []) {
    try {
      const parsed = new URL(altUrl);
      const altDomain = extractRegistrableDomainFast(parsed.hostname);
      if (altDomain && altDomain !== pageRegDomain && !identifyPaymentProcessor(parsed.hostname)) {
        return altDomain;
      }
    } catch {
      // ignore non-URL alternate entries
    }
  }
  return form.actionDomain || 'external domain';
}

/**
 * Authoritatively re-evaluates a form received from an untrusted content script using
 * the background's full PSL domain extractor so compromised content scripts cannot
 * forge `isCrossDomain: false`, `isInsecureHttpSubmission: false`, or `riskLevel: 'safe'`.
 */
function reevaluateUntrustedForm(
  form: DetectedForm,
  pageUrl: string,
  extractDomain: (hostname: string) => string
): DetectedForm {
  const reevaluated = evaluateFormDestination({
    formId: form.formId,
    pageUrl,
    rawAction: form.actionUrl,
    method: form.method,
    enctype: form.enctype,
    sensitiveFields: form.sensitiveFields,
    destinationMutated: form.destinationMutated,
    previousActionUrl: form.previousActionUrl,
    alternateRawActions: form.alternateDestinations ?? [],
  });

  // Upgrade cross-domain check with authoritative full PSL (`tldts`) when provided
  try {
    const pageDomain = extractDomain(new URL(pageUrl).hostname);
    if (
      !reevaluated.isJavascriptAction &&
      (reevaluated.actionUrl.startsWith('http://') || reevaluated.actionUrl.startsWith('https://'))
    ) {
      const actionHost = new URL(reevaluated.actionUrl).hostname;
      const actionDomain = extractDomain(actionHost);
      if (actionDomain && pageDomain && actionDomain !== pageDomain && !reevaluated.isCrossDomain) {
        const payName = identifyPaymentProcessor(actionHost);
        const trustedPay = canTrustCrossDomainPaymentProcessor(
          payName,
          reevaluated.isInsecureHttpSubmission,
          reevaluated.sensitiveFields
        );
        reevaluated.isCrossDomain = true;
        reevaluated.actionDomain = actionDomain;
        reevaluated.isRecognizedPaymentProcessor = trustedPay;
        reevaluated.paymentProcessorName = trustedPay ? payName : undefined;
        if (!trustedPay && reevaluated.sensitiveFields.length > 0) {
          reevaluated.riskLevel = elevateRisk(reevaluated.riskLevel, 'high');
        }
      }
    }
  } catch {
    // Keep base re-evaluation if URL parsing fails
  }

  return reevaluated;
}

function addInsecureSubmissionFindings(
  findings: SecurityFinding[],
  forms: DetectedForm[],
  urlInfo: NormalizedUrlInfo,
  hasPasswordField: boolean,
  hasPaymentField: boolean,
  insecureForms: DetectedForm[]
): void {
  const insecureCriticalForm = forms.find(
    (f) =>
      f.isInsecureHttpSubmission &&
      (f.sensitiveFields.includes('password') ||
        f.sensitiveFields.includes('payment_card') ||
        f.sensitiveFields.includes('personal_id'))
  );
  if (insecureCriticalForm) {
    findings.push({
      id: 'form-insecure-http-sensitive',
      category: 'formDataSharing',
      severity: 'critical',
      evidenceType: 'confirmed_threat',
      title: 'Password or payment form submits over unencrypted HTTP',
      description: `A form containing ${insecureCriticalForm.sensitiveFields.join(', ')} is configured to submit to "${insecureCriticalForm.actionUrl}" over plain HTTP.`,
      whyItMatters:
        'Submitting passwords or payment cards over HTTP exposes them in plaintext to anyone monitoring your network.',
      recommendation:
        'Do not submit this form. Leave the page or verify an official HTTPS version of the website.',
      source: 'Local Form Destination Inspector',
    });
  } else if (!urlInfo.isHttps && !urlInfo.isLocalhost && (hasPasswordField || hasPaymentField)) {
    findings.push({
      id: 'form-sensitive-on-http-page',
      category: 'formDataSharing',
      severity: 'critical',
      evidenceType: 'confirmed_threat',
      title: 'Sensitive login or payment form hosted on unencrypted HTTP page',
      description:
        'This page displays password or payment input fields on an unencrypted HTTP website.',
      whyItMatters:
        'Even if a form attempts to post to HTTPS, an HTTP page itself can be tampered with on the network before submission.',
      recommendation: 'Do not enter credentials or payment card details on HTTP pages.',
      source: 'Local Form Destination Inspector',
    });
  } else if (insecureForms.length > 0) {
    const firstInsecure = insecureForms[0];
    findings.push({
      id: 'form-insecure-http-general',
      category: 'formDataSharing',
      severity: 'medium',
      evidenceType: 'heuristic_warning',
      title: `${insecureForms.length} form(s) submit over unencrypted HTTP`,
      description: `Form destination "${firstInsecure?.actionUrl ?? 'HTTP endpoint'}" does not use HTTPS encryption.`,
      whyItMatters: 'Data submitted via HTTP can be read or modified in transit.',
      recommendation: 'Avoid submitting personal details through unencrypted forms.',
      source: 'Local Form Destination Inspector',
    });
  }
}

function addCrossDomainAndGetFindings(
  findings: SecurityFinding[],
  forms: DetectedForm[],
  urlInfo: NormalizedUrlInfo
): void {
  const sensitiveGetForm = forms.find(
    (f) =>
      f.method === 'GET' &&
      (f.sensitiveFields.includes('password') ||
        f.sensitiveFields.includes('payment_card') ||
        f.sensitiveFields.includes('personal_id'))
  );
  if (sensitiveGetForm) {
    findings.push({
      id: 'form-sensitive-get-method',
      category: 'formDataSharing',
      severity: 'high',
      evidenceType: 'heuristic_warning',
      title: 'Sensitive form uses HTTP GET instead of POST',
      description: `A form containing ${sensitiveGetForm.sensitiveFields.join(', ')} is configured with method="GET", which places entered values into the URL query string.`,
      whyItMatters:
        'GET parameters are stored in browser history, server access logs, and Referer headers, exposing passwords or payment details.',
      recommendation: 'Do not submit passwords or payment details through a GET form.',
      source: 'Local Form Destination Inspector',
    });
  }

  const sample = forms.find(
    (f) =>
      f.isCrossDomain &&
      !f.isRecognizedPaymentProcessor &&
      (f.sensitiveFields.includes('password') ||
        f.sensitiveFields.includes('payment_card') ||
        f.sensitiveFields.includes('personal_id') ||
        f.sensitiveFields.includes('file_upload'))
  );
  if (sample) {
    const externalDomain = resolveExternalTargetDomain(sample, urlInfo.registrableDomain);
    findings.push({
      id: 'form-unexpected-cross-domain',
      category: 'formDataSharing',
      severity: 'high',
      evidenceType: 'heuristic_warning',
      title: `Sensitive form submits to external domain "${externalDomain}"`,
      description: `A form containing ${sample.sensitiveFields.join(', ')} submits data to "${externalDomain}", which differs from the website you are visiting ("${urlInfo.registrableDomain}").`,
      whyItMatters:
        'Credential-harvesting and skimming pages frequently send submitted passwords, card details, or uploaded files to an attacker-controlled domain.',
      recommendation:
        'Confirm you recognize and trust the destination domain before clicking submit.',
      source: 'Local Form Destination Inspector',
    });
  }
}

function addFormMutationFinding(findings: SecurityFinding[], mutatedForms: DetectedForm[]): void {
  const riskyMutated = mutatedForms.find(
    (f) => f.isCrossDomain || f.isInsecureHttpSubmission || f.isJavascriptAction
  );
  const firstMutated = riskyMutated ?? mutatedForms[0];
  if (!firstMutated) return;

  const isRisky = Boolean(riskyMutated);
  const mutatedSensitive = mutatedForms.some((f) => f.sensitiveFields.length > 0);
  const origSuffix = firstMutated.previousActionUrl
    ? ` (originally "${firstMutated.previousActionUrl}")`
    : '';
  let mutationSeverity: SecurityFinding['severity'] = 'low';
  if (isRisky) {
    mutationSeverity = mutatedSensitive ? 'critical' : 'high';
  }
  findings.push({
    id: 'form-destination-mutated',
    category: 'formDataSharing',
    severity: mutationSeverity,
    evidenceType: isRisky ? 'heuristic_warning' : 'informational',
    title: isRisky
      ? 'Form submission destination changed after page load'
      : 'Same-origin form action updated dynamically after page load',
    description: `A script dynamically altered a form's destination to "${firstMutated.actionUrl}"${origSuffix}.`,
    whyItMatters: isRisky
      ? 'Malicious skimmers (such as Magecart attacks) sometimes hijack checkout or login forms by rewriting their submission URL after load.'
      : 'Modern web apps often populate same-origin form actions during hydration, though unexpected mutations warrant review.',
    recommendation: 'Verify the destination domain carefully before submitting any information.',
    source: 'Local Form Mutation Monitor',
  });
}

/**
 * Aggregates detected forms and payment iframes into a FormAnalysisReport
 * with transparent, actionable security findings.
 */
export function buildFormAnalysisReport(params: {
  urlInfo: NormalizedUrlInfo;
  forms: DetectedForm[];
  paymentIframeProviders?: string[];
  extractDomain?: (hostname: string) => string;
}): FormAnalysisReport {
  const {
    urlInfo,
    forms: rawForms,
    paymentIframeProviders = [],
    extractDomain = extractRegistrableDomainFast,
  } = params;
  const pageUrl = urlInfo.normalizedUrl || 'https://invalid.local/';
  const forms = urlInfo.isWebUrl
    ? rawForms.map((f) => reevaluateUntrustedForm(f, pageUrl, extractDomain))
    : rawForms;
  const findings: SecurityFinding[] = [];

  const hasField = (field: SensitiveFieldType): boolean =>
    forms.some((f) => f.sensitiveFields.includes(field));

  const hasPasswordField = hasField('password');
  const hasPaymentField = hasField('payment_card');
  const hasPaymentIframe = paymentIframeProviders.length > 0;
  const hasEmailField = hasField('email');
  const hasPhoneField = hasField('phone');
  const hasAddressField = hasField('address');
  const hasPersonalIdField = hasField('personal_id');
  const hasFileUploadField = hasField('file_upload');

  const sensitiveForms = forms.filter((f) => f.sensitiveFields.length > 0);
  const crossDomainForms = forms.filter((f) => f.isCrossDomain);
  const insecureForms = forms.filter((f) => f.isInsecureHttpSubmission);
  const mutatedForms = forms.filter((f) => f.destinationMutated);
  const multipleDestForms = forms.filter((f) => f.hasMultipleSubmitDestinations);

  // 1. Insecure HTTP password or payment form (CRITICAL confirmed security defect!)
  addInsecureSubmissionFindings(
    findings,
    forms,
    urlInfo,
    hasPasswordField,
    hasPaymentField,
    insecureForms
  );

  // 2. Dynamic form destination mutation (e.g., potential form hijacking / skimming)
  addFormMutationFinding(findings, mutatedForms);

  // 2b & 3. Sensitive GET method and unexpected cross-domain submission of sensitive fields
  addCrossDomainAndGetFindings(findings, forms, urlInfo);

  // 4. Multiple conflicting submit destinations (`formaction` overrides) on sensitive forms
  const sensitiveMultiDest = multipleDestForms.filter((f) => f.sensitiveFields.length > 0);
  if (sensitiveMultiDest.length > 0) {
    findings.push({
      id: 'form-multiple-submit-destinations',
      category: 'formDataSharing',
      severity: 'medium',
      evidenceType: 'heuristic_warning',
      title: `Sensitive form has multiple submit destinations (${sensitiveMultiDest.length})`,
      description: `A form containing sensitive fields defines alternate submit button destinations via formaction attributes.`,
      whyItMatters:
        'Alternate formaction buttons can send submitted inputs to a different destination than the form’s primary action URL.',
      recommendation:
        'Inspect the Form Submission Destinations table before clicking any submit button.',
      source: 'Local Form Destination Inspector',
    });
  }

  // 5. Recognized payment processor note (reassuring informational context)
  const recognizedPaymentForms = forms.filter(
    (f) => f.isCrossDomain && f.isRecognizedPaymentProcessor
  );
  if (recognizedPaymentForms.length > 0 || hasPaymentIframe) {
    const names = Array.from(
      new Set([
        ...recognizedPaymentForms
          .map((f) => f.paymentProcessorName)
          .filter((x): x is string => Boolean(x)),
        ...paymentIframeProviders,
      ])
    );
    findings.push({
      id: 'form-recognized-payment-provider',
      category: 'formDataSharing',
      severity: 'info',
      evidenceType: 'informational',
      isPositive: true,
      title: `Recognized payment provider detected (${names.join(', ')})`,
      description: `Payment handling uses ${names.join(', ')}, a recognized payment processor over HTTPS that isolates card details from the merchant’s own server.`,
      whyItMatters:
        'Hosted payment fields and recognized processors reduce exposure of card numbers, though you should still verify the merchant’s legitimacy.',
      recommendation:
        'Ensure the merchant website itself is trustworthy before completing payment.',
      source: 'Local Form Destination Inspector',
    });
  }

  // 6. File upload awareness
  if (hasFileUploadField) {
    const crossDomainUpload = forms.some(
      (f) => f.hasFileUpload && f.isCrossDomain && !f.isRecognizedPaymentProcessor
    );
    if (!crossDomainUpload) {
      findings.push({
        id: 'form-file-upload-present',
        category: 'formDataSharing',
        severity: 'info',
        evidenceType: 'informational',
        title: 'File upload form detected on this page',
        description:
          'This page allows file uploads. Verify the website’s trustworthiness before uploading sensitive documents (IDs, tax forms, financial records).',
        whyItMatters: 'Uploaded documents cannot be recalled once transmitted to a remote server.',
        recommendation:
          'Check the domain reputation and privacy policy before uploading confidential files.',
        source: 'Local Form Structure Inspector',
      });
    }
  }

  return {
    totalForms: forms.length,
    sensitiveFormCount: sensitiveForms.length,
    hasPasswordField,
    hasPaymentField,
    hasPaymentIframe,
    paymentIframeProviders,
    hasEmailField,
    hasPhoneField,
    hasAddressField,
    hasPersonalIdField,
    hasFileUploadField,
    crossDomainFormCount: crossDomainForms.length,
    insecureFormCount: insecureForms.length,
    mutatedFormCount: mutatedForms.length,
    multipleDestinationFormCount: multipleDestForms.length,
    forms,
    findings,
  };
}
