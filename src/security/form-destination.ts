import {
  VERIFIED_PAYMENT_DEDICATED_DOMAINS,
  VERIFIED_PAYMENT_EXACT_HOSTS,
} from '@/shared/constants';
import { extractRegistrableDomainFast, isLocalhostHostFast } from '@/shared/domain-utils';
import type { DetectedForm, SensitiveFieldType } from '@/shared/types';

export type FormReasonKey =
  | 'formReasonPayment'
  | 'formReasonExternalHigh'
  | 'formReasonExternalCaution'
  | 'formReasonHttpSensitive'
  | 'formReasonHttpGeneral'
  | 'formReasonGetSensitive'
  | 'formReasonMutated'
  | 'formReasonMutatedPrev'
  | 'formReasonJsAction'
  | 'formReasonAltHttp'
  | 'formReasonAltExternalHigh'
  | 'formReasonAltExternalCaution'
  | 'formReasonMultiSubmit';

export type FormReasonLocalizer = (
  key: FormReasonKey,
  params?: Record<string, string | number>
) => string;

export type SensitiveFieldLocalizer = (field: SensitiveFieldType) => string;

function defaultReasonLocalizer(
  key: FormReasonKey,
  params: Record<string, string | number> = {}
): string {
  switch (key) {
    case 'formReasonPayment':
      return `Submits payment fields over HTTPS to recognized payment processor ${params.provider} (${params.domain}).`;
    case 'formReasonExternalHigh':
      return `Submits sensitive fields (${params.fields}) to an external domain ("${params.actionDomain}") that does not match the current site ("${params.pageDomain}").`;
    case 'formReasonExternalCaution':
      return `Submits form data to a different domain ("${params.actionDomain}").`;
    case 'formReasonHttpSensitive':
      return 'Submits sensitive form fields over an unencrypted HTTP connection.';
    case 'formReasonHttpGeneral':
      return 'Form destination uses unencrypted HTTP.';
    case 'formReasonGetSensitive':
      return 'Form uses HTTP GET with sensitive fields, which exposes entered credentials or payment data in the URL query string and browser history.';
    case 'formReasonMutated':
      return 'Form destination changed dynamically after page load.';
    case 'formReasonMutatedPrev':
      return `Form destination changed dynamically after page load (was ${params.prev}).`;
    case 'formReasonJsAction':
      return 'Form uses a javascript: action attribute alongside sensitive fields.';
    case 'formReasonAltHttp':
      return `An alternate submit button targets unencrypted HTTP ("${params.url}").`;
    case 'formReasonAltExternalHigh':
      return `An alternate submit button sends sensitive fields externally to "${params.domain}".`;
    case 'formReasonAltExternalCaution':
      return `An alternate submit button targets external domain "${params.domain}".`;
    case 'formReasonMultiSubmit':
      return `Form defines ${params.count} distinct submit destinations via formaction overrides.`;
  }
}

function defaultFieldLocalizer(field: SensitiveFieldType): string {
  return field.replaceAll('_', ' ');
}

const RISK_RANK: Record<DetectedForm['riskLevel'], number> = {
  safe: 0,
  caution: 1,
  high: 2,
};

export function elevateRisk(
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
export function canTrustCrossDomainPaymentProcessor(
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
  localizeReason: FormReasonLocalizer;
  localizeField: SensitiveFieldLocalizer;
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
    localizeReason,
    localizeField,
  } = params;
  let { riskLevel } = params;

  if (!isCrossDomain) return riskLevel;
  if (isRecognizedPaymentProcessor) {
    riskReasons.push(
      localizeReason('formReasonPayment', {
        provider: paymentProcessorName ?? '',
        domain: actionDomain,
      })
    );
    return riskLevel;
  }
  if (hasHighSensitivity) {
    riskLevel = elevateRisk(riskLevel, 'high');
    riskReasons.push(
      localizeReason('formReasonExternalHigh', {
        fields: sensitiveFields.map(localizeField).join(', '),
        actionDomain,
        pageDomain: pageRegDomain,
      })
    );
  } else if (sensitiveFields.length > 0) {
    riskLevel = elevateRisk(riskLevel, 'caution');
    riskReasons.push(localizeReason('formReasonExternalCaution', { actionDomain }));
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
  localizeReason: FormReasonLocalizer;
  localizeField: SensitiveFieldLocalizer;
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
    localizeReason,
    localizeField,
  } = params;

  const riskReasons: string[] = [];
  let riskLevel: DetectedForm['riskLevel'] = 'safe';

  if (isInsecureHttpSubmission && sensitiveFields.length > 0) {
    riskLevel = elevateRisk(riskLevel, 'high');
    riskReasons.push(localizeReason('formReasonHttpSensitive'));
  } else if (isInsecureHttpSubmission) {
    riskLevel = elevateRisk(riskLevel, 'caution');
    riskReasons.push(localizeReason('formReasonHttpGeneral'));
  }

  const hasCredentialOrPayment =
    sensitiveFields.includes('password') ||
    sensitiveFields.includes('payment_card') ||
    sensitiveFields.includes('personal_id');
  if (method.toUpperCase() === 'GET' && hasCredentialOrPayment) {
    riskLevel = elevateRisk(riskLevel, 'high');
    riskReasons.push(localizeReason('formReasonGetSensitive'));
  }

  if (destinationMutated) {
    const isRiskyMutation = isCrossDomain || isInsecureHttpSubmission;
    riskLevel = elevateRisk(riskLevel, isRiskyMutation && hasHighSensitivity ? 'high' : 'caution');
    riskReasons.push(
      previousActionUrl
        ? localizeReason('formReasonMutatedPrev', { prev: previousActionUrl })
        : localizeReason('formReasonMutated')
    );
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
    localizeReason,
    localizeField,
  });

  if (isJavascriptAction && hasHighSensitivity) {
    riskLevel = elevateRisk(riskLevel, 'caution');
    riskReasons.push(localizeReason('formReasonJsAction'));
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
  riskReasons: string[],
  localizeReason: FormReasonLocalizer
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
    riskReasons.push(localizeReason('formReasonAltHttp', { url: altClean }));
  }

  const altUntrustedCrossDomain = altCrossDomain && !altTrustedPay;
  if (altUntrustedCrossDomain && hasHighSensitivity) {
    elevatedRisk = elevateRisk(elevatedRisk ?? 'safe', 'high');
    riskReasons.push(localizeReason('formReasonAltExternalHigh', { domain: altDomain }));
  } else if (altUntrustedCrossDomain && sensitiveFields.length > 0) {
    elevatedRisk = elevateRisk(elevatedRisk ?? 'safe', 'caution');
    riskReasons.push(localizeReason('formReasonAltExternalCaution', { domain: altDomain }));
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
  localizeReason: FormReasonLocalizer;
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
    localizeReason,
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
      riskReasons,
      localizeReason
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
 * Strictly kept free of `@/i18n` so content scripts can import it safely without pulling
 * full locale bundles or settings key names into `dist/content.js`.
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
  localizeReason?: FormReasonLocalizer;
  localizeField?: SensitiveFieldLocalizer;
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
    localizeReason = defaultReasonLocalizer,
    localizeField = defaultFieldLocalizer,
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
    localizeReason,
    localizeField,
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
    localizeReason,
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
      localizeReason('formReasonMultiSubmit', { count: alternateDestinations.length + 1 })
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
