import { t } from '@/i18n';
import {
  canTrustCrossDomainPaymentProcessor,
  elevateRisk,
  evaluateFormDestination,
  identifyPaymentProcessor,
  type FormReasonKey,
} from '@/security/form-destination';
import { extractRegistrableDomainFast } from '@/shared/domain-utils';
import type {
  DetectedForm,
  FormAnalysisReport,
  NormalizedUrlInfo,
  SecurityFinding,
  SensitiveFieldType,
} from '@/shared/types';

export { evaluateFormDestination, identifyPaymentProcessor } from '@/security/form-destination';

function localizeSensitiveField(field: SensitiveFieldType): string {
  switch (field) {
    case 'password':
      return t('report.fieldPassword');
    case 'payment_card':
      return t('report.fieldPaymentCard');
    case 'email':
      return t('report.fieldEmail');
    case 'phone':
      return t('report.fieldPhone');
    case 'address':
      return t('report.fieldAddress');
    case 'personal_id':
      return t('report.fieldPersonalId');
    case 'file_upload':
      return t('report.fieldFileUpload');
  }
}

function formatSensitiveFields(fields: SensitiveFieldType[]): string {
  return fields.map(localizeSensitiveField).join(', ');
}

function localizeFormReason(key: FormReasonKey, params?: Record<string, string | number>): string {
  return t(`signals.${key}`, params);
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
  return form.actionDomain || t('report.externalDomain');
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
    localizeReason: localizeFormReason,
    localizeField: localizeSensitiveField,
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
      title: t('findings.formHttpSensitiveTitle'),
      description: t('findings.formHttpSensitiveDesc', {
        fields: formatSensitiveFields(insecureCriticalForm.sensitiveFields),
        url: insecureCriticalForm.actionUrl,
      }),
      whyItMatters: t('findings.formHttpSensitiveWhy'),
      recommendation: t('findings.formHttpSensitiveRec'),
      source: 'Local Form Destination Inspector',
    });
  } else if (!urlInfo.isHttps && !urlInfo.isLocalhost && (hasPasswordField || hasPaymentField)) {
    findings.push({
      id: 'form-sensitive-on-http-page',
      category: 'formDataSharing',
      severity: 'critical',
      evidenceType: 'confirmed_threat',
      title: t('findings.formSensitiveOnHttpTitle'),
      description: t('findings.formSensitiveOnHttpDesc'),
      whyItMatters: t('findings.formSensitiveOnHttpWhy'),
      recommendation: t('findings.formSensitiveOnHttpRec'),
      source: 'Local Form Destination Inspector',
    });
  } else if (insecureForms.length > 0) {
    const firstInsecure = insecureForms[0];
    findings.push({
      id: 'form-insecure-http-general',
      category: 'formDataSharing',
      severity: 'medium',
      evidenceType: 'heuristic_warning',
      title: t('findings.formHttpGeneralTitle', { count: insecureForms.length }),
      description: t('findings.formHttpGeneralDesc', {
        url: firstInsecure?.actionUrl ?? 'HTTP',
      }),
      whyItMatters: t('findings.formHttpGeneralWhy'),
      recommendation: t('findings.formHttpGeneralRec'),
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
      title: t('findings.formGetSensitiveTitle'),
      description: t('findings.formGetSensitiveDesc', {
        fields: formatSensitiveFields(sensitiveGetForm.sensitiveFields),
      }),
      whyItMatters: t('findings.formGetSensitiveWhy'),
      recommendation: t('findings.formGetSensitiveRec'),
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
      title: t('findings.formCrossDomainTitle', { domain: externalDomain }),
      description: t('findings.formCrossDomainDesc', {
        fields: formatSensitiveFields(sample.sensitiveFields),
        domain: externalDomain,
        pageDomain: urlInfo.registrableDomain,
      }),
      whyItMatters: t('findings.formCrossDomainWhy'),
      recommendation: t('findings.formCrossDomainRec'),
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
  let mutationSeverity: SecurityFinding['severity'] = 'low';
  if (isRisky) {
    mutationSeverity = mutatedSensitive ? 'critical' : 'high';
  }
  findings.push({
    id: 'form-destination-mutated',
    category: 'formDataSharing',
    severity: mutationSeverity,
    evidenceType: isRisky ? 'heuristic_warning' : 'informational',
    title: isRisky ? t('findings.formMutatedRiskyTitle') : t('findings.formMutatedSafeTitle'),
    description: firstMutated.previousActionUrl
      ? t('findings.formMutatedDescOrig', {
          url: firstMutated.actionUrl,
          orig: firstMutated.previousActionUrl,
        })
      : t('findings.formMutatedDesc', { url: firstMutated.actionUrl }),
    whyItMatters: isRisky ? t('findings.formMutatedRiskyWhy') : t('findings.formMutatedSafeWhy'),
    recommendation: t('findings.formMutatedRec'),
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
      title: t('findings.formMultiDestTitle', { count: sensitiveMultiDest.length }),
      description: t('findings.formMultiDestDesc'),
      whyItMatters: t('findings.formMultiDestWhy'),
      recommendation: t('findings.formMultiDestRec'),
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
    ).join(', ');
    findings.push({
      id: 'form-recognized-payment-provider',
      category: 'formDataSharing',
      severity: 'info',
      evidenceType: 'informational',
      isPositive: true,
      title: t('findings.formPaymentProviderTitle', { names }),
      description: t('findings.formPaymentProviderDesc', { names }),
      whyItMatters: t('findings.formPaymentProviderWhy'),
      recommendation: t('findings.formPaymentProviderRec'),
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
        title: t('findings.formFileUploadTitle'),
        description: t('findings.formFileUploadDesc'),
        whyItMatters: t('findings.formFileUploadWhy'),
        recommendation: t('findings.formFileUploadRec'),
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
