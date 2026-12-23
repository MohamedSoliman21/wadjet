import { evaluateFormDestination, identifyPaymentProcessor } from '@/security/form-destination';
import type { DetectedForm, SensitiveFieldType } from '@/shared/types';

interface RecordedFormAction {
  rawAction: string;
  explicitBaseHref: string;
  resolvedAction: string;
}

/**
 * Tracks original action URLs seen for each form element so post-load script
 * tampering (e.g., checkout skimming / form hijacking) can be detected locally.
 */
const initialFormActionMap = new WeakMap<HTMLFormElement, RecordedFormAction>();

const MAX_FORMS_SCANNED = 50;
const MAX_CONTROLS_PER_FORM = 250;
const MAX_ORPHAN_CONTROLS = 400;

const PAYMENT_AUTOCOMPLETE_TOKENS = new Set([
  'cc-number',
  'cc-csc',
  'cc-exp',
  'cc-exp-month',
  'cc-exp-year',
  'cc-name',
  'cc-type',
]);

const ADDRESS_AUTOCOMPLETE_TOKENS = new Set([
  'street-address',
  'address-line1',
  'address-line2',
  'postal-code',
  'shipping',
  'billing',
]);

const PASSWORD_ATTR_PATTERNS = [
  /\b(?:password|passwd|passcode|passphrase|pwd|otp|2fa|mfa)\b/i,
  /\b(?:pin[-_ ]?code|one[-_ ]?time|security[-_ ]?code)\b/i,
];
const PAYMENT_ATTR_PATTERNS = [
  /card[-_ ]?(?:num|no|number|holder|exp)|credit[-_ ]?card/i,
  /\b(?:cvv|cvc|csc|iban|pan)\b|routing[-_ ]?number|account[-_ ]?number/i,
];
const EMAIL_ATTR_REGEX = /(?:e-?mail|email[-_ ]?addr)/i;
const PHONE_ATTR_REGEX = /\b(?:phone|mobile|tel(?:ephone)?|cell(?:phone)?)\b/i;
const ADDRESS_ATTR_REGEX =
  /(?:street|address|postal|zip[-_ ]?code|billing[-_ ]?addr|shipping[-_ ]?addr)/i;
const PERSONAL_ID_ATTR_PATTERNS = [
  /\bssn\b|social[-_ ]?sec|passport|national[-_ ]?id/i,
  /tax[-_ ]?id|driver[-_ ]?licen|date[-_ ]?of[-_ ]?birth|\bdob\b/i,
];

const IGNORED_INPUT_TYPES = new Set([
  'hidden',
  'submit',
  'button',
  'reset',
  'image',
  'checkbox',
  'radio',
]);

function getExplicitBaseHref(doc: Document | undefined): string {
  return doc?.querySelector?.('base[href]')?.getAttribute('href')?.trim() ?? '';
}

/**
 * Resolves the effective document base URL honoring any `<base href="...">` element
 * while staying safe in test environments where `document.location` may be `about:blank`.
 */
export function resolveDocumentBaseUrl(doc: Document | undefined, pageUrl: string): string {
  const baseHref = getExplicitBaseHref(doc);
  if (!baseHref) return pageUrl;
  try {
    const resolved = new URL(baseHref, pageUrl);
    if (resolved.protocol === 'http:' || resolved.protocol === 'https:') {
      return resolved.href;
    }
  } catch {
    // Ignore malformed base href
  }
  return pageUrl;
}

function resolveActionForComparison(rawAction: string, baseUrl: string): string {
  const trimmed = rawAction.trim();
  if (/^javascript:/i.test(trimmed)) return trimmed;
  try {
    const resolved = new URL(trimmed || baseUrl, baseUrl);
    return resolved.origin + resolved.pathname;
  } catch {
    return trimmed;
  }
}

/**
 * Records a form's initial resolved `action` destination once when first observed in the DOM.
 */
export function recordInitialFormAction(
  form: HTMLFormElement,
  pageUrl?: string,
  doc?: Document
): void {
  if (!initialFormActionMap.has(form)) {
    const effectiveDoc = doc ?? form.ownerDocument ?? undefined;
    const effectivePageUrl = pageUrl || effectiveDoc?.location?.href || '';
    const baseUrl = resolveDocumentBaseUrl(effectiveDoc, effectivePageUrl);
    const rawAction = (form.getAttribute('action') ?? '').trim();
    const explicitBaseHref = getExplicitBaseHref(effectiveDoc);
    const resolvedAction =
      baseUrl.startsWith('http://') || baseUrl.startsWith('https://')
        ? resolveActionForComparison(rawAction, baseUrl)
        : rawAction;
    initialFormActionMap.set(form, { rawAction, explicitBaseHref, resolvedAction });
  }
}

/**
 * Records initial `action` attributes for all forms currently present in the document.
 */
export function recordInitialFormActions(doc: Document, pageUrl?: string): void {
  const forms = doc.querySelectorAll('form');
  const limit = Math.min(forms.length, MAX_FORMS_SCANNED);
  for (let i = 0; i < limit; i++) {
    const form = forms[i];
    if (form) recordInitialFormAction(form as HTMLFormElement, pageUrl, doc);
  }
}

function classifyByAutocomplete(autocomplete: string): SensitiveFieldType | null {
  const acTokens = autocomplete.split(/\s+/).filter(Boolean);
  if (acTokens.includes('current-password') || acTokens.includes('new-password')) {
    return 'password';
  }
  if (acTokens.some((t) => PAYMENT_AUTOCOMPLETE_TOKENS.has(t))) {
    return 'payment_card';
  }
  if (acTokens.includes('email')) return 'email';
  if (acTokens.includes('tel') || acTokens.includes('tel-national')) {
    return 'phone';
  }
  if (acTokens.some((t) => ADDRESS_AUTOCOMPLETE_TOKENS.has(t))) {
    return 'address';
  }
  if (acTokens.includes('bday')) return 'personal_id';
  return null;
}

function classifyByDescriptor(descriptor: string): SensitiveFieldType | null {
  if (PASSWORD_ATTR_PATTERNS.some((re) => re.test(descriptor))) return 'password';
  if (PAYMENT_ATTR_PATTERNS.some((re) => re.test(descriptor))) return 'payment_card';
  if (PERSONAL_ID_ATTR_PATTERNS.some((re) => re.test(descriptor))) return 'personal_id';
  if (EMAIL_ATTR_REGEX.test(descriptor)) return 'email';
  if (PHONE_ATTR_REGEX.test(descriptor)) return 'phone';
  if (ADDRESS_ATTR_REGEX.test(descriptor)) return 'address';
  return null;
}

function getAssociatedLabelText(el: Element): string {
  const parts: string[] = [];
  const parentLabel = el.closest?.('label');
  if (parentLabel?.textContent) {
    parts.push(parentLabel.textContent.slice(0, 120));
  }
  const id = el.getAttribute('id')?.trim();
  const doc = el.ownerDocument;
  if (id && id.length <= 128 && doc) {
    const escapedId = id.replace(/["\\\n\r]/g, String.raw`\$&`);
    try {
      const explicitLabel = doc.querySelector(`label[for="${escapedId}"]`);
      if (explicitLabel?.textContent) {
        parts.push(explicitLabel.textContent.slice(0, 120));
      }
    } catch {
      // Ignore invalid selector edge cases
    }
  }
  const labelledBy = el.getAttribute('aria-labelledby')?.trim();
  if (labelledBy && doc) {
    for (const refId of labelledBy.split(/\s+/).slice(0, 3)) {
      const refEl = doc.getElementById(refId);
      if (refEl?.textContent) {
        parts.push(refEl.textContent.slice(0, 120));
      }
    }
  }
  return parts.join(' ');
}

/**
 * Classifies a form control strictly by its structural DOM attributes.
 *
 * PRIVACY INVARIANT:
 * This function NEVER accesses `element.value`, `element.defaultValue`,
 * `element.files`, or user-entered text. Only structural attributes are read.
 */
export function classifyControlMetadata(el: Element): SensitiveFieldType | null {
  const tag = el.tagName.toLowerCase();
  if (tag !== 'input' && tag !== 'textarea' && tag !== 'select') {
    return null;
  }

  const inputType = (el.getAttribute('type') ?? 'text').toLowerCase().trim();
  if (IGNORED_INPUT_TYPES.has(inputType)) {
    return null;
  }

  if (inputType === 'password') return 'password';
  if (inputType === 'file') return 'file_upload';

  const autocomplete = (el.getAttribute('autocomplete') ?? '').toLowerCase();
  const acKind = classifyByAutocomplete(autocomplete);
  if (acKind) return acKind;

  if (inputType === 'email') return 'email';
  if (inputType === 'tel') return 'phone';

  const descriptor = [
    el.getAttribute('name') ?? '',
    el.getAttribute('id') ?? '',
    el.getAttribute('placeholder') ?? '',
    el.getAttribute('aria-label') ?? '',
    getAssociatedLabelText(el),
  ].join(' ');

  return classifyByDescriptor(descriptor);
}

interface ExternalFormIndex {
  controlsByFormId: Map<string, Element[]>;
  actionButtonsByFormId: Map<string, Element[]>;
}

function appendBoundedToMap(
  map: Map<string, Element[]>,
  key: string,
  el: Element,
  maxLen: number
): void {
  const list = map.get(key);
  if (!list) {
    map.set(key, [el]);
    return;
  }
  if (list.length < maxLen) {
    list.push(el);
  }
}

function buildExternalFormIndex(doc: Document): ExternalFormIndex {
  const controlsByFormId = new Map<string, Element[]>();
  const actionButtonsByFormId = new Map<string, Element[]>();
  const linked = doc.querySelectorAll('input[form], textarea[form], select[form], button[form]');
  const limit = Math.min(linked.length, MAX_ORPHAN_CONTROLS);

  for (let i = 0; i < limit; i++) {
    const el = linked[i];
    const targetId = el?.getAttribute('form');
    if (!el || !targetId || targetId.length > 128) continue;

    const tag = el.tagName.toLowerCase();
    if (tag === 'input' || tag === 'textarea' || tag === 'select') {
      appendBoundedToMap(controlsByFormId, targetId, el, MAX_CONTROLS_PER_FORM);
    }
    if ((tag === 'button' || tag === 'input') && el.hasAttribute('formaction')) {
      appendBoundedToMap(actionButtonsByFormId, targetId, el, 20);
    }
  }

  return { controlsByFormId, actionButtonsByFormId };
}

function collectExternalControlsById(
  formIdAttr: string,
  addControl: (el: Element) => void,
  doc?: Document,
  externalIndex?: ExternalFormIndex
): void {
  if (externalIndex) {
    const indexed = externalIndex.controlsByFormId.get(formIdAttr);
    if (indexed) {
      for (const el of indexed) addControl(el);
    }
    return;
  }
  if (!doc) return;
  const escapedId = formIdAttr.replace(/["\\\n\r]/g, String.raw`\$&`);
  try {
    const linked = doc.querySelectorAll(
      `input[form="${escapedId}"], textarea[form="${escapedId}"], select[form="${escapedId}"]`
    );
    for (const el of linked) addControl(el);
  } catch {
    // Ignore invalid selector edge cases
  }
}

function collectAssociatedControls(
  form: HTMLFormElement,
  doc?: Document,
  externalIndex?: ExternalFormIndex
): Element[] {
  const seen = new Set<Element>();
  const controls: Element[] = [];

  const addControl = (el: Element) => {
    if (seen.has(el) || controls.length >= MAX_CONTROLS_PER_FORM) return;
    seen.add(el);
    controls.push(el);
  };

  // 1. Standard descendant controls
  for (const el of form.querySelectorAll('input, textarea, select')) {
    addControl(el);
  }

  // 2. HTML5 external form controls via prototype-safe form.elements getter or [form="id"]
  const elementsGetter = Object.getOwnPropertyDescriptor(
    HTMLFormElement.prototype,
    'elements'
  )?.get;
  const formElements = (elementsGetter ? elementsGetter.call(form) : form.elements) as
    HTMLFormControlsCollection | undefined;
  if (formElements && typeof formElements.length === 'number') {
    for (let i = 0; i < formElements.length && controls.length < MAX_CONTROLS_PER_FORM; i++) {
      const el = formElements[i];
      if (el) addControl(el);
    }
  }

  const formIdAttr = form.getAttribute('id');
  if (formIdAttr && formIdAttr.length <= 128) {
    collectExternalControlsById(formIdAttr, addControl, doc, externalIndex);
  }

  return controls;
}

function addFormActionFromElements(
  elements: Iterable<Element>,
  primaryRaw: string,
  altActions: Set<string>
): void {
  for (const btn of elements) {
    const alt = btn.getAttribute('formaction')?.trim();
    if (alt && alt !== primaryRaw) {
      altActions.add(alt);
    }
  }
}

function collectExternalActionOverrides(
  formIdAttr: string,
  primaryRaw: string,
  altActions: Set<string>,
  doc?: Document,
  externalIndex?: ExternalFormIndex
): void {
  if (externalIndex) {
    const externalBtns = externalIndex.actionButtonsByFormId.get(formIdAttr);
    if (externalBtns) {
      addFormActionFromElements(externalBtns, primaryRaw, altActions);
    }
    return;
  }
  if (!doc) return;
  const escapedId = formIdAttr.replace(/["\\\n\r]/g, String.raw`\$&`);
  try {
    const externalBtns = doc.querySelectorAll(
      `button[form="${escapedId}"][formaction], input[form="${escapedId}"][formaction]`
    );
    addFormActionFromElements(externalBtns, primaryRaw, altActions);
  } catch {
    // Ignore invalid selector edge cases
  }
}

function collectFormActionOverrides(
  form: HTMLFormElement,
  doc?: Document,
  externalIndex?: ExternalFormIndex
): string[] {
  const altActions = new Set<string>();
  const primaryRaw = (form.getAttribute('action') ?? '').trim();

  addFormActionFromElements(
    form.querySelectorAll('button[formaction], input[formaction]'),
    primaryRaw,
    altActions
  );

  const formIdAttr = form.getAttribute('id');
  if (formIdAttr && formIdAttr.length <= 128) {
    collectExternalActionOverrides(formIdAttr, primaryRaw, altActions, doc, externalIndex);
  }

  return Array.from(altActions).slice(0, 10);
}

/**
 * Inspects a single HTMLFormElement strictly by structure & destination metadata.
 * NEVER reads `.value`, `.defaultValue`, `.files`, or `FormData`.
 */
export function inspectFormElement(
  form: HTMLFormElement,
  pageUrl: string,
  index: number,
  overrideFormAction?: string | null,
  doc?: Document,
  overrideFormMethod?: string | null,
  externalIndex?: ExternalFormIndex
): DetectedForm {
  const effectiveDoc = doc ?? form.ownerDocument ?? undefined;
  const baseUrl = resolveDocumentBaseUrl(effectiveDoc, pageUrl);
  const formAttrAction = (form.getAttribute('action') ?? '').trim();
  const rawAction = (overrideFormAction ?? formAttrAction).trim();
  const explicitBaseHref = getExplicitBaseHref(effectiveDoc);
  const currentResolved = resolveActionForComparison(rawAction, baseUrl);

  const recordedInitial = initialFormActionMap.get(form);
  let destinationMutated = false;
  let previousActionUrl: string | undefined;

  if (recordedInitial === undefined) {
    initialFormActionMap.set(form, {
      rawAction: formAttrAction,
      explicitBaseHref,
      resolvedAction: resolveActionForComparison(formAttrAction, baseUrl),
    });
  } else if (overrideFormAction === undefined) {
    const attrOrBaseChanged =
      recordedInitial.rawAction !== formAttrAction ||
      recordedInitial.explicitBaseHref !== explicitBaseHref;
    if (attrOrBaseChanged && recordedInitial.resolvedAction !== currentResolved) {
      destinationMutated = true;
      previousActionUrl = recordedInitial.resolvedAction || pageUrl;
    }
  }

  const fieldsSet = new Set<SensitiveFieldType>();
  const controls = collectAssociatedControls(form, effectiveDoc, externalIndex);
  for (const control of controls) {
    const kind = classifyControlMetadata(control);
    if (kind) fieldsSet.add(kind);
  }

  const rawMethod = (overrideFormMethod ?? form.getAttribute('method') ?? 'GET').trim();
  const method = (rawMethod || 'GET').toUpperCase();
  const enctype =
    form.getAttribute('enctype') ??
    (fieldsSet.has('file_upload') ? 'multipart/form-data' : 'application/x-www-form-urlencoded');

  const formId = form.getAttribute('id') || form.getAttribute('name') || `form-${index + 1}`;
  const alternateActions =
    overrideFormAction === undefined
      ? collectFormActionOverrides(form, effectiveDoc, externalIndex)
      : [];

  return evaluateFormDestination({
    formId,
    pageUrl,
    baseUrl,
    rawAction,
    method,
    enctype,
    sensitiveFields: Array.from(fieldsSet),
    destinationMutated,
    previousActionUrl,
    alternateRawActions: alternateActions,
  });
}

function collectOrphanSensitiveFields(
  doc: Document,
  linkedFormIds: Set<string>
): Set<SensitiveFieldType> {
  const orphanSensitiveFields = new Set<SensitiveFieldType>();
  const allControls = doc.querySelectorAll('input, textarea, select');
  const limit = Math.min(allControls.length, MAX_ORPHAN_CONTROLS);
  for (let i = 0; i < limit; i++) {
    const control = allControls[i];
    if (!control || control.closest('form')) continue;
    const linkedFormAttr = control.getAttribute('form');
    if (linkedFormAttr && linkedFormIds.has(linkedFormAttr)) continue;
    const kind = classifyControlMetadata(control);
    if (kind) orphanSensitiveFields.add(kind);
  }
  return orphanSensitiveFields;
}

function collectPaymentIframeProviders(doc: Document, pageUrl: string): string[] {
  const paymentProviders = new Set<string>();
  const baseUrl = resolveDocumentBaseUrl(doc, pageUrl);
  const iframes = doc.querySelectorAll('iframe[src]');
  const iframeLimit = Math.min(iframes.length, 100);
  for (let i = 0; i < iframeLimit; i++) {
    const src = iframes[i]?.getAttribute('src');
    if (!src) continue;
    try {
      const parsed = new URL(src, baseUrl);
      if (parsed.protocol !== 'https:') continue;
      const provider = identifyPaymentProcessor(parsed.hostname);
      if (provider) paymentProviders.add(provider);
    } catch {
      // Ignore malformed src
    }
  }
  return Array.from(paymentProviders);
}

/**
 * Scans all forms, standalone sensitive inputs (SPA forms without <form> tags),
 * and hosted payment iframes on the document.
 *
 * Strictly zero access to input `.value` or `.files` properties.
 */
export function analyzeDocumentForms(
  doc: Document,
  pageUrl: string
): {
  forms: DetectedForm[];
  paymentIframeProviders: string[];
} {
  const detectedForms: DetectedForm[] = [];
  const formNodes = doc.querySelectorAll('form');
  const formCount = Math.min(formNodes.length, MAX_FORMS_SCANNED);
  const linkedFormIds = new Set<string>();
  const externalIndex = formCount > 0 ? buildExternalFormIndex(doc) : undefined;

  for (let idx = 0; idx < formCount; idx++) {
    const form = formNodes[idx] as HTMLFormElement;
    const idAttr = form.getAttribute('id');
    if (idAttr) linkedFormIds.add(idAttr);
    const primary = inspectFormElement(
      form,
      pageUrl,
      idx,
      undefined,
      doc,
      undefined,
      externalIndex
    );
    detectedForms.push(primary);
  }

  // Detect standalone SPA inputs outside <form> tags (excluding controls linked via form="id")
  const orphanSensitiveFields = collectOrphanSensitiveFields(doc, linkedFormIds);
  if (orphanSensitiveFields.size > 0) {
    detectedForms.push(
      evaluateFormDestination({
        formId: 'spa-standalone-inputs',
        pageUrl,
        rawAction: '',
        method: 'POST',
        enctype: orphanSensitiveFields.has('file_upload')
          ? 'multipart/form-data'
          : 'application/json',
        sensitiveFields: Array.from(orphanSensitiveFields),
      })
    );
  }

  return {
    forms: detectedForms,
    paymentIframeProviders: collectPaymentIframeProviders(doc, pageUrl),
  };
}
