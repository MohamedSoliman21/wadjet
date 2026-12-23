import { tContent } from '@/i18n/content-i18n';
import { inspectFormElement } from '@/content/form-analyzer';
import { sanitizeDisplayText } from '@/shared/message-validation';
import type { DetectedForm } from '@/shared/types';

/**
 * Pinned user approvals: approving a submission ONLY authorizes the exact
 * (actionUrl, method) snapshot that the user reviewed — if a hostile script
 * mutates `form.action` afterwards, Wadjet re-blocks and warns again!
 */
const approvedSubmissions = new WeakMap<HTMLFormElement, { actionUrl: string; method: string }>();

const HIGH_SENSITIVITY_FIELDS = new Set(['password', 'payment_card', 'personal_id', 'file_upload']);

export interface SubmissionMonitorOptions {
  isEnabled: () => boolean;
  onWarningTriggered?: (form: DetectedForm) => void;
}

/**
 * Determines whether a form submission warrants a pre-submit confirmation warning.
 * Checks structural field presence and destination risk ONLY — NEVER inspects values!
 */
export function shouldWarnBeforeSubmit(form: DetectedForm): boolean {
  const hasHighSensitivity = form.sensitiveFields.some((f) => HIGH_SENSITIVITY_FIELDS.has(f));
  if (!hasHighSensitivity) return false;

  if (form.isInsecureHttpSubmission) return true;
  const hasCredentialOrPayment =
    form.sensitiveFields.includes('password') ||
    form.sensitiveFields.includes('payment_card') ||
    form.sensitiveFields.includes('personal_id');
  if (form.method === 'GET' && hasCredentialOrPayment) return true;
  if (form.destinationMutated && (form.isCrossDomain || form.isInsecureHttpSubmission)) return true;
  if (form.isJavascriptAction) return true;
  if (form.riskLevel === 'high') return true;
  if (form.isCrossDomain && !form.isRecognizedPaymentProcessor) return true;
  return false;
}

let activeDialogHost: HTMLElement | null = null;
let activeDialogCleanup: (() => void) | null = null;

function dismissActiveDialog(): void {
  if (activeDialogCleanup) {
    const cleanup = activeDialogCleanup;
    activeDialogCleanup = null;
    cleanup();
  } else if (activeDialogHost) {
    activeDialogHost.remove();
    activeDialogHost = null;
  }
}

/**
 * Renders an accessible closed Shadow DOM security warning dialog isolated from
 * host-page CSS/JS. Avoids static predictable IDs so hostile scripts cannot trivially target it.
 */
function showClosedShadowWarningDialog(
  form: DetectedForm,
  currentDomain: string,
  onCancel: () => void,
  onProceed: () => void
): void {
  dismissActiveDialog();

  const previouslyFocused = document.activeElement as HTMLElement | null;

  const host = document.createElement('div');
  host.style.cssText = 'position:fixed;inset:0;z-index:2147483647;pointer-events:auto;';
  activeDialogHost = host;

  const shadow = host.attachShadow({ mode: 'closed' });

  const style = document.createElement('style');
  style.textContent = `
    .backdrop {
      position: fixed;
      inset: 0;
      background: rgba(7, 12, 24, 0.84);
      backdrop-filter: blur(4px);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 16px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      color: #f1f5f9;
    }
    .card {
      width: 100%;
      max-width: 490px;
      background: #0f172a;
      border: 1px solid rgba(239, 68, 68, 0.55);
      border-radius: 16px;
      box-shadow: 0 24px 60px rgba(0, 0, 0, 0.65);
      overflow: hidden;
    }
    .header {
      background: linear-gradient(135deg, rgba(127, 29, 29, 0.55), rgba(15, 23, 42, 0.92));
      padding: 18px 22px;
      border-bottom: 1px solid rgba(239, 68, 68, 0.3);
      display: flex;
      align-items: center;
      gap: 12px;
    }
    .badge {
      background: rgba(239, 68, 68, 0.2);
      color: #fca5a5;
      border: 1px solid rgba(239, 68, 68, 0.5);
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      padding: 3px 8px;
      border-radius: 999px;
      margin-bottom: 4px;
      display: inline-block;
    }
    .title {
      margin: 0;
      font-size: 17px;
      font-weight: 700;
      color: #ffffff;
    }
    .body {
      padding: 20px 22px;
      font-size: 13.5px;
      line-height: 1.55;
      color: #cbd5e1;
    }
    .detail-box {
      background: #162036;
      border: 1px solid #263554;
      border-radius: 10px;
      padding: 12px 14px;
      margin: 14px 0;
      font-size: 12.5px;
    }
    .detail-row {
      display: flex;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 6px;
    }
    .detail-row:last-child { margin-bottom: 0; }
    .label { color: #94a3b8; }
    .value { color: #f8fafc; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; word-break: break-all; text-align: right; }
    .reason-list {
      margin: 10px 0 0 18px;
      padding: 0;
      color: #fecaca;
    }
    .privacy-note {
      font-size: 11.5px;
      color: #94a3b8;
      margin-top: 12px;
      padding-top: 10px;
      border-top: 1px solid #1e293b;
    }
    .actions {
      display: flex;
      gap: 10px;
      padding: 14px 22px 20px;
      justify-content: flex-end;
    }
    button {
      border-radius: 10px;
      padding: 10px 16px;
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
      border: none;
    }
    button:focus-visible {
      outline: 2px solid #34d399;
      outline-offset: 2px;
    }
    .btn-cancel {
      background: #10b981;
      color: #052e16;
    }
    .btn-cancel:hover { background: #34d399; }
    .btn-proceed {
      background: transparent;
      color: #fca5a5;
      border: 1px solid rgba(239, 68, 68, 0.45);
    }
    .btn-proceed:hover { background: rgba(239, 68, 68, 0.14); }
  `;

  const backdrop = document.createElement('div');
  backdrop.className = 'backdrop';

  const card = document.createElement('div');
  card.className = 'card';
  card.setAttribute('role', 'alertdialog');
  card.setAttribute('aria-modal', 'true');
  card.setAttribute('aria-labelledby', 'wadjet-guard-title');
  card.setAttribute('aria-describedby', 'wadjet-guard-desc');

  const header = document.createElement('div');
  header.className = 'header';
  const headerText = document.createElement('div');
  const badge = document.createElement('span');
  badge.className = 'badge';
  badge.textContent = tContent('badge');
  const title = document.createElement('h2');
  title.id = 'wadjet-guard-title';
  title.className = 'title';
  if (form.isInsecureHttpSubmission) {
    title.textContent = tContent('titleHttp');
  } else if (form.destinationMutated) {
    title.textContent = tContent('titleMutated');
  } else {
    title.textContent = tContent('titleExternal');
  }
  headerText.append(badge, title);
  header.append(headerText);

  const body = document.createElement('div');
  body.className = 'body';

  const intro = document.createElement('p');
  intro.id = 'wadjet-guard-desc';
  intro.style.margin = '0';
  intro.textContent =
    'Wadjet paused this submission because sensitive fields are targeted at a risky destination.';

  const detailBox = document.createElement('div');
  detailBox.className = 'detail-box';

  const rows: Array<[string, string]> = [
    ['Current website', sanitizeDisplayText(currentDomain, 160)],
    ['Submission destination', sanitizeDisplayText(form.actionDomain || form.actionUrl, 160)],
    ['Destination URL', sanitizeDisplayText(form.actionUrl, 240)],
    ['Sensitive field types', form.sensitiveFields.map((f) => f.replaceAll('_', ' ')).join(', ')],
  ];

  for (const [k, v] of rows) {
    const row = document.createElement('div');
    row.className = 'detail-row';
    const l = document.createElement('span');
    l.className = 'label';
    l.textContent = k;
    const val = document.createElement('span');
    val.className = 'value';
    val.textContent = v;
    row.append(l, val);
    detailBox.append(row);
  }

  const reasons = document.createElement('ul');
  reasons.className = 'reason-list';
  for (const reason of form.riskReasons) {
    const li = document.createElement('li');
    li.textContent = sanitizeDisplayText(reason, 240);
    reasons.append(li);
  }

  const privacyNote = document.createElement('div');
  privacyNote.className = 'privacy-note';
  privacyNote.textContent =
    'Privacy guarantee: Wadjet inspected only the form structure and destination URL. None of the values you typed were read, stored, or sent anywhere.';

  body.append(intro, detailBox, reasons, privacyNote);

  const actions = document.createElement('div');
  actions.className = 'actions';

  const btnProceed = document.createElement('button');
  btnProceed.type = 'button';
  btnProceed.className = 'btn-proceed';
  btnProceed.textContent = tContent('proceed');

  const btnCancel = document.createElement('button');
  btnCancel.type = 'button';
  btnCancel.className = 'btn-cancel';
  btnCancel.textContent = tContent('cancel');

  const closeDialog = () => {
    document.removeEventListener('keydown', onKeyDown, true);
    host.remove();
    if (activeDialogHost === host) {
      activeDialogHost = null;
    }
    if (activeDialogCleanup === closeDialog) {
      activeDialogCleanup = null;
    }
    previouslyFocused?.focus?.();
  };

  const onKeyDown = (e: KeyboardEvent) => {
    if (!host.isConnected) {
      closeDialog();
      return;
    }
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      closeDialog();
      onCancel();
    } else if (e.key === 'Tab') {
      const focusables = [btnProceed, btnCancel];
      const active = shadow.activeElement as HTMLElement | null;
      const idx = active ? focusables.indexOf(active as HTMLButtonElement) : -1;
      e.preventDefault();
      let nextIdx: number;
      if (e.shiftKey) {
        nextIdx = idx <= 0 ? focusables.length - 1 : idx - 1;
      } else {
        nextIdx = (idx + 1) % focusables.length;
      }
      focusables[nextIdx]?.focus();
    }
  };

  activeDialogCleanup = closeDialog;

  btnCancel.addEventListener('click', () => {
    closeDialog();
    onCancel();
  });

  btnProceed.addEventListener('click', () => {
    closeDialog();
    onProceed();
  });

  actions.append(btnProceed, btnCancel);
  card.append(header, body, actions);
  backdrop.append(card);
  shadow.append(style, backdrop);
  (document.documentElement || document.body).appendChild(host);
  document.addEventListener('keydown', onKeyDown, true);
  btnCancel.focus();
}

/**
 * Installs a capture-phase form submission guard that warns users BEFORE sensitive
 * fields (passwords, payment cards, personal IDs, file uploads) are sent to risky destinations.
 *
 * Limitations (transparently documented in docs/SECURITY_LIMITATIONS.md):
 * - Intercepts standard HTML form submissions, Enter-key submissions, button clicks
 *   (including external form="..." buttons and formaction overrides), and `form.requestSubmit()`.
 * - Per the HTML spec, direct programmatic `HTMLFormElement.prototype.submit()` and custom
 *   JS fetch()/XHR/sendBeacon exfiltration do not dispatch a DOM `submit` event in isolated worlds;
 *   static & dynamic DOM/mutation inspection still flags risky forms in real time.
 */
export function installSubmissionMonitor(
  doc: Document,
  options: SubmissionMonitorOptions
): () => void {
  let lastSubmitterFormAction: string | null = null;
  let lastSubmitterFormMethod: string | null = null;
  let lastSubmitterClearTimer: ReturnType<typeof setTimeout> | null = null;

  const clearPendingSubmitterFallback = () => {
    lastSubmitterFormAction = null;
    lastSubmitterFormMethod = null;
    if (lastSubmitterClearTimer) {
      clearTimeout(lastSubmitterClearTimer);
      lastSubmitterClearTimer = null;
    }
  };

  const handleClick = (event: Event) => {
    const target = event.target as Element | null;
    const btn = target?.closest?.('button, input[type="submit"], input[type="image"]');
    clearPendingSubmitterFallback();
    if (btn) {
      lastSubmitterFormAction = btn.getAttribute('formaction');
      lastSubmitterFormMethod = btn.getAttribute('formmethod');
      // Expire click-captured attributes after the synchronous submit tick so unrelated
      // later Enter-key submissions never inherit stale formaction/formmethod values.
      lastSubmitterClearTimer = setTimeout(clearPendingSubmitterFallback, 0);
    }
  };

  const inspectCurrentSubmission = (
    form: HTMLFormElement,
    submitter: HTMLElement | null,
    fallbackAction: string | null,
    fallbackMethod: string | null
  ): DetectedForm => {
    const liveAction = submitter?.getAttribute?.('formaction') ?? fallbackAction;
    const liveMethod = submitter?.getAttribute?.('formmethod') ?? fallbackMethod;
    return inspectFormElement(
      form,
      doc.location?.href ?? window.location.href,
      0,
      liveAction ?? undefined,
      doc,
      liveMethod ?? undefined
    );
  };

  const promptAndVerifySubmission = (
    form: HTMLFormElement,
    submitter: HTMLElement | null,
    presented: DetectedForm,
    currentDomain: string,
    fallbackAction: string | null,
    fallbackMethod: string | null
  ): void => {
    showClosedShadowWarningDialog(
      presented,
      currentDomain,
      () => {
        // User safely canceled submission
      },
      () => {
        // Re-verify LIVE actionUrl AND method right before proceeding on EVERY confirmation
        // so a hostile script mutating form.action, form.method, submitter formaction,
        // or submitter formmethod while the dialog was open can NEVER be silently authorized.
        const rechecked = inspectCurrentSubmission(form, submitter, fallbackAction, fallbackMethod);
        if (rechecked.actionUrl !== presented.actionUrl || rechecked.method !== presented.method) {
          promptAndVerifySubmission(
            form,
            submitter,
            rechecked,
            currentDomain,
            fallbackAction,
            fallbackMethod
          );
          return;
        }

        approvedSubmissions.set(form, {
          actionUrl: rechecked.actionUrl,
          method: rechecked.method,
        });
        triggerFormSubmission(form, submitter);
      }
    );
  };

  const handleSubmit = (event: SubmitEvent) => {
    if (!options.isEnabled()) return;
    const form = event.target;
    if (!(form instanceof HTMLFormElement)) return;

    const submitter = event.submitter ?? null;
    const fallbackAction = submitter ? null : lastSubmitterFormAction;
    const fallbackMethod = submitter ? null : lastSubmitterFormMethod;
    clearPendingSubmitterFallback();

    const inspected = inspectCurrentSubmission(form, submitter, fallbackAction, fallbackMethod);

    // Check pinned approval: only allow if BOTH actionUrl AND method match what the user approved
    // Keep the approval entry until bubble-phase verification completes so post-approval mutations are caught.
    const approved = approvedSubmissions.get(form);
    if (approved?.actionUrl === inspected.actionUrl && approved.method === inspected.method) {
      return;
    }

    if (!shouldWarnBeforeSubmit(inspected)) {
      return;
    }

    event.preventDefault();
    event.stopImmediatePropagation();

    options.onWarningTriggered?.(inspected);

    const currentDomain = doc.location?.hostname || window.location.hostname;
    promptAndVerifySubmission(
      form,
      submitter,
      inspected,
      currentDomain,
      fallbackAction,
      fallbackMethod
    );
  };

  // Attach capture listeners on `window` (when available) at document_start so hostile webpage
  // `window.addEventListener('submit', e => e.stopPropagation(), true)` cannot blind Wadjet.
  const eventTarget: EventTarget = doc.defaultView ?? doc;

  // Defense-in-depth bubble-phase check: if a hostile page listener mutated form.action or
  // form.method AFTER the user approved submission, abort before the browser sends the request.
  const handleBubbleVerify = (event: SubmitEvent) => {
    if (!options.isEnabled() || event.defaultPrevented) return;
    const form = event.target;
    if (!(form instanceof HTMLFormElement)) return;
    const approved = approvedSubmissions.get(form);
    if (!approved) return;
    approvedSubmissions.delete(form);
    const live = inspectCurrentSubmission(form, event.submitter ?? null, null, null);
    if (live.actionUrl !== approved.actionUrl || live.method !== approved.method) {
      event.preventDefault();
      event.stopImmediatePropagation();
      const currentDomain = doc.location?.hostname || window.location.hostname;
      promptAndVerifySubmission(form, event.submitter ?? null, live, currentDomain, null, null);
    }
  };

  eventTarget.addEventListener('click', handleClick, true);
  eventTarget.addEventListener('submit', handleSubmit as EventListener, true);
  eventTarget.addEventListener('submit', handleBubbleVerify as EventListener, false);

  return () => {
    eventTarget.removeEventListener('click', handleClick, true);
    eventTarget.removeEventListener('submit', handleSubmit as EventListener, true);
    eventTarget.removeEventListener('submit', handleBubbleVerify as EventListener, false);
    clearPendingSubmitterFallback();
    dismissActiveDialog();
  };
}

function isAssociatedSubmitter(form: HTMLFormElement, submitter: HTMLElement | null): boolean {
  if (!submitter?.isConnected) return false;
  if (form.contains(submitter)) return true;
  // Support HTML5 external form="id" submit buttons outside the <form> subtree
  const associatedForm = (submitter as HTMLButtonElement | HTMLInputElement).form;
  return associatedForm === form;
}

function triggerFormSubmission(form: HTMLFormElement, submitter: HTMLElement | null): void {
  const protoRequestSubmit = HTMLFormElement.prototype.requestSubmit;
  if (typeof protoRequestSubmit === 'function') {
    try {
      const validSubmitter = isAssociatedSubmitter(form, submitter) ? submitter : undefined;
      protoRequestSubmit.call(form, validSubmitter ?? undefined);
      return;
    } catch {
      // Fallback below
    }
  }
  HTMLFormElement.prototype.submit.call(form);
}
