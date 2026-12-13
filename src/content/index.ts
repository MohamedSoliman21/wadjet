import { recordInitialFormAction, recordInitialFormActions } from '@/content/form-analyzer';
import { buildPageSnapshot } from '@/content/page-analyzer';
import { installSubmissionMonitor } from '@/content/submission-monitor';
import { getBrowserApi } from '@/shared/browser-api';
import type { ExtensionMessage } from '@/shared/message-validation';

(() => {
  // Prevent duplicate initialization if injected multiple times
  const FLAG = '__wadjetContentScriptInitialized__';
  if ((window as unknown as Record<string, unknown>)[FLAG]) {
    return;
  }
  (window as unknown as Record<string, unknown>)[FLAG] = true;

  const browserApi = getBrowserApi();
  if (!browserApi?.runtime) {
    return;
  }

  let autoScanEnabled = true;
  let sensitiveFormWarningsEnabled = true;
  let lastUrl = window.location.href;
  let scanTimer: ReturnType<typeof setTimeout> | null = null;
  const MAX_MUTATION_NODES_PER_BATCH = 200;

  function sendSnapshot(isSpaNavigation = false): void {
    if (
      !window.location.href.startsWith('http://') &&
      !window.location.href.startsWith('https://')
    ) {
      return;
    }
    try {
      const snapshot = buildPageSnapshot(document, window, isSpaNavigation);
      const message: ExtensionMessage = {
        type: 'WADJET_PAGE_SNAPSHOT',
        payload: snapshot,
      };
      browserApi?.runtime.sendMessage(message).catch(() => {
        // Service worker may be restarting; safe to ignore
      });
    } catch {
      // Never impact host page execution
    }
  }

  function scheduleSnapshot(isSpaNavigation = false, delayMs = 500): void {
    if (scanTimer) clearTimeout(scanTimer);
    scanTimer = setTimeout(() => {
      scanTimer = null;
      if (autoScanEnabled) {
        sendSnapshot(isSpaNavigation);
      }
    }, delayMs);
  }

  // Install pre-submission sensitive form destination guard immediately (even at document_start)
  installSubmissionMonitor(document, {
    isEnabled: () => sensitiveFormWarningsEnabled,
    onWarningTriggered: (form) => {
      const alertMsg: ExtensionMessage = {
        type: 'WADJET_FORM_SUBMIT_WARNING_TRIGGERED',
        payload: {
          actionDomain: form.actionDomain,
          isInsecureHttp: form.isInsecureHttpSubmission,
          isCrossDomain: form.isCrossDomain,
          destinationMutated: form.destinationMutated,
          sensitiveFields: form.sensitiveFields,
        },
      };
      browserApi.runtime.sendMessage(alertMsg).catch(() => {
        // Ignore if worker is sleeping
      });
    },
  });

  // Request strictly minimized preferences ONLY (never full settings or API keys!)
  browserApi.runtime
    .sendMessage({ type: 'WADJET_GET_CONTENT_PREFS' } satisfies ExtensionMessage)
    .then((response) => {
      if (response?.ok && response.contentPrefs) {
        autoScanEnabled = Boolean(response.contentPrefs.autoScan);
        sensitiveFormWarningsEnabled = Boolean(response.contentPrefs.sensitiveFormWarnings);
        if (!autoScanEnabled && scanTimer !== null) {
          clearTimeout(scanTimer);
          scanTimer = null;
        }
      }
      if (autoScanEnabled && document.readyState !== 'loading') {
        recordInitialFormActions(document);
        scheduleSnapshot(false, 200);
      }
    })
    .catch(() => {
      if (document.readyState !== 'loading') {
        recordInitialFormActions(document);
        scheduleSnapshot(false, 300);
      }
    });

  // Capture initial form actions as early as DOM is parsed so post-load skimmers cannot hide mutations
  const onDomReady = () => {
    recordInitialFormActions(document);
    if (autoScanEnabled) {
      scheduleSnapshot(false, 250);
    }
  };
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', onDomReady, { once: true });
  } else {
    recordInitialFormActions(document);
  }

  const RELEVANT_ATTRS = new Set(['action', 'formaction', 'method', 'type', 'autocomplete']);
  const RELEVANT_TAGS = new Set(['INPUT', 'IFRAME', 'SCRIPT', 'BUTTON', 'BASE']);

  function inspectAddedElement(el: Element): boolean {
    const tag = el.tagName;
    if (tag === 'FORM') {
      recordInitialFormAction(el as HTMLFormElement);
      return true;
    }
    if (RELEVANT_TAGS.has(tag)) {
      return true;
    }
    if (!el.querySelector) {
      return false;
    }
    if (el.querySelector('form')) {
      for (const f of Array.from(el.querySelectorAll('form')).slice(0, 20)) {
        recordInitialFormAction(f as HTMLFormElement);
      }
      return true;
    }
    return Boolean(el.querySelector('input[type="password"], input[type="file"], iframe'));
  }

  function isRelevantAttributeMutation(m: MutationRecord): boolean {
    if (m.type !== 'attributes' || !m.attributeName) return false;
    if (RELEVANT_ATTRS.has(m.attributeName)) return true;
    return (
      m.attributeName === 'href' &&
      m.target.nodeType === Node.ELEMENT_NODE &&
      (m.target as Element).tagName === 'BASE'
    );
  }

  function hasRelevantMutation(mutations: MutationRecord[]): boolean {
    let inspectedNodes = 0;
    let relevantChange = false;

    for (const m of mutations) {
      if (isRelevantAttributeMutation(m)) return true;
      if (m.type !== 'childList' || m.addedNodes.length === 0) continue;

      for (const node of m.addedNodes) {
        inspectedNodes += 1;
        if (inspectedNodes > MAX_MUTATION_NODES_PER_BATCH) return relevantChange;
        if (node.nodeType === Node.ELEMENT_NODE && inspectAddedElement(node as Element)) {
          relevantChange = true;
        }
      }
    }
    return relevantChange;
  }

  // Observe dynamic form additions, form action/formaction mutations, and external scripts/iframes
  const observer = new MutationObserver((mutations) => {
    if (!autoScanEnabled && !sensitiveFormWarningsEnabled) return;
    if (!hasRelevantMutation(mutations)) return;
    const urlChanged = window.location.href !== lastUrl;
    if (urlChanged) lastUrl = window.location.href;
    if (autoScanEnabled) {
      scheduleSnapshot(urlChanged, 750);
    }
  });

  const startObserver = () => {
    const target = document.documentElement;
    if (target) {
      observer.observe(target, {
        childList: true,
        subtree: true,
        attributes: true,
        attributeFilter: ['action', 'formaction', 'method', 'href', 'type', 'autocomplete'],
      });
      return true;
    }
    return false;
  };
  if (!startObserver()) {
    document.addEventListener(
      'DOMContentLoaded',
      () => {
        startObserver();
      },
      { once: true }
    );
  }

  // Handle Single-Page Application (SPA) URL transitions cleanly (ignoring pure #hash anchor jumps)
  const stripHash = (u: string): string => {
    const idx = u.indexOf('#');
    return idx >= 0 ? u.slice(0, idx) : u;
  };
  const checkSpaUrlChange = () => {
    if (stripHash(window.location.href) !== stripHash(lastUrl)) {
      lastUrl = window.location.href;
      recordInitialFormActions(document);
      scheduleSnapshot(true, 500);
    }
  };
  window.addEventListener('popstate', checkSpaUrlChange);
  window.addEventListener('hashchange', checkSpaUrlChange);

  // Respond to explicit rescan requests & preference syncs strictly from this extension.
  browserApi.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (sender.id !== browserApi.runtime.id) return false;
    if (!message || typeof message !== 'object') return false;

    return handleExtensionMessage(message, sendResponse);
  });

  function handleExtensionMessage(
    message: { type?: string; prefs?: Record<string, unknown> },
    sendResponse: (response: { ok: boolean; payload?: unknown }) => void
  ): false {
    if (message.type === 'WADJET_REQUEST_SNAPSHOT') {
      recordInitialFormActions(document);
      const snapshot = buildPageSnapshot(document, window, false);

      sendResponse({ ok: true, payload: snapshot });
      return false;
    }

    if (message.type === 'WADJET_CONTENT_PREFS_UPDATED') {
      updateContentPreferences(message.prefs);
      sendResponse({ ok: true });
    }

    return false;
  }

  function updateContentPreferences(prefs: Record<string, unknown> | undefined): void {
    if (!prefs) return;

    if (typeof prefs.autoScan === 'boolean') {
      autoScanEnabled = prefs.autoScan;
      if (!autoScanEnabled && scanTimer !== null) {
        clearTimeout(scanTimer);
        scanTimer = null;
      }
    }

    if (typeof prefs.sensitiveFormWarnings === 'boolean') {
      sensitiveFormWarningsEnabled = prefs.sensitiveFormWarnings;
    }
  }
})();
