import { analyzeDocumentForms } from '@/content/form-analyzer';
import {
  collectAccessibleCookieNames,
  collectPageResources,
  collectPrivacyPolicyLinks,
  collectScriptIndicators,
} from '@/content/tracker-analyzer';
import type { ContentPageSnapshot } from '@/shared/types';

/**
 * Builds a privacy-minimized structural snapshot of the current webpage.
 *
 * Strictly guarantees:
 * - Zero form input values read or included
 * - Zero cookie values read or included (cookie names only)
 * - Zero full page HTML captured
 */
export function buildPageSnapshot(
  doc: Document,
  win: Window,
  isSpaNavigation = false
): ContentPageSnapshot {
  const pageUrl = win.location.href;
  const { resources, mixedActiveUrls, mixedPassiveUrls } = collectPageResources(doc, win, pageUrl);
  const { forms, paymentIframeProviders } = analyzeDocumentForms(doc, pageUrl);
  const accessibleCookieNames = collectAccessibleCookieNames(doc);
  const privacyLinks = collectPrivacyPolicyLinks(doc, pageUrl);
  const scriptIndicators = collectScriptIndicators(doc, pageUrl, resources);

  return {
    url: pageUrl,
    title: (doc.title || '').slice(0, 200),
    capturedAt: Date.now(),
    isSpaNavigation,
    resources,
    accessibleCookieNames,
    privacyLinks,
    forms,
    paymentIframeProviders,
    mixedActiveUrls,
    mixedPassiveUrls,
    scriptIndicators,
  };
}
