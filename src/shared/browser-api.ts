/**
 * Cross-browser WebExtension API adapter.
 *
 * Resolves `globalThis.browser` (Firefox, Safari, standard WebExtensions) before
 * falling back to `globalThis.chrome` (Chrome, Edge, Brave, Opera, Vivaldi, Arc).
 * Typed against `@types/chrome` because MV3 Promise-based APIs share the same surface.
 */

type BrowserGlobal = typeof globalThis & {
  browser?: typeof chrome;
  chrome?: typeof chrome;
};

/**
 * Returns the active WebExtension API namespace (`browser` or `chrome`), or `undefined`
 * when running outside an extension context (e.g. unit tests or standalone web preview).
 */
export function getBrowserApi(): typeof chrome | undefined {
  const g = globalThis as BrowserGlobal;
  if (g.browser?.runtime) {
    return g.browser;
  }
  if (g.chrome?.runtime) {
    return g.chrome;
  }
  // Fallback if runtime is not mocked in tests but another namespace (e.g. storage) is
  if (g.browser !== undefined) {
    return g.browser;
  }
  if (g.chrome !== undefined) {
    return g.chrome;
  }
  return undefined;
}

/**
 * Detects the current browser engine family from the extension's runtime URL scheme.
 */
export function detectBrowserFamily(): 'chromium' | 'firefox' | 'safari' | 'unknown' {
  const api = getBrowserApi();
  if (typeof api?.runtime?.getURL === 'function') {
    try {
      const origin = api.runtime.getURL('');
      if (origin.startsWith('moz-extension://')) return 'firefox';
      if (origin.startsWith('safari-web-extension://')) return 'safari';
      if (origin.startsWith('chrome-extension://')) return 'chromium';
    } catch {
      // Ignore if getURL is unavailable in test mocks
    }
  }
  return 'unknown';
}

/**
 * Returns a guaranteed-safe built-in page URL for the current browser family.
 * - Chromium browsers allow extensions to navigate tabs to `chrome://newtab`.
 * - Firefox and Safari restrict `about:newtab` from extensions, so `about:blank` is used.
 */
export function getSafeNewTabUrl(): string {
  const family = detectBrowserFamily();
  if (family === 'chromium' || family === 'unknown') {
    return 'chrome://newtab';
  }
  return 'about:blank';
}

/**
 * Safely navigates a tab (or the current tab if `tabId` is omitted) to a guaranteed-safe page.
 * Falls back to `about:blank` if the browser rejects `chrome://newtab`.
 */
async function updateTabUrl(
  api: NonNullable<ReturnType<typeof getBrowserApi>>,
  tabId: number | undefined,
  url: string
): Promise<void> {
  if (!api.tabs?.update) return;
  if (tabId !== undefined) {
    await api.tabs.update(tabId, { url });
  } else {
    await api.tabs.update({ url });
  }
}

export async function navigateTabToSafety(tabId?: number): Promise<void> {
  const api = getBrowserApi();
  const safeUrl = getSafeNewTabUrl();

  if (!api?.tabs?.update) {
    if (typeof window !== 'undefined' && window.location?.replace) {
      window.location.replace('about:blank');
    }
    return;
  }

  try {
    await updateTabUrl(api, tabId, safeUrl);
  } catch {
    if (safeUrl === 'about:blank') return;

    try {
      await updateTabUrl(api, tabId, 'about:blank');
    } catch {
      // Tab may have been closed
    }
  }
}
