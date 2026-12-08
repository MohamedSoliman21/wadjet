import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  detectBrowserFamily,
  getBrowserApi,
  getSafeNewTabUrl,
  navigateTabToSafety,
} from '@/shared/browser-api';
import { sanitizeForLog } from '@/shared/logger';

describe('Cross-Browser WebExtension API Adapter', () => {
  const g = globalThis as unknown as Record<string, unknown>;
  const originalBrowser = g.browser;
  const originalChrome = g.chrome;

  afterEach(() => {
    if (originalBrowser === undefined) {
      delete g.browser;
    } else {
      g.browser = originalBrowser;
    }
    if (originalChrome === undefined) {
      delete g.chrome;
    } else {
      g.chrome = originalChrome;
    }
  });

  it('prefers globalThis.browser over globalThis.chrome when both exist', () => {
    const mockBrowser = {
      runtime: { id: 'firefox-id', getURL: () => 'moz-extension://uuid/' },
    };
    const mockChrome = {
      runtime: { id: 'chrome-id', getURL: () => 'chrome-extension://abc/' },
    };
    g.browser = mockBrowser;
    g.chrome = mockChrome;

    expect(getBrowserApi()).toBe(mockBrowser);
    expect(detectBrowserFamily()).toBe('firefox');
    expect(getSafeNewTabUrl()).toBe('about:blank');
  });

  it('falls back to globalThis.chrome on Chromium browsers', () => {
    delete g.browser;
    const mockChrome = {
      runtime: { id: 'chrome-id', getURL: () => 'chrome-extension://abc/' },
    };
    g.chrome = mockChrome;

    expect(getBrowserApi()).toBe(mockChrome);
    expect(detectBrowserFamily()).toBe('chromium');
    expect(getSafeNewTabUrl()).toBe('chrome://newtab');
  });

  it('detects Safari Web Extension runtime and uses about:blank as safe URL', () => {
    delete g.chrome;
    g.browser = {
      runtime: { id: 'safari-id', getURL: () => 'safari-web-extension://uuid/' },
    };

    expect(detectBrowserFamily()).toBe('safari');
    expect(getSafeNewTabUrl()).toBe('about:blank');
  });

  it('falls back to about:blank if chrome://newtab navigation is rejected', async () => {
    delete g.browser;
    const update = vi
      .fn()
      .mockRejectedValueOnce(new Error('Invalid URL'))
      .mockResolvedValueOnce(undefined);
    g.chrome = {
      runtime: { id: 'edge-id', getURL: () => 'chrome-extension://abc/' },
      tabs: { update },
    };

    await navigateTabToSafety(42);
    expect(update).toHaveBeenNthCalledWith(1, 42, { url: 'chrome://newtab' });
    expect(update).toHaveBeenNthCalledWith(2, 42, { url: 'about:blank' });
  });

  it('redacts moz-extension and safari-web-extension URLs in logs', () => {
    const firefoxMsg = sanitizeForLog('Failed loading moz-extension://1234-5678/report.html');
    const safariMsg = sanitizeForLog('Failed loading safari-web-extension://abcd/warning.html');
    expect(firefoxMsg).not.toContain('moz-extension://');
    expect(safariMsg).not.toContain('safari-web-extension://');
  });
});
