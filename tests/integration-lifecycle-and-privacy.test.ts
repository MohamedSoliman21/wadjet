import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { dispatchRuntimeMessage } from '@/background/message-handler';
import {
  __getVolatileStateSizesForTests,
  __resetInMemoryVolatileStateForTests,
  approveSessionBypass,
  clearAllTemporaryData,
  getWarningData,
  getWarningReport,
  handleFormSubmitWarning,
  invalidateTabState,
  purgeSessionWarningsForTab,
  returnTabToSafety,
  scanTab,
  syncDnrTrackerBlocking,
} from '@/background/navigation-monitor';
import { runSiteScan } from '@/background/scan-orchestrator';
import { clearThreatIntelCache, fetchAllowlistedApi } from '@/integrations/api-guard';
import { checkRdap, parseRdapResponse } from '@/integrations/rdap';
import { checkSafeBrowsing } from '@/integrations/safe-browsing';
import { checkUrlhaus, parseUrlhausResponse } from '@/integrations/urlhaus';
import {
  DEFAULT_USER_SETTINGS,
  WADJET_DNR_RULESET_ID,
  SETTINGS_STORAGE_KEY,
} from '@/shared/constants';
import { sanitizeForLog } from '@/shared/logger';
import {
  doesSnapshotMatchSenderUrl,
  validateIncomingMessage,
  validatePageSnapshot,
} from '@/shared/message-validation';
import { fetchTabReport } from '@/shared/runtime-client';
import type { ContentPageSnapshot } from '@/shared/types';

function createChromeMock() {
  const localStore: Record<string, unknown> = {};
  const sessionStore: Record<string, unknown> = {};
  const tabsMap = new Map<number, { id: number; url: string }>();
  const dnrCalls: Array<Record<string, unknown>> = [];
  const notifCalls: Array<{ id: string; options: Record<string, unknown> }> = [];
  const tabUpdates: Array<{ tabId: number; updateProperties: Record<string, unknown> }> = [];
  const localSetSpy = vi.fn(async (items: Record<string, unknown>) => {
    Object.assign(localStore, items);
  });

  const mockChrome = {
    runtime: {
      id: 'wadjet-test-ext-id',
      getURL: (path: string) => `chrome-extension://wadjet-test-ext-id/${path}`,
    },
    storage: {
      local: {
        get: vi.fn(async (key: string) => ({ [key]: localStore[key] })),
        set: localSetSpy,
      },
      session: {
        setAccessLevel: vi.fn(async () => {}),
        get: vi.fn(async (key: string | null) =>
          key === null ? { ...sessionStore } : { [key]: sessionStore[key] }
        ),
        set: vi.fn(async (items: Record<string, unknown>) => {
          Object.assign(sessionStore, items);
        }),
        remove: vi.fn(async (key: string) => {
          delete sessionStore[key];
        }),
        clear: vi.fn(async () => {
          for (const k of Object.keys(sessionStore)) delete sessionStore[k];
        }),
      },
    },
    tabs: {
      get: vi.fn(async (tabId: number) => {
        const tab = tabsMap.get(tabId);
        if (!tab) throw new Error('No tab');
        return tab;
      }),
      query: vi.fn(async () => Array.from(tabsMap.values())),
      update: vi.fn(async (tabId: number, updateProperties: Record<string, unknown>) => {
        tabUpdates.push({ tabId, updateProperties });
        if (typeof updateProperties.url === 'string') {
          tabsMap.set(tabId, { id: tabId, url: updateProperties.url });
        }
        return tabsMap.get(tabId);
      }),
      sendMessage: vi.fn(async () => {
        throw new Error('No content script');
      }),
    },
    action: {
      setBadgeText: vi.fn(async () => {}),
      setBadgeBackgroundColor: vi.fn(async () => {}),
    },
    notifications: {
      create: vi.fn((id: string, options: Record<string, unknown>) => {
        notifCalls.push({ id, options });
      }),
    },
    declarativeNetRequest: {
      updateEnabledRulesets: vi.fn(async (opts: Record<string, unknown>) => {
        dnrCalls.push(opts);
      }),
    },
  };

  return {
    mockChrome,
    localStore,
    sessionStore,
    tabsMap,
    dnrCalls,
    notifCalls,
    tabUpdates,
    localSetSpy,
  };
}

function makeMinimalSnapshot(url: string): ContentPageSnapshot {
  return {
    url,
    title: 'Test Page',
    capturedAt: Date.now(),
    isSpaNavigation: false,
    resources: [],
    accessibleCookieNames: [],
    privacyLinks: [],
    forms: [],
    paymentIframeProviders: [],
    mixedActiveUrls: [],
    mixedPassiveUrls: [],
    scriptIndicators: {
      inlineObfuscationHits: 0,
      evalChainHits: 0,
      hiddenExternalIframeCount: 0,
      metaRefreshDetected: false,
      suspiciousDownloadLinks: 0,
      cryptoMinerMatches: [],
    },
  };
}

describe('Integration: Trust Boundaries, Privacy Invariants & Lifecycle', () => {
  let env: ReturnType<typeof createChromeMock>;

  beforeEach(() => {
    env = createChromeMock();
    vi.stubGlobal('chrome', env.mockChrome);
    __resetInMemoryVolatileStateForTests();
    clearThreatIntelCache();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('NEVER exposes API keys to content scripts and strictly enforces sender/frame boundaries', async () => {
    env.localStore[SETTINGS_STORAGE_KEY] = {
      ...DEFAULT_USER_SETTINGS,
      enableSafeBrowsingLookup: true,
      safeBrowsingApiKey: 'AIzaSySUPER_SECRET_KEY_DO_NOT_LEAK',
      urlhausAuthKey: 'URLHAUS_SECRET_TOKEN_999',
    };

    const contentSender = {
      id: 'wadjet-test-ext-id',
      tab: { id: 1, url: 'https://untrusted.example/page' },
      url: 'https://untrusted.example/page',
      frameId: 0,
    } as unknown as chrome.runtime.MessageSender;

    // 1. Direct WADJET_GET_SETTINGS from content script MUST BE REJECTED
    const denied = await dispatchRuntimeMessage({ type: 'WADJET_GET_SETTINGS' }, contentSender);
    expect(denied.ok).toBe(false);
    expect(JSON.stringify(denied)).not.toContain('SUPER_SECRET_KEY');
    expect(JSON.stringify(denied)).not.toContain('URLHAUS_SECRET_TOKEN');

    // 2. Scoped WADJET_GET_CONTENT_PREFS returns ONLY 2 booleans — ZERO API keys
    const prefsRes = await dispatchRuntimeMessage(
      { type: 'WADJET_GET_CONTENT_PREFS' },
      contentSender
    );
    expect(prefsRes).toEqual({
      ok: true,
      contentPrefs: { autoScan: true, sensitiveFormWarnings: true },
    });
    expect(JSON.stringify(prefsRes)).not.toContain('SUPER_SECRET_KEY');
    expect(JSON.stringify(prefsRes)).not.toContain('URLHAUS_SECRET_TOKEN');

    // 3. Sub-frame (frameId !== 0) content messages are rejected
    const subframeRes = await dispatchRuntimeMessage(
      {
        type: 'WADJET_PAGE_SNAPSHOT',
        payload: makeMinimalSnapshot('https://untrusted.example/page'),
      },
      { ...contentSender, frameId: 2 } as unknown as chrome.runtime.MessageSender
    );
    expect(subframeRes.ok).toBe(false);

    // 4. Spoofed snapshot URL not matching sender tab URL is rejected
    const spoofedUrlRes = await dispatchRuntimeMessage(
      {
        type: 'WADJET_PAGE_SNAPSHOT',
        payload: makeMinimalSnapshot('https://bank.example/account'),
      },
      contentSender
    );
    expect(spoofedUrlRes.ok).toBe(false);

    // 5. Foreign extension ID is rejected
    const foreignRes = await dispatchRuntimeMessage({ type: 'WADJET_GET_SETTINGS' }, {
      id: 'attacker-extension-id',
      url: 'chrome-extension://attacker-extension-id/popup.html',
    } as unknown as chrome.runtime.MessageSender);
    expect(foreignRes.ok).toBe(false);
  });

  it('prevents stale async scans from overwriting reports or triggering warnings on navigated tabs', async () => {
    env.tabsMap.set(7, { id: 7, url: 'https://slow-phish.test/login' });
    let fetchStarted!: () => void;
    const fetchStartedPromise = new Promise<void>((resolve) => {
      fetchStarted = resolve;
    });
    const slowFetch = vi.fn(
      (_url: string, init?: RequestInit) =>
        new Promise<Response>((_resolve, reject) => {
          fetchStarted();
          init?.signal?.addEventListener('abort', () => {
            const err = new Error('Aborted');
            err.name = 'AbortError';
            reject(err);
          });
        })
    );

    const slowPromise = scanTab(7, 'https://slow-phish.test/login', {
      settingsOverride: {
        ...DEFAULT_USER_SETTINGS,
        enableSafeBrowsingLookup: true,
        safeBrowsingApiKey: 'test-key-xyz',
      },
      fetchImpl: slowFetch as unknown as typeof fetch,
    });

    // Wait until the slow external threat-intel fetch is actively in-flight
    await fetchStartedPromise;

    // User immediately navigates Tab 7 to a clean site mid-flight
    env.tabsMap.set(7, { id: 7, url: 'https://clean-destination.example/' });
    invalidateTabState(7);

    await slowPromise;

    // Stale scan MUST have been aborted and MUST NOT store a report or redirect Tab 7!
    expect(slowFetch).toHaveBeenCalledTimes(1);
    expect(__getVolatileStateSizesForTests().reports).toBe(0);
    expect(env.tabUpdates).toHaveLength(0);
  });

  it('survives MV3 service-worker restart for active warnings & session bypasses via RAM-only session storage and never loops on Return to Safety', async () => {
    env.tabsMap.set(12, { id: 12, url: 'https://paypa1.test/login' });
    const report = await scanTab(12, 'https://paypa1.test/login', {
      settingsOverride: { ...DEFAULT_USER_SETTINGS, showWarningInterstitial: true },
    });
    expect(report.riskAssessment.riskLevel).toBe('high');

    // Warning redirect should have fired with a token
    expect(env.tabUpdates).toHaveLength(1);
    const warningUrl = String(env.tabUpdates[0]!.updateProperties.url);
    const token = new URL(warningUrl).searchParams.get('token')!;
    expect(token).toBeTruthy();

    // Simulate MV3 service worker termination (wipe all JS module Maps/Sets!)
    __resetInMemoryVolatileStateForTests();
    expect(__getVolatileStateSizesForTests().warnings).toBe(0);

    // Warning data & full report MUST still recover from volatile chrome.storage.session
    const recoveredWarning = await getWarningData(token);
    expect(recoveredWarning?.domain).toBe('paypa1.test');
    const recoveredReport = await getWarningReport(token);
    expect(recoveredReport?.urlInfo.hostname).toBe('paypa1.test');

    // Return to Safety MUST navigate deliberately to chrome://newtab (never looping back to paypa1.test!)
    await returnTabToSafety(token, 12);
    expect(env.tabsMap.get(12)?.url).toBe('chrome://newtab');

    // After returning to safety, warning token is purged
    expect(await getWarningData(token)).toBeNull();

    // Verify zero browsing history written to chrome.storage.local
    expect(env.localSetSpy).not.toHaveBeenCalled();
  });

  it('clears all volatile in-memory and session data via Clear Temporary Data and enforces bypass session', async () => {
    env.tabsMap.set(20, { id: 20, url: 'https://paypa1.test/signin' });
    await scanTab(20, 'https://paypa1.test/signin', {
      settingsOverride: { ...DEFAULT_USER_SETTINGS, showWarningInterstitial: true },
    });
    const token = new URL(String(env.tabUpdates[0]!.updateProperties.url)).searchParams.get(
      'token'
    )!;
    const approvedUrl = await approveSessionBypass(token);
    expect(approvedUrl).toBe('https://paypa1.test/signin');

    const cleared = await clearAllTemporaryData();
    expect(cleared.clearedSessionBypasses).toBeGreaterThanOrEqual(1);
    expect(Object.keys(env.sessionStore)).toHaveLength(0);
    expect(__getVolatileStateSizesForTests()).toEqual({
      reports: 0,
      snapshots: 0,
      headers: 0,
      redirects: 0,
      warnings: 0,
      bypasses: 0,
    });
  });

  it('makes ZERO external network requests in local-only default mode and sends Safe Browsing key via header (not URL)', async () => {
    const fetchSpy = vi.fn();
    await runSiteScan({
      tabId: 30,
      url: 'https://example.com/privacy',
      settings: DEFAULT_USER_SETTINGS,
      snapshot: makeMinimalSnapshot('https://example.com/privacy'),
      fetchImpl: fetchSpy as unknown as typeof fetch,
    });
    expect(fetchSpy).not.toHaveBeenCalled();

    // When enabled, Safe Browsing MUST send key via X-Goog-Api-Key header, NOT in URL query string
    const sbFetch = vi.fn().mockResolvedValue(new Response(JSON.stringify({}), { status: 200 }));
    const sbRes = await checkSafeBrowsing({
      normalizedUrl: 'https://example.com/check',
      enabled: true,
      apiKey: 'MY_SB_HEADER_KEY_123',
      fetchImpl: sbFetch as unknown as typeof fetch,
    });
    expect(sbRes.status).toBe('clean');
    const calledUrl = String(sbFetch.mock.calls[0]?.[0]);
    const calledHeaders = (sbFetch.mock.calls[0]?.[1] as RequestInit).headers as Record<
      string,
      string
    >;
    expect(calledUrl).not.toContain('MY_SB_HEADER_KEY_123');
    expect(calledUrl).not.toContain('?key=');
    expect(calledHeaders['X-Goog-Api-Key']).toBe('MY_SB_HEADER_KEY_123');
  });

  it('enforces per-provider API rate limiting and never turns provider failure into a clean verdict', async () => {
    const okFetch = vi
      .fn()
      .mockImplementation(
        async () => new Response(JSON.stringify({ query_status: 'no_results' }), { status: 200 })
      );

    // Consume the 30-req/min sliding window with unique hosts
    for (let i = 0; i < 30; i++) {
      const r = await checkUrlhaus({
        hostname: `host-${i}.example`,
        enabled: true,
        fetchImpl: okFetch as unknown as typeof fetch,
      });
      expect(r.status).toBe('clean');
    }

    // 31st request MUST be locally rate-limited without calling fetch and NEVER return clean
    const limited = await checkUrlhaus({
      hostname: 'host-31.example',
      enabled: true,
      fetchImpl: okFetch as unknown as typeof fetch,
    });
    expect(limited.status).toBe('rate_limited');
    expect(okFetch).toHaveBeenCalledTimes(30);

    // Full scan with failing external provider MUST mark scanCoverage as incomplete
    const failingFetch = vi.fn().mockRejectedValue(new Error('Network offline'));
    const report = await runSiteScan({
      tabId: 33,
      url: 'https://clean-site.example/',
      settings: {
        ...DEFAULT_USER_SETTINGS,
        enableSafeBrowsingLookup: true,
        safeBrowsingApiKey: 'valid-looking-key',
      },
      snapshot: makeMinimalSnapshot('https://clean-site.example/'),
      fetchImpl: failingFetch as unknown as typeof fetch,
    });
    expect(report.malware.safeBrowsing.status).toBe('unavailable');
    expect(report.riskAssessment.scanCoverage.status).toBe('incomplete');
    expect(
      report.riskAssessment.findings.some((f) => f.id === 'malware-safebrowsing-incomplete')
    ).toBe(true);
  });

  it('synchronizes versioned DNR tracker ruleset and throttles rapid form-warning notifications', async () => {
    await syncDnrTrackerBlocking(true);
    await syncDnrTrackerBlocking(false);
    expect(env.dnrCalls).toEqual([
      { enableRulesetIds: [WADJET_DNR_RULESET_ID] },
      { disableRulesetIds: [WADJET_DNR_RULESET_ID] },
    ]);

    // Rapid identical form submit alerts must be throttled to 1 notification
    for (let i = 0; i < 5; i++) {
      await handleFormSubmitWarning(41, {
        actionDomain: 'evil-drop.test',
        isInsecureHttp: true,
        isCrossDomain: true,
        destinationMutated: false,
        sensitiveFields: ['password'],
      });
    }
    expect(env.notifCalls).toHaveLength(1);
    expect(env.notifCalls[0]?.id).toBe('wadjet-form-41');

    // Logger redacts JWTs, Bearer tokens, IPv4s, IPv6s, standalone AIza keys, emails, and API keys
    const redacted = sanitizeForLog(
      'Bearer abc123SECRET eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.signature12345 192.168.1.50 AIzaSyStandaloneKeySecret987654321 2001:db8::1'
    );
    expect(redacted).not.toContain('abc123SECRET');
    expect(redacted).not.toContain('eyJhbGci');
    expect(redacted).not.toContain('192.168.1.50');
    expect(redacted).not.toContain('AIzaSyStandaloneKeySecret987654321');
    expect(redacted).not.toContain('2001:db8::1');
  });

  it('blocks RFC 1918/intranet external leaks, enforces redirect:error & HTTPS redirect checks, and rejects malformed RDAP/URLhaus payloads', async () => {
    const fetchSpy = vi.fn();

    for (const privateUrl of [
      'https://192.168.1.1/admin',
      'https://10.0.0.5/payroll',
      'https://172.16.10.2/portal',
      'https://[::1]:8443/dev',
      'https://hr.corp.local/login',
    ]) {
      const sb = await checkSafeBrowsing({
        normalizedUrl: privateUrl,
        enabled: true,
        apiKey: 'user-key',
        fetchImpl: fetchSpy as unknown as typeof fetch,
      });
      expect(sb.status).toBe('unavailable');

      const host = new URL(privateUrl).hostname;
      const uh = await checkUrlhaus({
        hostname: host,
        enabled: true,
        fetchImpl: fetchSpy as unknown as typeof fetch,
      });
      expect(uh.status).toBe('unavailable');

      const rd = await checkRdap({
        registrableDomain: host,
        enabled: true,
        fetchImpl: fetchSpy as unknown as typeof fetch,
      });
      expect(rd.status).toBe('unavailable');
    }
    expect(fetchSpy).not.toHaveBeenCalled();

    // Non-default port or embedded credentials rejected by api-guard
    await expect(
      fetchAllowlistedApi(
        'https://rdap.org:8443/domain/example.com',
        {},
        1000,
        fetchSpy as unknown as typeof fetch
      )
    ).rejects.toThrow('unauthorized external host');
    await expect(
      fetchAllowlistedApi(
        'https://user:pass@rdap.org/domain/example.com',
        {},
        1000,
        fetchSpy as unknown as typeof fetch
      )
    ).rejects.toThrow('unauthorized external host');

    // Safe Browsing / URLhaus pass redirect: 'error'
    const sbFetch = vi.fn().mockResolvedValue(new Response(JSON.stringify({}), { status: 200 }));
    await checkSafeBrowsing({
      normalizedUrl: 'https://public-site.example/',
      enabled: true,
      apiKey: 'test-key',
      fetchImpl: sbFetch as unknown as typeof fetch,
    });
    expect((sbFetch.mock.calls[0]?.[1] as RequestInit).redirect).toBe('error');

    // RDAP rejects 302 redirects targeting private/HTTP hosts BEFORE issuing a second fetch
    const privateRedirectFetch = vi.fn().mockResolvedValueOnce(
      new Response(null, {
        status: 302,
        headers: { Location: 'https://127.0.0.1:8443/internal-rdap' },
      })
    );
    const blockedPrivateRdap = await checkRdap({
      registrableDomain: 'private-redirect.example',
      enabled: true,
      fetchImpl: privateRedirectFetch as unknown as typeof fetch,
    });
    expect(blockedPrivateRdap.status).toBe('unavailable');
    expect(privateRedirectFetch).toHaveBeenCalledTimes(1);
    expect((privateRedirectFetch.mock.calls[0]?.[1] as RequestInit).redirect).toBe('manual');

    // RDAP follows valid public HTTPS bootstrap redirect cleanly
    const validRedirectFetch = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(null, {
          status: 302,
          headers: { Location: 'https://rdap.verisign.com/com/v1/domain/valid-redirect.com' },
        })
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            objectClassName: 'domain',
            events: [{ eventAction: 'registration', eventDate: '2015-01-01T00:00:00Z' }],
          }),
          { status: 200 }
        )
      );
    const followedRdap = await checkRdap({
      registrableDomain: 'valid-redirect.com',
      enabled: true,
      fetchImpl: validRedirectFetch as unknown as typeof fetch,
    });
    expect(followedRdap.status).toBe('available');
    expect(validRedirectFetch).toHaveBeenCalledTimes(2);

    // RDAP also rejects internal redirects landing on insecure HTTP or private hosts (defense-in-depth)
    const badRedirectResp = new Response(JSON.stringify({ objectClassName: 'domain' }), {
      status: 200,
    });
    Object.defineProperty(badRedirectResp, 'url', { value: 'http://192.168.1.1/rdap' });
    const badRdapFetch = vi.fn().mockResolvedValue(badRedirectResp);
    const badRdap = await checkRdap({
      registrableDomain: 'redirect-test.example',
      enabled: true,
      fetchImpl: badRdapFetch as unknown as typeof fetch,
    });
    expect(badRdap.status).toBe('unavailable');

    // Empty RDAP JSON object must NOT return 'available'
    expect(parseRdapResponse({}, 'example.com')).toBeNull();

    // Polluted URLhaus blacklists drops prototype keys
    const pollutedUh = parseUrlhausResponse(
      JSON.parse(
        '{"query_status":"ok","url_count":1,"urls":[],"blacklists":{"__proto__":"listed","spamhaus_dbl":"not listed"}}'
      )
    );
    expect(pollutedUh?.blacklists && Object.hasOwn(pollutedUh.blacklists, '__proto__')).toBe(false);
    expect(pollutedUh?.blacklists?.spamhaus_dbl).toBe('not listed');
  });

  it('purges post-SW-restart warnings from chrome.storage.session, rolls back failed DNR sync, and sanitizes snapshot URLs & RPC errors', async () => {
    // 1. Post-SW-restart warning session purge on tab close
    env.tabsMap.set(77, { id: 77, url: 'https://paypa1.test/login' });
    await scanTab(77, 'https://paypa1.test/login', {
      settingsOverride: { ...DEFAULT_USER_SETTINGS, showWarningInterstitial: true },
    });
    const warningUrl = String(env.tabUpdates[0]!.updateProperties.url);
    const token = new URL(warningUrl).searchParams.get('token')!;
    expect(env.sessionStore[`wadjet_session_v1:warning:${token}`]).toBeDefined();

    // Simulate MV3 service worker wipe so RAM pendingWarnings is empty
    __resetInMemoryVolatileStateForTests();
    await purgeSessionWarningsForTab(77);
    expect(env.sessionStore[`wadjet_session_v1:warning:${token}`]).toBeUndefined();

    // 2. DNR failure rolls back enableDnrTrackerBlocking and returns ok: false
    env.mockChrome.declarativeNetRequest.updateEnabledRulesets.mockRejectedValueOnce(
      new Error('DNR ruleset error')
    );
    const extSender = {
      id: 'wadjet-test-ext-id',
      url: 'chrome-extension://wadjet-test-ext-id/options.html',
    } as unknown as chrome.runtime.MessageSender;
    const dnrFail = await dispatchRuntimeMessage(
      { type: 'WADJET_UPDATE_SETTINGS', settings: { enableDnrTrackerBlocking: true } },
      extSender
    );
    expect(dnrFail.ok).toBe(false);
    const settingsAfter = await dispatchRuntimeMessage({ type: 'WADJET_GET_SETTINGS' }, extSender);
    expect(settingsAfter.ok).toBe(true);
    if (settingsAfter.ok && 'settings' in settingsAfter) {
      expect(settingsAfter.settings.enableDnrTrackerBlocking).toBe(false);
    }

    // 3. Snapshot validation strips credentials & fragments and rejects float tabId / sender-tab mismatch
    const snap = validatePageSnapshot({
      ...makeMinimalSnapshot('https://user:pass@site.example/account#secret'),
      resources: [{ url: 'https://u:p@cdn.example/a.js#frag', initiatorType: 'script' }],
    });
    expect(snap?.url).toBe('https://site.example/account');
    expect(snap?.resources[0]?.url).toBe('https://cdn.example/a.js');
    expect(
      validateIncomingMessage({ type: 'WADJET_GET_TAB_REPORT', tabId: 1.5 }, 'extension_page')
    ).toBeNull();
    expect(
      doesSnapshotMatchSenderUrl(
        'https://old.example/page',
        'https://old.example/page',
        'https://new.example/other'
      )
    ).toBe(false);

    // 4. runtime-client handles rejected/undefined sendMessage safely without throwing
    (env.mockChrome.runtime as unknown as { sendMessage?: unknown }).sendMessage = vi
      .fn()
      .mockRejectedValueOnce(new Error('Receiving end does not exist'))
      .mockResolvedValueOnce(undefined);
    expect(await fetchTabReport(1)).toBeNull();
    expect(await fetchTabReport(1)).toBeNull();

    // 5. RDAP is skipped on private multi-tenant suffixes (e.g. github.io) so tenant subdomains never leak
    const rdapSkipFetch = vi.fn();
    const githubReport = await runSiteScan({
      tabId: 88,
      url: 'https://secret-tenant.github.io/app',
      settings: { ...DEFAULT_USER_SETTINGS, enableRdapLookup: true },
      snapshot: makeMinimalSnapshot('https://secret-tenant.github.io/app'),
      fetchImpl: rdapSkipFetch as unknown as typeof fetch,
    });
    expect(rdapSkipFetch).not.toHaveBeenCalled();
    expect(githubReport.domainReputation.rdap.status).toBe('disabled');

    // 6. Oversized (>512 KB) external API JSON responses are rejected cleanly without OOM
    const hugePayload = JSON.stringify({ objectClassName: 'domain', pad: 'x'.repeat(600_000) });
    const hugeFetch = vi.fn().mockResolvedValue(new Response(hugePayload, { status: 200 }));
    const oversizedRdap = await checkRdap({
      registrableDomain: 'oversized-rdap.example',
      enabled: true,
      fetchImpl: hugeFetch as unknown as typeof fetch,
    });
    expect(oversizedRdap.status).toBe('error');
  });
});
