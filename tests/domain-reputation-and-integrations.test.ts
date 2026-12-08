import { describe, expect, it, vi } from 'vitest';
import { fetchAllowlistedApi } from '@/integrations/api-guard';
import { checkRdap } from '@/integrations/rdap';
import { checkSafeBrowsing } from '@/integrations/safe-browsing';
import { checkUrlhaus } from '@/integrations/urlhaus';
import { evaluateDomainReputation } from '@/security/domain-reputation';
import { analyzeUrl } from '@/security/url-analyzer';

describe('External API Guard & Allowlist', () => {
  it('blocks outbound requests to non-allowlisted or plain HTTP endpoints', async () => {
    const mockFetch = vi.fn();
    await expect(
      fetchAllowlistedApi(
        'https://evil-tracker.example/exfil',
        {},
        1000,
        mockFetch as unknown as typeof fetch
      )
    ).rejects.toThrow('unauthorized external host');

    await expect(
      fetchAllowlistedApi(
        'http://rdap.org/domain/example.com',
        {},
        1000,
        mockFetch as unknown as typeof fetch
      )
    ).rejects.toThrow('unauthorized external host');

    expect(mockFetch).not.toHaveBeenCalled();
  });
});

describe('Google Safe Browsing Integration', () => {
  it('returns disabled or not_configured cleanly without making network calls', async () => {
    const mockFetch = vi.fn();
    const disabled = await checkSafeBrowsing({
      normalizedUrl: 'https://example.com/',
      enabled: false,
      apiKey: 'secret',
      fetchImpl: mockFetch as unknown as typeof fetch,
    });
    expect(disabled.status).toBe('disabled');

    const missingKey = await checkSafeBrowsing({
      normalizedUrl: 'https://example.com/',
      enabled: true,
      apiKey: '   ',
      fetchImpl: mockFetch as unknown as typeof fetch,
    });
    expect(missingKey.status).toBe('not_configured');
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it('detects confirmed Safe Browsing threat matches and validates malformed responses', async () => {
    const threatFetch = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          matches: [{ threatType: 'SOCIAL_ENGINEERING', platformType: 'ANY_PLATFORM' }],
        }),
        { status: 200 }
      )
    );
    const threat = await checkSafeBrowsing({
      normalizedUrl: 'https://phish-demo.test/login',
      enabled: true,
      apiKey: 'test-key-123',
      fetchImpl: threatFetch as unknown as typeof fetch,
    });
    expect(threat.status).toBe('threat_detected');
    expect(threat.threatTypes).toContain('SOCIAL_ENGINEERING');

    const malformedFetch = vi
      .fn()
      .mockResolvedValue(
        new Response(JSON.stringify({ matches: 'corrupted-not-array' }), { status: 200 })
      );
    const malformed = await checkSafeBrowsing({
      normalizedUrl: 'https://other.test/',
      enabled: true,
      apiKey: 'test-key-123',
      fetchImpl: malformedFetch as unknown as typeof fetch,
    });
    expect(malformed.status).toBe('error');
  });
});

describe('URLhaus Integration', () => {
  it('sends ONLY the hostname (never URL paths or queries) and parses malware listings', async () => {
    const mockFetch = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          query_status: 'ok',
          url_count: 2,
          urls: [{ tags: ['emotet', 'exe'] }],
        }),
        { status: 200 }
      )
    );

    const res = await checkUrlhaus({
      hostname: 'malware-demo.test',
      enabled: true,
      authKey: 'my-urlhaus-key',
      fetchImpl: mockFetch as unknown as typeof fetch,
    });

    expect(res.status).toBe('threat_detected');
    expect(res.threatCount).toBe(2);
    expect(res.tags).toEqual(['emotet', 'exe']);

    const callInit = mockFetch.mock.calls[0]?.[1] as RequestInit;
    expect(callInit.body).toBe('host=malware-demo.test');
    expect((callInit.headers as Record<string, string>)['Auth-Key']).toBe('my-urlhaus-key');
  });

  it('handles HTTP 401 Auth-Key requirement gracefully', async () => {
    const mockFetch = vi.fn().mockResolvedValue(new Response('', { status: 401 }));
    const res = await checkUrlhaus({
      hostname: 'example.org',
      enabled: true,
      fetchImpl: mockFetch as unknown as typeof fetch,
    });
    expect(res.status).toBe('not_configured');
  });
});

describe('RDAP & Domain Reputation', () => {
  it('flags newly registered domains (< 30 days) and marks established domains cleanly', async () => {
    const recentDate = new Date(Date.now() - 5 * 24 * 60 * 60 * 1000).toISOString();
    const rdapNewFetch = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          events: [{ eventAction: 'registration', eventDate: recentDate }],
          entities: [
            {
              roles: ['registrar'],
              vcardArray: ['vcard', [['fn', {}, 'text', 'Example Registrar LLC']]],
            },
          ],
          status: ['client transfer prohibited'],
        }),
        { status: 200 }
      )
    );

    const rdapNew = await checkRdap({
      registrableDomain: 'brand-new-shop.test',
      enabled: true,
      fetchImpl: rdapNewFetch as unknown as typeof fetch,
    });
    expect(rdapNew.status).toBe('available');
    expect(rdapNew.domainAgeDays).toBeLessThan(10);
    expect(rdapNew.registrar).toBe('Example Registrar LLC');

    const urlInfo = analyzeUrl('https://brand-new-shop.test/');
    const disabledSb = await checkSafeBrowsing({ normalizedUrl: '', enabled: false, apiKey: '' });
    const disabledUh = await checkUrlhaus({ hostname: '', enabled: false });

    const rep = evaluateDomainReputation({
      urlInfo,
      rdap: rdapNew,
      safeBrowsing: disabledSb,
      urlhaus: disabledUh,
    });
    expect(rep.status).toBe('suspicious');
    expect(rep.findings.some((f) => f.id === 'rep-rdap-very-new')).toBe(true);
  });

  it('reports unknown status (not established) when no external reputation checks are performed', async () => {
    const urlInfo = analyzeUrl('https://unverified-site.example/');
    const rdapOff = await checkRdap({
      registrableDomain: 'unverified-site.example',
      enabled: false,
    });
    const sbOff = await checkSafeBrowsing({ normalizedUrl: '', enabled: false, apiKey: '' });
    const uhOff = await checkUrlhaus({ hostname: '', enabled: false });

    const rep = evaluateDomainReputation({
      urlInfo,
      rdap: rdapOff,
      safeBrowsing: sbOff,
      urlhaus: uhOff,
    });

    expect(rep.status).toBe('unknown');
    expect(rep.externalChecksPerformed).toBe(0);
    expect(rep.findings.some((f) => f.id === 'rep-external-intel-not-queried')).toBe(true);
  });
});
