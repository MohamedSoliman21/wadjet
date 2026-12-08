import {
  fetchAllowlistedApi,
  getCachedThreatIntel,
  RateLimitExceededError,
  readBoundedJson,
  setCachedThreatIntel,
} from '@/integrations/api-guard';
import { isPrivateOrLocalHost } from '@/security/url-analyzer';
import { THREAT_INTEL_CACHE_TTL_MS } from '@/shared/constants';
import { safeLogger } from '@/shared/logger';
import type { UrlhausResult } from '@/shared/types';

const URLHAUS_HOST_ENDPOINT = 'https://urlhaus-api.abuse.ch/v1/host/';

const DISCLOSURE =
  'When enabled, sends ONLY the website hostname (never URL paths, query parameters, or page content) to Abuse.ch URLhaus (urlhaus-api.abuse.ch).';

interface ParsedUrlhausData {
  queryStatus: 'ok' | 'no_results';
  threatCount: number;
  tags: string[];
  blacklists?: Record<string, string>;
}

function extractUrlhausTagsAndCount(urls: unknown[]): {
  activeOrRecentCount: number;
  tags: string[];
} {
  const tagsSet = new Set<string>();
  let activeOrRecentCount = 0;

  for (const item of urls.slice(0, 50)) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const rec = item as Record<string, unknown>;
    activeOrRecentCount += 1;
    if (!Array.isArray(rec.tags)) continue;
    for (const tag of rec.tags.slice(0, 10)) {
      if (typeof tag === 'string' && tag.trim()) {
        tagsSet.add(tag.trim().slice(0, 48));
      }
    }
  }

  return { activeOrRecentCount, tags: Array.from(tagsSet).slice(0, 10) };
}

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function extractUrlhausBlacklists(rawBlacklists: unknown): Record<string, string> | undefined {
  if (!rawBlacklists || typeof rawBlacklists !== 'object' || Array.isArray(rawBlacklists)) {
    return undefined;
  }
  const blacklists: Record<string, string> = {};
  for (const [k, v] of Object.entries(rawBlacklists as Record<string, unknown>).slice(0, 20)) {
    const safeKey = k.slice(0, 48);
    if (FORBIDDEN_KEYS.has(safeKey)) continue;
    if (typeof v === 'string') {
      blacklists[safeKey] = v.slice(0, 64);
    }
  }
  return blacklists;
}

/**
 * Strictly validates URLhaus /v1/host/ API JSON responses.
 * Returns null for unrecognized or error `query_status` values so provider errors
 * are never misinterpreted as clean verdicts.
 */
export function parseUrlhausResponse(raw: unknown): ParsedUrlhausData | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  if (typeof obj.query_status !== 'string') return null;

  const queryStatus = obj.query_status;
  if (queryStatus === 'no_results') {
    return { queryStatus, threatCount: 0, tags: [] };
  }
  if (queryStatus !== 'ok') {
    return null;
  }

  const urls = Array.isArray(obj.urls) ? obj.urls : [];
  const { activeOrRecentCount, tags } = extractUrlhausTagsAndCount(urls);
  const blacklists = extractUrlhausBlacklists(obj.blacklists);

  const declaredCount =
    typeof obj.url_count === 'number' && Number.isFinite(obj.url_count)
      ? obj.url_count
      : activeOrRecentCount;

  return {
    queryStatus,
    threatCount: Math.max(declaredCount, activeOrRecentCount),
    tags,
    blacklists,
  };
}

function buildUrlhausHttpError(statusCode: number): UrlhausResult {
  if (statusCode === 401 || statusCode === 403) {
    return {
      status: 'not_configured',
      checkedAt: Date.now(),
      threatCount: 0,
      tags: [],
      detail:
        'URLhaus requires a free Auth-Key header for API queries. Add your URLhaus Auth-Key in Wadjet Settings.',
      dataSentDisclosure: DISCLOSURE,
    };
  }
  if (statusCode === 429) {
    return {
      status: 'rate_limited',
      checkedAt: Date.now(),
      threatCount: 0,
      tags: [],
      detail: 'URLhaus API rate limit reached.',
      dataSentDisclosure: DISCLOSURE,
    };
  }
  return {
    status: 'error',
    checkedAt: Date.now(),
    threatCount: 0,
    tags: [],
    detail: `URLhaus API returned HTTP ${statusCode}.`,
    dataSentDisclosure: DISCLOSURE,
  };
}

function handleUrlhausError(error: unknown): UrlhausResult {
  if (error instanceof RateLimitExceededError) {
    return {
      status: 'rate_limited',
      checkedAt: Date.now(),
      threatCount: 0,
      tags: [],
      detail: 'Local safety rate limit reached for URLhaus requests.',
      dataSentDisclosure: DISCLOSURE,
    };
  }
  if (error instanceof SyntaxError) {
    safeLogger.warn('urlhaus', 'Received non-JSON response payload', error);
    return {
      status: 'error',
      checkedAt: Date.now(),
      threatCount: 0,
      tags: [],
      detail: 'Unexpected non-JSON response received from URLhaus API.',
      dataSentDisclosure: DISCLOSURE,
    };
  }
  const isAbort = error instanceof Error && error.name === 'AbortError';
  safeLogger.warn('urlhaus', isAbort ? 'Lookup timed out' : 'Lookup failed', error);
  return {
    status: isAbort ? 'timeout' : 'unavailable',
    checkedAt: Date.now(),
    threatCount: 0,
    tags: [],
    detail: isAbort ? 'URLhaus lookup timed out.' : 'URLhaus service is currently unreachable.',
    dataSentDisclosure: DISCLOSURE,
  };
}

/**
 * Queries Abuse.ch URLhaus using hostname-only lookup for minimized privacy exposure.
 */
export async function checkUrlhaus(params: {
  hostname: string;
  enabled: boolean;
  authKey?: string;
  signal?: AbortSignal;
  fetchImpl?: typeof fetch;
}): Promise<UrlhausResult> {
  const { hostname, enabled, authKey = '', signal, fetchImpl = fetch } = params;

  if (!enabled) {
    return {
      status: 'disabled',
      threatCount: 0,
      tags: [],
      detail: 'URLhaus malware host lookup is disabled in Settings.',
      dataSentDisclosure: DISCLOSURE,
    };
  }

  const cleanHost = hostname.trim().toLowerCase();
  if (!cleanHost || isPrivateOrLocalHost(cleanHost)) {
    return {
      status: 'unavailable',
      threatCount: 0,
      tags: [],
      detail:
        'Local and private-network addresses are not sent to external malware intelligence services.',
      dataSentDisclosure: DISCLOSURE,
    };
  }

  const cacheKey = `urlhaus:${cleanHost}`;
  const cached = getCachedThreatIntel<UrlhausResult>(cacheKey);
  if (cached) return cached;

  try {
    const headers: Record<string, string> = {
      'Content-Type': 'application/x-www-form-urlencoded',
    };
    if (authKey.trim()) {
      headers['Auth-Key'] = authKey.trim();
    }

    const body = new URLSearchParams({ host: cleanHost }).toString();
    const response = await fetchAllowlistedApi(
      URLHAUS_HOST_ENDPOINT,
      {
        method: 'POST',
        headers,
        body,
      },
      undefined,
      fetchImpl,
      signal
    );

    if (!response.ok) {
      return buildUrlhausHttpError(response.status);
    }

    const json: unknown = await readBoundedJson(response);
    const parsed = parseUrlhausResponse(json);
    if (!parsed) {
      return {
        status: 'error',
        checkedAt: Date.now(),
        threatCount: 0,
        tags: [],
        detail: 'Unexpected or invalid response structure from URLhaus API.',
        dataSentDisclosure: DISCLOSURE,
      };
    }

    const blacklistListed = parsed.blacklists
      ? Object.values(parsed.blacklists).some(
          (v) => v.toLowerCase().includes('listed') && !v.toLowerCase().includes('not listed')
        )
      : false;

    const isThreat = parsed.queryStatus === 'ok' && (parsed.threatCount > 0 || blacklistListed);
    const result: UrlhausResult = isThreat
      ? {
          status: 'threat_detected',
          checkedAt: Date.now(),
          threatCount: Math.max(1, parsed.threatCount),
          tags: parsed.tags,
          blacklists: parsed.blacklists,
          detail: `Host has ${Math.max(1, parsed.threatCount)} malware report(s) in URLhaus.`,
          dataSentDisclosure: DISCLOSURE,
        }
      : {
          status: 'clean',
          checkedAt: Date.now(),
          threatCount: 0,
          tags: [],
          blacklists: parsed.blacklists,
          detail: 'Host is not listed in URLhaus malware database.',
          dataSentDisclosure: DISCLOSURE,
        };

    setCachedThreatIntel(cacheKey, result, THREAT_INTEL_CACHE_TTL_MS);
    return result;
  } catch (error) {
    return handleUrlhausError(error);
  }
}
