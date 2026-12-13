import {
  fetchAllowlistedApi,
  getCachedThreatIntel,
  RateLimitExceededError,
  readBoundedJson,
  setCachedThreatIntel,
} from '@/integrations/api-guard';
import { isPrivateOrLocalHost } from '@/security/url-analyzer';
import { WADJET_VERSION, THREAT_INTEL_CACHE_TTL_MS } from '@/shared/constants';
import { safeLogger } from '@/shared/logger';
import type { SafeBrowsingResult } from '@/shared/types';

const SAFE_BROWSING_ENDPOINT = 'https://safebrowsing.googleapis.com/v4/threatMatches:find';

const DISCLOSURE =
  'When enabled with your API key, sends the inspected page URL (including path and query parameters; #fragment and embedded credentials stripped) to Google Safe Browsing Lookup API v4 (safebrowsing.googleapis.com) using the X-Goog-Api-Key request header.';

interface SafeBrowsingMatch {
  threatType: string;
  platformType: string;
}

/**
 * Strictly validates the Safe Browsing v4 JSON response.
 */
export function parseSafeBrowsingResponse(raw: unknown): SafeBrowsingMatch[] | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  if (obj.matches === undefined) {
    // Google Safe Browsing returns an empty JSON object `{}` when no threats match.
    // Reject unexpected shapes such as `{ error: ... }` so errors are never treated as clean.
    return Object.keys(obj).length === 0 ? [] : null;
  }
  if (!Array.isArray(obj.matches)) return null;

  const parsed: SafeBrowsingMatch[] = [];
  for (const item of obj.matches.slice(0, 20)) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const rec = item as Record<string, unknown>;
    if (typeof rec.threatType === 'string' && typeof rec.platformType === 'string') {
      parsed.push({
        threatType: rec.threatType.slice(0, 64),
        platformType: rec.platformType.slice(0, 64),
      });
    }
  }
  return parsed;
}

function buildSafeBrowsingHttpError(statusCode: number): SafeBrowsingResult {
  const status = statusCode === 429 ? 'rate_limited' : 'error';
  let detail: string;
  if (statusCode === 400 || statusCode === 403) {
    detail = 'Google Safe Browsing rejected the API key or request configuration.';
  } else if (statusCode === 429) {
    detail = 'Google Safe Browsing rate limit reached.';
  } else {
    detail = `Google Safe Browsing returned HTTP ${statusCode}.`;
  }
  return {
    status,
    checkedAt: Date.now(),
    threatTypes: [],
    platformTypes: [],
    detail,
    dataSentDisclosure: DISCLOSURE,
  };
}

function handleSafeBrowsingError(error: unknown): SafeBrowsingResult {
  if (error instanceof RateLimitExceededError) {
    return {
      status: 'rate_limited',
      checkedAt: Date.now(),
      threatTypes: [],
      platformTypes: [],
      detail: 'Local safety rate limit reached for Google Safe Browsing requests.',
      dataSentDisclosure: DISCLOSURE,
    };
  }
  if (error instanceof SyntaxError) {
    safeLogger.warn('safe-browsing', 'Received non-JSON response payload', error);
    return {
      status: 'error',
      checkedAt: Date.now(),
      threatTypes: [],
      platformTypes: [],
      detail: 'Received an unexpected non-JSON response from Google Safe Browsing.',
      dataSentDisclosure: DISCLOSURE,
    };
  }
  const isAbort = error instanceof Error && error.name === 'AbortError';
  safeLogger.warn('safe-browsing', isAbort ? 'Lookup timed out' : 'Lookup failed', error);
  return {
    status: isAbort ? 'timeout' : 'unavailable',
    checkedAt: Date.now(),
    threatTypes: [],
    platformTypes: [],
    detail: isAbort
      ? 'Google Safe Browsing request timed out.'
      : 'Google Safe Browsing service is currently unreachable.',
    dataSentDisclosure: DISCLOSURE,
  };
}

/**
 * Queries Google Safe Browsing v4 when explicitly enabled and configured with a user-supplied API key.
 * Never hardcodes secrets; degrades to an explicit incomplete/unavailable status on any failure.
 */
export async function checkSafeBrowsing(params: {
  normalizedUrl: string;
  enabled: boolean;
  apiKey: string;
  signal?: AbortSignal;
  fetchImpl?: typeof fetch;
}): Promise<SafeBrowsingResult> {
  const { normalizedUrl, enabled, apiKey, signal, fetchImpl = fetch } = params;

  if (!enabled) {
    return {
      status: 'disabled',
      threatTypes: [],
      platformTypes: [],
      detail: 'Google Safe Browsing lookup is disabled in Settings.',
      dataSentDisclosure: DISCLOSURE,
    };
  }

  const trimmedKey = apiKey.trim();
  if (!trimmedKey) {
    return {
      status: 'not_configured',
      threatTypes: [],
      platformTypes: [],
      detail:
        'No Google Safe Browsing API key configured. Add your own key in Settings to activate this check.',
      dataSentDisclosure: DISCLOSURE,
    };
  }

  let parsedTarget: URL;
  try {
    parsedTarget = new URL(normalizedUrl);
  } catch {
    return {
      status: 'unavailable',
      threatTypes: [],
      platformTypes: [],
      detail: 'Only valid public HTTP/HTTPS URLs are eligible for Safe Browsing lookups.',
      dataSentDisclosure: DISCLOSURE,
    };
  }
  if (
    (parsedTarget.protocol !== 'http:' && parsedTarget.protocol !== 'https:') ||
    isPrivateOrLocalHost(parsedTarget.hostname)
  ) {
    return {
      status: 'unavailable',
      threatTypes: [],
      platformTypes: [],
      detail:
        'Local and private-network URLs are never sent to external threat intelligence services.',
      dataSentDisclosure: DISCLOSURE,
    };
  }

  const cacheKey = `sb:${normalizedUrl}`;
  const cached = getCachedThreatIntel<SafeBrowsingResult>(cacheKey);
  if (cached) return cached;

  try {
    const response = await fetchAllowlistedApi(
      SAFE_BROWSING_ENDPOINT,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Goog-Api-Key': trimmedKey,
        },
        body: JSON.stringify({
          client: {
            clientId: 'wadjet-chrome-extension',
            clientVersion: WADJET_VERSION,
          },
          threatInfo: {
            threatTypes: [
              'MALWARE',
              'SOCIAL_ENGINEERING',
              'UNWANTED_SOFTWARE',
              'POTENTIALLY_HARMFUL_APPLICATION',
            ],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: [{ url: normalizedUrl }],
          },
        }),
      },
      undefined,
      fetchImpl,
      signal
    );

    if (!response.ok) {
      return buildSafeBrowsingHttpError(response.status);
    }

    const json: unknown = await readBoundedJson(response);
    const matches = parseSafeBrowsingResponse(json);
    if (matches === null) {
      return {
        status: 'error',
        checkedAt: Date.now(),
        threatTypes: [],
        platformTypes: [],
        detail: 'Received an unexpected response format from Google Safe Browsing.',
        dataSentDisclosure: DISCLOSURE,
      };
    }

    const result: SafeBrowsingResult =
      matches.length > 0
        ? {
            status: 'threat_detected',
            checkedAt: Date.now(),
            threatTypes: Array.from(new Set(matches.map((m) => m.threatType))),
            platformTypes: Array.from(new Set(matches.map((m) => m.platformType))),
            detail: `Matched ${matches.length} active threat entry(s).`,
            dataSentDisclosure: DISCLOSURE,
          }
        : {
            status: 'clean',
            checkedAt: Date.now(),
            threatTypes: [],
            platformTypes: [],
            detail: 'No active matches returned by Google Safe Browsing.',
            dataSentDisclosure: DISCLOSURE,
          };

    setCachedThreatIntel(cacheKey, result, THREAT_INTEL_CACHE_TTL_MS);
    return result;
  } catch (error) {
    return handleSafeBrowsingError(error);
  }
}
