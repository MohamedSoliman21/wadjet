import {
  fetchAllowlistedApi,
  getCachedThreatIntel,
  RateLimitExceededError,
  readBoundedJson,
  setCachedThreatIntel,
} from '@/integrations/api-guard';
import { RDAP_CACHE_TTL_MS } from '@/shared/constants';
import { safeLogger } from '@/shared/logger';
import { sanitizeDisplayText } from '@/shared/message-validation';
import { isIpLiteralHost, isPrivateOrLocalHost } from '@/security/url-analyzer';
import type { RdapResult } from '@/shared/types';

const RDAP_BASE_URL = 'https://rdap.org/domain/';

const DISCLOSURE =
  'When enabled, sends ONLY the registrable domain (e.g. example.com — never subdomains, paths, or query strings) to rdap.org to retrieve public domain registration age and registrar info.';

function extractVcardFn(vcardArray: unknown): string | undefined {
  if (!Array.isArray(vcardArray) || !Array.isArray(vcardArray[1])) return undefined;
  for (const field of vcardArray[1] as unknown[]) {
    if (Array.isArray(field) && field[0] === 'fn' && typeof field[3] === 'string') {
      return sanitizeDisplayText(field[3], 120) || undefined;
    }
  }
  return undefined;
}

function extractRegistrarFromEntity(entity: unknown): string | undefined {
  if (!entity || typeof entity !== 'object' || Array.isArray(entity)) return undefined;
  const rec = entity as Record<string, unknown>;
  const roles = Array.isArray(rec.roles) ? rec.roles : [];
  if (!roles.includes('registrar')) return undefined;

  const vcardName = extractVcardFn(rec.vcardArray);
  if (vcardName) return vcardName;

  if (typeof rec.handle === 'string') {
    return sanitizeDisplayText(rec.handle, 120) || undefined;
  }
  return undefined;
}

function extractRegistrarName(entities: unknown): string | undefined {
  if (!Array.isArray(entities)) return undefined;
  for (const entity of entities.slice(0, 15)) {
    const name = extractRegistrarFromEntity(entity);
    if (name) return name;
  }
  return undefined;
}

interface RdapDates {
  createdDate?: string;
  updatedDate?: string;
  expirationDate?: string;
}

function extractRdapDates(events: unknown): RdapDates {
  const dates: RdapDates = {};
  if (!Array.isArray(events)) return dates;

  for (const ev of events.slice(0, 20)) {
    if (!ev || typeof ev !== 'object' || Array.isArray(ev)) continue;
    const rec = ev as Record<string, unknown>;
    const action = typeof rec.eventAction === 'string' ? rec.eventAction.toLowerCase() : '';
    const dateStr = typeof rec.eventDate === 'string' ? rec.eventDate : '';
    if (!dateStr || Number.isNaN(Date.parse(dateStr))) continue;

    if (action === 'registration') {
      dates.createdDate = dateStr.slice(0, 10);
    } else if (action === 'last changed' || action === 'last update of rdap database') {
      dates.updatedDate ??= dateStr.slice(0, 10);
    } else if (action === 'expiration') {
      dates.expirationDate = dateStr.slice(0, 10);
    }
  }
  return dates;
}

function computeDomainAgeDays(createdDate: string | undefined, nowMs: number): number | undefined {
  if (!createdDate) return undefined;
  const parsedMs = Date.parse(createdDate);
  if (Number.isNaN(parsedMs)) return undefined;
  return Math.max(0, Math.floor((nowMs - parsedMs) / (1000 * 60 * 60 * 24)));
}

function buildRdapDetail(createdDate: string | undefined, registrar: string | undefined): string {
  if (!createdDate) {
    return 'RDAP record retrieved, but registration creation date was not published by the registry.';
  }
  if (registrar) {
    return `Registered on ${createdDate} via ${registrar}.`;
  }
  return `Registered on ${createdDate}.`;
}

export function parseRdapResponse(
  raw: unknown,
  registrableDomain: string,
  nowMs = Date.now()
): RdapResult | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;

  const hasValidDomainShape =
    obj.objectClassName === 'domain' ||
    typeof obj.ldhName === 'string' ||
    Array.isArray(obj.events) ||
    Array.isArray(obj.entities) ||
    Array.isArray(obj.status);
  if (!hasValidDomainShape) return null;

  const { createdDate, updatedDate, expirationDate } = extractRdapDates(obj.events);
  const domainAgeDays = computeDomainAgeDays(createdDate, nowMs);

  const domainStatuses: string[] = Array.isArray(obj.status)
    ? obj.status
        .slice(0, 10)
        .filter((s): s is string => typeof s === 'string')
        .map((s) => sanitizeDisplayText(s, 64))
        .filter(Boolean)
    : [];

  const registrar = extractRegistrarName(obj.entities);

  return {
    status: 'available',
    checkedAt: nowMs,
    registrableDomain,
    registrar,
    createdDate,
    updatedDate,
    expirationDate,
    domainAgeDays,
    domainStatuses,
    detail: buildRdapDetail(createdDate, registrar),
    dataSentDisclosure: DISCLOSURE,
  };
}

function isInvalidRdapDomain(cleanDomain: string): boolean {
  return (
    !cleanDomain ||
    !cleanDomain.includes('.') ||
    isIpLiteralHost(cleanDomain) ||
    isPrivateOrLocalHost(cleanDomain)
  );
}

function buildRdapHttpError(statusCode: number, cleanDomain: string): RdapResult {
  if (statusCode === 404) {
    return {
      status: 'unavailable',
      checkedAt: Date.now(),
      registrableDomain: cleanDomain,
      domainStatuses: [],
      detail: 'No public RDAP record was found for this TLD or domain.',
      dataSentDisclosure: DISCLOSURE,
    };
  }
  if (statusCode === 429) {
    return {
      status: 'rate_limited',
      checkedAt: Date.now(),
      registrableDomain: cleanDomain,
      domainStatuses: [],
      detail: 'RDAP server rate limit reached.',
      dataSentDisclosure: DISCLOSURE,
    };
  }
  return {
    status: 'error',
    checkedAt: Date.now(),
    registrableDomain: cleanDomain,
    domainStatuses: [],
    detail: `RDAP registry returned HTTP ${statusCode}.`,
    dataSentDisclosure: DISCLOSURE,
  };
}

function handleRdapError(error: unknown, cleanDomain: string): RdapResult {
  if (error instanceof RateLimitExceededError) {
    return {
      status: 'rate_limited',
      checkedAt: Date.now(),
      registrableDomain: cleanDomain,
      domainStatuses: [],
      detail: 'Local safety rate limit reached for RDAP requests.',
      dataSentDisclosure: DISCLOSURE,
    };
  }
  if (error instanceof SyntaxError) {
    safeLogger.warn('rdap', 'Received non-JSON RDAP response', error);
    return {
      status: 'error',
      checkedAt: Date.now(),
      registrableDomain: cleanDomain,
      domainStatuses: [],
      detail: 'RDAP server returned an unexpected non-JSON response.',
      dataSentDisclosure: DISCLOSURE,
    };
  }
  const isAbort = error instanceof Error && error.name === 'AbortError';
  safeLogger.warn('rdap', isAbort ? 'RDAP lookup timed out' : 'Lookup failed', error);
  return {
    status: isAbort ? 'timeout' : 'unavailable',
    checkedAt: Date.now(),
    registrableDomain: cleanDomain,
    domainStatuses: [],
    detail: isAbort
      ? 'RDAP domain registration lookup timed out.'
      : 'RDAP server could not be reached.',
    dataSentDisclosure: DISCLOSURE,
  };
}

/**
 * Fetches public domain registration metadata via RDAP (registrable domain only).
 */
export async function checkRdap(params: {
  registrableDomain: string;
  enabled: boolean;
  signal?: AbortSignal;
  fetchImpl?: typeof fetch;
}): Promise<RdapResult> {
  const { registrableDomain, enabled, signal, fetchImpl = fetch } = params;
  const cleanDomain = registrableDomain.trim().toLowerCase();

  if (!enabled) {
    return {
      status: 'disabled',
      registrableDomain: cleanDomain,
      domainStatuses: [],
      detail: 'RDAP domain registration lookup is disabled in Settings.',
      dataSentDisclosure: DISCLOSURE,
    };
  }

  if (isInvalidRdapDomain(cleanDomain)) {
    return {
      status: 'unavailable',
      registrableDomain: cleanDomain,
      domainStatuses: [],
      detail: 'RDAP domain lookup applies only to public registered domains.',
      dataSentDisclosure: DISCLOSURE,
    };
  }

  const cacheKey = `rdap:${cleanDomain}`;
  const cached = getCachedThreatIntel<RdapResult>(cacheKey);
  if (cached) return cached;

  try {
    const response = await fetchAllowlistedApi(
      `${RDAP_BASE_URL}${encodeURIComponent(cleanDomain)}`,
      {
        method: 'GET',
        headers: { Accept: 'application/rdap+json, application/json' },
      },
      undefined,
      fetchImpl,
      signal,
      { allowHttpsRedirect: true }
    );

    if (!response.ok) {
      return buildRdapHttpError(response.status, cleanDomain);
    }

    const json: unknown = await readBoundedJson(response);
    const parsed = parseRdapResponse(json, cleanDomain);
    if (!parsed) {
      return {
        status: 'error',
        checkedAt: Date.now(),
        registrableDomain: cleanDomain,
        domainStatuses: [],
        detail: 'RDAP response could not be validated.',
        dataSentDisclosure: DISCLOSURE,
      };
    }

    setCachedThreatIntel(cacheKey, parsed, RDAP_CACHE_TTL_MS);
    return parsed;
  } catch (error) {
    return handleRdapError(error, cleanDomain);
  }
}
