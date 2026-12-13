import { ALLOWED_EXTERNAL_API_HOSTS, EXTERNAL_API_TIMEOUT_MS } from '@/shared/constants';
import { isPrivateOrLocalHost } from '@/security/url-analyzer';
import { safeLogger } from '@/shared/logger';

interface CacheEntry<T> {
  value: T;
  expiresAt: number;
}

const MAX_CACHE_ENTRIES = 250;
const threatIntelCache = new Map<string, CacheEntry<unknown>>();

// Per-provider sliding-window rate limiter (default: 30 requests per 60s per allowlisted host)
const RATE_LIMIT_WINDOW_MS = 60_000;
const DEFAULT_MAX_REQUESTS_PER_WINDOW = 30;
const providerRequestTimestamps = new Map<string, number[]>();

export const MAX_EXTERNAL_JSON_BYTES = 512 * 1024; // 512 KB cap to prevent OOM DoS

async function readStreamWithLimit(
  body: ReadableStream<Uint8Array>,
  maxBytes: number
): Promise<Uint8Array> {
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  let exceeded = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        exceeded = true;
        break;
      }
      chunks.push(value);
    }
    if (exceeded) {
      await reader.cancel().catch(() => {});
      throw new SyntaxError('External API response exceeded maximum allowed size');
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return merged;
}

/**
 * Safely reads and parses a JSON response with a strict byte ceiling so untrusted
 * external servers (e.g., third-party RDAP registries) cannot exhaust service-worker memory.
 */
export async function readBoundedJson(
  response: Response,
  maxBytes = MAX_EXTERNAL_JSON_BYTES
): Promise<unknown> {
  const declaredLen = response.headers?.get?.('content-length');
  if (declaredLen) {
    const parsedLen = Number.parseInt(declaredLen, 10);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      throw new SyntaxError('External API response exceeded maximum allowed size');
    }
  }

  if (response.body && typeof response.body.getReader === 'function') {
    const merged = await readStreamWithLimit(response.body, maxBytes);
    return JSON.parse(new TextDecoder().decode(merged)) as unknown;
  }

  const text = await response.text();
  if (text.length > maxBytes) {
    throw new SyntaxError('External API response exceeded maximum allowed size');
  }
  return JSON.parse(text) as unknown;
}

export class RateLimitExceededError extends Error {
  constructor(public readonly host: string) {
    super(`Rate limit exceeded for external threat intelligence provider`);
    this.name = 'RateLimitExceededError';
  }
}

export function getCachedThreatIntel<T>(key: string): T | null {
  const entry = threatIntelCache.get(key);
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) {
    threatIntelCache.delete(key);
    return null;
  }
  return entry.value as T;
}

export function setCachedThreatIntel<T>(key: string, value: T, ttlMs: number): void {
  if (threatIntelCache.has(key)) {
    threatIntelCache.delete(key);
  } else if (threatIntelCache.size >= MAX_CACHE_ENTRIES) {
    const firstKey = threatIntelCache.keys().next().value;
    if (firstKey !== undefined) {
      threatIntelCache.delete(firstKey);
    }
  }
  threatIntelCache.set(key, {
    value,
    expiresAt: Date.now() + ttlMs,
  });
}

export function clearThreatIntelCache(): number {
  const count = threatIntelCache.size;
  threatIntelCache.clear();
  providerRequestTimestamps.clear();
  return count;
}

export function checkAndConsumeRateLimit(
  hostname: string,
  maxRequests = DEFAULT_MAX_REQUESTS_PER_WINDOW,
  windowMs = RATE_LIMIT_WINDOW_MS,
  nowMs = Date.now()
): boolean {
  const existing = providerRequestTimestamps.get(hostname) ?? [];
  const cutoff = nowMs - windowMs;
  const recent = existing.filter((ts) => ts > cutoff);
  if (recent.length >= maxRequests) {
    providerRequestTimestamps.set(hostname, recent);
    return false;
  }
  recent.push(nowMs);
  providerRequestTimestamps.set(hostname, recent);
  return true;
}

export interface AllowlistedFetchOptions {
  allowHttpsRedirect?: boolean;
}

/**
 * Validates that an outbound request targets ONLY an explicitly allowlisted
 * threat intelligence host over HTTPS (default port, no credentials),
 * enforces per-host rate limiting, forbids unexpected redirects unless explicitly
 * permitted for HTTPS RDAP bootstrap servers, composes independent timeouts with
 * optional caller AbortSignal, and disables cookies/caching.
 */
function validateAllowlistedEndpoint(endpointUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(endpointUrl);
  } catch {
    throw new Error('Invalid external API endpoint URL');
  }

  if (
    parsed.protocol !== 'https:' ||
    parsed.port !== '' ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    !ALLOWED_EXTERNAL_API_HOSTS.has(parsed.hostname)
  ) {
    safeLogger.warn('api-guard', 'Blocked outbound request to non-allowlisted endpoint');
    throw new Error('Blocked outbound request to unauthorized external host');
  }
  return parsed;
}

const MAX_REDIRECT_HOPS = 5;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

function assertPublicHttpsRedirectTarget(rawTarget: string, baseUrl?: string): string {
  let targetUrl: URL;
  try {
    targetUrl = baseUrl ? new URL(rawTarget, baseUrl) : new URL(rawTarget);
  } catch {
    throw new Error('Blocked external redirect with invalid target URL');
  }
  if (
    targetUrl.protocol !== 'https:' ||
    targetUrl.port !== '' ||
    targetUrl.username !== '' ||
    targetUrl.password !== '' ||
    isPrivateOrLocalHost(targetUrl.hostname)
  ) {
    safeLogger.warn('api-guard', 'Blocked insecure or private external API redirect');
    throw new Error('Blocked outbound redirect to non-HTTPS or private host');
  }
  return targetUrl.href;
}

async function followOpaqueRedirect(
  currentUrl: string,
  init: RequestInit,
  signal: AbortSignal,
  fetchImpl: typeof fetch
): Promise<Response> {
  const followed = await fetchImpl(currentUrl, {
    ...init,
    signal,
    credentials: 'omit',
    cache: 'no-store',
    redirect: 'follow',
  });
  if (followed.url) {
    assertPublicHttpsRedirectTarget(followed.url);
  }
  return followed;
}

function resolveNextRedirectUrl(response: Response, currentUrl: string, hop: number): string {
  if (hop >= MAX_REDIRECT_HOPS) {
    throw new Error('Blocked external redirect: exceeded maximum redirect hops');
  }
  const location = response.headers.get('location');
  if (!location) {
    throw new Error('Blocked external redirect missing Location header');
  }
  return assertPublicHttpsRedirectTarget(location, currentUrl);
}

async function fetchWithValidatedHttpsRedirects(
  endpointUrl: string,
  init: RequestInit,
  signal: AbortSignal,
  fetchImpl: typeof fetch
): Promise<Response> {
  let currentUrl = endpointUrl;
  for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop++) {
    const response = await fetchImpl(currentUrl, {
      ...init,
      signal,
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'manual',
    });

    if (response.type === 'opaqueredirect' || response.status === 0) {
      return followOpaqueRedirect(currentUrl, init, signal, fetchImpl);
    }

    if (REDIRECT_STATUSES.has(response.status)) {
      currentUrl = resolveNextRedirectUrl(response, currentUrl, hop);
      continue;
    }

    if (response.url) {
      assertPublicHttpsRedirectTarget(response.url);
    }

    return response;
  }

  throw new Error('Blocked external redirect: exceeded maximum redirect hops');
}

export async function fetchAllowlistedApi(
  endpointUrl: string,
  init: RequestInit = {},
  timeoutMs = EXTERNAL_API_TIMEOUT_MS,
  fetchImpl: typeof fetch = fetch,
  callerSignal?: AbortSignal,
  options: AllowlistedFetchOptions = {}
): Promise<Response> {
  const parsed = validateAllowlistedEndpoint(endpointUrl);

  if (callerSignal?.aborted) {
    const abortErr = new Error('Request aborted');
    abortErr.name = 'AbortError';
    throw abortErr;
  }

  if (!checkAndConsumeRateLimit(parsed.hostname)) {
    safeLogger.warn('api-guard', 'Rate limit reached for external threat intelligence provider');
    throw new RateLimitExceededError(parsed.hostname);
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  const onCallerAbort = () => controller.abort();
  callerSignal?.addEventListener('abort', onCallerAbort, { once: true });

  try {
    if (!options.allowHttpsRedirect) {
      return await fetchImpl(endpointUrl, {
        ...init,
        signal: controller.signal,
        credentials: 'omit',
        cache: 'no-store',
        redirect: 'error',
      });
    }

    return await fetchWithValidatedHttpsRedirects(endpointUrl, init, controller.signal, fetchImpl);
  } finally {
    clearTimeout(timer);
    callerSignal?.removeEventListener('abort', onCallerAbort);
  }
}
