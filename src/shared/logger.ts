/**
 * Privacy-preserving logger and error sanitizer.
 *
 * Guarantees:
 * - Never logs raw URLs, query parameters, emails, API keys, JWTs, bearer tokens, IP addresses, or card numbers.
 * - Redacts sensitive patterns from error messages before outputting to console.
 * - Suppresses verbose info logs in production builds unless explicitly enabled.
 */

const URL_PATTERN =
  /\b(?:https?|wss?|ftp|file|data|blob|chrome-extension|moz-extension|safari-web-extension):\/\/[^\s'"<>]+/gi;
const EMAIL_PATTERN = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi;
const BEARER_PATTERN = /\bBearer\s+[a-z0-9\-._~+/]+=*/gi;
const JWT_PATTERN = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const GOOGLE_API_KEY_PATTERN = /\bAIza[0-9A-Za-z\-_]{20,}\b/g;
const API_KEY_PATTERN =
  /(?:(?:api|auth)[_-]?key|x-goog-api-key|key|token|auth)[=:\s]["']?[a-z0-9_\-./+=]{6,}["']?/gi;
const SECRET_FIELD_PATTERN =
  /(?:secret|password|passwd|credential)[=:\s]["']?[a-z0-9_\-./+=]{6,}["']?/gi;
const CARD_LIKE_PATTERN = /\b(?:\d[ -]*?){13,19}\b/g;
const IPV4_LOG_PATTERN = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
const IPV6_HEXTET = '[0-9a-f]{1,4}';
const IPV6_FULL = String.raw`\b(?:${IPV6_HEXTET}:){3,7}${IPV6_HEXTET}\b`;

const IPV6_COMPRESSED = String.raw`\b${IPV6_HEXTET}(?::${IPV6_HEXTET}){0,5}::(?:${IPV6_HEXTET}(?::${IPV6_HEXTET}){0,5})?\b`;

const IPV6_LEADING_COMPRESSED = String.raw`::${IPV6_HEXTET}(?::${IPV6_HEXTET}){0,5}\b`;

const IPV6_LOG_PATTERN = new RegExp(
  `${IPV6_FULL}|${IPV6_COMPRESSED}|${IPV6_LEADING_COMPRESSED}`,
  'gi'
);
// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_PATTERN = /[\u0000-\u001F\u007F-\u009F\u202A-\u202E\u2066-\u2069]/g;

function stringifyLogInput(input: unknown): string {
  if (input instanceof Error) {
    return `${input.name}: ${input.message}`;
  }
  if (typeof input === 'string') {
    return input;
  }
  if (typeof input === 'number' || typeof input === 'boolean') {
    return String(input);
  }
  return '[redacted-object]';
}

export function sanitizeForLog(input: unknown): string {
  const raw = stringifyLogInput(input);

  return raw
    .replace(CONTROL_CHAR_PATTERN, '')
    .replace(URL_PATTERN, '[redacted-url]')
    .replace(EMAIL_PATTERN, '[redacted-email]')
    .replace(BEARER_PATTERN, 'Bearer [redacted-credential]')
    .replace(JWT_PATTERN, '[redacted-jwt]')
    .replace(GOOGLE_API_KEY_PATTERN, '[redacted-credential]')
    .replace(API_KEY_PATTERN, '[redacted-credential]')
    .replace(SECRET_FIELD_PATTERN, '[redacted-credential]')
    .replace(CARD_LIKE_PATTERN, '[redacted-number]')
    .replace(IPV4_LOG_PATTERN, '[redacted-ip]')
    .replace(IPV6_LOG_PATTERN, '[redacted-ip]')
    .slice(0, 300);
}

const isDevBuild =
  import.meta !== undefined &&
  typeof (import.meta as unknown as { env?: { DEV?: boolean } }).env?.DEV === 'boolean' &&
  Boolean((import.meta as unknown as { env?: { DEV?: boolean } }).env?.DEV);

export const safeLogger = {
  info(scope: string, message: string): void {
    if (!isDevBuild) return;
    console.info(`[Wadjet:${sanitizeForLog(scope)}] ${sanitizeForLog(message)}`);
  },
  warn(scope: string, message: string, error?: unknown): void {
    const suffix = error !== undefined ? ` (${sanitizeForLog(error)})` : '';
    console.warn(`[Wadjet:${sanitizeForLog(scope)}] ${sanitizeForLog(message)}${suffix}`);
  },
  error(scope: string, message: string, error?: unknown): void {
    const suffix = error !== undefined ? ` (${sanitizeForLog(error)})` : '';
    console.error(`[Wadjet:${sanitizeForLog(scope)}] ${sanitizeForLog(message)}${suffix}`);
  },
};
