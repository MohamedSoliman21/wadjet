import { RECOGNIZED_PAYMENT_PROCESSORS } from '@/shared/constants';
import { matchTrackerSignature } from '@/privacy/tracker-detector';
import { extractRegistrableDomain } from '@/security/url-analyzer';
import type { PageResourceRecord, ThirdPartyCategory, ThirdPartyService } from '@/shared/types';

const KNOWN_FONT_PROVIDERS: Record<string, string> = {
  'fonts.googleapis.com': 'Google Fonts',
  'fonts.gstatic.com': 'Google Fonts Assets',
  'use.typekit.net': 'Adobe Fonts (Typekit)',
  'p.typekit.net': 'Adobe Fonts',
  'use.fontawesome.com': 'Font Awesome',
  'kit.fontawesome.com': 'Font Awesome',
  'fonts.bunny.net': 'Bunny Fonts',
  'rsms.me': 'Inter Webfont CDN',
};

const KNOWN_AUTH_SERVICES: Record<string, string> = {
  'auth0.com': 'Auth0 Identity Provider',
  'cdn.auth0.com': 'Auth0 Identity SDK',
  'okta.com': 'Okta Identity Provider',
  'oktacdn.com': 'Okta Identity Assets',
  'accounts.google.com': 'Google Sign-In / OAuth',
  'login.microsoftonline.com': 'Microsoft Entra / OAuth',
  'login.live.com': 'Microsoft Account Auth',
  'appleid.cdn-apple.com': 'Sign in with Apple',
  'clerk.com': 'Clerk Authentication',
  'clerk.accounts.dev': 'Clerk Authentication',
  'cognito-idp.amazonaws.com': 'AWS Cognito Auth',
  'identitytoolkit.googleapis.com': 'Firebase Authentication',
};

const KNOWN_CDN_SERVICES: Record<string, string> = {
  'cloudflare.com': 'Cloudflare CDN / Security',
  'cdnjs.cloudflare.com': 'Cloudflare cdnjs Library CDN',
  'jsdelivr.net': 'jsDelivr Open-Source CDN',
  'unpkg.com': 'unpkg Package CDN',
  'gstatic.com': 'Google Static Assets',
  'cloudfront.net': 'Amazon CloudFront CDN',
  'amazonaws.com': 'Amazon Web Services',
  'fastly.net': 'Fastly CDN',
  'akamaized.net': 'Akamai CDN',
  'akamaihd.net': 'Akamai CDN',
  'azureedge.net': 'Microsoft Azure CDN',
  'bootstrapcdn.com': 'Bootstrap CDN',
  'jquery.com': 'jQuery CDN',
  'fontawesome.com': 'Font Awesome CDN',
  'netlify.app': 'Netlify Hosting',
  'githubassets.com': 'GitHub Static Assets',
};

const KNOWN_FUNCTIONAL_EMBEDS: Record<string, string> = {
  'youtube.com': 'YouTube Video Embed',
  'youtube-nocookie.com': 'YouTube Privacy-Enhanced Embed',
  'vimeo.com': 'Vimeo Video Embed',
  'maps.googleapis.com': 'Google Maps Embed',
  'recaptcha.net': 'Google reCAPTCHA Anti-Abuse',
  'www.google.com': 'Google Embed / reCAPTCHA',
  'hcaptcha.com': 'hCaptcha Anti-Abuse',
  'challenges.cloudflare.com': 'Cloudflare Turnstile Anti-Abuse',
  'intercom.io': 'Intercom Support Chat',
  'zendesk.com': 'Zendesk Customer Support',
  'zdassets.com': 'Zendesk Assets',
  'crisp.chat': 'Crisp Support Chat',
  'gravatar.com': 'Gravatar Avatars',
};

function lookupDomainMap(
  hostname: string,
  registrableDomain: string,
  map: Record<string, string>
): string | undefined {
  if (Object.hasOwn(map, hostname)) return map[hostname];
  for (const [key, value] of Object.entries(map)) {
    if (hostname.endsWith(`.${key}`)) return value;
  }
  if (registrableDomain && Object.hasOwn(map, registrableDomain)) return map[registrableDomain];
  return undefined;
}

function classifySingleResource(
  resourceUrl: string,
  hostname: string,
  regDomain: string
): {
  serviceName: string;
  category: ThirdPartyCategory;
  explanation: string;
} {
  const trackerSig = matchTrackerSignature(resourceUrl);
  if (trackerSig) {
    let category: ThirdPartyCategory = 'tracker';
    if (trackerSig.category === 'advertising') category = 'advertising';
    else if (trackerSig.category === 'session_replay') category = 'session_replay';
    else if (trackerSig.category === 'analytics' || trackerSig.category === 'error_telemetry') {
      category = 'analytics';
    }
    return {
      serviceName: trackerSig.name,
      category,
      explanation: trackerSig.privacyImplication,
    };
  }

  const fontName = lookupDomainMap(hostname, regDomain, KNOWN_FONT_PROVIDERS);
  if (fontName) {
    return {
      serviceName: fontName,
      category: 'font_provider',
      explanation:
        'Webfont delivery service loading typography assets. Generally functional, though the provider observes request IP and referrer.',
    };
  }

  const authName = lookupDomainMap(hostname, regDomain, KNOWN_AUTH_SERVICES);
  if (authName) {
    return {
      serviceName: authName,
      category: 'auth_service',
      explanation:
        'Identity and Single Sign-On (SSO) authentication provider used for account sign-in.',
    };
  }

  const paymentName = lookupDomainMap(hostname, regDomain, RECOGNIZED_PAYMENT_PROCESSORS);
  if (paymentName) {
    return {
      serviceName: paymentName,
      category: 'payment_processor',
      explanation:
        'Recognized payment processor infrastructure commonly used to isolate card handling from merchant servers.',
    };
  }

  const embedName = lookupDomainMap(hostname, regDomain, KNOWN_FUNCTIONAL_EMBEDS);
  if (embedName) {
    return {
      serviceName: embedName,
      category: 'functional_embed',
      explanation:
        'Embedded third-party widget (such as video, maps, support chat, or anti-bot verification).',
    };
  }

  const cdnName = lookupDomainMap(hostname, regDomain, KNOWN_CDN_SERVICES);
  if (cdnName) {
    return {
      serviceName: cdnName,
      category: 'cdn_infrastructure',
      explanation:
        'Content delivery network or static asset provider serving scripts, libraries, or media reliably.',
    };
  }

  return {
    serviceName: regDomain,
    category: 'unclassified',
    explanation:
      'External domain receiving resource requests from this page. Third-party services are common for hosting assets, APIs, or media and are not inherently malicious.',
  };
}

/**
 * Extracts and validates an external HTTP(S) host from a resource URL.
 */
function parseExternalResourceHost(
  url: string,
  pageRegistrableDomain: string
): { hostname: string; regDomain: string } | null {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
  const hostname = parsed.hostname.toLowerCase();
  const regDomain = extractRegistrableDomain(hostname);
  if (!regDomain || (pageRegistrableDomain && regDomain === pageRegistrableDomain)) {
    return null;
  }
  return { hostname, regDomain };
}

/**
 * Groups third-party page resources by service/company and categorizes their role.
 *
 * Groups by `(registrableDomain, category)` so a benign font/CDN subdomain on a large platform
 * never masks a tracker or auth service sharing the same parent domain.
 */
export function analyzeThirdPartyServices(
  resources: PageResourceRecord[],
  pageRegistrableDomain: string
): {
  services: ThirdPartyService[];
  totalExternalRequests: number;
  requestsByType: Record<string, number>;
} {
  const byKey = new Map<string, ThirdPartyService>();
  const regDomainCategories = new Map<string, Set<ThirdPartyCategory>>();
  const requestsByType: Record<string, number> = {};
  let totalExternalRequests = 0;

  for (const resource of resources) {
    const external = parseExternalResourceHost(resource.url, pageRegistrableDomain);
    if (!external) continue;

    const { hostname, regDomain } = external;
    totalExternalRequests += 1;
    const rType = resource.initiatorType || 'other';
    requestsByType[rType] = (requestsByType[rType] ?? 0) + 1;

    const classified = classifySingleResource(resource.url, hostname, regDomain);
    const groupKey = `${regDomain}:${classified.category}`;

    const existing = byKey.get(groupKey);
    if (existing) {
      existing.requestCount += 1;
      if (!existing.resourceTypes.includes(rType)) {
        existing.resourceTypes.push(rType);
      }
      continue;
    }

    const catsForReg = regDomainCategories.get(regDomain) ?? new Set<ThirdPartyCategory>();
    const hasMultipleRoles = catsForReg.size > 0;
    catsForReg.add(classified.category);
    regDomainCategories.set(regDomain, catsForReg);

    byKey.set(groupKey, {
      domain: hasMultipleRoles ? hostname : regDomain,
      serviceName: classified.serviceName,
      category: classified.category,
      requestCount: 1,
      resourceTypes: [rType],
      explanation: classified.explanation,
    });
  }

  const services = Array.from(byKey.values()).sort((a, b) => b.requestCount - a.requestCount);
  return { services, totalExternalRequests, requestsByType };
}
