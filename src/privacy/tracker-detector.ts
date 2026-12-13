import { extractRegistrableDomain } from '@/security/url-analyzer';
import type { DetectedTracker, PageResourceRecord, TrackerCategory } from '@/shared/types';

export interface TrackerSignature {
  id: string;
  name: string;
  vendor: string;
  domains: string[];
  category: TrackerCategory;
  privacyImplication: string;
}

export const TRACKER_SIGNATURES: ReadonlyArray<TrackerSignature> = [
  {
    id: 'google-analytics',
    name: 'Google Analytics',
    vendor: 'Google',
    domains: ['google-analytics.com', 'analytics.google.com'],
    category: 'analytics',
    privacyImplication:
      'Measures page views, user journeys, and browser attributes for site analytics.',
  },
  {
    id: 'google-tag-manager',
    name: 'Google Tag Manager',
    vendor: 'Google',
    domains: ['googletagmanager.com'],
    category: 'tag_manager',
    privacyImplication:
      'Container script that dynamically loads analytics, marketing, or conversion tags.',
  },
  {
    id: 'google-doubleclick',
    name: 'Google DoubleClick / AdSense',
    vendor: 'Google',
    domains: [
      'doubleclick.net',
      'googlesyndication.com',
      'googleadservices.com',
      'adservice.google.com',
    ],
    category: 'advertising',
    privacyImplication:
      'Cross-site advertising network used for ad targeting, conversion attribution, and retargeting.',
  },
  {
    id: 'meta-pixel',
    name: 'Meta / Facebook Pixel',
    vendor: 'Meta',
    domains: ['connect.facebook.net', 'facebook.com/tr', 'pixel.facebook.com'],
    category: 'social_tracker',
    privacyImplication:
      'Reports page visits and user actions to Meta for audience building and cross-site ad targeting.',
  },
  {
    id: 'tiktok-pixel',
    name: 'TikTok Pixel',
    vendor: 'ByteDance / TikTok',
    domains: ['analytics.tiktok.com', 'business-api.tiktok.com'],
    category: 'advertising',
    privacyImplication:
      'Tracks browsing behavior and conversion events for TikTok advertising campaigns.',
  },
  {
    id: 'hotjar',
    name: 'Hotjar',
    vendor: 'Hotjar / Contentsquare',
    domains: ['hotjar.com', 'hotjar.io', 'contentsquare.net'],
    category: 'session_replay',
    privacyImplication:
      'Session recording and heatmap script that can capture mouse movements, clicks, and page interactions.',
  },
  {
    id: 'fullstory',
    name: 'FullStory',
    vendor: 'FullStory',
    domains: ['fullstory.com'],
    category: 'session_replay',
    privacyImplication:
      'Records detailed DOM interactions and user sessions; sensitive inputs must be masked by the site.',
  },
  {
    id: 'microsoft-clarity',
    name: 'Microsoft Clarity',
    vendor: 'Microsoft',
    domains: ['clarity.ms'],
    category: 'session_replay',
    privacyImplication: 'Session replay and heatmap telemetry recording page interaction flows.',
  },
  {
    id: 'logrocket',
    name: 'LogRocket',
    vendor: 'LogRocket',
    domains: ['logrocket.io', 'lr-ingest.io', 'logrocket.com'],
    category: 'session_replay',
    privacyImplication:
      'Frontend session replay and diagnostic telemetry capturing DOM state and network events.',
  },
  {
    id: 'mouseflow',
    name: 'Mouseflow',
    vendor: 'Mouseflow',
    domains: ['mouseflow.com', 'cdn.mouseflow.com'],
    category: 'session_replay',
    privacyImplication:
      'Session replay and interaction heatmap script recording clicks, scrolling, and navigation.',
  },
  {
    id: 'fingerprintjs',
    name: 'FingerprintJS / Device Fingerprinting',
    vendor: 'Fingerprint',
    domains: ['fpjs.io', 'fpcdn.io', 'fingerprintjs.com'],
    category: 'fingerprinting',
    privacyImplication:
      'Collects browser and hardware characteristics to generate persistent device identifiers across visits.',
  },
  {
    id: 'criteo',
    name: 'Criteo',
    vendor: 'Criteo',
    domains: ['criteo.com', 'criteo.net'],
    category: 'advertising',
    privacyImplication:
      'Behavioral retargeting ad network tracking shopping and browsing interests across sites.',
  },
  {
    id: 'taboola',
    name: 'Taboola',
    vendor: 'Taboola',
    domains: ['taboola.com', 'taboolasyndication.com'],
    category: 'advertising',
    privacyImplication:
      'Content recommendation and behavioral advertising network tracking reading habits across publishers.',
  },
  {
    id: 'outbrain',
    name: 'Outbrain',
    vendor: 'Outbrain',
    domains: ['outbrain.com', 'outbrainimg.com'],
    category: 'advertising',
    privacyImplication: 'Cross-publisher advertising and audience profiling widget.',
  },
  {
    id: 'appnexus',
    name: 'Xandr / AppNexus',
    vendor: 'Microsoft Advertising',
    domains: ['adnxs.com'],
    category: 'advertising',
    privacyImplication:
      'Programmatic real-time bidding ad exchange used for cross-site user targeting.',
  },
  {
    id: 'amazon-ads',
    name: 'Amazon Advertising',
    vendor: 'Amazon',
    domains: ['amazon-adsystem.com'],
    category: 'advertising',
    privacyImplication: 'Ad delivery and cross-site shopping attribution tracker.',
  },
  {
    id: 'linkedin-insight',
    name: 'LinkedIn Insight Tag',
    vendor: 'LinkedIn / Microsoft',
    domains: ['snap.licdn.com', 'ads.linkedin.com', 'px.ads.linkedin.com'],
    category: 'social_tracker',
    privacyImplication:
      'Links website visits to LinkedIn professional profiles for B2B ad targeting and analytics.',
  },
  {
    id: 'x-twitter-ads',
    name: 'X / Twitter Ads Pixel',
    vendor: 'X Corp.',
    domains: ['static.ads-twitter.com', 'ads-twitter.com', 't.co/i/adsct'],
    category: 'social_tracker',
    privacyImplication: 'Tracks page views and conversions for X/Twitter ad campaigns.',
  },
  {
    id: 'bing-uet',
    name: 'Microsoft Advertising UET',
    vendor: 'Microsoft',
    domains: ['bat.bing.com'],
    category: 'advertising',
    privacyImplication:
      'Tracks site actions and conversions for Microsoft/Bing search advertising.',
  },
  {
    id: 'segment',
    name: 'Twilio Segment',
    vendor: 'Twilio',
    domains: ['cdn.segment.com', 'api.segment.io', 'segment.io'],
    category: 'analytics',
    privacyImplication:
      'Customer data platform forwarding behavioral events to connected analytics and marketing tools.',
  },
  {
    id: 'mixpanel',
    name: 'Mixpanel',
    vendor: 'Mixpanel',
    domains: ['mixpanel.com', 'mxpnl.com'],
    category: 'analytics',
    privacyImplication: 'Product event analytics measuring feature usage and user funnels.',
  },
  {
    id: 'amplitude',
    name: 'Amplitude',
    vendor: 'Amplitude',
    domains: ['amplitude.com'],
    category: 'analytics',
    privacyImplication: 'Behavioral product analytics tracking user interaction events.',
  },
  {
    id: 'hubspot',
    name: 'HubSpot Tracking',
    vendor: 'HubSpot',
    domains: ['hs-scripts.com', 'hs-analytics.net', 'hubspot.com', 'hscollectedforms.net'],
    category: 'analytics',
    privacyImplication:
      'Marketing automation and CRM tracker that may associate page visits and form metadata with leads.',
  },
  {
    id: 'cloudflare-web-analytics',
    name: 'Cloudflare Web Analytics',
    vendor: 'Cloudflare',
    domains: ['cloudflareinsights.com'],
    category: 'analytics',
    privacyImplication:
      'Privacy-oriented web performance and pageview analytics beacon hosted by Cloudflare.',
  },
  {
    id: 'vercel-analytics',
    name: 'Vercel Speed / Web Insights',
    vendor: 'Vercel',
    domains: ['vercel-insights.com', 'va.vercel-scripts.com'],
    category: 'analytics',
    privacyImplication: 'Web vitals and pageview analytics telemetry for sites hosted on Vercel.',
  },
  {
    id: 'adroll',
    name: 'AdRoll',
    vendor: 'NextRoll',
    domains: ['adroll.com'],
    category: 'advertising',
    privacyImplication: 'Cross-site ad retargeting tracker.',
  },
  {
    id: 'scorecardresearch',
    name: 'Comscore / ScorecardResearch',
    vendor: 'Comscore',
    domains: ['scorecardresearch.com', 'sb.scorecardresearch.com'],
    category: 'analytics',
    privacyImplication:
      'Cross-site audience measurement beacon used by publishers and media networks.',
  },
  {
    id: 'pubmatic',
    name: 'PubMatic',
    vendor: 'PubMatic',
    domains: ['pubmatic.com'],
    category: 'advertising',
    privacyImplication: 'Programmatic supply-side advertising exchange.',
  },
  {
    id: 'rubicon',
    name: 'Magnite / Rubicon Project',
    vendor: 'Magnite',
    domains: ['rubiconproject.com'],
    category: 'advertising',
    privacyImplication: 'Real-time bidding ad exchange.',
  },
  {
    id: 'pinterest-tag',
    name: 'Pinterest Tag',
    vendor: 'Pinterest',
    domains: ['ct.pinterest.com', 's.pinimg.com'],
    category: 'social_tracker',
    privacyImplication: 'Tracks browsing and shopping actions for Pinterest ad targeting.',
  },
  {
    id: 'snap-pixel',
    name: 'Snapchat Pixel',
    vendor: 'Snap Inc.',
    domains: ['sc-static.net', 'tr.snapchat.com'],
    category: 'social_tracker',
    privacyImplication: 'Reports site events for Snapchat advertising attribution.',
  },
  {
    id: 'sentry',
    name: 'Sentry Error Monitoring',
    vendor: 'Sentry',
    domains: ['sentry.io', 'sentry-cdn.com'],
    category: 'error_telemetry',
    privacyImplication:
      'Application crash and error diagnostics telemetry (generally functional rather than advertising).',
  },
  {
    id: 'datadog-rum',
    name: 'Datadog RUM',
    vendor: 'Datadog',
    domains: ['datadoghq-browser-agent.com', 'browser-intake-datadoghq.com'],
    category: 'error_telemetry',
    privacyImplication: 'Real-user performance monitoring and error diagnostics telemetry.',
  },
  {
    id: 'bing-uet',
    name: 'Microsoft Bing UET',
    vendor: 'Microsoft',
    domains: ['bat.bing.com'],
    category: 'advertising',
    privacyImplication: 'Tracks conversions and remarketing audiences for Microsoft Advertising.',
  },
  {
    id: 'hubspot-analytics',
    name: 'HubSpot Tracking',
    vendor: 'HubSpot',
    domains: ['js.hs-analytics.net', 'track.hubspot.com', 'js.hs-scripts.com'],
    category: 'analytics',
    privacyImplication: 'Tracks visitor sessions, page views, and CRM marketing attribution.',
  },
  {
    id: 'adobe-analytics',
    name: 'Adobe Analytics / Audience Manager',
    vendor: 'Adobe',
    domains: ['omtrdc.net', 'demdex.net', '2o7.net'],
    category: 'analytics',
    privacyImplication: 'Cross-site audience profiling and behavioral analytics.',
  },
  {
    id: 'quantcast',
    name: 'Quantcast Measure',
    vendor: 'Quantcast',
    domains: ['quantserve.com', 'quantcount.com'],
    category: 'advertising',
    privacyImplication: 'Audience measurement and programmatic advertising profiling.',
  },
  {
    id: 'doubleverify',
    name: 'DoubleVerify',
    vendor: 'DoubleVerify',
    domains: ['doubleverify.com'],
    category: 'advertising',
    privacyImplication: 'Ad verification and cross-site impression measurement.',
  },
  {
    id: 'mouseflow',
    name: 'Mouseflow Session Replay',
    vendor: 'Mouseflow',
    domains: ['mouseflow.com', 'cdn.mouseflow.com'],
    category: 'session_replay',
    privacyImplication: 'Records user mouse movements, clicks, and session replays.',
  },
  {
    id: 'posthog',
    name: 'PostHog Analytics',
    vendor: 'PostHog',
    domains: ['app.posthog.com', 'us.i.posthog.com', 'eu.i.posthog.com'],
    category: 'analytics',
    privacyImplication: 'Product analytics, event tracking, and optional session recording.',
  },
  {
    id: 'threatmetrix-fp',
    name: 'ThreatMetrix Device Profiling',
    vendor: 'LexisNexis',
    domains: ['online-metrix.net'],
    category: 'fingerprinting',
    privacyImplication:
      'Collects browser and device fingerprinting signals for identity profiling.',
  },
  {
    id: 'iovation-fp',
    name: 'iovation Device Fingerprinting',
    vendor: 'TransUnion',
    domains: ['mpsnare.iesnare.com', 'iesnare.com'],
    category: 'fingerprinting',
    privacyImplication: 'Builds persistent device fingerprints across sessions.',
  },
  {
    id: 'amplitude',
    name: 'Amplitude Analytics',
    vendor: 'Amplitude',
    domains: ['api.amplitude.com', 'api2.amplitude.com', 'cdn.amplitude.com'],
    category: 'analytics',
    privacyImplication: 'Tracks user events and behavioral funnels across sessions.',
  },
];

export function matchTrackerSignature(resourceUrl: string): TrackerSignature | null {
  let parsed: URL;
  try {
    parsed = new URL(resourceUrl);
  } catch {
    return null;
  }

  const host = parsed.hostname.toLowerCase();
  const pathname = parsed.pathname.toLowerCase();

  for (const sig of TRACKER_SIGNATURES) {
    for (const pattern of sig.domains) {
      const slashIdx = pattern.indexOf('/');
      if (slashIdx >= 0) {
        const patHost = pattern.slice(0, slashIdx);
        const patPath = pattern.slice(slashIdx);
        const hostMatches = host === patHost || host.endsWith(`.${patHost}`);
        const pathMatches = pathname === patPath || pathname.startsWith(`${patPath}/`);
        if (hostMatches && pathMatches) return sig;
      } else if (host === pattern || host.endsWith(`.${pattern}`)) {
        return sig;
      }
    }
  }
  return null;
}

function parseThirdPartyHttpUrl(url: string, pageRegistrableDomain: string): URL | null {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
  const resourceRegDomain = extractRegistrableDomain(parsed.hostname);
  if (pageRegistrableDomain && resourceRegDomain === pageRegistrableDomain) {
    return null;
  }
  return parsed;
}

/**
 * Detects third-party trackers across page resource requests while ignoring first-party resources.
 */
export function detectTrackers(
  resources: PageResourceRecord[],
  pageRegistrableDomain: string
): DetectedTracker[] {
  const byId = new Map<string, DetectedTracker>();

  for (const resource of resources) {
    const parsed = parseThirdPartyHttpUrl(resource.url, pageRegistrableDomain);
    if (!parsed) continue;

    const sig = matchTrackerSignature(resource.url);
    if (!sig) continue;

    const existing = byId.get(sig.id);
    if (existing) {
      existing.requestCount += 1;
      if (!existing.resourceTypes.includes(resource.initiatorType)) {
        existing.resourceTypes.push(resource.initiatorType);
      }
    } else {
      byId.set(sig.id, {
        id: sig.id,
        name: sig.name,
        vendor: sig.vendor,
        domain: parsed.hostname.toLowerCase(),
        category: sig.category,
        requestCount: 1,
        resourceTypes: [resource.initiatorType],
        privacyImplication: sig.privacyImplication,
      });
    }
  }

  return Array.from(byId.values()).sort((a, b) => b.requestCount - a.requestCount);
}
