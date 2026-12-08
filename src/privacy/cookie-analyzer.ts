import type { CookieCategory, CookieFinding } from '@/shared/types';

interface KnownCookieRule {
  pattern: RegExp;
  category: CookieCategory;
  isKnownTracker: boolean;
  vendor?: string;
  purpose: string;
}

const KNOWN_COOKIE_RULES: ReadonlyArray<KnownCookieRule> = [
  // Analytics
  {
    pattern: /^_ga(?:_.*)?$/i,
    category: 'analytics',
    isKnownTracker: true,
    vendor: 'Google Analytics',
    purpose: 'Distinguishes unique visitors across sessions for analytics.',
  },
  {
    pattern: /^_gid$/i,
    category: 'analytics',
    isKnownTracker: true,
    vendor: 'Google Analytics',
    purpose: 'Tracks short-term user navigation across pages (24h).',
  },
  {
    pattern: /^_gat(?:_.*)?$/i,
    category: 'analytics',
    isKnownTracker: true,
    vendor: 'Google Analytics',
    purpose: 'Throttles analytics request rate.',
  },
  {
    pattern: /^ajs_(?:anonymous_id|user_id|group_id)$/i,
    category: 'analytics',
    isKnownTracker: true,
    vendor: 'Twilio Segment',
    purpose: 'Persists anonymous or user analytics IDs for Segment event routing.',
  },
  {
    pattern: /^mp_.*_mixpanel$/i,
    category: 'analytics',
    isKnownTracker: true,
    vendor: 'Mixpanel',
    purpose: 'Stores product analytics state and distinct user ID.',
  },
  {
    pattern: /^amp_[a-z0-9]+$/i,
    category: 'analytics',
    isKnownTracker: true,
    vendor: 'Amplitude',
    purpose: 'Tracks product usage sessions and device IDs.',
  },
  {
    pattern: /^hubspotutk$|^__hs(?:sc|rc|tc)$/i,
    category: 'analytics',
    isKnownTracker: true,
    vendor: 'HubSpot',
    purpose: 'Tracks visitor identity across visits for CRM and marketing analytics.',
  },

  // Advertising
  {
    pattern: /^_gcl_(?:au|aw|dc)$/i,
    category: 'advertising',
    isKnownTracker: true,
    vendor: 'Google Ads',
    purpose: 'Stores ad click and conversion attribution identifiers.',
  },
  {
    pattern: /^_ttp$|^_tt_enable_cookie$/i,
    category: 'advertising',
    isKnownTracker: true,
    vendor: 'TikTok Pixel',
    purpose: 'Measures TikTok ad performance and visitor attribution.',
  },
  {
    pattern: /^_uet(?:sid|vid)$/i,
    category: 'advertising',
    isKnownTracker: true,
    vendor: 'Microsoft Advertising',
    purpose: 'Tracks visitor sessions for Bing/Microsoft ad conversion measurement.',
  },
  {
    pattern: /^cto_bundle$|^cto_bidid$/i,
    category: 'advertising',
    isKnownTracker: true,
    vendor: 'Criteo',
    purpose: 'Cross-site advertising retargeting identifier.',
  },

  // Social
  {
    pattern: /^_fbp$/i,
    category: 'social',
    isKnownTracker: true,
    vendor: 'Meta Pixel',
    purpose: 'Browser identifier used by Meta for cross-site ad delivery and measurement.',
  },
  {
    pattern: /^_fbc$/i,
    category: 'social',
    isKnownTracker: true,
    vendor: 'Meta Pixel',
    purpose: 'Stores Facebook click identifier from referral links.',
  },
  {
    pattern: /^_pin_unauth$/i,
    category: 'social',
    isKnownTracker: true,
    vendor: 'Pinterest',
    purpose: 'Tracks conversion attribution for Pinterest ads.',
  },
  {
    pattern: /^_scid$/i,
    category: 'social',
    isKnownTracker: true,
    vendor: 'Snapchat',
    purpose: 'Unique visitor identifier for Snapchat ads.',
  },
  {
    pattern: /^li_sugr$|^bcookie$|^lidc$/i,
    category: 'social',
    isKnownTracker: true,
    vendor: 'LinkedIn',
    purpose: 'LinkedIn browser identifier used for analytics and ad attribution.',
  },

  // Session Replay
  {
    pattern: /^_hj(?:id|Session|IncludedIn|AbsoluteSession|FirstSeen)/i,
    category: 'session_replay',
    isKnownTracker: true,
    vendor: 'Hotjar',
    purpose: 'Persists session-replay and heatmap visitor state.',
  },
  {
    pattern: /^_clck$|^_clsk$/i,
    category: 'session_replay',
    isKnownTracker: true,
    vendor: 'Microsoft Clarity',
    purpose: 'Connects page views into a single session replay recording.',
  },
  {
    pattern: /^fs_uid$/i,
    category: 'session_replay',
    isKnownTracker: true,
    vendor: 'FullStory',
    purpose: 'Identifies sessions for FullStory replay capture.',
  },

  // Functional / Consent / Security (non-tracking)
  {
    pattern: /^__cf_bm$|^cf_clearance$/i,
    category: 'functional',
    isKnownTracker: false,
    vendor: 'Cloudflare',
    purpose: 'Bot management and anti-abuse protection cookie (functional, not advertising).',
  },
  {
    pattern: /^(?:csrf|xsrf|__host-csrf|_csrf)/i,
    category: 'functional',
    isKnownTracker: false,
    purpose: 'Cross-Site Request Forgery (CSRF) security protection token name.',
  },
  {
    pattern: /^(?:optanonconsent|onetrust|cookieconsent|euconsent|cc_cookie)/i,
    category: 'functional',
    isKnownTracker: false,
    purpose: 'Stores user cookie-consent preferences.',
  },
  {
    pattern: /^(?:theme|color_scheme|lang|locale|timezone|currency|sidebar)$/i,
    category: 'functional',
    isKnownTracker: false,
    purpose: 'Stores display or localization preferences.',
  },
];

export const HTTP_ONLY_COOKIE_NOTE =
  'Wadjet inspects only JavaScript-accessible cookie names on the page and never reads or stores cookie values. HttpOnly authentication and session cookies are intentionally inaccessible because Wadjet does not request the privileged browser cookies permission.';

/**
 * Safely parses a raw `document.cookie` string extracting ONLY cookie names.
 * Cookie values are immediately discarded and NEVER retained or returned.
 */
export function extractCookieNamesOnly(rawDocumentCookie: string): string[] {
  if (!rawDocumentCookie || typeof rawDocumentCookie !== 'string') {
    return [];
  }
  const names = new Set<string>();
  const parts = rawDocumentCookie.split(';');
  for (const part of parts) {
    const eqIndex = part.indexOf('=');
    // Skip nameless cookie entries (no '=' or empty name before '='), whose text is a raw value
    if (eqIndex <= 0) continue;
    const name = part.slice(0, eqIndex).trim();
    if (name && name.length <= 128) {
      names.add(name);
    }
  }
  return Array.from(names);
}

/**
 * Categorizes all accessible cookie names strictly by name — never accepts or returns values.
 */
export function analyzeCookieNames(cookieNames: string[]): {
  accessibleCookieCount: number;
  accessibleCookies: CookieFinding[];
  trackingCookies: CookieFinding[];
} {
  const uniqueNames = Array.from(
    new Set(
      cookieNames
        .map((n) => n.split('=')[0]?.trim() ?? '')
        .filter((n) => n.length > 0 && n.length <= 128)
    )
  );

  const accessibleCookies: CookieFinding[] = [];
  const trackingCookies: CookieFinding[] = [];

  for (const name of uniqueNames) {
    let matched: KnownCookieRule | undefined;
    for (const rule of KNOWN_COOKIE_RULES) {
      if (rule.pattern.test(name)) {
        matched = rule;
        break;
      }
    }

    const finding: CookieFinding = matched
      ? {
          name,
          category: matched.category,
          isKnownTracker: matched.isKnownTracker,
          trackerVendor: matched.vendor,
          purpose: matched.purpose,
        }
      : {
          name,
          category: 'unclassified',
          isKnownTracker: false,
          purpose: 'Site-specific JavaScript-accessible cookie (name observed; value never read).',
        };

    accessibleCookies.push(finding);
    if (finding.isKnownTracker) {
      trackingCookies.push(finding);
    }
  }

  return {
    accessibleCookieCount: uniqueNames.length,
    accessibleCookies,
    trackingCookies,
  };
}
