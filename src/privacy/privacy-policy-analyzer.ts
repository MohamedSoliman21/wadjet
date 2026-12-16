import { t } from '@/i18n';
import type { PrivacyPolicyInfo, PrivacyPolicyLink } from '@/shared/types';

/**
 * Evaluates privacy-related navigation links discovered locally on the page.
 * Never scrapes or transmits full privacy policy text to external servers.
 */
export function analyzePrivacyPolicy(links: PrivacyPolicyLink[]): PrivacyPolicyInfo {
  const deduped = new Map<string, PrivacyPolicyLink>();
  for (const link of links) {
    if (!deduped.has(link.href)) {
      deduped.set(link.href, link);
    }
  }

  const uniqueLinks = Array.from(deduped.values());
  const privacyLinks = uniqueLinks.filter((l) => l.type === 'privacy_policy');
  const hasCookieControlsLink = uniqueLinks.some((l) => l.type === 'cookie_policy');
  const hasOptOutLink = uniqueLinks.some((l) => l.type === 'do_not_sell');
  const primary = privacyLinks.find((l) => l.isHttps) ?? privacyLinks[0];
  const found = Boolean(primary);

  let summary: string;
  if (primary) {
    if (!primary.isHttps) {
      summary = t('privacy.policySummaryHttp');
    } else if (!primary.isSameSite) {
      summary = hasOptOutLink
        ? t('privacy.policySummaryExternalOptOut')
        : t('privacy.policySummaryExternal');
    } else {
      summary = hasOptOutLink
        ? t('privacy.policySummarySameSiteOptOut')
        : t('privacy.policySummarySameSite');
    }
  } else {
    summary = t('privacy.policySummaryMissing');
  }

  return {
    found,
    links: uniqueLinks,
    hasCookieControlsLink,
    hasOptOutLink,
    summary,
  };
}
