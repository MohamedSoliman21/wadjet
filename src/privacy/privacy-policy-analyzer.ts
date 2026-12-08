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
      summary = 'A privacy policy link was detected, but it points to an unencrypted HTTP URL.';
    } else if (!primary.isSameSite) {
      summary = `A privacy policy link was detected (hosted externally over HTTPS).${hasOptOutLink ? ' Privacy opt-out choices were also found.' : ''}`;
    } else {
      summary = `A privacy policy link is available on this website over HTTPS.${hasOptOutLink ? ' Privacy opt-out / "Do Not Sell" links were also detected.' : ''}`;
    }
  } else {
    summary =
      'No obvious privacy policy link was detected on this page. Websites collecting personal data should provide an accessible privacy notice.';
  }

  return {
    found,
    links: uniqueLinks,
    hasCookieControlsLink,
    hasOptOutLink,
    summary,
  };
}
