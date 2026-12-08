import { analyzeCookieNames, HTTP_ONLY_COOKIE_NOTE } from '@/privacy/cookie-analyzer';
import { analyzePrivacyPolicy } from '@/privacy/privacy-policy-analyzer';
import { analyzeThirdPartyServices } from '@/privacy/third-party-analyzer';
import { detectTrackers } from '@/privacy/tracker-detector';
import type {
  ContentPageSnapshot,
  FormAnalysisReport,
  NormalizedUrlInfo,
  PrivacyReport,
  SecurityFinding,
} from '@/shared/types';

function addTrackerFootprintFindings(
  trackers: PrivacyReport['trackers'],
  hasSnapshot: boolean,
  findings: SecurityFinding[],
  dataSharingIndicators: string[]
): void {
  const adTrackers = trackers.filter(
    (t) => t.category === 'advertising' || t.category === 'social_tracker'
  );
  if (trackers.length >= 8) {
    dataSharingIndicators.push(
      `Heavy third-party tracking footprint (${trackers.length} distinct tracker services)`
    );
    findings.push({
      id: 'privacy-heavy-tracking',
      category: 'privacyTracking',
      severity: 'medium',
      evidenceType: 'heuristic_warning',
      title: `Extensive third-party tracking (${trackers.length} trackers detected)`,
      description: `Found ${trackers.length} tracking/analytics services (${adTrackers.length} advertising/social trackers) receiving requests from this page.`,
      whyItMatters:
        'Multiple cross-site trackers can correlate your visit here with your broader browsing profile.',
      recommendation:
        'Review the Privacy Dashboard and consider enabling Wadjet’s optional DNR Tracker Blocking in Settings.',
      source: 'Local Privacy Scanner',
    });
  } else if (trackers.length >= 3) {
    dataSharingIndicators.push(`${trackers.length} third-party tracking/analytics services active`);
    findings.push({
      id: 'privacy-moderate-tracking',
      category: 'privacyTracking',
      severity: 'low',
      evidenceType: 'informational',
      title: `${trackers.length} third-party trackers or analytics services detected`,
      description: `Detected ${trackers
        .map((t) => t.name)
        .slice(0, 5)
        .join(
          ', '
        )}. Tracking scripts are common on commercial websites and are not necessarily malicious, though they share visit metadata externally.`,
      whyItMatters:
        'Advertising and analytics partners receive your IP address, page URL, and interaction telemetry.',
      recommendation: 'Inspect the Privacy Dashboard to see which companies receive requests.',
      source: 'Local Privacy Scanner',
    });
  } else if (hasSnapshot && trackers.length === 0) {
    findings.push({
      id: 'privacy-no-known-trackers',
      category: 'privacyTracking',
      severity: 'info',
      evidenceType: 'informational',
      isPositive: true,
      title: 'No known third-party tracking scripts detected',
      description:
        'None of the page’s observed external resources matched Wadjet’s database of known advertising, analytics, or session-replay trackers.',
      whyItMatters: 'Fewer third-party trackers reduce passive cross-site profiling.',
      recommendation:
        'Note that first-party server-side tracking cannot be observed from the browser.',
      source: 'Local Privacy Scanner',
    });
  }
}

function addSessionReplayFindings(
  replayTrackers: PrivacyReport['trackers'],
  formReport: FormAnalysisReport | undefined,
  findings: SecurityFinding[],
  dataSharingIndicators: string[]
): void {
  if (replayTrackers.length === 0) return;
  const hasSensitiveForms = Boolean(
    formReport && (formReport.hasPasswordField || formReport.hasPaymentField)
  );
  const names = replayTrackers.map((t) => t.name).join(', ');
  dataSharingIndicators.push(`Session replay script(s) active: ${names}`);
  findings.push({
    id: 'privacy-session-replay',
    category: 'privacyTracking',
    severity: hasSensitiveForms ? 'high' : 'medium',
    evidenceType: 'heuristic_warning',
    title: hasSensitiveForms
      ? 'Session replay script detected alongside sensitive form fields'
      : `Session replay script detected (${names})`,
    description: hasSensitiveForms
      ? `This page loads ${names} while also displaying password or payment fields. Proper masking depends entirely on the website’s configuration.`
      : `This page loads ${names}, which records user clicks, scrolls, and page interactions.`,
    whyItMatters:
      'Misconfigured session replay tools have historically leaked user inputs or personal information to third-party analytics providers.',
    recommendation:
      'Verify that you trust this website before entering sensitive credentials or payment data.',
    source: 'Local Privacy Scanner',
  });
}

/**
 * Runs complete local privacy inspection over resources, accessible cookie names,
 * privacy policy availability, DNR blocking status, and co-located sensitive forms.
 */
export function runPrivacyAnalysis(params: {
  urlInfo: NormalizedUrlInfo;
  snapshot?: ContentPageSnapshot;
  formReport?: FormAnalysisReport;
  dnrBlockingEnabled?: boolean;
}): PrivacyReport {
  const { urlInfo, snapshot, formReport, dnrBlockingEnabled = false } = params;
  const resources = snapshot?.resources ?? [];
  const cookieNames = snapshot?.accessibleCookieNames ?? [];
  const rawPrivacyLinks = snapshot?.privacyLinks ?? [];

  const trackers = detectTrackers(resources, urlInfo.registrableDomain);
  const { services, totalExternalRequests, requestsByType } = analyzeThirdPartyServices(
    resources,
    urlInfo.registrableDomain
  );
  const { accessibleCookieCount, accessibleCookies, trackingCookies } =
    analyzeCookieNames(cookieNames);
  const privacyPolicy = analyzePrivacyPolicy(rawPrivacyLinks);

  const findings: SecurityFinding[] = [];
  const dataSharingIndicators: string[] = [];

  const replayTrackers = trackers.filter((t) => t.category === 'session_replay');
  const fingerprintTrackers = trackers.filter((t) => t.category === 'fingerprinting');

  if (fingerprintTrackers.length > 0) {
    const names = fingerprintTrackers.map((t) => t.name).join(', ');
    dataSharingIndicators.push(`Browser fingerprinting script(s) detected: ${names}`);
    findings.push({
      id: 'privacy-fingerprinting',
      category: 'privacyTracking',
      severity: 'high',
      evidenceType: 'heuristic_warning',
      title: 'Device fingerprinting script detected',
      description: `Detected ${names}, which can collect browser and device traits to identify you even without cookies.`,
      whyItMatters:
        'Fingerprinting makes cross-visit tracking harder to clear than standard cookies.',
      recommendation:
        'Avoid sharing unnecessary personal details here or enable stricter browser tracking protection.',
      source: 'Local Privacy Scanner',
    });
  }

  addSessionReplayFindings(replayTrackers, formReport, findings, dataSharingIndicators);
  addTrackerFootprintFindings(trackers, Boolean(snapshot), findings, dataSharingIndicators);

  if (trackingCookies.length > 0) {
    dataSharingIndicators.push(
      `${trackingCookies.length} accessible tracking cookie identifier(s) present`
    );
    findings.push({
      id: 'privacy-tracking-cookies',
      category: 'privacyTracking',
      severity: trackingCookies.length >= 5 ? 'medium' : 'low',
      evidenceType: 'informational',
      title: `${trackingCookies.length} known tracking cookie identifier(s) present`,
      description: `Detected client-accessible cookie names associated with: ${Array.from(new Set(trackingCookies.map((c) => c.trackerVendor ?? 'Tracker'))).join(', ')}.`,
      whyItMatters:
        'Tracking cookies allow analytics and ad networks to link repeat visits over time.',
      recommendation:
        'You can clear site cookies in Chrome or opt out via the site’s cookie controls.',
      source: 'Local Cookie Name Inspector',
    });
  }

  const collectsPersonalData = Boolean(formReport && formReport.sensitiveFormCount > 0);
  if (snapshot && collectsPersonalData && !privacyPolicy.found) {
    dataSharingIndicators.push(
      'Collects personal/sensitive form data with no visible privacy policy link'
    );
    findings.push({
      id: 'privacy-missing-policy-with-forms',
      category: 'privacyTracking',
      severity: 'medium',
      evidenceType: 'heuristic_warning',
      title: 'No privacy policy link found on a page with sensitive forms',
      description:
        'This page contains forms requesting personal, credential, or payment details, but no obvious privacy policy link was detected.',
      whyItMatters:
        'Legitimate organizations collecting personal information typically disclose how submitted data is handled and retained.',
      recommendation:
        'Locate and review the organization’s privacy notice before submitting personal details.',
      source: 'Local Privacy Policy Inspector',
    });
  }

  if (formReport && formReport.crossDomainFormCount > 0) {
    dataSharingIndicators.push(
      `${formReport.crossDomainFormCount} form(s) configured to submit data to an external domain`
    );
  }

  return {
    trackerCount: trackers.length,
    trackers,
    thirdPartyServices: services,
    totalExternalRequests,
    requestsByType,
    accessibleCookieCount,
    accessibleCookies,
    trackingCookies,
    httpOnlyNote: HTTP_ONLY_COOKIE_NOTE,
    privacyPolicy,
    dataSharingIndicators,
    dnrBlockingEnabled,
    findings,
  };
}
