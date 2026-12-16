import { t } from '@/i18n';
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
    (tr) => tr.category === 'advertising' || tr.category === 'social_tracker'
  );
  if (trackers.length >= 8) {
    dataSharingIndicators.push(t('signals.dataSharingHeavy', { count: trackers.length }));
    findings.push({
      id: 'privacy-heavy-tracking',
      category: 'privacyTracking',
      severity: 'medium',
      evidenceType: 'heuristic_warning',
      title: t('findings.privacyHeavyTitle', { count: trackers.length }),
      description: t('findings.privacyHeavyDesc', {
        count: trackers.length,
        adCount: adTrackers.length,
      }),
      whyItMatters: t('findings.privacyHeavyWhy'),
      recommendation: t('findings.privacyHeavyRec'),
      source: 'Local Privacy Scanner',
    });
  } else if (trackers.length >= 3) {
    dataSharingIndicators.push(t('signals.dataSharingModerate', { count: trackers.length }));
    findings.push({
      id: 'privacy-moderate-tracking',
      category: 'privacyTracking',
      severity: 'low',
      evidenceType: 'informational',
      title: t('findings.privacyModerateTitle', { count: trackers.length }),
      description: t('findings.privacyModerateDesc', {
        names: trackers
          .map((tr) => tr.name)
          .slice(0, 5)
          .join(', '),
      }),
      whyItMatters: t('findings.privacyModerateWhy'),
      recommendation: t('findings.privacyModerateRec'),
      source: 'Local Privacy Scanner',
    });
  } else if (hasSnapshot && trackers.length === 0) {
    findings.push({
      id: 'privacy-no-known-trackers',
      category: 'privacyTracking',
      severity: 'info',
      evidenceType: 'informational',
      isPositive: true,
      title: t('report.findingNoTrackersTitle'),
      description: t('report.findingNoTrackersDesc'),
      whyItMatters: t('report.findingNoTrackersWhy'),
      recommendation: t('report.findingNoTrackersRec'),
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
  const names = replayTrackers.map((tr) => tr.name).join(', ');
  dataSharingIndicators.push(t('signals.dataSharingReplay', { names }));
  findings.push({
    id: 'privacy-session-replay',
    category: 'privacyTracking',
    severity: hasSensitiveForms ? 'high' : 'medium',
    evidenceType: 'heuristic_warning',
    title: hasSensitiveForms
      ? t('findings.privacyReplaySensitiveTitle')
      : t('findings.privacyReplayTitle', { names }),
    description: hasSensitiveForms
      ? t('findings.privacyReplaySensitiveDesc', { names })
      : t('findings.privacyReplayDesc', { names }),
    whyItMatters: t('findings.privacyReplayWhy'),
    recommendation: t('findings.privacyReplayRec'),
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

  const replayTrackers = trackers.filter((tr) => tr.category === 'session_replay');
  const fingerprintTrackers = trackers.filter((tr) => tr.category === 'fingerprinting');

  if (fingerprintTrackers.length > 0) {
    const names = fingerprintTrackers.map((tr) => tr.name).join(', ');
    dataSharingIndicators.push(t('signals.dataSharingFingerprint', { names }));
    findings.push({
      id: 'privacy-fingerprinting',
      category: 'privacyTracking',
      severity: 'high',
      evidenceType: 'heuristic_warning',
      title: t('findings.privacyFingerprintTitle'),
      description: t('findings.privacyFingerprintDesc', { names }),
      whyItMatters: t('findings.privacyFingerprintWhy'),
      recommendation: t('findings.privacyFingerprintRec'),
      source: 'Local Privacy Scanner',
    });
  }

  addSessionReplayFindings(replayTrackers, formReport, findings, dataSharingIndicators);
  addTrackerFootprintFindings(trackers, Boolean(snapshot), findings, dataSharingIndicators);

  if (trackingCookies.length > 0) {
    dataSharingIndicators.push(t('signals.dataSharingCookies', { count: trackingCookies.length }));
    findings.push({
      id: 'privacy-tracking-cookies',
      category: 'privacyTracking',
      severity: trackingCookies.length >= 5 ? 'medium' : 'low',
      evidenceType: 'informational',
      title: t('findings.privacyCookiesTitle', { count: trackingCookies.length }),
      description: t('findings.privacyCookiesDesc', {
        vendors: Array.from(
          new Set(trackingCookies.map((c) => c.trackerVendor ?? t('privacy.tracker')))
        ).join(', '),
      }),
      whyItMatters: t('findings.privacyCookiesWhy'),
      recommendation: t('findings.privacyCookiesRec'),
      source: 'Local Cookie Name Inspector',
    });
  }

  const collectsPersonalData = Boolean(formReport && formReport.sensitiveFormCount > 0);
  if (snapshot && collectsPersonalData && !privacyPolicy.found) {
    dataSharingIndicators.push(t('signals.dataSharingMissingPolicy'));
    findings.push({
      id: 'privacy-missing-policy-with-forms',
      category: 'privacyTracking',
      severity: 'medium',
      evidenceType: 'heuristic_warning',
      title: t('findings.privacyMissingPolicyTitle'),
      description: t('findings.privacyMissingPolicyDesc'),
      whyItMatters: t('findings.privacyMissingPolicyWhy'),
      recommendation: t('findings.privacyMissingPolicyRec'),
      source: 'Local Privacy Policy Inspector',
    });
  }

  if (formReport && formReport.crossDomainFormCount > 0) {
    dataSharingIndicators.push(
      t('signals.dataSharingCrossDomainForms', { count: formReport.crossDomainFormCount })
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
    httpOnlyNote: t('privacy.httpOnlyNote') || HTTP_ONLY_COOKIE_NOTE,
    privacyPolicy,
    dataSharingIndicators,
    dnrBlockingEnabled,
    findings,
  };
}
