import { checkRdap } from '@/integrations/rdap';
import { checkSafeBrowsing } from '@/integrations/safe-browsing';
import { checkUrlhaus } from '@/integrations/urlhaus';
import { runPrivacyAnalysis } from '@/privacy/privacy-scanner';
import { assessWebsiteRisk } from '@/scoring/risk-engine';
import {
  analyzeConnectionSecurity,
  type CapturedHeadersState,
  type ResponseHeaderMap,
} from '@/security/connection-security-analyzer';
import { evaluateDomainReputation } from '@/security/domain-reputation';
import { buildFormAnalysisReport } from '@/security/form-evaluator';
import { analyzeMalwareIndicators } from '@/security/malware-detector';
import { analyzePhishingRisk } from '@/security/phishing-detector';
import { analyzeRedirects } from '@/security/redirect-analyzer';
import {
  analyzeUrl,
  extractRegistrableDomain,
  isPrivateOrLocalHost,
} from '@/security/url-analyzer';
import type {
  ContentPageSnapshot,
  RedirectHop,
  SiteScanReport,
  UserSettings,
  WarningInterstitialData,
} from '@/shared/types';

export interface NavigationMetadata {
  transitionType?: string;
  transitionQualifiers: string[];
  isSpaNavigation?: boolean;
}

export interface RunSiteScanParams {
  tabId: number;
  url: string;
  settings: UserSettings;
  snapshot?: ContentPageSnapshot;
  responseHeaders?: ResponseHeaderMap | CapturedHeadersState;
  redirectHops?: RedirectHop[];
  navigationMeta?: NavigationMetadata;
  signal?: AbortSignal;
  fetchImpl?: typeof fetch;
}

/**
 * Runs a complete website security & privacy scan combining local analysis
 * with any optional external threat intelligence integrations explicitly enabled by the user.
 */
export async function runSiteScan(params: RunSiteScanParams): Promise<SiteScanReport> {
  const startedAt = Date.now();
  const {
    tabId,
    url,
    settings,
    snapshot,
    responseHeaders,
    redirectHops = [],
    navigationMeta,
    signal,
    fetchImpl,
  } = params;

  const urlInfo = analyzeUrl(url);

  // Non-web pages (chrome://, about:, edge://, file://, chrome-extension://)
  if (!urlInfo.isValid || !urlInfo.isWebUrl) {
    const emptyRdap = await checkRdap({ registrableDomain: '', enabled: false });
    const emptySb = await checkSafeBrowsing({ normalizedUrl: '', enabled: false, apiKey: '' });
    const emptyUh = await checkUrlhaus({ hostname: '', enabled: false });
    const forms = buildFormAnalysisReport({ urlInfo, forms: [] });
    const domainReputation = evaluateDomainReputation({
      urlInfo,
      rdap: emptyRdap,
      safeBrowsing: emptySb,
      urlhaus: emptyUh,
    });
    const phishing = analyzePhishingRisk(urlInfo, forms, emptyRdap);
    const malware = analyzeMalwareIndicators({
      urlhaus: emptyUh,
      safeBrowsing: emptySb,
    });
    const transport = analyzeConnectionSecurity({ urlInfo });
    const redirects = analyzeRedirects({ urlInfo, hops: [] });
    const privacy = runPrivacyAnalysis({
      urlInfo,
      formReport: forms,
      dnrBlockingEnabled: settings.enableDnrTrackerBlocking,
    });
    const riskAssessment = assessWebsiteRisk({
      urlInfo,
      hasPageSnapshot: false,
      domainReputation,
      phishing,
      malware,
      transport,
      redirects,
      privacy,
      forms,
    });

    return {
      tabId,
      status: 'unsupported',
      scannedAt: Date.now(),
      durationMs: Date.now() - startedAt,
      urlInfo,
      riskAssessment,
      domainReputation,
      phishing,
      malware,
      transport,
      redirects,
      privacy,
      forms,
    };
  }

  // Run optional external checks in parallel ONLY if explicitly enabled in Settings and target is public
  const isPublicTarget = !urlInfo.isLocalhost && !isPrivateOrLocalHost(urlInfo.hostname);
  const [rdap, urlhaus, safeBrowsing] = await Promise.all([
    checkRdap({
      registrableDomain: urlInfo.registrableDomain,
      // Never leak multi-tenant subdomains (e.g. tenant.github.io) to public RDAP registries
      enabled: settings.enableRdapLookup && isPublicTarget && !urlInfo.isPrivateSuffixHost,
      signal,
      fetchImpl,
    }),
    checkUrlhaus({
      hostname: urlInfo.hostname,
      enabled: settings.enableUrlhausLookup && isPublicTarget,
      authKey: settings.urlhausAuthKey,
      signal,
      fetchImpl,
    }),
    checkSafeBrowsing({
      normalizedUrl: urlInfo.normalizedUrl,
      enabled: settings.enableSafeBrowsingLookup && isPublicTarget,
      apiKey: settings.safeBrowsingApiKey,
      signal,
      fetchImpl,
    }),
  ]);

  const forms = buildFormAnalysisReport({
    urlInfo,
    forms: snapshot?.forms ?? [],
    paymentIframeProviders: snapshot?.paymentIframeProviders ?? [],
    extractDomain: extractRegistrableDomain,
  });

  const domainReputation = evaluateDomainReputation({
    urlInfo,
    rdap,
    safeBrowsing,
    urlhaus,
  });

  const phishing = analyzePhishingRisk(urlInfo, forms, rdap);

  const malware = analyzeMalwareIndicators({
    urlhaus,
    safeBrowsing,
    scriptIndicators: snapshot?.scriptIndicators,
  });

  const transport = analyzeConnectionSecurity({
    urlInfo,
    responseHeaders,
    mixedActiveUrls: snapshot?.mixedActiveUrls ?? [],
    mixedPassiveUrls: snapshot?.mixedPassiveUrls ?? [],
  });

  const redirects = analyzeRedirects({
    urlInfo,
    hops: redirectHops,
    metaRefreshDetected: snapshot?.scriptIndicators.metaRefreshDetected ?? false,
    isSpaNavigation: Boolean(navigationMeta?.isSpaNavigation || snapshot?.isSpaNavigation),
    transitionType: navigationMeta?.transitionType,
    transitionQualifiers: navigationMeta?.transitionQualifiers ?? [],
  });

  const privacy = runPrivacyAnalysis({
    urlInfo,
    snapshot,
    formReport: forms,
    dnrBlockingEnabled: settings.enableDnrTrackerBlocking,
  });

  const riskAssessment = assessWebsiteRisk({
    urlInfo,
    hasPageSnapshot: Boolean(snapshot),
    domainReputation,
    phishing,
    malware,
    transport,
    redirects,
    privacy,
    forms,
  });

  return {
    tabId,
    status: 'complete',
    scannedAt: Date.now(),
    durationMs: Date.now() - startedAt,
    urlInfo,
    riskAssessment,
    domainReputation,
    phishing,
    malware,
    transport,
    redirects,
    privacy,
    forms,
  };
}

/**
 * Determines if a scan report warrants showing the full-page Security Warning interstitial.
 * Never blocks ordinary sites on weak/uncertain heuristics: requires either a confirmed
 * critical threat OR a critical high-confidence phishing/lookalike/skimming signal.
 */
export function shouldTriggerWarningInterstitial(report: SiteScanReport): boolean {
  if (report.status !== 'complete') return false;
  if (report.urlInfo.isLocalhost) return false;
  if (report.riskAssessment.confirmedThreatOverride) return true;

  const hasCriticalFinding = report.riskAssessment.findings.some(
    (f) =>
      f.severity === 'critical' &&
      (f.evidenceType === 'confirmed_threat' || f.evidenceType === 'heuristic_warning')
  );
  return report.riskAssessment.riskLevel === 'high' && hasCriticalFinding;
}

export function buildWarningInterstitialData(
  report: SiteScanReport,
  token: string
): WarningInterstitialData {
  const highFindings = report.riskAssessment.findings.filter(
    (f) =>
      (f.severity === 'critical' || f.severity === 'high') &&
      (f.evidenceType === 'confirmed_threat' || f.evidenceType === 'heuristic_warning')
  );

  const atRisk = new Set<string>();
  if (report.forms.hasPasswordField || report.phishing.credentialHarvestingRisk) {
    atRisk.add('Account passwords and login credentials');
  }
  if (report.forms.hasPaymentField) {
    atRisk.add('Payment card and financial information');
  }
  if (
    report.forms.hasPersonalIdField ||
    report.forms.hasAddressField ||
    report.forms.hasEmailField
  ) {
    atRisk.add('Personal identity and contact details');
  }
  if (report.forms.hasFileUploadField) {
    atRisk.add('Uploaded documents and sensitive files');
  }
  if (
    report.malware.urlhaus.status === 'threat_detected' ||
    report.malware.safeBrowsing.status === 'threat_detected'
  ) {
    atRisk.add('Device security and malicious downloads');
  }
  if (atRisk.size === 0) {
    atRisk.add('Passwords, payment details, or personal information if entered on this page');
  }

  return {
    token,
    tabId: report.tabId,
    targetUrl: report.urlInfo.normalizedUrl,
    domain: report.urlInfo.hostname || report.urlInfo.registrableDomain,
    decodedDomain:
      report.urlInfo.decodedHostname !== report.urlInfo.hostname
        ? report.urlInfo.decodedHostname
        : undefined,
    isPunycode: report.urlInfo.isPunycode || report.urlInfo.hasMixedScripts,
    severity: report.riskAssessment.confirmedThreatOverride ? 'critical' : 'high',
    finalVerdict: report.riskAssessment.finalVerdict,
    isConfirmedThreat: report.riskAssessment.confirmedThreatOverride,
    riskScore: report.riskAssessment.overallScore,
    issues: highFindings.slice(0, 5).map((f) => ({
      title: f.title,
      description: f.description,
      whyItMatters: f.whyItMatters,
      evidenceType: f.evidenceType,
    })),
    atRiskInformation: Array.from(atRisk),
    recommendedAction:
      report.riskAssessment.recommendations[0] ??
      'Return to safety and avoid entering personal, financial, or login information on this website.',
    createdAt: Date.now(),
  };
}
