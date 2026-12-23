import { t } from '@/i18n';
import { isUrlhausDomainBlacklisted } from '@/integrations/urlhaus';
import { hasDoubleFileExtension } from '@/security/url-analyzer';
import type {
  DomainReputationReport,
  NormalizedUrlInfo,
  RdapResult,
  SafeBrowsingResult,
  SecurityFinding,
  UrlhausResult,
} from '@/shared/types';

function translateRdapStatusLabel(status: RdapResult['status']): string {
  switch (status) {
    case 'timeout':
      return t('intel.timeout');
    case 'rate_limited':
      return t('intel.rateLimited');
    case 'disabled':
      return t('intel.disabled');
    case 'available':
      return t('intel.clean');
    case 'error':
    case 'unavailable':
      return t('intel.unavailable');
  }
}

function addLocalUrlReputationFindings(
  urlInfo: NormalizedUrlInfo,
  findings: SecurityFinding[]
): void {
  if (urlInfo.isIpAddress) {
    findings.push({
      id: 'rep-ip-literal',
      category: 'domainReputation',
      severity: 'high',
      evidenceType: 'heuristic_warning',
      title: t('findings.repIpTitle'),
      description: t('findings.repIpDesc', { hostname: urlInfo.hostname }),
      whyItMatters: t('findings.repIpWhy'),
      recommendation: t('findings.repIpRec'),
      source: 'Local Domain Reputation Analyzer',
    });
  }

  if (urlInfo.suspiciousTld) {
    findings.push({
      id: 'rep-elevated-risk-tld',
      category: 'domainReputation',
      severity: 'low',
      evidenceType: 'heuristic_warning',
      title: t('findings.repTldTitle', { tld: urlInfo.tld }),
      description: t('findings.repTldDesc', { tld: urlInfo.tld }),
      whyItMatters: t('findings.repTldWhy'),
      recommendation: t('findings.repTldRec'),
      source: 'Local Domain Reputation Analyzer',
    });
  }

  if (urlInfo.subdomainDepth >= 4) {
    findings.push({
      id: 'rep-deep-subdomains',
      category: 'domainReputation',
      severity: 'medium',
      evidenceType: 'heuristic_warning',
      title: t('findings.repDeepSubTitle', { depth: urlInfo.subdomainDepth }),
      description: t('findings.repDeepSubDesc', {
        hostname: urlInfo.hostname,
        depth: urlInfo.subdomainDepth,
        domain: urlInfo.registrableDomain,
      }),
      whyItMatters: t('findings.repDeepSubWhy'),
      recommendation: t('findings.repDeepSubRec', { domain: urlInfo.registrableDomain }),
      source: 'Local Domain Reputation Analyzer',
    });
  }

  if (urlInfo.port && urlInfo.port !== '80' && urlInfo.port !== '443' && !urlInfo.isLocalhost) {
    findings.push({
      id: 'rep-unusual-port',
      category: 'domainReputation',
      severity: 'low',
      evidenceType: 'heuristic_warning',
      title: t('findings.repPortTitle', { port: urlInfo.port }),
      description: t('findings.repPortDesc', { port: urlInfo.port }),
      whyItMatters: t('findings.repPortWhy'),
      recommendation: t('findings.repPortRec'),
      source: 'Local URL Analyzer',
    });
  }

  if (hasDoubleFileExtension(urlInfo.pathname)) {
    findings.push({
      id: 'rep-double-extension',
      category: 'domainReputation',
      severity: 'high',
      evidenceType: 'heuristic_warning',
      title: t('findings.repDoubleExtTitle'),
      description: t('findings.repDoubleExtDesc'),
      whyItMatters: t('findings.repDoubleExtWhy'),
      recommendation: t('findings.repDoubleExtRec'),
      source: 'Local URL Analyzer',
    });
  }
}

function addRdapReputationFindings(
  urlInfo: NormalizedUrlInfo,
  rdap: RdapResult,
  externalChecksPerformed: number,
  findings: SecurityFinding[]
): void {
  if (rdap.status === 'available') {
    if (typeof rdap.domainAgeDays !== 'number') return;
    if (rdap.domainAgeDays < 30) {
      findings.push({
        id: 'rep-rdap-very-new',
        category: 'domainReputation',
        severity: 'high',
        evidenceType: 'heuristic_warning',
        title: t('findings.repRdapVeryNewTitle', { days: rdap.domainAgeDays }),
        description: t('findings.repRdapVeryNewDesc', {
          domain: urlInfo.registrableDomain,
          date: rdap.createdDate ?? t('findings.repRecentDate'),
          days: rdap.domainAgeDays,
        }),
        whyItMatters: t('findings.repRdapVeryNewWhy'),
        recommendation: t('findings.repRdapVeryNewRec'),
        source: 'RDAP Registration Lookup',
      });
    } else if (rdap.domainAgeDays < 90) {
      findings.push({
        id: 'rep-rdap-young',
        category: 'domainReputation',
        severity: 'medium',
        evidenceType: 'heuristic_warning',
        title: t('findings.repRdapYoungTitle', { days: rdap.domainAgeDays }),
        description: t('findings.repRdapYoungDesc', {
          domain: urlInfo.registrableDomain,
          days: rdap.domainAgeDays,
        }),
        whyItMatters: t('findings.repRdapYoungWhy'),
        recommendation: t('findings.repRdapYoungRec'),
        source: 'RDAP Registration Lookup',
      });
    } else if (rdap.domainAgeDays >= 365) {
      const years = Math.floor(rdap.domainAgeDays / 365);
      findings.push({
        id: 'rep-rdap-established',
        category: 'domainReputation',
        severity: 'info',
        evidenceType: 'informational',
        isPositive: true,
        title: t('findings.repRdapEstTitle', { years }),
        description: rdap.registrar
          ? t('findings.repRdapEstDescVia', {
              domain: urlInfo.registrableDomain,
              years,
              registrar: rdap.registrar,
            })
          : t('findings.repRdapEstDesc', { domain: urlInfo.registrableDomain, years }),
        whyItMatters: t('findings.repRdapEstWhy'),
        recommendation: t('findings.repRdapEstRec'),
        source: 'RDAP Registration Lookup',
      });
    }
    return;
  }

  if (rdap.status !== 'disabled') {
    findings.push({
      id: 'rep-rdap-incomplete',
      category: 'domainReputation',
      severity: 'info',
      evidenceType: 'informational',
      title: t('findings.repRdapIncompleteTitle', {
        status: translateRdapStatusLabel(rdap.status),
      }),
      description: t('findings.repRdapIncompleteDesc', { detail: rdap.detail }),
      whyItMatters: t('findings.repRdapIncompleteWhy'),
      recommendation: t('findings.repRdapIncompleteRec'),
      source: 'RDAP Registration Lookup',
    });
  } else if (externalChecksPerformed === 0) {
    findings.push({
      id: 'rep-external-intel-not-queried',
      category: 'domainReputation',
      severity: 'info',
      evidenceType: 'informational',
      title: t('report.findingLocalOnlyTitle'),
      description: t('report.findingLocalOnlyDesc'),
      whyItMatters: t('report.findingLocalOnlyWhy'),
      recommendation: t('report.findingLocalOnlyRec'),
      source: 'Wadjet Privacy-First Architecture',
    });
  }
}

function resolveDomainReputationStatus(
  confirmedMalicious: boolean,
  findings: SecurityFinding[],
  rdap: RdapResult
): DomainReputationReport['status'] {
  if (confirmedMalicious) return 'malicious';
  if (findings.some((f) => f.severity === 'high' || f.severity === 'critical')) return 'suspicious';
  if (findings.some((f) => f.severity === 'medium' || f.severity === 'low')) return 'caution';
  if (rdap.status === 'available' && (rdap.domainAgeDays ?? 0) >= 365) return 'established';
  return 'unknown';
}

/**
 * Evaluates domain reputation by combining local structural signals, optional RDAP
 * domain age/registration metadata, and optional external threat intelligence results.
 *
 * Strictly enforces: missing or failed external intelligence MUST NOT be interpreted as "safe".
 */
export function evaluateDomainReputation(params: {
  urlInfo: NormalizedUrlInfo;
  rdap: RdapResult;
  safeBrowsing: SafeBrowsingResult;
  urlhaus: UrlhausResult;
}): DomainReputationReport {
  const { urlInfo, rdap, safeBrowsing, urlhaus } = params;
  const findings: SecurityFinding[] = [];

  if (!urlInfo.isWebUrl || urlInfo.isLocalhost) {
    return {
      status: 'unknown',
      registrableDomain: urlInfo.registrableDomain || urlInfo.hostname,
      rdap,
      externalChecksPerformed: 0,
      findings,
    };
  }

  let externalChecksPerformed = 0;
  if (rdap.status === 'available') externalChecksPerformed += 1;
  if (safeBrowsing.status === 'clean' || safeBrowsing.status === 'threat_detected') {
    externalChecksPerformed += 1;
  }
  if (urlhaus.status === 'clean' || urlhaus.status === 'threat_detected') {
    externalChecksPerformed += 1;
  }

  const confirmedMalicious =
    safeBrowsing.status === 'threat_detected' ||
    (urlhaus.status === 'threat_detected' && isUrlhausDomainBlacklisted(urlhaus.blacklists));

  addLocalUrlReputationFindings(urlInfo, findings);
  addRdapReputationFindings(urlInfo, rdap, externalChecksPerformed, findings);

  return {
    status: resolveDomainReputationStatus(confirmedMalicious, findings, rdap),
    registrableDomain: urlInfo.registrableDomain,
    rdap,
    externalChecksPerformed,
    findings,
  };
}
