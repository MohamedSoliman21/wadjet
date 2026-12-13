import type {
  DomainReputationReport,
  NormalizedUrlInfo,
  RdapResult,
  SafeBrowsingResult,
  SecurityFinding,
  UrlhausResult,
} from '@/shared/types';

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
      title: 'Website accessed directly via IP address',
      description: `This page is hosted on a raw IP address ("${urlInfo.hostname}") rather than a registered domain name.`,
      whyItMatters:
        'Legitimate consumer services rarely ask users to browse or sign in using raw IP addresses; attackers frequently use raw IPs to bypass domain-based security filters.',
      recommendation:
        'Do not enter credentials or payment information on raw IP addresses unless you manage the server.',
      source: 'Local Domain Reputation Analyzer',
    });
  }

  if (urlInfo.suspiciousTld) {
    findings.push({
      id: 'rep-elevated-risk-tld',
      category: 'domainReputation',
      severity: 'low',
      evidenceType: 'heuristic_warning',
      title: `Top-level domain ".${urlInfo.tld}" is frequently abused`,
      description: `The ".${urlInfo.tld}" extension is statistically overrepresented in short-lived phishing and spam campaigns, though legitimate sites also use it.`,
      whyItMatters:
        'Low-cost or lightly moderated TLDs are often chosen for disposable malicious infrastructure.',
      recommendation:
        'Verify the website’s identity through independent channels before sharing sensitive data.',
      source: 'Local Domain Reputation Analyzer',
    });
  }

  if (urlInfo.subdomainDepth >= 4) {
    findings.push({
      id: 'rep-deep-subdomains',
      category: 'domainReputation',
      severity: 'medium',
      evidenceType: 'heuristic_warning',
      title: `Deeply nested subdomain structure (${urlInfo.subdomainDepth} levels)`,
      description: `The hostname "${urlInfo.hostname}" uses ${urlInfo.subdomainDepth} subdomain levels above "${urlInfo.registrableDomain}".`,
      whyItMatters:
        'Deeply nested subdomains are sometimes used to push the true registrable domain out of sight on small screens.',
      recommendation: `Confirm that you trust the root domain "${urlInfo.registrableDomain}".`,
      source: 'Local Domain Reputation Analyzer',
    });
  }

  if (urlInfo.port && urlInfo.port !== '80' && urlInfo.port !== '443' && !urlInfo.isLocalhost) {
    findings.push({
      id: 'rep-unusual-port',
      category: 'domainReputation',
      severity: 'low',
      evidenceType: 'heuristic_warning',
      title: `Non-standard network port (:${urlInfo.port})`,
      description: `This website is served on port ${urlInfo.port} instead of standard web ports (80/443).`,
      whyItMatters:
        'Public consumer websites rarely operate on non-standard ports; phishing kits and temporary C2 panels frequently do.',
      recommendation: 'Verify the website identity before entering credentials or personal data.',
      source: 'Local URL Analyzer',
    });
  }

  if (urlInfo.suspiciousPatterns.some((p) => p.includes('double file extension'))) {
    findings.push({
      id: 'rep-double-extension',
      category: 'domainReputation',
      severity: 'high',
      evidenceType: 'heuristic_warning',
      title: 'Suspicious double file extension in URL',
      description: 'The URL path mimics a document name ending with an executable extension.',
      whyItMatters: 'Malware campaigns disguise executables as invoices or PDFs.',
      recommendation: 'Do not open or download files from this link.',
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
        title: `Newly registered domain (${rdap.domainAgeDays} days old)`,
        description: `RDAP records show "${urlInfo.registrableDomain}" was registered on ${rdap.createdDate ?? 'a recent date'} (${rdap.domainAgeDays} days ago).`,
        whyItMatters:
          'Many phishing and scam websites operate on newly registered domains less than 30 days old before being taken down.',
        recommendation:
          'Exercise heightened caution before entering passwords, financial details, or personal documents on very new domains.',
        source: 'RDAP Registration Lookup',
      });
    } else if (rdap.domainAgeDays < 90) {
      findings.push({
        id: 'rep-rdap-young',
        category: 'domainReputation',
        severity: 'medium',
        evidenceType: 'heuristic_warning',
        title: `Relatively new domain (${rdap.domainAgeDays} days old)`,
        description: `RDAP records indicate "${urlInfo.registrableDomain}" has been registered for ${rdap.domainAgeDays} days.`,
        whyItMatters:
          'Newer domains have a shorter track record and warrant closer verification before trusting with sensitive data.',
        recommendation: 'Verify the business or organization behind this website independently.',
        source: 'RDAP Registration Lookup',
      });
    } else if (rdap.domainAgeDays >= 365) {
      const years = Math.floor(rdap.domainAgeDays / 365);
      const viaRegistrar = rdap.registrar ? ` via ${rdap.registrar}` : '';
      findings.push({
        id: 'rep-rdap-established',
        category: 'domainReputation',
        severity: 'info',
        evidenceType: 'informational',
        isPositive: true,
        title: `Established domain registration (${years}+ year${years > 1 ? 's' : ''})`,
        description: `RDAP registration records show "${urlInfo.registrableDomain}" was created ${years} year(s) ago${viaRegistrar}. Note: Older domains can still be compromised.`,
        whyItMatters:
          'Longer registration history reduces the likelihood of a disposable phishing site, though it is not a guarantee of safety.',
        recommendation: 'Combine domain age with HTTPS, form destination, and privacy checks.',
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
      title: `RDAP registration check incomplete (${rdap.status.replaceAll('_', ' ')})`,
      description: `${rdap.detail} Domain age could not be verified and is not treated as established.`,
      whyItMatters:
        'Without registration history, newly created disposable domains cannot be distinguished from established ones via RDAP.',
      recommendation: 'Verify the organization behind this domain independently.',
      source: 'RDAP Registration Lookup',
    });
  } else if (externalChecksPerformed === 0) {
    findings.push({
      id: 'rep-external-intel-not-queried',
      category: 'domainReputation',
      severity: 'info',
      evidenceType: 'informational',
      title: 'External reputation intelligence not enabled (Local-Only Mode)',
      description:
        'Wadjet analyzed this site locally without querying external reputation APIs (RDAP, URLhaus, or Safe Browsing). Lack of local warnings does not guarantee the domain has a clean global reputation.',
      whyItMatters:
        'Local analysis protects your browsing privacy by sending zero data off-device, but cannot detect newly reported domains in external threat feeds unless opted in.',
      recommendation:
        'You can optionally enable RDAP, URLhaus, or Google Safe Browsing in Wadjet Settings for additional threat intelligence.',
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
    safeBrowsing.status === 'threat_detected' || urlhaus.status === 'threat_detected';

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
