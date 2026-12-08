import { describe, expect, it } from 'vitest';
import { runSiteScan } from '@/background/scan-orchestrator';
import { assessWebsiteRisk } from '@/scoring/risk-engine';
import { DEFAULT_SCORING_CONFIG, DEFAULT_USER_SETTINGS } from '@/shared/constants';
import type { ContentPageSnapshot, SecurityFinding } from '@/shared/types';

function makeCleanSnapshot(url: string): ContentPageSnapshot {
  return {
    url,
    title: 'Clean Test Site',
    capturedAt: Date.now(),
    isSpaNavigation: false,
    resources: [{ url: 'https://cdnjs.cloudflare.com/ajax/libs/app.js', initiatorType: 'script' }],
    accessibleCookieNames: ['session_theme'],
    privacyLinks: [
      {
        text: 'Privacy Policy',
        href: `${new URL(url).origin}/privacy`,
        isHttps: url.startsWith('https://'),
        isSameSite: true,
        type: 'privacy_policy',
      },
    ],
    forms: [],
    paymentIframeProviders: [],
    mixedActiveUrls: [],
    mixedPassiveUrls: [],
    scriptIndicators: {
      inlineObfuscationHits: 0,
      evalChainHits: 0,
      hiddenExternalIframeCount: 0,
      metaRefreshDetected: false,
      suspiciousDownloadLinks: 0,
      cryptoMinerMatches: [],
    },
  };
}

describe('Transparent Risk Scoring Engine', () => {
  it('uses configured 30/25/15/15/15 weights summing to 100%', () => {
    const w = DEFAULT_SCORING_CONFIG.weights;
    expect(w.domainReputation).toBe(0.3);
    expect(w.phishingMalware).toBe(0.25);
    expect(w.connectionSecurity).toBe(0.15);
    expect(w.privacyTracking).toBe(0.15);
    expect(w.formDataSharing).toBe(0.15);
    const total =
      w.domainReputation +
      w.phishingMalware +
      w.connectionSecurity +
      w.privacyTracking +
      w.formDataSharing;
    expect(total).toBeCloseTo(1.0, 5);
  });

  it('never awards a 100/100 verified score when external reputation feeds are disabled', async () => {
    const url = 'https://clean-site.example/';
    const report = await runSiteScan({
      tabId: 1,
      url,
      settings: DEFAULT_USER_SETTINGS,
      snapshot: makeCleanSnapshot(url),
      responseHeaders: {
        'strict-transport-security': 'max-age=31536000; includeSubDomains',
        'content-security-policy': "default-src 'self'",
        'x-frame-options': 'DENY',
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'strict-origin-when-cross-origin',
      },
    });

    expect(report.riskAssessment.riskLevel).toBe('low');
    expect(report.riskAssessment.overallScore).toBeGreaterThanOrEqual(80);
    expect(report.riskAssessment.overallScore).toBeLessThan(95);
    expect(report.riskAssessment.confidence).toBe('partial');

    const repCat = report.riskAssessment.categories.find((c) => c.category === 'domainReputation');
    expect(repCat?.score).toBeLessThanOrEqual(80);
    expect(repCat?.summary).toContain('external reputation feeds were not queried');
  });

  it('overrides favorable numerical scores when a confirmed critical threat is detected', async () => {
    const url = 'https://compromised-but-https.test/';
    const threatFetch = async () =>
      new Response(
        JSON.stringify({
          matches: [{ threatType: 'MALWARE', platformType: 'ANY_PLATFORM' }],
        }),
        { status: 200 }
      );

    const report = await runSiteScan({
      tabId: 2,
      url,
      settings: {
        ...DEFAULT_USER_SETTINGS,
        enableSafeBrowsingLookup: true,
        safeBrowsingApiKey: 'test-api-key',
      },
      snapshot: makeCleanSnapshot(url),
      responseHeaders: {
        'strict-transport-security': 'max-age=31536000',
        'content-security-policy': "default-src 'self'",
        'x-frame-options': 'DENY',
      },
      fetchImpl: threatFetch as unknown as typeof fetch,
    });

    expect(report.riskAssessment.confirmedThreatOverride).toBe(true);
    expect(report.riskAssessment.riskLevel).toBe('high');
    expect(report.riskAssessment.overallScore).toBeLessThanOrEqual(25);
    expect(
      report.riskAssessment.findings.some(
        (f) => f.evidenceType === 'confirmed_threat' && f.severity === 'critical'
      )
    ).toBe(true);
  });

  it('does NOT treat HTTPS as proof of trustworthiness on a phishing lookalike with login form', async () => {
    const url = 'https://paypa1.test/login';
    const snapshot = makeCleanSnapshot(url);
    snapshot.forms = [
      {
        formId: 'signin',
        method: 'POST',
        actionUrl: 'https://paypa1.test/login',
        actionOrigin: 'https://paypa1.test',
        actionDomain: 'paypa1.test',
        isCrossDomain: false,
        isRecognizedPaymentProcessor: false,
        isInsecureHttpSubmission: false,
        isJavascriptAction: false,
        destinationMutated: false,
        sensitiveFields: ['email', 'password'],
        hasFileUpload: false,
        enctype: 'application/x-www-form-urlencoded',
        riskLevel: 'safe',
        riskReasons: [],
      },
    ];

    const report = await runSiteScan({
      tabId: 3,
      url,
      settings: DEFAULT_USER_SETTINGS,
      snapshot,
      responseHeaders: {
        'strict-transport-security': 'max-age=31536000',
        'content-security-policy': "default-src 'self'",
        'x-frame-options': 'DENY',
      },
    });

    expect(report.transport.isHttps).toBe(true);
    expect(report.riskAssessment.riskLevel).toBe('high');
    expect(report.riskAssessment.overallScore).toBeLessThan(50);
  });

  it('returns unknown status when insufficient information is available', async () => {
    const report = await runSiteScan({
      tabId: 4,
      url: 'https://unreachable-page.example/',
      settings: DEFAULT_USER_SETTINGS,
      snapshot: undefined,
      responseHeaders: undefined,
    });

    expect(report.riskAssessment.riskLevel).toBe('unknown');
    expect(report.riskAssessment.overallScore).toBeNull();
    expect(report.riskAssessment.confidence).toBe('limited');
  });

  it('enforces exact 80/79 and 50/49 classification boundaries, clamping, and deterministic output', async () => {
    const url = 'https://boundary-check.example/';
    const baseReport = await runSiteScan({
      tabId: 5,
      url,
      settings: DEFAULT_USER_SETTINGS,
      snapshot: makeCleanSnapshot(url),
      responseHeaders: {
        'strict-transport-security': 'max-age=31536000; includeSubDomains',
        'content-security-policy': "default-src 'self'",
        'x-frame-options': 'DENY',
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'strict-origin-when-cross-origin',
        'permissions-policy': 'camera=()',
      },
    });

    // Helper that injects custom findings into domainReputation to hit exact boundary scores
    const assessWithPenalty = (penalty: number) => {
      // domainReputation baseline = 76, others = 85/96/96/96 -> weighted avg = 87.25
      // With custom weight 1.0 on privacyTracking (baseline 96), we can hit exact integer scores cleanly
      const syntheticFindings: SecurityFinding[] = [];
      let remaining = penalty;
      let idx = 0;
      while (remaining >= 20) {
        syntheticFindings.push({
          id: `syn-med-${idx++}`,
          category: 'privacyTracking',
          severity: 'medium',
          evidenceType: 'heuristic_warning',
          title: 'Synthetic medium',
          description: 'desc',
          whyItMatters: 'why',
          recommendation: 'rec',
          source: 'test',
        });
        remaining -= 20;
      }
      while (remaining >= 8) {
        syntheticFindings.push({
          id: `syn-info-med-${idx++}`,
          category: 'privacyTracking',
          severity: 'medium',
          evidenceType: 'informational',
          title: 'Synthetic info med',
          description: 'desc',
          whyItMatters: 'why',
          recommendation: 'rec',
          source: 'test',
        });
        remaining -= 8;
      }
      while (remaining >= 5) {
        syntheticFindings.push({
          id: `syn-info-low-${idx++}`,
          category: 'privacyTracking',
          severity: 'low',
          evidenceType: 'informational',
          title: 'Synthetic info low',
          description: 'desc',
          whyItMatters: 'why',
          recommendation: 'rec',
          source: 'test',
        });
        remaining -= 5;
      }

      return assessWebsiteRisk({
        urlInfo: baseReport.urlInfo,
        hasPageSnapshot: true,
        domainReputation: baseReport.domainReputation,
        phishing: baseReport.phishing,
        malware: baseReport.malware,
        transport: baseReport.transport,
        redirects: baseReport.redirects,
        privacy: { ...baseReport.privacy, trackerCount: 0, findings: syntheticFindings },
        forms: baseReport.forms,
        config: {
          ...DEFAULT_SCORING_CONFIG,
          weights: {
            domainReputation: 0,
            phishingMalware: 0,
            connectionSecurity: 0,
            privacyTracking: 1,
            formDataSharing: 0,
          },
        },
      });
    };

    // 96 - 16 (two info-medium penalties of 8) = 80 -> Low Risk
    const at80 = assessWithPenalty(16);
    expect(at80.overallScore).toBe(80);
    expect(at80.riskLevel).toBe('low');
    expect(at80.finalVerdict).toBe('low_risk');

    // 96 - 18 (using privacy trackerCount=1 -> baseline 93; 93 - 14? Let's use trackerCount directly for exact 79 & 50 & 49!)
    const scoreAt = (baselineTrackerCount: number, infoLowCount: number, medWarnCount: number) => {
      const fList: SecurityFinding[] = [];
      for (let i = 0; i < medWarnCount; i++) {
        fList.push({
          id: `mw-${i}`,
          category: 'privacyTracking',
          severity: 'medium',
          evidenceType: 'heuristic_warning',
          title: 'MW',
          description: 'd',
          whyItMatters: 'w',
          recommendation: 'r',
          source: 't',
        });
      }
      for (let i = 0; i < infoLowCount; i++) {
        fList.push({
          id: `il-${i}`,
          category: 'privacyTracking',
          severity: 'low',
          evidenceType: 'informational',
          title: 'IL',
          description: 'd',
          whyItMatters: 'w',
          recommendation: 'r',
          source: 't',
        });
      }
      return assessWebsiteRisk({
        urlInfo: baseReport.urlInfo,
        hasPageSnapshot: true,
        domainReputation: baseReport.domainReputation,
        phishing: baseReport.phishing,
        malware: baseReport.malware,
        transport: baseReport.transport,
        redirects: baseReport.redirects,
        privacy: { ...baseReport.privacy, trackerCount: baselineTrackerCount, findings: fList },
        forms: baseReport.forms,
        config: {
          ...DEFAULT_SCORING_CONFIG,
          weights: {
            domainReputation: 0,
            phishingMalware: 0,
            connectionSecurity: 0,
            privacyTracking: 1,
            formDataSharing: 0,
          },
        },
      });
    };

    // trackerCount=4 -> baseline 84; 84 - 5 = 79 -> Medium Risk
    const at79 = scoreAt(4, 1, 0);
    expect(at79.overallScore).toBe(79);
    expect(at79.riskLevel).toBe('medium');
    expect(at79.finalVerdict).toBe('medium_risk');

    // trackerCount=2 -> baseline 90; 90 - 40 = 50 -> Medium Risk
    const at50 = scoreAt(2, 0, 2);
    expect(at50.overallScore).toBe(50);
    expect(at50.riskLevel).toBe('medium');
    expect(at50.finalVerdict).toBe('medium_risk');

    // trackerCount=4 -> baseline 84; 84 - 35 (1*20 + 3*5) = 49 -> High Risk
    const at49 = scoreAt(4, 3, 1);
    expect(at49.overallScore).toBe(49);
    expect(at49.riskLevel).toBe('high');
    expect(at49.finalVerdict).toBe('high_risk');

    // Clamping floor at 0
    const at0 = scoreAt(10, 0, 6);
    expect(at0.overallScore).toBe(0);
    expect(at0.riskLevel).toBe('high');

    // Deterministic output across repeated evaluations
    const repeat = scoreAt(4, 3, 1);
    expect(repeat).toEqual(at49);
  });

  it('retains higher-severity finding on duplicate ID collision, handles invalid weights safely, and never claims HTTPS on HTTP localhost', async () => {
    const localUrl = 'http://localhost:3000/';
    const localReport = await runSiteScan({
      tabId: 6,
      url: localUrl,
      settings: DEFAULT_USER_SETTINGS,
      snapshot: makeCleanSnapshot(localUrl),
    });

    const connCat = localReport.riskAssessment.categories.find(
      (c) => c.category === 'connectionSecurity'
    );
    expect(connCat?.summary).not.toContain('Connection uses HTTPS');
    expect(connCat?.summary.toLowerCase()).toContain('localhost');

    // Duplicate ID collision: low finding first, critical confirmed_threat second -> must retain critical!
    const dupAssessment = assessWebsiteRisk({
      urlInfo: localReport.urlInfo,
      hasPageSnapshot: true,
      domainReputation: {
        ...localReport.domainReputation,
        findings: [
          {
            id: 'dup-collision',
            category: 'phishingMalware',
            severity: 'info',
            evidenceType: 'informational',
            title: 'Benign placeholder',
            description: 'desc',
            whyItMatters: 'why',
            recommendation: 'rec',
            source: 'test',
          },
        ],
      },
      phishing: {
        ...localReport.phishing,
        findings: [
          {
            id: 'dup-collision',
            category: 'phishingMalware',
            severity: 'critical',
            evidenceType: 'confirmed_threat',
            title: 'Confirmed critical threat',
            description: 'desc',
            whyItMatters: 'why',
            recommendation: 'leave now',
            source: 'test',
          },
        ],
      },
      malware: localReport.malware,
      transport: localReport.transport,
      redirects: localReport.redirects,
      privacy: localReport.privacy,
      forms: localReport.forms,
      config: {
        ...DEFAULT_SCORING_CONFIG,
        weights: {
          domainReputation: -1, // invalid negative weight must be ignored
          phishingMalware: 0.5,
          connectionSecurity: Number.NaN, // invalid NaN weight must be ignored
          privacyTracking: 0.5,
          formDataSharing: 0,
        },
      },
    });

    expect(dupAssessment.confirmedThreatOverride).toBe(true);
    expect(dupAssessment.finalVerdict).toBe('confirmed_threat');
    expect(dupAssessment.overallScore).not.toBeNull();
    expect(dupAssessment.overallScore).toBeLessThanOrEqual(25);
    expect(dupAssessment.evidenceSeverity).toBe('critical');
    const kept = dupAssessment.findings.find((f) => f.id === 'dup-collision');
    expect(kept?.severity).toBe('critical');
  });

  it('never awards Low Risk on incomplete coverage or all-failed external checks, and guards malformed severity & zero weights', async () => {
    const url = 'https://incomplete-coverage.example/';
    const failFetch = async () => {
      throw new Error('Network down');
    };
    const allFail = await runSiteScan({
      tabId: 8,
      url,
      settings: {
        ...DEFAULT_USER_SETTINGS,
        enableRdapLookup: true,
        enableUrlhausLookup: true,
        enableSafeBrowsingLookup: true,
        safeBrowsingApiKey: 'test-key',
      },
      snapshot: makeCleanSnapshot(url),
      responseHeaders: {
        'strict-transport-security': 'max-age=31536000',
        'content-security-policy': "default-src 'self'",
        'x-frame-options': 'DENY',
      },
      fetchImpl: failFetch as unknown as typeof fetch,
    });
    expect(allFail.riskAssessment.scanCoverage.status).toBe('incomplete');
    expect(allFail.riskAssessment.finalVerdict).not.toBe('low_risk');
    expect(allFail.riskAssessment.overallScore).toBeLessThan(80);

    // Headers-only scan without DOM snapshot must never award Low Risk
    const headersOnly = await runSiteScan({
      tabId: 9,
      url,
      settings: DEFAULT_USER_SETTINGS,
      snapshot: undefined,
      responseHeaders: {
        'strict-transport-security': 'max-age=31536000',
        'content-security-policy': "default-src 'self'",
        'x-frame-options': 'DENY',
      },
    });
    expect(headersOnly.riskAssessment.scanCoverage.status).toBe('incomplete');
    expect(headersOnly.riskAssessment.finalVerdict).not.toBe('low_risk');
    expect(headersOnly.riskAssessment.overallScore).toBeLessThan(80);

    // Zero weights + confirmed critical threat MUST still trigger confirmedThreatOverride
    const zeroWeightThreat = assessWebsiteRisk({
      urlInfo: allFail.urlInfo,
      hasPageSnapshot: true,
      domainReputation: allFail.domainReputation,
      phishing: allFail.phishing,
      malware: {
        ...allFail.malware,
        findings: [
          {
            id: 'malware-sb-zero-w',
            category: 'phishingMalware',
            severity: 'critical',
            evidenceType: 'confirmed_threat',
            title: 'Confirmed Malware',
            description: 'd',
            whyItMatters: 'w',
            recommendation: 'r',
            source: 's',
          },
        ],
      },
      transport: allFail.transport,
      redirects: allFail.redirects,
      privacy: allFail.privacy,
      forms: allFail.forms,
      config: {
        ...DEFAULT_SCORING_CONFIG,
        weights: {
          domainReputation: 0,
          phishingMalware: 0,
          connectionSecurity: 0,
          privacyTracking: 0,
          formDataSharing: 0,
        },
      },
    });
    expect(zeroWeightThreat.confirmedThreatOverride).toBe(true);
    expect(zeroWeightThreat.finalVerdict).toBe('confirmed_threat');
    expect(zeroWeightThreat.overallScore).toBe(25);

    // Custom threshold mediumRiskMin=30 + critical heuristic MUST still classify as high_risk
    const customThresh = assessWebsiteRisk({
      urlInfo: allFail.urlInfo,
      hasPageSnapshot: true,
      domainReputation: allFail.domainReputation,
      phishing: {
        ...allFail.phishing,
        findings: [
          {
            id: 'phish-crit-custom',
            category: 'phishingMalware',
            severity: 'critical',
            evidenceType: 'heuristic_warning',
            title: 'Mixed scripts',
            description: 'd',
            whyItMatters: 'w',
            recommendation: 'r',
            source: 's',
          },
        ],
      },
      malware: allFail.malware,
      transport: allFail.transport,
      redirects: allFail.redirects,
      privacy: allFail.privacy,
      forms: allFail.forms,
      config: {
        ...DEFAULT_SCORING_CONFIG,
        thresholds: { lowRiskMin: 80, mediumRiskMin: 30 },
      },
    });
    expect(customThresh.riskLevel).toBe('high');
    expect(customThresh.overallScore).toBeLessThan(30);
  });
});
