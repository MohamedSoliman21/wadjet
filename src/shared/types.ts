import type { LanguageSetting } from '@/i18n/types';

export type EvidenceType = 'confirmed_threat' | 'heuristic_warning' | 'informational';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type RiskCategory =
  | 'domainReputation'
  | 'phishingMalware'
  | 'connectionSecurity'
  | 'privacyTracking'
  | 'formDataSharing';

export type RiskLevel = 'low' | 'medium' | 'high' | 'unknown';

export type FinalVerdict =
  'low_risk' | 'medium_risk' | 'high_risk' | 'unknown' | 'confirmed_threat';

export type ScoreConfidence = 'full' | 'partial' | 'limited';

export type ScanCoverageStatus = 'complete' | 'partial' | 'incomplete';

export type ScanStatus = 'idle' | 'scanning' | 'complete' | 'error' | 'unsupported';

export interface SecurityFinding {
  id: string;
  category: RiskCategory;
  severity: Severity;
  evidenceType: EvidenceType;
  isPositive?: boolean;
  title: string;
  description: string;
  whyItMatters: string;
  recommendation: string;
  source: string;
  metadata?: Record<string, string | number | boolean>;
}

export interface NormalizedUrlInfo {
  isValid: boolean;
  isWebUrl: boolean;
  originalProtocol: string;
  normalizedUrl: string;
  origin: string;
  hostname: string;
  decodedHostname: string;
  registrableDomain: string;
  decodedRegistrableDomain: string;
  subdomain: string;
  tld: string;
  port: string;
  pathname: string;
  hasQueryParams: boolean;
  queryParamCount: number;
  isHttps: boolean;
  isIpAddress: boolean;
  isLocalhost: boolean;
  isPrivateSuffixHost: boolean;
  isPunycode: boolean;
  hasNonAsciiHostname: boolean;
  hasMixedScripts: boolean;
  hasUnicodeNormalizationAnomaly: boolean;
  scriptsDetected: string[];
  hasUserInfoAtSymbol: boolean;
  subdomainDepth: number;
  urlLength: number;
  suspiciousTld: boolean;
  suspiciousPatterns: string[];
}

export type ThreatIntelStatus =
  | 'disabled'
  | 'not_configured'
  | 'clean'
  | 'threat_detected'
  | 'unavailable'
  | 'timeout'
  | 'rate_limited'
  | 'error';

export interface SafeBrowsingResult {
  status: ThreatIntelStatus;
  checkedAt?: number;
  threatTypes: string[];
  platformTypes: string[];
  detail: string;
  dataSentDisclosure: string;
}

export interface UrlhausResult {
  status: ThreatIntelStatus;
  checkedAt?: number;
  threatCount: number;
  tags: string[];
  blacklists?: Record<string, string>;
  detail: string;
  dataSentDisclosure: string;
}

export interface RdapResult {
  status: 'disabled' | 'available' | 'unavailable' | 'timeout' | 'rate_limited' | 'error';
  checkedAt?: number;
  registrableDomain: string;
  registrar?: string;
  createdDate?: string;
  updatedDate?: string;
  expirationDate?: string;
  domainAgeDays?: number;
  domainStatuses: string[];
  detail: string;
  dataSentDisclosure: string;
}

export interface PhishingAnalysis {
  lookalikeTarget?: string;
  lookalikeDistance?: number;
  impersonationSignals: string[];
  homographRisk: boolean;
  credentialHarvestingRisk: boolean;
  findings: SecurityFinding[];
}

export interface MalwareAnalysis {
  suspiciousScriptIndicators: string[];
  hiddenIframeCount: number;
  suspiciousDownloadSignals: string[];
  urlhaus: UrlhausResult;
  safeBrowsing: SafeBrowsingResult;
  findings: SecurityFinding[];
}

export interface DomainReputationReport {
  status: 'established' | 'caution' | 'suspicious' | 'malicious' | 'unknown';
  registrableDomain: string;
  rdap: RdapResult;
  externalChecksPerformed: number;
  findings: SecurityFinding[];
}

export type NavigationMechanism =
  'http_redirect' | 'js_redirect' | 'meta_refresh' | 'spa_navigation' | 'direct';

export interface RedirectHop {
  fromUrl: string;
  toUrl: string;
  fromDomain: string;
  toDomain: string;
  statusCode: number;
  timestamp: number;
  isCrossDomain: boolean;
  isProtocolDowngrade: boolean;
}

export interface RedirectAnalysis {
  hops: RedirectHop[];
  totalHops: number;
  crossDomainHops: number;
  hasProtocolDowngrade: boolean;
  hasOpenRedirectParam: boolean;
  usedUrlShortener: boolean;
  metaRefreshDetected: boolean;
  jsRedirectDetected: boolean;
  spaNavigationDetected: boolean;
  navigationMechanism: NavigationMechanism;
  transitionType?: string;
  transitionQualifiers: string[];
  findings: SecurityFinding[];
}

export interface SecurityHeaderCheck {
  name: string;
  present: boolean;
  valuePreview?: string;
  status: 'strong' | 'weak' | 'missing';
  explanation: string;
}

export interface ConnectionSecurityReport {
  isHttps: boolean;
  protocol: string;
  mixedActiveContentCount: number;
  mixedPassiveContentCount: number;
  mixedContentUrls: string[];
  headersCaptured: boolean;
  securityHeaders: SecurityHeaderCheck[];
  browserTlsNote: string;
  externalChecksRequiredNote: string;
  findings: SecurityFinding[];
}

export type CertificateAndTransportReport = ConnectionSecurityReport;

export type TrackerCategory =
  | 'advertising'
  | 'analytics'
  | 'session_replay'
  | 'fingerprinting'
  | 'social_tracker'
  | 'tag_manager'
  | 'error_telemetry';

export interface DetectedTracker {
  id: string;
  name: string;
  vendor: string;
  domain: string;
  category: TrackerCategory;
  requestCount: number;
  resourceTypes: string[];
  privacyImplication: string;
}

export type ThirdPartyCategory =
  | 'tracker'
  | 'advertising'
  | 'analytics'
  | 'session_replay'
  | 'cdn_infrastructure'
  | 'font_provider'
  | 'payment_processor'
  | 'auth_service'
  | 'functional_embed'
  | 'unclassified';

export interface ThirdPartyService {
  domain: string;
  serviceName: string;
  category: ThirdPartyCategory;
  requestCount: number;
  resourceTypes: string[];
  explanation: string;
}

export type CookieCategory =
  'advertising' | 'analytics' | 'session_replay' | 'social' | 'functional' | 'unclassified';

export interface CookieFinding {
  name: string;
  category: CookieCategory;
  isKnownTracker: boolean;
  trackerVendor?: string;
  purpose: string;
}

export interface PrivacyPolicyLink {
  text: string;
  href: string;
  isHttps: boolean;
  isSameSite: boolean;
  type: 'privacy_policy' | 'cookie_policy' | 'do_not_sell' | 'terms';
}

export interface PrivacyPolicyInfo {
  found: boolean;
  links: PrivacyPolicyLink[];
  hasCookieControlsLink: boolean;
  hasOptOutLink: boolean;
  summary: string;
}

export interface PrivacyReport {
  trackerCount: number;
  trackers: DetectedTracker[];
  thirdPartyServices: ThirdPartyService[];
  totalExternalRequests: number;
  requestsByType: Record<string, number>;
  accessibleCookieCount: number;
  accessibleCookies: CookieFinding[];
  trackingCookies: CookieFinding[];
  httpOnlyNote: string;
  privacyPolicy: PrivacyPolicyInfo;
  dataSharingIndicators: string[];
  dnrBlockingEnabled: boolean;
  findings: SecurityFinding[];
}

export type SensitiveFieldType =
  'password' | 'payment_card' | 'email' | 'phone' | 'address' | 'personal_id' | 'file_upload';

export interface DetectedForm {
  formId: string;
  method: string;
  actionUrl: string;
  actionOrigin: string;
  actionDomain: string;
  isCrossDomain: boolean;
  isRecognizedPaymentProcessor: boolean;
  paymentProcessorName?: string;
  isInsecureHttpSubmission: boolean;
  isJavascriptAction: boolean;
  destinationMutated: boolean;
  previousActionUrl?: string;
  hasMultipleSubmitDestinations?: boolean;
  alternateDestinations?: string[];
  sensitiveFields: SensitiveFieldType[];
  hasFileUpload: boolean;
  enctype: string;
  riskLevel: 'safe' | 'caution' | 'high';
  riskReasons: string[];
}

export interface FormAnalysisReport {
  totalForms: number;
  sensitiveFormCount: number;
  hasPasswordField: boolean;
  hasPaymentField: boolean;
  hasPaymentIframe: boolean;
  paymentIframeProviders: string[];
  hasEmailField: boolean;
  hasPhoneField: boolean;
  hasAddressField: boolean;
  hasPersonalIdField: boolean;
  hasFileUploadField: boolean;
  crossDomainFormCount: number;
  insecureFormCount: number;
  mutatedFormCount: number;
  multipleDestinationFormCount: number;
  forms: DetectedForm[];
  findings: SecurityFinding[];
}

export interface PageResourceRecord {
  url: string;
  initiatorType: string;
}

export interface PageScriptIndicators {
  inlineObfuscationHits: number;
  evalChainHits: number;
  hiddenExternalIframeCount: number;
  metaRefreshDetected: boolean;
  suspiciousDownloadLinks: number;
  cryptoMinerMatches: string[];
}

export interface ContentPageSnapshot {
  url: string;
  title: string;
  capturedAt: number;
  isSpaNavigation: boolean;
  resources: PageResourceRecord[];
  accessibleCookieNames: string[];
  privacyLinks: PrivacyPolicyLink[];
  forms: DetectedForm[];
  paymentIframeProviders: string[];
  mixedActiveUrls: string[];
  mixedPassiveUrls: string[];
  scriptIndicators: PageScriptIndicators;
}

export interface ScoringWeights {
  domainReputation: number;
  phishingMalware: number;
  connectionSecurity: number;
  privacyTracking: number;
  formDataSharing: number;
}

export interface ScoringThresholds {
  lowRiskMin: number;
  mediumRiskMin: number;
}

export interface ScoringConfig {
  weights: ScoringWeights;
  thresholds: ScoringThresholds;
  confirmedThreatMaxScore: number;
}

export interface CategoryScore {
  category: RiskCategory;
  label: string;
  weight: number;
  score: number | null;
  confidence: ScoreConfidence;
  summary: string;
  findingIds: string[];
}

export interface ScanCoverageItem {
  module: string;
  status: 'completed' | 'skipped' | 'unavailable' | 'failed';
  detail: string;
}

export interface ScanCoverage {
  status: ScanCoverageStatus;
  completedCount: number;
  totalCount: number;
  incompleteReasons: string[];
  items: ScanCoverageItem[];
}

export interface EvidenceRecommendation {
  text: string;
  findingId: string;
  severity: Severity;
  evidenceType: EvidenceType;
}

export interface RiskAssessment {
  overallScore: number | null;
  riskLevel: RiskLevel;
  finalVerdict: FinalVerdict;
  confidence: ScoreConfidence;
  evidenceSeverity: Severity;
  scanCoverage: ScanCoverage;
  confirmedThreatOverride: boolean;
  overrideReason?: string;
  categories: CategoryScore[];
  findings: SecurityFinding[];
  recommendations: string[];
  evidenceRecommendations: EvidenceRecommendation[];
  summary: string;
  disclaimer: string;
}

export interface SiteScanReport {
  tabId: number;
  status: ScanStatus;
  scannedAt: number;
  durationMs: number;
  urlInfo: NormalizedUrlInfo;
  riskAssessment: RiskAssessment;
  domainReputation: DomainReputationReport;
  phishing: PhishingAnalysis;
  malware: MalwareAnalysis;
  transport: ConnectionSecurityReport;
  redirects: RedirectAnalysis;
  privacy: PrivacyReport;
  forms: FormAnalysisReport;
  errorMessage?: string;
}

export interface UserSettings {
  language: LanguageSetting;
  onboardingCompleted: boolean;
  autoScan: boolean;
  sensitiveFormWarnings: boolean;
  trackerNotifications: boolean;
  trackerNotificationThreshold: number;
  highRiskNotifications: boolean;
  showWarningInterstitial: boolean;
  enableDnrTrackerBlocking: boolean;
  enableRdapLookup: boolean;
  enableUrlhausLookup: boolean;
  urlhausAuthKey: string;
  enableSafeBrowsingLookup: boolean;
  safeBrowsingApiKey: string;
}

/**
 * Strictly minimized preferences subset safe to expose to untrusted webpage content scripts.
 * NEVER includes API keys, auth keys, or threat intelligence configuration.
 */
export interface ContentScriptPreferences {
  autoScan: boolean;
  sensitiveFormWarnings: boolean;
}

export interface WarningInterstitialData {
  token: string;
  tabId: number;
  targetUrl: string;
  domain: string;
  decodedDomain?: string;
  isPunycode: boolean;
  severity: 'critical' | 'high';
  finalVerdict: FinalVerdict;
  isConfirmedThreat: boolean;
  riskScore: number | null;
  issues: Array<{
    title: string;
    description: string;
    whyItMatters: string;
    evidenceType: EvidenceType;
  }>;
  atRiskInformation: string[];
  recommendedAction: string;
  createdAt: number;
}

export interface TemporaryDataClearResult {
  clearedScanReports: number;
  clearedRedirectChains: number;
  clearedHeaderCaches: number;
  clearedThreatIntelEntries: number;
  clearedSessionBypasses: number;
  clearedPendingWarnings: number;
}
