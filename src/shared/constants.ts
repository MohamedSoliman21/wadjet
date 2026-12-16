import type { ScoringConfig, UserSettings } from '@/shared/types';

export const WADJET_VERSION = '1.0.0';
export const WADJET_DNR_RULESET_ID = 'wadjet_tracker_protection_v1';
export const WADJET_DNR_RULESET_VERSION = '1.0.0';
export const SETTINGS_STORAGE_KEY = 'wadjet_user_settings_v1';
export const SESSION_STATE_KEY_PREFIX = 'wadjet_session_v1:';

export const DEFAULT_USER_SETTINGS: UserSettings = {
  language: 'auto',
  onboardingCompleted: false,
  autoScan: true,
  sensitiveFormWarnings: true,
  trackerNotifications: false,
  trackerNotificationThreshold: 8,
  highRiskNotifications: true,
  showWarningInterstitial: true,
  enableDnrTrackerBlocking: false,
  enableRdapLookup: false,
  enableUrlhausLookup: false,
  urlhausAuthKey: '',
  enableSafeBrowsingLookup: false,
  safeBrowsingApiKey: '',
};

export const DEFAULT_SCORING_CONFIG: ScoringConfig = {
  weights: {
    domainReputation: 0.3,
    phishingMalware: 0.25,
    connectionSecurity: 0.15,
    privacyTracking: 0.15,
    formDataSharing: 0.15,
  },
  thresholds: {
    lowRiskMin: 80,
    mediumRiskMin: 50,
  },
  confirmedThreatMaxScore: 25,
};

export const ALLOWED_EXTERNAL_API_HOSTS = new Set<string>([
  'safebrowsing.googleapis.com',
  'urlhaus-api.abuse.ch',
  'rdap.org',
]);

/**
 * Dedicated payment-processing hostnames and root domains used to recognize legitimate
 * hosted payment processors WITHOUT blindly trusting arbitrary multi-tenant storefronts
 * (e.g., generic *.shopify.com or unrelated paths on broad consumer domains).
 *
 * `exactHosts` are exact hostname matches (safe for shared/large domains);
 * `dedicatedDomains` are domains dedicated exclusively to payment infrastructure.
 */
export const VERIFIED_PAYMENT_EXACT_HOSTS: Readonly<Record<string, string>> = {
  'checkout.stripe.com': 'Stripe',
  'js.stripe.com': 'Stripe',
  'api.stripe.com': 'Stripe',
  'hooks.stripe.com': 'Stripe',
  'www.paypal.com': 'PayPal',
  'checkout.paypal.com': 'PayPal',
  'api-m.paypal.com': 'PayPal',
  'www.sandbox.paypal.com': 'PayPal',
  'checkoutshopper-live.adyen.com': 'Adyen',
  'checkoutshopper-test.adyen.com': 'Adyen',
  'live.adyen.com': 'Adyen',
  'checkout.square.site': 'Square',
  'web.squarecdn.com': 'Square',
  'js.squareup.com': 'Square',
  'connect.squareup.com': 'Square',
  'pci-connect.squareup.com': 'Square',
  'pay.google.com': 'Google Pay',
  'applepay.cdn-apple.com': 'Apple Pay',
  'pay.shopify.com': 'Shop Pay',
  'checkout.shopify.com': 'Shopify Checkout',
  'shop.app': 'Shop Pay',
  'checkout.paddle.com': 'Paddle',
  'api.razorpay.com': 'Razorpay',
  'checkout.razorpay.com': 'Razorpay',
};

export const VERIFIED_PAYMENT_DEDICATED_DOMAINS: Readonly<Record<string, string>> = {
  'stripe.com': 'Stripe',
  'braintreegateway.com': 'Braintree (PayPal)',
  'braintreepayments.com': 'Braintree (PayPal)',
  'adyen.com': 'Adyen',
  'adyenpayments.com': 'Adyen',
  'squarecdn.com': 'Square',
  'squareup.com': 'Square',
  'checkout.com': 'Checkout.com',
  'klarna.com': 'Klarna',
  'authorize.net': 'Authorize.Net',
  'mollie.com': 'Mollie',
  'worldpay.com': 'Worldpay',
};

/**
 * Legacy lookup table kept for third-party payment infrastructure classification.
 */
export const RECOGNIZED_PAYMENT_PROCESSORS: Record<string, string> = {
  ...VERIFIED_PAYMENT_DEDICATED_DOMAINS,
  ...VERIFIED_PAYMENT_EXACT_HOSTS,
  'paypal.com': 'PayPal',
  'paddle.com': 'Paddle',
  'razorpay.com': 'Razorpay',
};

export const URL_SHORTENER_DOMAINS = new Set<string>([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'adf.ly',
  'cutt.ly',
  'rb.gy',
  'shorturl.at',
  'tiny.cc',
  'rebrand.ly',
  's.id',
  'lnkd.in',
  'v.gd',
]);

export const THREAT_INTEL_CACHE_TTL_MS = 15 * 60 * 1000; // 15 min volatile RAM only
export const RDAP_CACHE_TTL_MS = 30 * 60 * 1000; // 30 min volatile RAM only
export const EXTERNAL_API_TIMEOUT_MS = 5000;
export const WARNING_TOKEN_TTL_MS = 15 * 60 * 1000; // 15 min volatile session TTL
export const MAX_PENDING_WARNINGS = 30;
export const MAX_SESSION_BYPASSES = 50;
export const MAX_TRACKED_TABS = 100;
