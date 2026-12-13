export interface ProtectedBrand {
  name: string;
  keyword: string;
  aliases?: string[];
  officialDomains: string[];
}

export const BRAND_CATALOG_VERSION = '1.0.0';

/**
 * Curated, versioned catalog of frequently impersonated high-value consumer, financial,
 * and cloud brands. Externalized from `phishing-detector.ts` for easier enterprise maintenance.
 *
 * SECURITY INVARIANT:
 * Multi-tenant user-content hosting domains (such as github.io, pages.dev, amazonaws.com,
 * windows.net, googleusercontent.com) MUST NEVER be included in `officialDomains` because
 * attackers routinely host brand-impersonation phishing kits on them.
 */
export const PROTECTED_BRANDS: readonly ProtectedBrand[] = [
  {
    name: 'PayPal',
    keyword: 'paypal',
    officialDomains: [
      'paypal.com',
      'paypal.me',
      'paypalobjects.com',
      'paypal.co.uk',
      'paypal.de',
      'paypal.fr',
      'paypal.ca',
      'paypal.com.au',
      'paypal.co.jp',
    ],
  },
  {
    name: 'Google',
    keyword: 'google',
    aliases: ['gmail'],
    officialDomains: [
      'google.com',
      'googleapis.com',
      'gmail.com',
      'youtube.com',
      'gstatic.com',
      'google.co.uk',
      'google.de',
      'google.fr',
      'google.ca',
      'google.co.jp',
      'google.com.au',
      'google.es',
      'google.it',
      'google.nl',
      'google.com.br',
      'google.co.in',
      'google.co.kr',
    ],
  },
  {
    name: 'Apple',
    keyword: 'apple',
    aliases: ['icloud'],
    officialDomains: ['apple.com', 'icloud.com', 'me.com', 'apple.co.uk'],
  },
  {
    name: 'Microsoft',
    keyword: 'microsoft',
    aliases: ['outlook', 'office365', 'onedrive'],
    officialDomains: [
      'microsoft.com',
      'live.com',
      'outlook.com',
      'office.com',
      'microsoftonline.com',
      'azure.com',
      'microsoft.co.uk',
    ],
  },
  {
    name: 'Amazon',
    keyword: 'amazon',
    officialDomains: [
      'amazon.com',
      'amazon.co.uk',
      'amazon.de',
      'amazon.ca',
      'amazon.fr',
      'amazon.co.jp',
      'amazon.es',
      'amazon.it',
      'amazon.com.au',
      'amazon.in',
      'amazon.nl',
      'amazon.com.mx',
      'amazon.se',
    ],
  },
  { name: 'Netflix', keyword: 'netflix', officialDomains: ['netflix.com'] },
  {
    name: 'Meta / Facebook',
    keyword: 'facebook',
    aliases: ['whatsapp'],
    officialDomains: ['facebook.com', 'fb.com', 'meta.com', 'instagram.com', 'whatsapp.com'],
  },
  { name: 'Instagram', keyword: 'instagram', officialDomains: ['instagram.com'] },
  { name: 'GitHub', keyword: 'github', officialDomains: ['github.com'] },
  { name: 'Chase Bank', keyword: 'chase', officialDomains: ['chase.com', 'jpmorganchase.com'] },
  {
    name: 'Bank of America',
    keyword: 'bankofamerica',
    officialDomains: ['bankofamerica.com', 'bofa.com'],
  },
  { name: 'Wells Fargo', keyword: 'wellsfargo', officialDomains: ['wellsfargo.com'] },
  { name: 'Citibank', keyword: 'citibank', officialDomains: ['citi.com', 'citibank.com'] },
  { name: 'Stripe', keyword: 'stripe', officialDomains: ['stripe.com'] },
  { name: 'Coinbase', keyword: 'coinbase', officialDomains: ['coinbase.com'] },
  { name: 'Binance', keyword: 'binance', officialDomains: ['binance.com', 'binance.us'] },
  { name: 'DocuSign', keyword: 'docusign', officialDomains: ['docusign.com', 'docusign.net'] },
  { name: 'Dropbox', keyword: 'dropbox', officialDomains: ['dropbox.com'] },
  { name: 'LinkedIn', keyword: 'linkedin', officialDomains: ['linkedin.com'] },
  {
    name: 'Cloudflare',
    keyword: 'cloudflare',
    officialDomains: ['cloudflare.com', 'cloudflare.net'],
  },
  { name: 'DHL', keyword: 'dhl', officialDomains: ['dhl.com', 'dhl.de'] },
  { name: 'FedEx', keyword: 'fedex', officialDomains: ['fedex.com'] },
  { name: 'USPS', keyword: 'usps', officialDomains: ['usps.com'] },
  {
    name: 'Steam',
    keyword: 'steampowered',
    aliases: ['steam', 'steamcommunity'],
    officialDomains: ['steampowered.com', 'steamcommunity.com'],
  },
];
