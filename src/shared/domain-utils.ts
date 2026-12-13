/**
 * Lightweight, zero-dependency domain utilities for the `document_start` content script.
 * Keeps `dist/content.js` small (< 50 KB) by avoiding bundling the full `tldts` Public Suffix List
 * into every webpage, while `background.js` retains the full offline PSL for authoritative analysis.
 */

const MULTI_PART_PUBLIC_SUFFIXES = new Set([
  'co.uk',
  'org.uk',
  'ac.uk',
  'gov.uk',
  'me.uk',
  'net.uk',
  'com.au',
  'net.au',
  'org.au',
  'edu.au',
  'gov.au',
  'co.jp',
  'ne.jp',
  'or.jp',
  'go.jp',
  'ac.jp',
  'co.nz',
  'org.nz',
  'net.nz',
  'govt.nz',
  'co.za',
  'org.za',
  'gov.za',
  'com.br',
  'org.br',
  'net.br',
  'gov.br',
  'com.mx',
  'org.mx',
  'gob.mx',
  'com.cn',
  'net.cn',
  'org.cn',
  'gov.cn',
  'com.hk',
  'org.hk',
  'gov.hk',
  'com.sg',
  'org.sg',
  'gov.sg',
  'com.tw',
  'org.tw',
  'gov.tw',
  'co.kr',
  'or.kr',
  'go.kr',
  'co.in',
  'org.in',
  'net.in',
  'gov.in',
  'com.tr',
  'org.tr',
  'gov.tr',
  'com.ar',
  'com.pl',
  'com.ua',
  'com.eg',
  'com.sa',
  'co.il',
  'com.my',
  'com.ph',
  'co.id',
  'co.th',
  'com.vn',
  'com.ng',
  'co.ke',
  // Common multi-tenant private suffixes where each subdomain is an independent tenant
  'github.io',
  'gitlab.io',
  'pages.dev',
  'workers.dev',
  'vercel.app',
  'netlify.app',
  'firebaseapp.com',
  'web.app',
  'herokuapp.com',
  'appspot.com',
  'azurewebsites.net',
  'cloudfront.net',
  's3.amazonaws.com',
  'blogspot.com',
  'wordpress.com',
  'wixsite.com',
  'squarespace.com',
  'myshopify.com',
  'ngrok.io',
  'ngrok-free.app',
  'trycloudflare.com',
  'onrender.com',
  'fly.dev',
  'duckdns.org',
  'blob.core.windows.net',
  'storage.googleapis.com',
  'r2.dev',
  'railway.app',
  'glitch.me',
  'surge.sh',
  'ddns.net',
  'hopto.org',
  'no-ip.org',
  'eu.org',
]);

export function isLocalhostHostFast(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!lower) return false;
  if (lower === 'localhost' || lower.endsWith('.localhost')) return true;
  if (lower === '::1' || lower === '0:0:0:0:0:0:0:1') return true;
  if (/^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(lower)) return true;
  return false;
}

export function extractRegistrableDomainFast(hostname: string): string {
  let end = hostname.length;
  while (end > 0 && hostname.codePointAt(end - 1) === 46) {
    end -= 1;
  }
  const clean = hostname.slice(0, end).toLowerCase();
  if (!clean) return '';
  if (clean.startsWith('[') || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(clean)) {
    return clean;
  }

  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) return clean;

  // Handle 4-part regional AWS S3 endpoints (e.g. bucket.s3.us-east-1.amazonaws.com) and Azure Blob
  if (parts.length >= 5) {
    const lastFour = parts.slice(-4).join('.');
    if (
      MULTI_PART_PUBLIC_SUFFIXES.has(lastFour) ||
      /^s3\.[a-z0-9-]+\.amazonaws\.com$/.test(lastFour)
    ) {
      return parts.slice(-5).join('.');
    }
  }

  const lastThree = parts.slice(-3).join('.');
  if (MULTI_PART_PUBLIC_SUFFIXES.has(lastThree)) {
    return parts.length >= 4 ? parts.slice(-4).join('.') : clean;
  }

  const lastTwo = parts.slice(-2).join('.');
  if (MULTI_PART_PUBLIC_SUFFIXES.has(lastTwo)) {
    return parts.slice(-3).join('.');
  }

  return lastTwo;
}
