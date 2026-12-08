import { readFileSync } from 'fs';
import { resolve } from 'path';
import { describe, expect, it, vi } from 'vitest';
import { analyzeDocumentForms } from '@/content/form-analyzer';
import { buildPageSnapshot } from '@/content/page-analyzer';
import { installSubmissionMonitor } from '@/content/submission-monitor';
import { sanitizeForLog } from '@/shared/logger';
import { validateIncomingMessage } from '@/shared/messaging';
import { sanitizeSettings } from '@/shared/storage';

describe('Privacy Safeguards — Zero Sensitive Value Access', () => {
  it('NEVER reads .value on password, payment, personal ID, or file inputs during scanning or submission interception', () => {
    document.body.innerHTML = `
      <form id="sensitive-form" action="http://unencrypted-drop.test/collect" method="POST">
        <input id="pw" type="password" name="password" autocomplete="current-password" />
        <input id="cc" type="text" name="card_number" autocomplete="cc-number" />
        <input id="ssn" type="text" name="ssn" placeholder="Social Security Number" />
        <input id="doc" type="file" name="passport_scan" />
        <button type="submit">Submit</button>
      </form>
    `;

    const pw = document.getElementById('pw') as HTMLInputElement;
    const cc = document.getElementById('cc') as HTMLInputElement;
    const ssn = document.getElementById('ssn') as HTMLInputElement;
    const doc = document.getElementById('doc') as HTMLInputElement;

    const valueAccessSpy = vi.fn(() => 'TOP_SECRET_VALUE_4111111111111111');
    const filesAccessSpy = vi.fn(() => null);

    for (const input of [pw, cc, ssn, doc]) {
      Object.defineProperty(input, 'value', {
        configurable: true,
        get: valueAccessSpy,
      });
    }
    Object.defineProperty(doc, 'files', {
      configurable: true,
      get: filesAccessSpy,
    });

    // 1. Form analyzer scan
    const analyzed = analyzeDocumentForms(document, 'https://bank.example/verify');
    expect(analyzed.forms[0]?.sensitiveFields).toEqual(
      expect.arrayContaining(['password', 'payment_card', 'personal_id', 'file_upload'])
    );

    // 2. Full content page snapshot
    const snapshot = buildPageSnapshot(document, window, false);
    const snapshotJson = JSON.stringify(snapshot);
    expect(snapshotJson).not.toContain('TOP_SECRET_VALUE');

    // 3. Pre-submission interception on risky form
    const onWarning = vi.fn();
    const cleanup = installSubmissionMonitor(document, {
      isEnabled: () => true,
      onWarningTriggered: onWarning,
    });

    const form = document.getElementById('sensitive-form') as HTMLFormElement;
    const submitEvent = new Event('submit', { bubbles: true, cancelable: true });
    form.dispatchEvent(submitEvent);

    expect(submitEvent.defaultPrevented).toBe(true);
    expect(onWarning).toHaveBeenCalledTimes(1);
    cleanup();

    // Remove shadow host created by dialog
    document.getElementById('wadjet-submit-guard-host')?.remove();

    // CRITICAL PRIVACY PROOF: Neither .value nor .files was ever accessed!
    expect(valueAccessSpy).not.toHaveBeenCalled();
    expect(filesAccessSpy).not.toHaveBeenCalled();
  });

  it('redacts URLs, emails, API keys, and card numbers from logs and error messages', () => {
    const raw =
      'Failed fetching https://user.example/account?token=abc for alice@example.com with apikey=AIzaSySecretKey12345 and card 4111-1111-1111-1111';
    const sanitized = sanitizeForLog(raw);

    expect(sanitized).not.toContain('user.example');
    expect(sanitized).not.toContain('alice@example.com');
    expect(sanitized).not.toContain('AIzaSySecretKey12345');
    expect(sanitized).not.toContain('4111-1111-1111-1111');
    expect(sanitized).toContain('[redacted-url]');
    expect(sanitized).toContain('[redacted-email]');
    expect(sanitized).toContain('[redacted-credential]');
  });

  it('rejects non-allowlisted fields in user settings storage (never stores URLs or browsing history)', () => {
    const sanitized = sanitizeSettings({
      autoScan: false,
      trackerNotificationThreshold: 999,
      browsingHistory: ['https://private.example'],
      visitedUrls: ['https://secret.example'],
      passwords: ['hunter2'],
    });

    expect(sanitized.autoScan).toBe(false);
    expect(sanitized.trackerNotificationThreshold).toBe(100); // clamped
    expect('browsingHistory' in sanitized).toBe(false);
    expect('visitedUrls' in sanitized).toBe(false);
    expect('passwords' in sanitized).toBe(false);
  });
});

describe('Message Validation & Sender Privilege Boundaries', () => {
  it('blocks untrusted content scripts from invoking privileged extension actions', () => {
    expect(
      validateIncomingMessage(
        { type: 'WADJET_UPDATE_SETTINGS', settings: { autoScan: false } },
        'content_script'
      )
    ).toBeNull();

    expect(
      validateIncomingMessage({ type: 'WADJET_CLEAR_TEMP_DATA' }, 'content_script')
    ).toBeNull();

    expect(
      validateIncomingMessage(
        { type: 'WADJET_PROCEED_ANYWAY', token: 'abcdef1234567890' },
        'content_script'
      )
    ).toBeNull();
  });

  it('rejects malformed page snapshots, non-HTTP URLs, and cookie values containing "="', () => {
    const badProtocol = validateIncomingMessage(
      {
        type: 'WADJET_PAGE_SNAPSHOT',
        payload: {
          url: 'javascript:alert(1)',
          title: 'XSS',
          capturedAt: Date.now(),
          isSpaNavigation: false,
          resources: [],
          accessibleCookieNames: [],
          privacyLinks: [],
          forms: [],
          paymentIframeProviders: [],
          mixedActiveUrls: [],
          mixedPassiveUrls: [],
          scriptIndicators: {
            inlineObfuscationHits: 0,
            hiddenExternalIframeCount: 0,
            metaRefreshDetected: false,
            suspiciousDownloadLinks: 0,
            cryptoMinerMatches: [],
          },
        },
      },
      'content_script'
    );
    expect(badProtocol).toBeNull();

    const leakedCookie = validateIncomingMessage(
      {
        type: 'WADJET_PAGE_SNAPSHOT',
        payload: {
          url: 'https://example.com/',
          title: 'OK',
          capturedAt: Date.now(),
          isSpaNavigation: false,
          resources: [],
          accessibleCookieNames: ['_ga', 'session=LEAKED_VALUE'],
          privacyLinks: [],
          forms: [],
          paymentIframeProviders: [],
          mixedActiveUrls: [],
          mixedPassiveUrls: [],
          scriptIndicators: {
            inlineObfuscationHits: 0,
            hiddenExternalIframeCount: 0,
            metaRefreshDetected: false,
            suspiciousDownloadLinks: 0,
            cryptoMinerMatches: [],
          },
        },
      },
      'content_script'
    );
    expect(leakedCookie).not.toBeNull();
    if (leakedCookie?.type === 'WADJET_PAGE_SNAPSHOT') {
      expect(leakedCookie.payload.accessibleCookieNames).toEqual(['_ga']);
    }
  });

  it('allows valid privileged extension page requests and rejects invalid warning tokens', () => {
    expect(
      validateIncomingMessage(
        { type: 'WADJET_GET_WARNING_DATA', token: '../../etc/passwd' },
        'extension_page'
      )
    ).toBeNull();

    expect(
      validateIncomingMessage(
        { type: 'WADJET_GET_WARNING_DATA', token: 'a1b2c3d4e5f60708' },
        'extension_page'
      )
    ).toEqual({ type: 'WADJET_GET_WARNING_DATA', token: 'a1b2c3d4e5f60708' });
  });
});

describe('Manifest V3 Permission Boundaries', () => {
  it('enforces strict MV3 manifest permissions and excludes forbidden invasive permissions', () => {
    const manifestPath = resolve(__dirname, '../public/manifest.json');
    const manifest = JSON.parse(readFileSync(manifestPath, 'utf-8')) as {
      manifest_version: number;
      permissions: string[];
      host_permissions: string[];
      content_security_policy?: { extension_pages?: string };
    };

    expect(manifest.manifest_version).toBe(3);

    const forbiddenPermissions = [
      'history',
      'cookies',
      'bookmarks',
      'identity',
      'clipboardRead',
      'clipboardWrite',
      'downloads',
      'debugger',
      'proxy',
      'webRequestBlocking',
      'management',
      'geolocation',
    ];
    for (const perm of forbiddenPermissions) {
      expect(manifest.permissions).not.toContain(perm);
    }

    // Must never request <all_urls> or file://
    expect(manifest.host_permissions).not.toContain('<all_urls>');
    expect(manifest.host_permissions).not.toContain('file://*/*');

    // Extension CSP must forbid unsafe-eval / unsafe-inline
    const csp = manifest.content_security_policy?.extension_pages ?? '';
    expect(csp).toContain("script-src 'self'");
    expect(csp).not.toContain('unsafe-eval');
    expect(csp).not.toContain('unsafe-inline');
  });
});
