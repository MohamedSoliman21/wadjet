import { describe, expect, it } from 'vitest';
import { runSiteScan } from '@/background/scan-orchestrator';
import { buildPageSnapshot } from '@/content/page-analyzer';
import {
  clearThreatIntelCache,
  getCachedThreatIntel,
  setCachedThreatIntel,
} from '@/integrations/api-guard';
import { DEFAULT_USER_SETTINGS } from '@/shared/constants';

describe('Performance & Bounded Memory Guarantees', () => {
  it('scans a large DOM (3,000+ nodes, 70 forms, 600 third-party resources) quickly within bounded caps', async () => {
    const parts: string[] = [];
    for (let i = 0; i < 2000; i++) {
      parts.push(`<div class="item"><span>Row ${i}</span></div>`);
    }
    for (let i = 0; i < 70; i++) {
      parts.push(
        `<form id="f-${i}" action="https://shop.example/submit/${i}" method="POST"><input type="email" name="email_${i}" /></form>`
      );
    }
    for (let i = 0; i < 600; i++) {
      parts.push(`<img src="https://cdn-${i % 25}.thirdparty.example/img-${i}.png" />`);
    }
    document.body.innerHTML = parts.join('');

    const started = performance.now();
    const snapshot = buildPageSnapshot(document, window, false);
    const report = await runSiteScan({
      tabId: 99,
      url: 'https://shop.example/catalog',
      settings: DEFAULT_USER_SETTINGS,
      snapshot: { ...snapshot, url: 'https://shop.example/catalog' },
    });
    const elapsedMs = performance.now() - started;

    // Must respect bounded snapshot limits
    expect(snapshot.forms.length).toBeLessThanOrEqual(50);
    expect(snapshot.resources.length).toBeLessThanOrEqual(450);
    expect(report.status).toBe('complete');
    // Must complete swiftly even on heavy pages
    expect(elapsedMs).toBeLessThan(1500);
  });

  it('enforces bounded in-memory threat-intel cache size (max 250 entries with LRU eviction)', () => {
    clearThreatIntelCache();
    for (let i = 0; i < 320; i++) {
      setCachedThreatIntel(`key-${i}`, { index: i }, 60_000);
    }
    // Oldest entries must be evicted; newest entries retained
    expect(getCachedThreatIntel('key-0')).toBeNull();
    expect(getCachedThreatIntel('key-69')).toBeNull();
    expect(getCachedThreatIntel('key-319')).toEqual({ index: 319 });
    expect(clearThreatIntelCache()).toBe(250);
  });
});
