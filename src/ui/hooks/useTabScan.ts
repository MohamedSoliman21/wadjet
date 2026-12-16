import { useCallback, useEffect, useRef, useState } from 'react';
import { useI18n } from '@/i18n/I18nContext';
import { fetchTabReport, fetchWarningReport, rescanTabReport } from '@/shared/runtime-client';
import type { SiteScanReport } from '@/shared/types';

type TabScanErrorKey = 'report.errorLoadScan' | 'report.errorRescan';

export function useTabScan(tabId?: number, warningToken?: string) {
  const { t, locale } = useI18n();
  const [report, setReport] = useState<SiteScanReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [rescanning, setRescanning] = useState(false);
  const [errorKey, setErrorKey] = useState<TabScanErrorKey | null>(null);
  const lastLocaleRef = useRef(locale);

  const reload = useCallback(async () => {
    setLoading(true);
    setErrorKey(null);
    try {
      const data = warningToken
        ? await fetchWarningReport(warningToken)
        : await fetchTabReport(tabId);
      setReport(data);
    } catch {
      setErrorKey('report.errorLoadScan');
    } finally {
      setLoading(false);
    }
  }, [tabId, warningToken]);

  const rescan = useCallback(async () => {
    if (warningToken) {
      await reload();
      return;
    }
    setRescanning(true);
    setErrorKey(null);
    try {
      const data = await rescanTabReport(tabId);
      setReport(data);
    } catch {
      setErrorKey('report.errorRescan');
    } finally {
      setRescanning(false);
    }
  }, [tabId, warningToken, reload]);

  useEffect(() => {
    let active = true;
    const req = warningToken ? fetchWarningReport(warningToken) : fetchTabReport(tabId);
    req
      .then((data) => {
        if (active) {
          setReport(data);
          setErrorKey(null);
        }
      })
      .catch(() => {
        if (active) {
          setErrorKey('report.errorLoadScan');
        }
      })
      .finally(() => {
        if (active) {
          setLoading(false);
        }
      });

    return () => {
      active = false;
    };
  }, [tabId, warningToken]);

  useEffect(() => {
    if (lastLocaleRef.current === locale) return;
    lastLocaleRef.current = locale;
    if (warningToken) return;
    let active = true;
    fetchTabReport(tabId)
      .then((data) => {
        if (active && data) {
          setReport(data);
        }
      })
      .catch(() => {
        // Keep currently loaded report if refresh fails
      });
    return () => {
      active = false;
    };
  }, [locale, tabId, warningToken]);

  return { report, loading, rescanning, error: errorKey ? t(errorKey) : null, rescan, reload };
}
