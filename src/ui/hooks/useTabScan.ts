import { useCallback, useEffect, useState } from 'react';
import { fetchTabReport, fetchWarningReport, rescanTabReport } from '@/shared/runtime-client';
import type { SiteScanReport } from '@/shared/types';

export function useTabScan(tabId?: number, warningToken?: string) {
  const [report, setReport] = useState<SiteScanReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [rescanning, setRescanning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const reload = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = warningToken
        ? await fetchWarningReport(warningToken)
        : await fetchTabReport(tabId);
      setReport(data);
    } catch {
      setError('Unable to retrieve scan state for this tab.');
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
    setError(null);
    try {
      const data = await rescanTabReport(tabId);
      setReport(data);
    } catch {
      setError('Rescan could not complete.');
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
          setError(null);
        }
      })
      .catch(() => {
        if (active) {
          setError('Unable to retrieve scan state for this tab.');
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

  return { report, loading, rescanning, error, rescan, reload };
}
