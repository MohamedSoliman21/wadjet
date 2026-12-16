import React from 'react';
import { useI18n } from '@/i18n/I18nContext';
import type { EvidenceType, FinalVerdict, RiskLevel, Severity } from '@/shared/types';

export const RiskLevelBadge: React.FC<{
  level: RiskLevel;
  verdict?: FinalVerdict;
  large?: boolean;
}> = ({ level, verdict, large = false }) => {
  const { t } = useI18n();
  const isConfirmed = verdict === 'confirmed_threat';

  const styles: Record<RiskLevel, string> = {
    low: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35',
    medium: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
    high: 'bg-red-500/15 text-red-300 border-red-500/40',
    unknown: 'bg-slate-700/60 text-slate-300 border-slate-600/60',
  };

  const labels: Record<RiskLevel, string> = {
    low: t('risk.low'),
    medium: t('risk.medium'),
    high: t('risk.high'),
    unknown: t('risk.unknown'),
  };

  const dotColors: Record<RiskLevel, string> = {
    low: 'bg-emerald-400',
    medium: 'bg-amber-400',
    high: 'bg-red-400',
    unknown: 'bg-slate-400',
  };

  const badgeCls = isConfirmed ? 'bg-red-600/25 text-red-200 border-red-500/60' : styles[level];
  const label = isConfirmed ? t('risk.confirmedThreat') : labels[level];
  const dotCls = isConfirmed ? 'bg-red-300' : dotColors[level];

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border font-semibold ${
        large ? 'px-3 py-1 text-xs' : 'px-2.5 py-0.5 text-[11px]'
      } ${badgeCls}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${dotCls}`} />
      {label}
    </span>
  );
};

export const EvidenceBadge: React.FC<{
  evidenceType: EvidenceType;
  isPositive?: boolean;
}> = ({ evidenceType, isPositive = false }) => {
  const { t } = useI18n();
  if (evidenceType === 'informational' && isPositive) {
    return (
      <span className="inline-flex items-center rounded-md border border-emerald-500/35 bg-emerald-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-emerald-300">
        {t('evidence.informationalPositive')}
      </span>
    );
  }

  const config: Record<EvidenceType, { label: string; cls: string }> = {
    confirmed_threat: {
      label: t('evidence.confirmedThreat'),
      cls: 'bg-red-500/20 text-red-300 border-red-500/45',
    },
    heuristic_warning: {
      label: t('evidence.heuristicWarning'),
      cls: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
    },
    informational: {
      label: t('evidence.informational'),
      cls: 'bg-slate-700/70 text-slate-300 border-slate-600/60',
    },
  };

  const { label, cls } = config[evidenceType];
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${cls}`}
    >
      {label}
    </span>
  );
};

export const SeverityBadge: React.FC<{ severity: Severity }> = ({ severity }) => {
  const { t } = useI18n();
  const cls: Record<Severity, string> = {
    critical: 'bg-red-600/25 text-red-200 border-red-500/50',
    high: 'bg-red-500/15 text-red-300 border-red-500/35',
    medium: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
    low: 'bg-sky-500/15 text-sky-300 border-sky-500/35',
    info: 'bg-slate-800 text-slate-400 border-slate-700',
  };

  const labels: Record<Severity, string> = {
    critical: t('severity.critical'),
    high: t('severity.high'),
    medium: t('severity.medium'),
    low: t('severity.low'),
    info: t('severity.info'),
  };

  return (
    <span
      className={`inline-flex items-center rounded-md border px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wider ${cls[severity]}`}
    >
      {labels[severity]}
    </span>
  );
};
