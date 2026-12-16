import React from 'react';
import { useI18n } from '@/i18n/I18nContext';
import type { RiskLevel } from '@/shared/types';

interface RiskScoreRingProps {
  score: number | null;
  riskLevel: RiskLevel;
  size?: number;
}

const RING_STYLES: Record<RiskLevel, { strokeColor: string; textColor: string }> = {
  low: { strokeColor: '#10B981', textColor: 'text-emerald-400' },
  medium: { strokeColor: '#F59E0B', textColor: 'text-amber-400' },
  high: { strokeColor: '#EF4444', textColor: 'text-red-400' },
  unknown: { strokeColor: '#64748B', textColor: 'text-slate-400' },
};

export const RiskScoreRing: React.FC<RiskScoreRingProps> = ({ score, riskLevel, size = 86 }) => {
  const { t } = useI18n();
  const strokeWidth = 7;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const normalizedScore = score !== null ? Math.max(0, Math.min(100, score)) : 0;
  const dashOffset = score !== null ? circumference * (1 - normalizedScore / 100) : circumference;
  const { strokeColor, textColor } = RING_STYLES[riskLevel];

  return (
    <div
      className="relative inline-flex shrink-0 items-center justify-center"
      style={{ width: size, height: size }}
      aria-label={score !== null ? t('ring.ariaScore', { score }) : t('ring.ariaUnknown')}
    >
      <svg width={size} height={size} className="-rotate-90" aria-hidden="true">
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="#1E2D4A"
          strokeWidth={strokeWidth}
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth={strokeWidth}
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
          style={{ transition: 'stroke-dashoffset 450ms ease' }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className={`text-2xl font-bold leading-none tabular-nums ${textColor}`}>
          {score ?? '?'}
        </span>
        <span className="mt-0.5 text-[10px] font-medium uppercase tracking-wider text-slate-400">
          {score !== null ? '/ 100' : t('ring.na')}
        </span>
      </div>
    </div>
  );
};
