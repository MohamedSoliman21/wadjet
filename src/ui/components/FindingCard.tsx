import React from 'react';
import { AlertOctagon, AlertTriangle, CheckCircle2, Info } from 'lucide-react';
import { EvidenceBadge, SeverityBadge } from '@/ui/components/StatusBadge';
import type { SecurityFinding } from '@/shared/types';

interface FindingCardProps {
  finding: SecurityFinding;
  compact?: boolean;
}

function getFindingPresentation(
  evidenceType: SecurityFinding['evidenceType'],
  isPositive: boolean
) {
  if (evidenceType === 'confirmed_threat') {
    return {
      Icon: AlertOctagon,
      borderStyle: 'border-red-500/35 bg-red-950/20',
      iconColor: 'text-red-400',
    };
  }
  if (evidenceType === 'heuristic_warning') {
    return {
      Icon: AlertTriangle,
      borderStyle: 'border-amber-500/30 bg-amber-950/15',
      iconColor: 'text-amber-400',
    };
  }
  if (isPositive) {
    return {
      Icon: CheckCircle2,
      borderStyle: 'border-emerald-500/25 bg-emerald-950/15',
      iconColor: 'text-emerald-400',
    };
  }
  return {
    Icon: Info,
    borderStyle: 'border-[#1E2D4A] bg-[#111B2E]',
    iconColor: 'text-slate-400',
  };
}

export const FindingCard: React.FC<FindingCardProps> = ({ finding, compact = false }) => {
  const isPositive = Boolean(finding.isPositive);
  const { Icon, borderStyle, iconColor } = getFindingPresentation(finding.evidenceType, isPositive);

  return (
    <article className={`rounded-xl border p-3.5 ${borderStyle}`}>
      <div className="flex items-start gap-2.5">
        <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${iconColor}`} aria-hidden="true" />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <EvidenceBadge evidenceType={finding.evidenceType} isPositive={isPositive} />
            {!isPositive && <SeverityBadge severity={finding.severity} />}
            <span className="ml-auto text-[10px] text-slate-400">{finding.source}</span>
          </div>
          <h4 className="mt-1.5 text-sm font-semibold text-slate-100">{finding.title}</h4>
          <p className="mt-1 text-xs leading-relaxed text-slate-300">{finding.description}</p>

          {!compact && (
            <div className="mt-3 grid gap-2 border-t border-white/5 pt-2.5 text-xs sm:grid-cols-2">
              <div>
                <span className="font-semibold text-slate-400">Why it matters: </span>
                <span className="text-slate-300">{finding.whyItMatters}</span>
              </div>
              <div>
                <span className="font-semibold text-emerald-400/90">Recommended action: </span>
                <span className="text-slate-200">{finding.recommendation}</span>
              </div>
            </div>
          )}
        </div>
      </div>
    </article>
  );
};
