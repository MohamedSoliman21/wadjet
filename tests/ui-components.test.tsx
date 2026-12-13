import React, { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { PopupApp } from '@/popup/PopupApp';
import { ErrorBoundary } from '@/shared/ErrorBoundary';
import { FindingCard } from '@/ui/components/FindingCard';
import { RiskScoreRing } from '@/ui/components/RiskScoreRing';
import { EvidenceBadge, RiskLevelBadge, SeverityBadge } from '@/ui/components/StatusBadge';
import type { SecurityFinding } from '@/shared/types';

// Enable React 19 act() support in jsdom
(globalThis as Record<string, unknown>).IS_REACT_ACT_ENVIRONMENT = true;

describe('Shared UI Components', () => {
  let container: HTMLDivElement;
  let root: Root;

  beforeEach(() => {
    container = document.createElement('div');
    document.body.appendChild(container);
    root = createRoot(container);
  });

  afterEach(() => {
    act(() => {
      root.unmount();
    });
    container.remove();
  });

  it('renders RiskLevelBadge with Confirmed Threat override and risk level labels', () => {
    act(() => {
      root.render(
        <div>
          <RiskLevelBadge level="high" verdict="confirmed_threat" large />
          <RiskLevelBadge level="unknown" />
          <RiskLevelBadge level="low" />
        </div>
      );
    });

    expect(container.textContent).toContain('Confirmed Threat');
    expect(container.textContent).toContain('Unknown / Insufficient Info');
    expect(container.textContent).toContain('Low Risk');
  });

  it('renders EvidenceBadge and SeverityBadge distinctions cleanly', () => {
    act(() => {
      root.render(
        <div>
          <EvidenceBadge evidenceType="confirmed_threat" />
          <EvidenceBadge evidenceType="heuristic_warning" />
          <EvidenceBadge evidenceType="informational" isPositive />
          <SeverityBadge severity="critical" />
          <SeverityBadge severity="medium" />
        </div>
      );
    });

    expect(container.textContent).toContain('Confirmed Threat');
    expect(container.textContent).toContain('Heuristic Warning');
    expect(container.textContent).toContain('Informational · Positive');
    expect(container.textContent).toContain('critical');
    expect(container.textContent).toContain('medium');
  });

  it('renders RiskScoreRing for both numeric and unknown (null) scores', () => {
    act(() => {
      root.render(
        <div>
          <RiskScoreRing score={84} riskLevel="high" />
          <RiskScoreRing score={null} riskLevel="unknown" />
        </div>
      );
    });

    expect(container.textContent).toContain('84');
    expect(container.textContent).toContain('N/A');
  });

  it('renders FindingCard in full and compact modes', () => {
    const finding: SecurityFinding = {
      id: 'ui-test-finding',
      category: 'formDataSharing',
      severity: 'high',
      evidenceType: 'heuristic_warning',
      title: 'Cross-domain credential submission',
      description: 'Password form submits to an unrelated external domain.',
      whyItMatters: 'Credentials may be intercepted by a third party.',
      recommendation: 'Verify the destination domain before submitting.',
      source: 'Form Security Analyzer',
    };

    act(() => {
      root.render(<FindingCard finding={finding} compact />);
    });

    expect(container.textContent).toContain('Cross-domain credential submission');
    expect(container.textContent).not.toContain('Verify the destination domain before submitting.');

    act(() => {
      root.render(<FindingCard finding={finding} />);
    });

    expect(container.textContent).toContain('Credentials may be intercepted by a third party.');
    expect(container.textContent).toContain('Verify the destination domain before submitting.');
  });

  it('catches render errors in ErrorBoundary and renders fallback UI', () => {
    const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const Bomb: React.FC = () => {
      throw new Error('Synthetic render failure');
    };

    act(() => {
      root.render(
        <ErrorBoundary scope="popup-test">
          <Bomb />
        </ErrorBoundary>
      );
    });

    expect(container.textContent).toContain('Wadjet Interface Error');
    expect(container.textContent).toContain('Reload View');
    consoleSpy.mockRestore();
  });

  it('renders Scan Data Unavailable fallback in PopupApp when runtime returns null report', async () => {
    await act(async () => {
      root.render(<PopupApp />);
      await Promise.resolve();
    });

    expect(container.textContent).toContain('Scan Data Unavailable');
    expect(container.textContent).toContain('Rescan Page');
  });
});
