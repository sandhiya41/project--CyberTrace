import React from 'react';

const SEVERITY_STYLES = {
  critical: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
  high: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  medium: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40',
  low: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
};

export function SeverityBadge({ severity = 'low' }) {
  const key = (severity || 'low').toLowerCase();
  const cls = SEVERITY_STYLES[key] || SEVERITY_STYLES.low;
  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-[11px] font-semibold uppercase tracking-wider border ${cls}`}
    >
      {key}
    </span>
  );
}

export function ObservationBadge({ type = 'observed' }) {
  const isObserved = type === 'observed';
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono uppercase tracking-wide border ${
        isObserved
          ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40'
          : 'bg-violet-500/15 text-violet-300 border-violet-500/40'
      }`}
    >
      {isObserved ? 'Observed' : 'Inferred'}
    </span>
  );
}

export function DemoBadge() {
  return (
    <span className="inline-flex items-center px-2 py-0.5 rounded text-[10px] font-mono uppercase tracking-wider bg-violet-500/20 text-violet-200 border border-violet-400/40">
      Synthetic Demo
    </span>
  );
}
