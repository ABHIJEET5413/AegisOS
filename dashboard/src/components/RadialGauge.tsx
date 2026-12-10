import React from 'react';

interface RadialGaugeProps {
  label: string;
  value: number;
  max: number;
  displayValue: string;
  subtitle?: string;
  accent: 'cyan' | 'emerald' | 'amber' | 'rose' | 'violet';
}

const ACCENT_MAP: Record<RadialGaugeProps['accent'], { stroke: string; text: string; glow: string }> = {
  cyan: { stroke: '#22d3ee', text: 'text-cyan-300', glow: 'rgba(34, 211, 238, 0.35)' },
  emerald: { stroke: '#34d399', text: 'text-emerald-300', glow: 'rgba(52, 211, 153, 0.35)' },
  amber: { stroke: '#fbbf24', text: 'text-amber-300', glow: 'rgba(251, 191, 36, 0.35)' },
  rose: { stroke: '#fb7185', text: 'text-rose-300', glow: 'rgba(251, 113, 133, 0.35)' },
  violet: { stroke: '#a78bfa', text: 'text-violet-300', glow: 'rgba(167, 139, 250, 0.35)' },
};

export const RadialGauge: React.FC<RadialGaugeProps> = ({
  label,
  value,
  max,
  displayValue,
  subtitle,
  accent,
}) => {
  const pct = Math.min(1, Math.max(0, max > 0 ? value / max : 0));
  const radius = 34;
  const circumference = 2 * Math.PI * radius;
  const arcLength = circumference * 0.75; // 270 degree gauge arc
  const dashOffset = arcLength * (1 - pct);
  const colors = ACCENT_MAP[accent];

  return (
    <div className="rounded-xl border border-slate-800/90 bg-obsidian-900/90 p-4 flex items-center gap-3.5 shadow-lg shadow-black/30 hover:border-slate-700/90 transition-colors">
      <div className="relative w-20 h-20 shrink-0 flex items-center justify-center">
        <svg className="w-20 h-20 -rotate-[225deg]" viewBox="0 0 84 84">
          <circle
            cx="42"
            cy="42"
            r={radius}
            fill="none"
            stroke="rgba(51, 65, 85, 0.45)"
            strokeWidth="6.5"
            strokeDasharray={`${arcLength} ${circumference}`}
            strokeLinecap="round"
          />
          <circle
            cx="42"
            cy="42"
            r={radius}
            fill="none"
            stroke={colors.stroke}
            strokeWidth="6.5"
            strokeDasharray={`${arcLength} ${circumference}`}
            strokeDashoffset={dashOffset}
            strokeLinecap="round"
            style={{
              filter: `drop-shadow(0 0 6px ${colors.glow})`,
              transition: 'stroke-dashoffset 0.35s ease',
            }}
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center pt-1">
          <span className={`font-mono text-sm font-bold tabular-nums ${colors.text}`}>
            {displayValue}
          </span>
        </div>
      </div>
      <div className="min-w-0 flex-1">
        <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
          {label}
        </div>
        <div className="mt-1 font-mono text-xl font-bold text-slate-100 tabular-nums truncate">
          {displayValue}
        </div>
        {subtitle && (
          <div className="mt-0.5 text-xs text-slate-400 truncate">{subtitle}</div>
        )}
      </div>
    </div>
  );
};
