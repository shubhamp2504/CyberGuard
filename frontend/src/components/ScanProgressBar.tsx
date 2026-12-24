import type { ScanJob } from '../types';

export interface ScanProgressMeta {
  percent: number;
  completedTools: number;
  expectedTools: string[];
  stageLabel: string;
  isActive: boolean;
}

export function expectedToolsForScan(scan: ScanJob): string[] {
  if (scan.scanProfile === 'PASSIVE_WEB') {
    return ['CYBERGUARD_PASSIVE_WEB', 'OWASP_ZAP_PASSIVE'];
  }
  const methods = new Set(scan.requestedMethods.map((m) => m.toUpperCase()));
  const tools = ['CYBERGUARD_BUILTIN'];
  if (methods.has('SECRETS')) tools.push('GITLEAKS');
  if (methods.has('SCA') || methods.has('SBOM')) tools.push('TRIVY');
  if (methods.has('SAST')) tools.push('SEMGREP');
  return tools;
}

export function computeScanProgress(scan: ScanJob): ScanProgressMeta {
  const expectedTools = expectedToolsForScan(scan);
  const doneCount = scan.executions.length;
  const total = Math.max(expectedTools.length, doneCount, 1);

  if (scan.status === 'COMPLETED' || scan.status === 'PARTIAL') {
    return {
      percent: 100,
      completedTools: doneCount,
      expectedTools,
      stageLabel: scan.status === 'PARTIAL' ? 'Completed (some engines skipped)' : 'All engines completed',
      isActive: false,
    };
  }
  if (scan.status === 'FAILED' || scan.status === 'CANCELLED') {
    return {
      percent: 100,
      completedTools: doneCount,
      expectedTools,
      stageLabel: scan.status === 'CANCELLED' ? 'Cancelled' : 'Failed',
      isActive: false,
    };
  }
  if (scan.status === 'QUEUED') {
    return {
      percent: 5,
      completedTools: 0,
      expectedTools,
      stageLabel: 'Queued — waiting for isolated worker...',
      isActive: true,
    };
  }

  // RUNNING: honest progress based on completed tool executions
  const rawPct = Math.round((doneCount / total) * 100);
  const percent = doneCount === 0 ? 12 : Math.min(95, Math.max(15, rawPct));
  const nextTool = expectedTools.find((t) => !scan.executions.some((e) => e.toolName === t));
  return {
    percent,
    completedTools: doneCount,
    expectedTools,
    stageLabel: nextTool ? `Running ${nextTool} (${doneCount}/${total} engines finished)...` : 'Persisting redacted findings...',
    isActive: true,
  };
}

export function AnimatedProgressBar({
  percent,
  label,
  sublabel,
  tone = 'sky',
  active = false,
  compact = false,
}: {
  percent: number;
  label?: string;
  sublabel?: string;
  tone?: 'sky' | 'emerald' | 'amber' | 'rose';
  active?: boolean;
  compact?: boolean;
}) {
  const safePct = Math.max(0, Math.min(100, Math.round(percent)));
  const fillClass =
    tone === 'emerald'
      ? 'from-emerald-500 via-teal-400 to-cyan-400'
      : tone === 'amber'
      ? 'from-amber-500 via-orange-400 to-yellow-300'
      : tone === 'rose'
      ? 'from-rose-600 via-rose-500 to-orange-400'
      : 'from-sky-500 via-cyan-400 to-indigo-400';

  return (
    <div className={compact ? 'space-y-1' : 'space-y-1.5'}>
      {(label || sublabel) && (
        <div className="flex items-center justify-between gap-2 text-xs">
          <span className="truncate font-medium text-slate-200">{label}</span>
          <span className="shrink-0 font-mono font-bold tabular-nums text-white">
            {safePct}%{sublabel ? <span className="ml-2 font-normal text-slate-400">{sublabel}</span> : null}
          </span>
        </div>
      )}
      <div
        role="progressbar"
        aria-label={label ?? 'Progress'}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={safePct}
        className={`relative w-full overflow-hidden rounded-full bg-slate-800/90 ${
          compact ? 'h-2' : 'h-3'
        }`}
      >
        <div
          className={`relative h-full rounded-full bg-gradient-to-r ${fillClass} transition-all duration-500 ease-out ${
            active ? 'cg-progress-stripes cg-progress-shimmer' : ''
          }`}
          style={{ width: `${safePct}%` }}
        />
      </div>
    </div>
  );
}

export function RadialPostureGauge({
  value,
  label,
  caption,
  color = '#38bdf8',
  size = 112,
}: {
  value: number;
  label: string;
  caption?: string;
  color?: string;
  size?: number;
}) {
  const safeValue = Math.max(0, Math.min(100, Math.round(value)));
  const stroke = 9;
  const radius = (size - stroke) / 2;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (safeValue / 100) * circumference;

  return (
    <div className="flex flex-col items-center text-center">
      <div className="relative" style={{ width: size, height: size }}>
        <svg
          width={size}
          height={size}
          viewBox={`0 0 ${size} ${size}`}
          className="-rotate-90"
          role="img"
          aria-label={`${label}: ${safeValue}%`}
        >
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke="rgba(30, 41, 59, 0.9)"
            strokeWidth={stroke}
          />
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke={color}
            strokeWidth={stroke}
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            className="transition-all duration-700 ease-out"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-xl font-bold tabular-nums text-white">{safeValue}%</span>
        </div>
      </div>
      <p className="mt-2 text-xs font-semibold text-slate-200">{label}</p>
      {caption && <p className="text-[11px] text-slate-400">{caption}</p>}
    </div>
  );
}
