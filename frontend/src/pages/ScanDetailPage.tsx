import { ArrowLeft, CheckCircle2, Clock, Loader2, MinusCircle, XCircle } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { extractApiError } from '../api/client';
import { findingsApi } from '../api/findings';
import { scansApi } from '../api/scans';
import { AnimatedProgressBar, computeScanProgress } from '../components/ScanProgressBar';
import { ErrorState, LoadingState } from '../components/StateViews';
import type { Finding, ScanJob } from '../types';

const SEVERITY_COLORS: Record<string, string> = {
  Critical: '#f43f5e',
  High: '#f97316',
  Medium: '#eab308',
  Low: '#38bdf8',
  Info: '#94a3b8',
};

function formatElapsed(startIso: string | null, endIso: string | null, nowMs: number): string {
  if (!startIso) return '00:00';
  const startMs = new Date(startIso).getTime();
  const finishMs = endIso ? new Date(endIso).getTime() : nowMs;
  const totalSec = Math.max(0, Math.floor((finishMs - startMs) / 1000));
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}

export function ScanDetailPage() {
  const { scanId } = useParams<{ scanId: string }>();
  const [scan, setScan] = useState<ScanJob | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const load = useCallback(async () => {
    if (!scanId) return;
    setError(null);
    try {
      const [s, f] = await Promise.all([
        scansApi.get(scanId),
        findingsApi.list({ scanJobId: scanId, size: 100 }),
      ]);
      setScan(s);
      setFindings(f.items);
    } catch (err) {
      setError(extractApiError(err, 'Unable to load scan details.'));
    } finally {
      setLoading(false);
    }
  }, [scanId]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (!scan || (scan.status !== 'QUEUED' && scan.status !== 'RUNNING')) return;
    const poll = window.setInterval(() => void load(), 1500);
    const tick = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => {
      window.clearInterval(poll);
      window.clearInterval(tick);
    };
  }, [scan, load]);

  if (loading) return <LoadingState message="Loading scan details..." />;
  if (error || !scan) return <ErrorState message={error ?? 'Scan not found.'} onRetry={() => void load()} />;

  const prog = computeScanProgress(scan);
  const elapsed = formatElapsed(scan.startedAt ?? scan.createdAt, scan.finishedAt, nowMs);
  const tone =
    scan.status === 'COMPLETED'
      ? 'emerald'
      : scan.status === 'PARTIAL'
      ? 'amber'
      : scan.status === 'FAILED'
      ? 'rose'
      : 'sky';

  const chartData = [
    { name: 'Critical', count: scan.criticalCount },
    { name: 'High', count: scan.highCount },
    { name: 'Medium', count: scan.mediumCount },
    { name: 'Low', count: scan.lowCount },
    { name: 'Info', count: scan.infoCount },
  ];

  return (
    <div className="space-y-6 cg-fade-up">
      <Link to="/scans" className="inline-flex items-center gap-1.5 text-sm text-sky-400 hover:text-sky-300">
        <ArrowLeft className="h-4 w-4" aria-hidden="true" />
        Back to Scans
      </Link>

      {/* Hero Progress Banner */}
      <div className="cg-hero-mesh rounded-2xl border border-slate-800 bg-surface p-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2.5">
              <h1 className="text-2xl font-bold text-white">
                {scan.projectName} / {scan.assetName}
              </h1>
              <span
                className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-0.5 text-xs font-semibold ${
                  scan.status === 'COMPLETED'
                    ? 'border-emerald-700/70 bg-emerald-950/60 text-emerald-300'
                    : scan.status === 'PARTIAL'
                    ? 'border-amber-700/70 bg-amber-950/60 text-amber-300'
                    : scan.status === 'FAILED'
                    ? 'border-rose-700/70 bg-rose-950/60 text-rose-300'
                    : 'border-sky-700/70 bg-sky-950/60 text-sky-300'
                }`}
              >
                {prog.isActive && <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />}
                {scan.status}
              </span>
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Source: <code className="text-sky-300">{scan.sourceLabel}</code> · Methods: {scan.requestedMethods.join(', ')}
            </p>
          </div>

          <div className="flex items-center gap-4">
            <div className="text-right">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">Elapsed</p>
              <p className="inline-flex items-center gap-1 font-mono text-sm font-bold text-white">
                <Clock className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
                {elapsed}
              </p>
            </div>
            <div className="text-right">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">Progress</p>
              <p className="font-mono text-3xl font-bold tabular-nums text-white">{prog.percent}%</p>
            </div>
          </div>
        </div>

        <div className="mt-5">
          <AnimatedProgressBar
            percent={prog.percent}
            label={prog.stageLabel}
            sublabel={`${prog.completedTools} / ${prog.expectedTools.length} engines`}
            tone={tone}
            active={prog.isActive}
          />
        </div>

        {/* Live Step-by-Step Engine Pipeline */}
        <div className="mt-4 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
          {prog.expectedTools.map((tool) => {
            const ex = scan.executions.find((e) => e.toolName === tool);
            const state = ex
              ? ex.status
              : prog.isActive &&
                prog.expectedTools.find((t) => !scan.executions.some((e) => e.toolName === t)) === tool
              ? 'RUNNING'
              : 'WAITING';
            return (
              <div
                key={tool}
                className={`flex items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs transition ${
                  state === 'COMPLETED'
                    ? 'border-emerald-800/70 bg-emerald-950/30 text-emerald-200'
                    : state === 'RUNNING'
                    ? 'border-sky-600/80 bg-sky-950/40 text-sky-200'
                    : state === 'SKIPPED'
                    ? 'border-amber-800/60 bg-amber-950/25 text-amber-200'
                    : state === 'FAILED'
                    ? 'border-rose-800/70 bg-rose-950/30 text-rose-200'
                    : 'border-slate-800 bg-slatebg/50 text-slate-500'
                }`}
              >
                <span className="flex items-center gap-2 truncate font-mono font-semibold">
                  {state === 'COMPLETED' && <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-400" aria-hidden="true" />}
                  {state === 'RUNNING' && <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin text-sky-400" aria-hidden="true" />}
                  {state === 'SKIPPED' && <MinusCircle className="h-3.5 w-3.5 shrink-0 text-amber-400" aria-hidden="true" />}
                  {state === 'FAILED' && <XCircle className="h-3.5 w-3.5 shrink-0 text-rose-400" aria-hidden="true" />}
                  {state === 'WAITING' && <span className="h-2 w-2 rounded-full bg-slate-600" aria-hidden="true" />}
                  <span className="truncate">{tool}</span>
                </span>
                <span className="shrink-0 font-mono text-[10px]">
                  {ex ? `${(ex.durationMs / 1000).toFixed(1)}s` : state}
                </span>
              </div>
            );
          })}
        </div>

        {scan.summary && <p className="mt-4 text-sm text-slate-300">{scan.summary}</p>}
        {scan.errorMessage && <p className="mt-2 text-sm text-rose-300">{scan.errorMessage}</p>}
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <section className="rounded-xl border border-slate-800 bg-surface p-6">
          <h2 className="mb-3 text-base font-semibold text-white">Tool Execution Details</h2>
          <div className="space-y-2">
            {scan.executions.length === 0 ? (
              <p className="text-xs text-slate-400">Waiting for scanner worker...</p>
            ) : (
              scan.executions.map((ex) => (
                <div key={ex.id} className="rounded-lg border border-slate-800/80 bg-slatebg/60 p-3 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-white">
                      {ex.toolName} <span className="text-slate-500">{ex.toolVersion}</span>
                    </span>
                    <span
                      className={`rounded px-2 py-0.5 font-semibold ${
                        ex.status === 'COMPLETED'
                          ? 'bg-emerald-950/60 text-emerald-300'
                          : ex.status === 'SKIPPED'
                          ? 'bg-amber-950/60 text-amber-300'
                          : 'bg-rose-950/60 text-rose-300'
                      }`}
                    >
                      {ex.status} ({ex.findingsCount})
                    </span>
                  </div>
                  <p className="mt-1 text-slate-400">{ex.message}</p>
                </div>
              ))
            )}
          </div>
        </section>

        <section className="rounded-xl border border-slate-800 bg-surface p-6">
          <h2 className="mb-3 text-base font-semibold text-white">Findings by Severity</h2>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData}>
                <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
                <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#111827', borderColor: '#334155', color: '#f1f5f9' }}
                />
                <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                  {chartData.map((entry) => (
                    <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name]} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>
      </div>

      <section className="rounded-xl border border-slate-800 bg-surface p-6">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-base font-semibold text-white">Findings from This Scan ({findings.length})</h2>
          <Link to="/findings" className="text-xs text-sky-400 hover:underline">
            View &amp; group all findings →
          </Link>
        </div>
        {findings.length === 0 ? (
          <p className="text-sm text-slate-400">
            {prog.isActive ? 'Scan still running — findings will appear automatically when engines finish.' : 'No findings recorded for this scan.'}
          </p>
        ) : (
          <div className="space-y-2">
            {findings.map((f) => (
              <div key={f.id} className="rounded-lg border border-slate-800 bg-slatebg/50 p-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-white">{f.title}</span>
                  <span className="flex flex-wrap items-center gap-2">
                    {f.kevMatched && (
                      <span className="rounded border border-rose-500/80 bg-rose-950/80 px-1.5 py-0.5 text-[10px] font-bold text-rose-200">
                        CISA KEV{f.kevRansomwareUse ? ' · RANSOMWARE' : ''}
                      </span>
                    )}
                    <span className="rounded bg-slate-800 px-1.5 py-0.5 text-slate-300">{f.severity}</span>
                    <span className="font-mono text-slate-400">{f.toolName}</span>
                  </span>
                </div>
                <p className="mt-1 font-mono text-slate-400">
                  {f.filePath ?? 'n/a'}{f.lineNumber ? `:${f.lineNumber}` : ''} · {f.ruleId}
                </p>
                {f.redactedEvidence && (
                  <pre className="mt-2 overflow-x-auto rounded bg-slate-950 p-2 text-[11px] text-amber-200">
                    {f.redactedEvidence}
                  </pre>
                )}
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
