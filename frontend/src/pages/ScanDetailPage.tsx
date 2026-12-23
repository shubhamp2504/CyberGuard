import { ArrowLeft } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { extractApiError } from '../api/client';
import { findingsApi } from '../api/findings';
import { scansApi } from '../api/scans';
import { ErrorState, LoadingState } from '../components/StateViews';
import type { Finding, ScanJob } from '../types';

const SEVERITY_COLORS: Record<string, string> = {
  Critical: '#f43f5e',
  High: '#f97316',
  Medium: '#eab308',
  Low: '#38bdf8',
  Info: '#94a3b8',
};

export function ScanDetailPage() {
  const { scanId } = useParams<{ scanId: string }>();
  const [scan, setScan] = useState<ScanJob | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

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
    const timer = window.setInterval(() => void load(), 1500);
    return () => window.clearInterval(timer);
  }, [scan, load]);

  if (loading) return <LoadingState message="Loading scan details..." />;
  if (error || !scan) return <ErrorState message={error ?? 'Scan not found.'} onRetry={() => void load()} />;

  const chartData = [
    { name: 'Critical', count: scan.criticalCount },
    { name: 'High', count: scan.highCount },
    { name: 'Medium', count: scan.mediumCount },
    { name: 'Low', count: scan.lowCount },
    { name: 'Info', count: scan.infoCount },
  ];

  return (
    <div className="space-y-6">
      <Link to="/scans" className="inline-flex items-center gap-1.5 text-sm text-sky-400 hover:text-sky-300">
        <ArrowLeft className="h-4 w-4" />
        Back to Scans
      </Link>

      <div className="rounded-xl border border-slate-800 bg-surface p-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h1 className="text-2xl font-bold text-white">
              {scan.projectName} / {scan.assetName}
            </h1>
            <p className="mt-1 text-xs text-slate-400">
              Source: <code>{scan.sourceLabel}</code> · Methods: {scan.requestedMethods.join(', ')}
            </p>
          </div>
          <span className="rounded-full bg-slate-800 px-3 py-1 text-xs font-semibold text-sky-300">
            {scan.status}
          </span>
        </div>
        {scan.summary && <p className="mt-3 text-sm text-slate-300">{scan.summary}</p>}
        {scan.errorMessage && <p className="mt-2 text-sm text-rose-300">{scan.errorMessage}</p>}
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <section className="rounded-xl border border-slate-800 bg-surface p-6">
          <h2 className="mb-3 text-base font-semibold text-white">Tool Executions</h2>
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
            View all findings →
          </Link>
        </div>
        {findings.length === 0 ? (
          <p className="text-sm text-slate-400">No findings recorded for this scan.</p>
        ) : (
          <div className="space-y-2">
            {findings.map((f) => (
              <div key={f.id} className="rounded-lg border border-slate-800 bg-slatebg/50 p-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-white">{f.title}</span>
                  <span className="flex items-center gap-2">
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
