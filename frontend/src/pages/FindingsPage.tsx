import { ShieldAlert } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { extractApiError } from '../api/client';
import { findingsApi } from '../api/findings';
import { useAuth } from '../auth/AuthContext';
import { FindingRemediationDrawer } from '../components/FindingRemediationDrawer';
import { ErrorState, LoadingState } from '../components/StateViews';
import type { Finding, FindingSeverity, FindingStatus } from '../types';

const SEVERITIES: FindingSeverity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL'];
const STATUSES: FindingStatus[] = [
  'OPEN',
  'IN_PROGRESS',
  'FIXED',
  'ACCEPTED_RISK',
  'FALSE_POSITIVE',
  'REOPENED',
];

function severityBadge(s: FindingSeverity): string {
  switch (s) {
    case 'CRITICAL':
      return 'bg-rose-950/70 text-rose-300 border-rose-800/70';
    case 'HIGH':
      return 'bg-orange-950/70 text-orange-300 border-orange-800/70';
    case 'MEDIUM':
      return 'bg-amber-950/70 text-amber-300 border-amber-800/70';
    case 'LOW':
      return 'bg-sky-950/70 text-sky-300 border-sky-800/70';
    default:
      return 'bg-slate-800 text-slate-300 border-slate-700';
  }
}

export function FindingsPage() {
  const { canMutateProjects } = useAuth();
  const [findings, setFindings] = useState<Finding[]>([]);
  const [severity, setSeverity] = useState<FindingSeverity | ''>('');
  const [status, setStatus] = useState<FindingStatus | ''>('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const page = await findingsApi.list({ severity, status, size: 100 });
      setFindings(page.items);
    } catch (err) {
      setError(extractApiError(err, 'Unable to load findings.'));
    } finally {
      setLoading(false);
    }
  }, [severity, status]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleStatusChange = async (findingId: string, nextStatus: FindingStatus) => {
    try {
      const updated = await findingsApi.updateStatus(findingId, nextStatus);
      setFindings((prev) => prev.map((f) => (f.id === findingId ? updated : f)));
    } catch (err) {
      setError(extractApiError(err, 'Unable to update finding status.'));
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2 text-2xl font-bold text-white">
            <ShieldAlert className="h-6 w-6 text-amber-400" />
            Findings
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Explainable, redacted findings from source scans. No fabricated CVSS scores — severity and confidence
            are reported transparently.
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <select
            aria-label="Filter by severity"
            value={severity}
            onChange={(e) => setSeverity(e.target.value as FindingSeverity | '')}
            className="rounded-lg border border-slate-700 bg-surface px-3 py-1.5 text-xs text-white"
          >
            <option value="">All severities</option>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
          <select
            aria-label="Filter by status"
            value={status}
            onChange={(e) => setStatus(e.target.value as FindingStatus | '')}
            className="rounded-lg border border-slate-700 bg-surface px-3 py-1.5 text-xs text-white"
          >
            <option value="">All statuses</option>
            {STATUSES.map((st) => (
              <option key={st} value={st}>{st}</option>
            ))}
          </select>
        </div>
      </div>

      {loading ? (
        <LoadingState message="Loading findings..." />
      ) : error ? (
        <ErrorState message={error} onRetry={() => void load()} />
      ) : findings.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-700 bg-surface p-10 text-center text-sm text-slate-400">
          No findings match the current filters.
        </div>
      ) : (
        <div className="space-y-3">
          {findings.map((f) => {
            const expanded = expandedId === f.id;
            return (
              <div key={f.id} className="rounded-xl border border-slate-800 bg-surface p-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <button
                    type="button"
                    onClick={() => setExpandedId(expanded ? null : f.id)}
                    className="text-left"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <span className={`rounded border px-2 py-0.5 text-[10px] font-semibold ${severityBadge(f.severity)}`}>
                        {f.severity}
                      </span>
                      <span className="font-semibold text-white">{f.title}</span>
                    </div>
                    <p className="mt-1 text-xs text-slate-400">
                      {f.projectName} / {f.assetName} · {f.toolName} · {f.category} · Confidence: {f.confidence}
                    </p>
                    <p className="mt-0.5 font-mono text-[11px] text-slate-500">
                      {f.filePath ?? 'n/a'}{f.lineNumber ? `:${f.lineNumber}` : ''} · {f.ruleId}
                    </p>
                  </button>

                  {canMutateProjects ? (
                    <select
                      aria-label={`Status for ${f.title}`}
                      value={f.status}
                      onChange={(e) => void handleStatusChange(f.id, e.target.value as FindingStatus)}
                      className="rounded-lg border border-slate-700 bg-slatebg px-2.5 py-1 text-xs text-white"
                    >
                      {STATUSES.map((st) => (
                        <option key={st} value={st}>{st}</option>
                      ))}
                    </select>
                  ) : (
                    <span className="rounded bg-slate-800 px-2 py-1 text-xs text-slate-300">{f.status}</span>
                  )}
                </div>

                {expanded && (
                  <div className="mt-3 space-y-2 border-t border-slate-800 pt-3 text-xs text-slate-300">
                    <p>{f.description}</p>
                    {f.redactedEvidence && (
                      <div>
                        <p className="mb-1 font-semibold text-slate-400">Evidence (redacted)</p>
                        <pre className="overflow-x-auto rounded bg-slate-950 p-2 text-[11px] text-amber-200">
                          {f.redactedEvidence}
                        </pre>
                      </div>
                    )}
                    {f.impact && (
                      <p><strong className="text-slate-200">Impact:</strong> {f.impact}</p>
                    )}
                    {f.remediation && (
                      <p><strong className="text-slate-200">Remediation:</strong> {f.remediation}</p>
                    )}
                    <p className="text-[11px] text-slate-500">
                      First seen: {new Date(f.firstSeenAt).toLocaleString()} · Last seen: {new Date(f.lastSeenAt).toLocaleString()}
                    </p>
                    <FindingRemediationDrawer findingId={f.id} canModify={canMutateProjects} />
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
