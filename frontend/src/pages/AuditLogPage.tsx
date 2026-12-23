import { useCallback, useEffect, useState } from 'react';
import { extractApiError } from '../api/client';
import { dashboardApi } from '../api/dashboard';
import { useAuth } from '../auth/AuthContext';
import { ErrorState, LoadingState, PermissionDeniedState } from '../components/StateViews';
import type { AuditEvent } from '../types';

export function AuditLogPage() {
  const { canViewAudit } = useAuth();
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const page = await dashboardApi.auditEvents(0, 50);
      setEvents(page.items);
    } catch (err) {
      setError(extractApiError(err, 'Unable to load audit events.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (canViewAudit) {
      void load();
    } else {
      setLoading(false);
    }
  }, [canViewAudit, load]);

  if (!canViewAudit) {
    return <PermissionDeniedState message="Only ADMIN and SECURITY_ANALYST roles can view the audit log." />;
  }
  if (loading) return <LoadingState message="Loading audit log..." />;
  if (error) return <ErrorState message={error} onRetry={() => void load()} />;

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-2xl font-bold text-white">Audit Log</h1>
        <p className="mt-1 text-sm text-slate-400">
          Security-relevant user and project events (credentials and tokens are never logged).
        </p>
      </div>
      <div className="overflow-x-auto rounded-xl border border-slate-800 bg-surface">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-800 text-xs uppercase text-slate-400">
            <tr>
              <th className="px-4 py-3">Time</th>
              <th className="px-4 py-3">Action</th>
              <th className="px-4 py-3">Actor</th>
              <th className="px-4 py-3">Outcome</th>
              <th className="px-4 py-3">Details</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {events.map((ev) => (
              <tr key={ev.id} className="text-slate-300">
                <td className="whitespace-nowrap px-4 py-2.5 text-xs text-slate-400">
                  {new Date(ev.createdAt).toLocaleString()}
                </td>
                <td className="whitespace-nowrap px-4 py-2.5 font-mono text-xs text-sky-300">
                  {ev.action}
                </td>
                <td className="px-4 py-2.5 text-xs">{ev.actorEmail ?? 'anonymous'}</td>
                <td className="px-4 py-2.5 text-xs">
                  <span
                    className={`rounded px-2 py-0.5 font-medium ${
                      ev.outcome === 'SUCCESS'
                        ? 'bg-emerald-950/60 text-emerald-300'
                        : 'bg-rose-950/60 text-rose-300'
                    }`}
                  >
                    {ev.outcome}
                  </span>
                </td>
                <td className="px-4 py-2.5 text-xs text-slate-400">{ev.details ?? '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
