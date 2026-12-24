import { CheckSquare, ExternalLink } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { extractApiError } from '../api/client';
import { findingsApi } from '../api/findings';
import { remediationApi } from '../api/remediation';
import { useAuth } from '../auth/AuthContext';
import { ErrorState, LoadingState } from '../components/StateViews';
import type { FindingStatus, RemediationPriority, RemediationTask } from '../types';

const PRIORITIES: RemediationPriority[] = ['P1_CRITICAL', 'P2_HIGH', 'P3_MEDIUM', 'P4_LOW'];
const STATUSES: FindingStatus[] = [
  'OPEN',
  'IN_PROGRESS',
  'FIXED',
  'ACCEPTED_RISK',
  'FALSE_POSITIVE',
  'REOPENED',
];

function priorityStyle(p: RemediationPriority): string {
  switch (p) {
    case 'P1_CRITICAL':
      return 'border-rose-800/70 bg-rose-950/30 text-rose-300';
    case 'P2_HIGH':
      return 'border-orange-800/70 bg-orange-950/30 text-orange-300';
    case 'P3_MEDIUM':
      return 'border-amber-800/70 bg-amber-950/30 text-amber-300';
    default:
      return 'border-sky-800/70 bg-sky-950/30 text-sky-300';
  }
}

export function RemediationPage() {
  const { canMutateProjects } = useAuth();
  const [tasks, setTasks] = useState<RemediationTask[]>([]);
  const [mineOnly, setMineOnly] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setTasks(await remediationApi.board(mineOnly));
    } catch (err) {
      setError(extractApiError(err, 'Unable to load remediation board.'));
    } finally {
      setLoading(false);
    }
  }, [mineOnly]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleStatusChange = async (findingId: string, nextStatus: FindingStatus) => {
    try {
      await findingsApi.updateStatus(findingId, nextStatus);
      setTasks((prev) =>
        prev.map((t) => (t.findingId === findingId ? { ...t, findingStatus: nextStatus } : t))
      );
    } catch (err) {
      setError(extractApiError(err, 'Unable to update finding status.'));
    }
  };

  if (loading) return <LoadingState message="Loading remediation board..." />;
  if (error) return <ErrorState message={error} onRetry={() => void load()} />;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800/80 pb-5">
        <div>
          <h1 className="flex items-center gap-2 text-2xl font-bold text-white">
            <CheckSquare className="h-6 w-6 text-emerald-400" aria-hidden="true" />
            Remediation Board
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Track assigned issues across projects (visible to both project owners and assignees). Update status directly from the board.
          </p>
        </div>
        <div className="inline-flex rounded-lg border border-slate-700 bg-surface p-0.5 text-xs">
          <button
            type="button"
            onClick={() => setMineOnly(false)}
            className={`rounded-md px-3 py-1.5 font-medium transition ${
              !mineOnly ? 'bg-sky-500 text-slate-950' : 'text-slate-300 hover:text-white'
            }`}
          >
            All Visible
          </button>
          <button
            type="button"
            onClick={() => setMineOnly(true)}
            className={`rounded-md px-3 py-1.5 font-medium transition ${
              mineOnly ? 'bg-sky-500 text-slate-950' : 'text-slate-300 hover:text-white'
            }`}
          >
            Assigned to Me
          </button>
        </div>
      </div>

      {tasks.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-700 bg-surface p-10 text-center text-sm text-slate-400">
          {mineOnly
            ? 'No findings are currently assigned to your login.'
            : 'No remediation tasks assigned yet. Open Findings → select one or more items → assign from the dropdown.'}
        </div>
      ) : (
        <div className="grid gap-4 lg:grid-cols-4">
          {PRIORITIES.map((priority) => {
            const colTasks = tasks.filter((t) => t.priority === priority);
            return (
              <div key={priority} className="space-y-3 rounded-xl border border-slate-800 bg-surface p-4">
                <div className="flex items-center justify-between">
                  <span className={`rounded border px-2 py-0.5 text-[11px] font-semibold ${priorityStyle(priority)}`}>
                    {priority}
                  </span>
                  <span className="text-xs tabular-nums text-slate-400">{colTasks.length}</span>
                </div>
                {colTasks.length === 0 ? (
                  <p className="text-xs text-slate-600">No items</p>
                ) : (
                  colTasks.map((t) => (
                    <div key={t.id} className="space-y-1.5 rounded-lg border border-slate-800 bg-slatebg/70 p-3 text-xs">
                      <div className="flex items-start justify-between gap-2">
                        <p className="font-semibold text-white">{t.findingTitle}</p>
                        <Link
                          to={t.ruleId ? `/findings?rule=${encodeURIComponent(t.ruleId)}` : '/findings'}
                          aria-label={`Open playbook for ${t.findingTitle}`}
                          className="shrink-0 text-sky-400 hover:text-sky-300"
                        >
                          <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
                        </Link>
                      </div>
                      <p className="text-slate-400">
                        {t.projectName} / {t.assetName}
                      </p>
                      {t.filePath && (
                        <p className="break-all font-mono text-[10px] text-sky-300/90">
                          {t.filePath}{t.lineNumber ? `:${t.lineNumber}` : ''}
                        </p>
                      )}
                      <div className="flex items-center justify-between gap-2 pt-1">
                        <span className="text-[11px] text-slate-500">
                          {t.assigneeEmail ?? 'unassigned'}
                        </span>
                        {t.dueDate && (
                          <span className="text-[10px] font-medium text-amber-300">Due {t.dueDate}</span>
                        )}
                      </div>
                      {canMutateProjects ? (
                        <select
                          aria-label={`Status for ${t.findingTitle}`}
                          value={t.findingStatus}
                          onChange={(e) => void handleStatusChange(t.findingId, e.target.value as FindingStatus)}
                          className="mt-1 w-full rounded border border-slate-700 bg-surface px-2 py-1 text-[11px] text-white"
                        >
                          {STATUSES.map((st) => (
                            <option key={st} value={st}>{st}</option>
                          ))}
                        </select>
                      ) : (
                        <p className="text-[11px] text-sky-300">Status: {t.findingStatus}</p>
                      )}
                    </div>
                  ))
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
