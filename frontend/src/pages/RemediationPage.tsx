import { CheckSquare } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { extractApiError } from '../api/client';
import { remediationApi } from '../api/remediation';
import { ErrorState, LoadingState } from '../components/StateViews';
import type { RemediationPriority, RemediationTask } from '../types';

const PRIORITIES: RemediationPriority[] = ['P1_CRITICAL', 'P2_HIGH', 'P3_MEDIUM', 'P4_LOW'];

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
  const [tasks, setTasks] = useState<RemediationTask[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setTasks(await remediationApi.board());
    } catch (err) {
      setError(extractApiError(err, 'Unable to load remediation board.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  if (loading) return <LoadingState message="Loading remediation board..." />;
  if (error) return <ErrorState message={error} onRetry={() => void load()} />;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="flex items-center gap-2 text-2xl font-bold text-white">
          <CheckSquare className="h-6 w-6 text-emerald-400" />
          Remediation Board
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Track assigned findings, priorities, and target due dates. Assign tasks directly from the Findings page.
        </p>
      </div>

      {tasks.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-700 bg-surface p-10 text-center text-sm text-slate-400">
          No remediation tasks assigned yet. Open Findings → expand any finding → assign owner &amp; priority.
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
                  <span className="text-xs text-slate-400">{colTasks.length}</span>
                </div>
                {colTasks.length === 0 ? (
                  <p className="text-xs text-slate-600">No items</p>
                ) : (
                  colTasks.map((t) => (
                    <div key={t.id} className="space-y-1 rounded-lg border border-slate-800 bg-slatebg/70 p-3 text-xs">
                      <p className="font-semibold text-white">{t.findingTitle}</p>
                      <p className="text-slate-400">
                        {t.projectName} / {t.assetName}
                      </p>
                      <p className="text-[11px] text-slate-500">
                        Status: <span className="text-sky-300">{t.findingStatus}</span>
                      </p>
                      <p className="text-[11px] text-slate-500">
                        Assignee: {t.assigneeEmail ?? 'unassigned'}
                      </p>
                      {t.dueDate && (
                        <p className="text-[11px] text-amber-300">Due: {t.dueDate}</p>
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
