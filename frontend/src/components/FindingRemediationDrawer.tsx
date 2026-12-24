import { FormEvent, useCallback, useEffect, useState } from 'react';
import { extractApiError } from '../api/client';
import { remediationApi } from '../api/remediation';
import type { FindingComment, RemediationPriority, RemediationTask, User } from '../types';

const PRIORITIES: RemediationPriority[] = ['P1_CRITICAL', 'P2_HIGH', 'P3_MEDIUM', 'P4_LOW'];

export function FindingRemediationDrawer({
  findingId,
  canModify,
  users,
  onAssigned,
}: {
  findingId: string;
  canModify: boolean;
  users?: User[];
  onAssigned?: (task: RemediationTask) => void;
}) {
  const [comments, setComments] = useState<FindingComment[]>([]);
  const [task, setTask] = useState<RemediationTask | null>(null);
  const [userOptions, setUserOptions] = useState<User[]>(users ?? []);
  const [commentBody, setCommentBody] = useState('');
  const [assigneeEmail, setAssigneeEmail] = useState('');
  const [priority, setPriority] = useState<RemediationPriority>('P2_HIGH');
  const [dueDate, setDueDate] = useState('');
  const [msg, setMsg] = useState<{ text: string; ok: boolean } | null>(null);

  useEffect(() => {
    if (users && users.length > 0) {
      setUserOptions(users);
      return;
    }
    if (!canModify) return;
    void remediationApi
      .assignableUsers()
      .then((list) => setUserOptions(list))
      .catch(() => {});
  }, [users, canModify]);

  const load = useCallback(async () => {
    try {
      const [c, t] = await Promise.all([
        remediationApi.listComments(findingId),
        remediationApi.getTask(findingId),
      ]);
      setComments(c);
      setTask(t);
      if (t) {
        setAssigneeEmail(t.assigneeEmail ?? '');
        setPriority(t.priority);
        setDueDate(t.dueDate ?? '');
      }
    } catch {
      // Optional drawer load should not crash finding list.
    }
  }, [findingId]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleSaveTask = async (e: FormEvent) => {
    e.preventDefault();
    setMsg(null);
    try {
      const updated = await remediationApi.upsertTask(findingId, {
        assigneeEmail: assigneeEmail || undefined,
        priority,
        dueDate: dueDate || undefined,
      });
      setTask(updated);
      onAssigned?.(updated);
      setMsg({ text: 'Remediation task saved.', ok: true });
    } catch (err) {
      setMsg({ text: extractApiError(err, 'Unable to save remediation task.'), ok: false });
    }
  };

  const handleAddComment = async (e: FormEvent) => {
    e.preventDefault();
    if (!commentBody.trim()) return;
    setMsg(null);
    try {
      const created = await remediationApi.addComment(findingId, commentBody.trim());
      setComments((prev) => [...prev, created]);
      setCommentBody('');
    } catch (err) {
      setMsg({ text: extractApiError(err, 'Unable to post comment.'), ok: false });
    }
  };

  const hasLegacyAssignee =
    Boolean(assigneeEmail) && !userOptions.some((u) => u.email.toLowerCase() === assigneeEmail.toLowerCase());

  return (
    <div className="mt-3 space-y-3 rounded-lg border border-slate-800 bg-slatebg/60 p-3 text-xs">
      {msg && (
        <p className={msg.ok ? 'text-emerald-300' : 'text-rose-300'}>{msg.text}</p>
      )}

      {canModify ? (
        <form onSubmit={(e) => void handleSaveTask(e)} className="grid gap-2 md:grid-cols-4">
          <select
            aria-label="Assignee"
            value={assigneeEmail}
            onChange={(e) => setAssigneeEmail(e.target.value)}
            className="rounded border border-slate-700 bg-slatebg px-2 py-1 text-xs text-white"
          >
            <option value="">Unassigned</option>
            {hasLegacyAssignee && (
              <option value={assigneeEmail}>{assigneeEmail} (unregistered)</option>
            )}
            {userOptions.map((u) => (
              <option key={u.id} value={u.email}>
                {u.fullName} ({u.email})
              </option>
            ))}
          </select>
          <select
            aria-label="Remediation priority"
            value={priority}
            onChange={(e) => setPriority(e.target.value as RemediationPriority)}
            className="rounded border border-slate-700 bg-slatebg px-2 py-1 text-xs text-white"
          >
            {PRIORITIES.map((p) => (
              <option key={p} value={p}>{p}</option>
            ))}
          </select>
          <input
            type="date"
            aria-label="Due date"
            value={dueDate}
            onChange={(e) => setDueDate(e.target.value)}
            className="rounded border border-slate-700 bg-slatebg px-2 py-1 text-xs text-white"
          />
          <button
            type="submit"
            className="rounded bg-emerald-500 px-3 py-1 font-semibold text-slate-950 hover:bg-emerald-400"
          >
            {task ? 'Update Task' : 'Assign Task'}
          </button>
        </form>
      ) : task ? (
        <p className="text-slate-400">
          Priority: {task.priority} · Assignee: {task.assigneeEmail ?? 'unassigned'} · Due: {task.dueDate ?? '—'}
        </p>
      ) : null}

      <div className="space-y-1.5 border-t border-slate-800 pt-2">
        <p className="font-semibold text-slate-400">Notes &amp; Comments ({comments.length})</p>
        {comments.map((c) => (
          <div key={c.id} className="rounded border border-slate-800/80 bg-surface px-2.5 py-1.5">
            <span className="font-medium text-sky-300">{c.authorName}:</span>{' '}
            <span className="text-slate-200">{c.body}</span>
          </div>
        ))}
        {canModify && (
          <form onSubmit={(e) => void handleAddComment(e)} className="flex gap-2">
            <input
              type="text"
              value={commentBody}
              onChange={(e) => setCommentBody(e.target.value)}
              placeholder="Add remediation note..."
              className="flex-1 rounded border border-slate-700 bg-slatebg px-2 py-1 text-xs text-white"
            />
            <button
              type="submit"
              disabled={!commentBody.trim()}
              className="rounded border border-slate-700 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-800 disabled:opacity-50"
            >
              Add Note
            </button>
          </form>
        )}
      </div>
    </div>
  );
}
