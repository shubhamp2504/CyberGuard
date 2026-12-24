import { CheckCircle2, Lock, RefreshCw, Save, ShieldCheck, UserX, Users } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { adminUsersApi } from '../api/adminUsers';
import { extractApiError } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { ErrorState, LoadingState, PermissionDeniedState } from '../components/StateViews';
import type { AdminUser, RoleName } from '../types';

const ALL_ROLES: { role: RoleName; label: string; description: string; activeClass: string }[] = [
  {
    role: 'ADMIN',
    label: 'ADMIN',
    description: 'Full control including users, allowlist, and threat intel sync',
    activeClass: 'border-rose-600/80 bg-rose-950/70 text-rose-200',
  },
  {
    role: 'SECURITY_ANALYST',
    label: 'SECURITY_ANALYST',
    description: 'View all projects, triage findings, allowlist, and audit log',
    activeClass: 'border-amber-600/80 bg-amber-950/70 text-amber-200',
  },
  {
    role: 'DEVELOPER',
    label: 'DEVELOPER',
    description: 'Manage own projects/scans and update assigned findings',
    activeClass: 'border-sky-600/80 bg-sky-950/70 text-sky-200',
  },
  {
    role: 'READ_ONLY',
    label: 'READ_ONLY',
    description: 'Read-only access to owned projects and reports',
    activeClass: 'border-slate-500 bg-slate-800 text-slate-200',
  },
];

interface DraftState {
  enabled: boolean;
  roles: RoleName[];
}

function sameRoles(a: RoleName[], b: RoleName[]): boolean {
  if (a.length !== b.length) return false;
  const setA = new Set(a);
  return b.every((r) => setA.has(r));
}

export function AdminUsersPage() {
  const { user: currentUser, isAdmin } = useAuth();
  const [users, setUsers] = useState<AdminUser[]>([]);
  const [drafts, setDrafts] = useState<Record<string, DraftState>>({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [savingId, setSavingId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ type: 'success' | 'error'; message: string } | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const list = await adminUsersApi.list();
      setUsers(list);
      const nextDrafts: Record<string, DraftState> = {};
      for (const u of list) {
        nextDrafts[u.id] = { enabled: u.enabled, roles: [...u.roles] };
      }
      setDrafts(nextDrafts);
    } catch (err) {
      setError(extractApiError(err, 'Unable to load user directory.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (isAdmin) {
      void load();
    } else {
      setLoading(false);
    }
  }, [isAdmin, load]);

  if (!isAdmin) {
    return <PermissionDeniedState message="Only ADMIN accounts can manage users and role assignments." />;
  }
  if (loading) return <LoadingState message="Loading users and roles..." />;
  if (error) return <ErrorState message={error} onRetry={() => void load()} />;

  const activeCount = users.filter((u) => u.enabled).length;
  const adminCount = users.filter((u) => u.enabled && u.roles.includes('ADMIN')).length;
  const disabledCount = users.length - activeCount;

  const toggleRole = (u: AdminUser, role: RoleName) => {
    const isSelf = currentUser?.id === u.id;
    if (isSelf && role === 'ADMIN') return; // UI guard matching backend self-lockout protection
    setFeedback(null);
    setDrafts((prev) => {
      const cur = prev[u.id] ?? { enabled: u.enabled, roles: [...u.roles] };
      const hasRole = cur.roles.includes(role);
      const nextRoles = hasRole ? cur.roles.filter((r) => r !== role) : [...cur.roles, role];
      if (nextRoles.length === 0) return prev;
      return { ...prev, [u.id]: { ...cur, roles: nextRoles } };
    });
  };

  const toggleEnabled = (u: AdminUser) => {
    if (currentUser?.id === u.id) return;
    setFeedback(null);
    setDrafts((prev) => {
      const cur = prev[u.id] ?? { enabled: u.enabled, roles: [...u.roles] };
      return { ...prev, [u.id]: { ...cur, enabled: !cur.enabled } };
    });
  };

  const saveUser = async (u: AdminUser) => {
    const draft = drafts[u.id];
    if (!draft) return;
    setSavingId(u.id);
    setFeedback(null);
    try {
      const updated = await adminUsersApi.update(u.id, {
        enabled: draft.enabled,
        roles: draft.roles,
      });
      setUsers((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
      setDrafts((prev) => ({
        ...prev,
        [updated.id]: { enabled: updated.enabled, roles: [...updated.roles] },
      }));
      setFeedback({ type: 'success', message: `Saved access settings for ${updated.email}.` });
    } catch (err) {
      setFeedback({ type: 'error', message: extractApiError(err, `Failed to update ${u.email}.`) });
    } finally {
      setSavingId(null);
    }
  };

  return (
    <div className="space-y-6 cg-fade-up">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">Users &amp; Roles</h1>
          <p className="mt-1 text-sm text-slate-400">
            Manage RBAC assignments and account status. Self-lockout and last-admin removal are blocked server-side and audited.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slatebg px-3 py-2 text-xs font-medium text-slate-200 transition hover:border-slate-500 hover:bg-surfacealt"
        >
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          Refresh
        </button>
      </div>

      <div className="grid gap-4 sm:grid-cols-3">
        <div className="rounded-xl border border-slate-800/90 bg-surface p-4">
          <div className="flex items-center justify-between">
            <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">Total Users</p>
            <Users className="h-4 w-4 text-sky-400" aria-hidden="true" />
          </div>
          <p className="mt-2 text-3xl font-bold tabular-nums text-white">{users.length}</p>
        </div>
        <div className="rounded-xl border border-slate-800/90 bg-surface p-4">
          <div className="flex items-center justify-between">
            <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">Active Admins</p>
            <ShieldCheck className="h-4 w-4 text-emerald-400" aria-hidden="true" />
          </div>
          <p className="mt-2 text-3xl font-bold tabular-nums text-emerald-300">{adminCount}</p>
        </div>
        <div className="rounded-xl border border-slate-800/90 bg-surface p-4">
          <div className="flex items-center justify-between">
            <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">Disabled Accounts</p>
            <UserX className="h-4 w-4 text-slate-400" aria-hidden="true" />
          </div>
          <p className="mt-2 text-3xl font-bold tabular-nums text-slate-300">{disabledCount}</p>
        </div>
      </div>

      {feedback && (
        <div
          role={feedback.type === 'error' ? 'alert' : 'status'}
          className={`flex items-center gap-2 rounded-xl border px-4 py-3 text-sm ${
            feedback.type === 'success'
              ? 'border-emerald-800/70 bg-emerald-950/35 text-emerald-200'
              : 'border-rose-800/70 bg-rose-950/35 text-rose-200'
          }`}
        >
          {feedback.type === 'success' && <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />}
          <span>{feedback.message}</span>
        </div>
      )}

      <div className="overflow-x-auto rounded-xl border border-slate-800/90 bg-surface">
        <table className="w-full min-w-[780px] border-collapse text-left text-xs">
          <caption className="visually-hidden">Registered users and RBAC role assignments</caption>
          <thead>
            <tr className="border-b border-slate-800 bg-slatebg/50 text-[11px] uppercase tracking-wider text-slate-400">
              <th scope="col" className="px-4 py-3 font-semibold">User</th>
              <th scope="col" className="px-4 py-3 font-semibold">Account Status</th>
              <th scope="col" className="px-4 py-3 font-semibold">Roles (toggle to edit)</th>
              <th scope="col" className="px-4 py-3 text-right font-semibold">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {users.map((u) => {
              const isSelf = currentUser?.id === u.id;
              const draft = drafts[u.id] ?? { enabled: u.enabled, roles: [...u.roles] };
              const dirty = draft.enabled !== u.enabled || !sameRoles(draft.roles, u.roles);
              return (
                <tr key={u.id} className="transition hover:bg-slatebg/40">
                  <td className="px-4 py-3.5 align-top">
                    <div className="flex items-center gap-2">
                      <p className="text-sm font-semibold text-white">{u.fullName}</p>
                      {isSelf && (
                        <span className="inline-flex items-center gap-1 rounded border border-sky-700/70 bg-sky-950/60 px-1.5 py-0.5 text-[10px] font-semibold text-sky-300">
                          <Lock className="h-2.5 w-2.5" aria-hidden="true" />
                          You
                        </span>
                      )}
                    </div>
                    <p className="mt-0.5 font-mono text-[11px] text-slate-400">{u.email}</p>
                  </td>
                  <td className="px-4 py-3.5 align-top">
                    <button
                      type="button"
                      disabled={isSelf}
                      onClick={() => toggleEnabled(u)}
                      title={isSelf ? 'You cannot disable your own account' : 'Toggle account active status'}
                      className={`rounded-full border px-2.5 py-1 text-[11px] font-semibold transition disabled:cursor-not-allowed disabled:opacity-60 ${
                        draft.enabled
                          ? 'border-emerald-700/80 bg-emerald-950/60 text-emerald-300 hover:bg-emerald-900/60'
                          : 'border-rose-800/80 bg-rose-950/60 text-rose-300 hover:bg-rose-900/60'
                      }`}
                    >
                      {draft.enabled ? 'Active' : 'Disabled'}
                    </button>
                  </td>
                  <td className="px-4 py-3.5 align-top">
                    <div className="flex flex-wrap gap-1.5">
                      {ALL_ROLES.map(({ role, label, description, activeClass }) => {
                        const active = draft.roles.includes(role);
                        const lockedSelfAdmin = isSelf && role === 'ADMIN';
                        return (
                          <button
                            key={role}
                            type="button"
                            disabled={lockedSelfAdmin}
                            onClick={() => toggleRole(u, role)}
                            title={lockedSelfAdmin ? 'Cannot remove your own ADMIN role' : description}
                            aria-pressed={active}
                            className={`rounded-md border px-2 py-1 text-[10px] font-semibold tracking-wide transition disabled:cursor-not-allowed ${
                              active
                                ? activeClass
                                : 'border-slate-800 bg-slatebg/50 text-slate-500 hover:border-slate-600 hover:text-slate-300'
                            }`}
                          >
                            {label}
                          </button>
                        );
                      })}
                    </div>
                  </td>
                  <td className="px-4 py-3.5 text-right align-top">
                    <button
                      type="button"
                      disabled={!dirty || savingId === u.id}
                      onClick={() => void saveUser(u)}
                      className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                        dirty
                          ? 'bg-sky-500 text-slate-950 hover:bg-sky-400'
                          : 'border border-slate-800 bg-slatebg/40 text-slate-500 disabled:cursor-not-allowed'
                      }`}
                    >
                      <Save className="h-3.5 w-3.5" aria-hidden="true" />
                      {savingId === u.id ? 'Saving...' : 'Save'}
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
