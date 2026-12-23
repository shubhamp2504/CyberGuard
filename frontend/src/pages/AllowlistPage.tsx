import { ShieldAlert, Trash2 } from 'lucide-react';
import { FormEvent, useCallback, useEffect, useState } from 'react';
import { allowlistApi } from '../api/allowlist';
import { extractApiError } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { ErrorState, LoadingState, PermissionDeniedState } from '../components/StateViews';
import type { AllowlistEntry, AllowlistEntryType } from '../types';

export function AllowlistPage() {
  const { canViewAudit, isAdmin } = useAuth();
  const [entries, setEntries] = useState<AllowlistEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [hostOrCidr, setHostOrCidr] = useState('');
  const [entryType, setEntryType] = useState<AllowlistEntryType>('HOSTNAME');
  const [authRef, setAuthRef] = useState('');
  const [justification, setJustification] = useState('');
  const [daysValid, setDaysValid] = useState('30');
  const [formError, setFormError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setEntries(await allowlistApi.list());
    } catch (err) {
      setError(extractApiError(err, 'Unable to load staging allowlist.'));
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
    return (
      <PermissionDeniedState message="Only ADMIN and SECURITY_ANALYST roles can view the staging allowlist." />
    );
  }
  if (loading) return <LoadingState message="Loading staging allowlist..." />;
  if (error) return <ErrorState message={error} onRetry={() => void load()} />;

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setFormError(null);
    setSaving(true);
    try {
      const days = Math.min(Math.max(Number(daysValid) || 30, 1), 365);
      const expiresAt = new Date(Date.now() + days * 24 * 60 * 60 * 1000).toISOString();
      await allowlistApi.create({
        hostOrCidr: hostOrCidr.trim(),
        entryType,
        authorisationReference: authRef.trim(),
        justification: justification.trim(),
        expiresAt,
      });
      setHostOrCidr('');
      setAuthRef('');
      setJustification('');
      await load();
    } catch (err) {
      setFormError(extractApiError(err, 'Failed to add allowlist entry.'));
    } finally {
      setSaving(false);
    }
  };

  const toggleActive = async (entry: AllowlistEntry) => {
    try {
      await allowlistApi.setActive(entry.id, !entry.active);
      await load();
    } catch (err) {
      setError(extractApiError(err, 'Failed to update entry.'));
    }
  };

  const handleDelete = async (entry: AllowlistEntry) => {
    if (!window.confirm(`Delete allowlist entry "${entry.hostOrCidr}"?`)) return;
    try {
      await allowlistApi.remove(entry.id);
      await load();
    } catch (err) {
      setError(extractApiError(err, 'Failed to delete entry.'));
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="flex items-center gap-2 text-2xl font-bold text-white">
          <ShieldAlert className="h-6 w-6 text-amber-400" />
          Staging & Lab SSRF Allowlist
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Internal RFC1918 and loopback addresses are blocked by default. Only exact hostnames or narrow CIDRs
          (IPv4 /16+, IPv6 /48+) with an expiry and authorisation reference are permitted. Cloud metadata IPs
          are always blocked.
        </p>
      </div>

      {isAdmin && (
        <form
          onSubmit={(e) => void handleCreate(e)}
          className="space-y-4 rounded-xl border border-slate-800 bg-surface p-6"
        >
          <h2 className="text-base font-semibold text-white">Add Allowlist Entry</h2>
          {formError && (
            <div role="alert" className="rounded-lg border border-rose-800/70 bg-rose-950/40 px-3 py-2 text-sm text-rose-200">
              {formError}
            </div>
          )}
          <div className="grid gap-4 md:grid-cols-3">
            <div>
              <label htmlFor="al-host" className="mb-1 block text-xs font-medium text-slate-300">
                Hostname or CIDR *
              </label>
              <input
                id="al-host"
                required
                value={hostOrCidr}
                onChange={(e) => setHostOrCidr(e.target.value)}
                placeholder="staging.portal.internal or 10.20.0.0/24"
                className="w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-2 text-sm text-white"
              />
            </div>
            <div>
              <label htmlFor="al-type" className="mb-1 block text-xs font-medium text-slate-300">
                Type *
              </label>
              <select
                id="al-type"
                value={entryType}
                onChange={(e) => setEntryType(e.target.value as AllowlistEntryType)}
                className="w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-2 text-sm text-white"
              >
                <option value="HOSTNAME">HOSTNAME</option>
                <option value="CIDR">CIDR</option>
              </select>
            </div>
            <div>
              <label htmlFor="al-days" className="mb-1 block text-xs font-medium text-slate-300">
                Expires in (days, max 365) *
              </label>
              <input
                id="al-days"
                type="number"
                min={1}
                max={365}
                required
                value={daysValid}
                onChange={(e) => setDaysValid(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-2 text-sm text-white"
              />
            </div>
          </div>
          <div className="grid gap-4 md:grid-cols-2">
            <div>
              <label htmlFor="al-ref" className="mb-1 block text-xs font-medium text-slate-300">
                Authorisation Reference *
              </label>
              <input
                id="al-ref"
                required
                value={authRef}
                onChange={(e) => setAuthRef(e.target.value)}
                placeholder="e.g. CAB-2026-0412"
                className="w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-2 text-sm text-white"
              />
            </div>
            <div>
              <label htmlFor="al-just" className="mb-1 block text-xs font-medium text-slate-300">
                Justification *
              </label>
              <input
                id="al-just"
                required
                value={justification}
                onChange={(e) => setJustification(e.target.value)}
                placeholder="Pre-release passive header review"
                className="w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-2 text-sm text-white"
              />
            </div>
          </div>
          <button
            type="submit"
            disabled={saving}
            className="rounded-lg bg-sky-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-60"
          >
            {saving ? 'Adding...' : 'Add Allowlist Entry'}
          </button>
        </form>
      )}

      <div className="overflow-x-auto rounded-xl border border-slate-800 bg-surface">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-800 text-xs uppercase text-slate-400">
            <tr>
              <th className="px-4 py-3">Host / CIDR</th>
              <th className="px-4 py-3">Type</th>
              <th className="px-4 py-3">Ref</th>
              <th className="px-4 py-3">Expires</th>
              <th className="px-4 py-3">Status</th>
              {isAdmin && <th className="px-4 py-3 text-right">Actions</th>}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {entries.length === 0 ? (
              <tr>
                <td colSpan={isAdmin ? 6 : 5} className="px-4 py-8 text-center text-sm text-slate-400">
                  No staging allowlist entries configured. All internal/private destinations remain blocked.
                </td>
              </tr>
            ) : (
              entries.map((entry) => (
                <tr key={entry.id} className="text-slate-300">
                  <td className="px-4 py-3 font-mono text-xs text-white">{entry.hostOrCidr}</td>
                  <td className="px-4 py-3 text-xs">{entry.entryType}</td>
                  <td className="px-4 py-3 text-xs">{entry.authorisationReference}</td>
                  <td className="px-4 py-3 text-xs text-slate-400">
                    {new Date(entry.expiresAt).toLocaleDateString()}
                  </td>
                  <td className="px-4 py-3 text-xs">
                    <span
                      className={`rounded px-2 py-0.5 font-medium ${
                        entry.currentlyEffective
                          ? 'bg-emerald-950/60 text-emerald-300'
                          : 'bg-slate-800 text-slate-400'
                      }`}
                    >
                      {entry.currentlyEffective ? 'ACTIVE' : entry.active ? 'EXPIRED' : 'DISABLED'}
                    </span>
                  </td>
                  {isAdmin && (
                    <td className="px-4 py-3 text-right">
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => void toggleActive(entry)}
                          className="rounded border border-slate-700 px-2 py-1 text-xs text-slate-300 hover:bg-slate-800"
                        >
                          {entry.active ? 'Disable' : 'Enable'}
                        </button>
                        <button
                          type="button"
                          aria-label={`Delete ${entry.hostOrCidr}`}
                          onClick={() => void handleDelete(entry)}
                          className="rounded border border-rose-900/70 p-1 text-rose-300 hover:bg-rose-950/60"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </td>
                  )}
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
