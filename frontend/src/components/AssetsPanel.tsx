import { CheckCircle2, History, Plus, ShieldCheck, ShieldX, Trash2 } from 'lucide-react';
import { FormEvent, useCallback, useEffect, useState } from 'react';
import { assetsApi } from '../api/assets';
import { extractApiError } from '../api/client';
import type {
  Asset,
  AssetType,
  AuthorisationRecord,
  AuthorisationStatus,
  SafetyCheckResult,
} from '../types';

const ASSET_TYPES: AssetType[] = [
  'REPOSITORY',
  'MODULE',
  'WEBSITE',
  'API',
  'CONTAINER_IMAGE',
  'CONFIG_BUNDLE',
];

const ALL_METHODS = ['SAST', 'SECRETS', 'SCA', 'SBOM', 'PASSIVE_WEB', 'OPENAPI_REVIEW', 'ROUTE_DISCOVERY'];

function statusClasses(status: AuthorisationStatus): string {
  switch (status) {
    case 'AUTHORISED':
      return 'bg-emerald-950/60 text-emerald-300 border-emerald-800/60';
    case 'REVOKED':
      return 'bg-rose-950/60 text-rose-300 border-rose-800/60';
    case 'EXPIRED':
      return 'bg-amber-950/60 text-amber-300 border-amber-800/60';
    default:
      return 'bg-slate-800 text-slate-300 border-slate-700';
  }
}

export function AssetsPanel({ projectId, canModify }: { projectId: string; canModify: boolean }) {
  const [assets, setAssets] = useState<Asset[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [showCreate, setShowCreate] = useState(false);
  const [name, setName] = useState('');
  const [assetType, setAssetType] = useState<AssetType>('REPOSITORY');
  const [canonicalTarget, setCanonicalTarget] = useState('');
  const [parentAssetId, setParentAssetId] = useState('');
  const [ownerContact, setOwnerContact] = useState('');
  const [approvedScope, setApprovedScope] = useState('');
  const [exclusions, setExclusions] = useState('');
  const [selectedMethods, setSelectedMethods] = useState<string[]>(['SAST', 'SECRETS', 'SCA', 'SBOM']);
  const [creating, setCreating] = useState(false);

  const [authTarget, setAuthTarget] = useState<Asset | null>(null);
  const [authStatus, setAuthStatus] = useState<'AUTHORISED' | 'REVOKED'>('AUTHORISED');
  const [evidenceRef, setEvidenceRef] = useState('');
  const [approvedBy, setApprovedBy] = useState('');
  const [authNotes, setAuthNotes] = useState('');
  const [authSaving, setAuthSaving] = useState(false);

  const [historyByAsset, setHistoryByAsset] = useState<Record<string, AuthorisationRecord[]>>({});
  const [openHistoryId, setOpenHistoryId] = useState<string | null>(null);
  const [safetyByAsset, setSafetyByAsset] = useState<Record<string, SafetyCheckResult>>({});

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setAssets(await assetsApi.listByProject(projectId));
    } catch (err) {
      setError(extractApiError(err, 'Unable to load project assets.'));
    } finally {
      setLoading(false);
    }
  }, [projectId]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleTypeChange = (next: AssetType) => {
    setAssetType(next);
    if (next === 'WEBSITE' || next === 'API') {
      setSelectedMethods(['PASSIVE_WEB', 'OPENAPI_REVIEW']);
    } else {
      setSelectedMethods(['SAST', 'SECRETS', 'SCA', 'SBOM']);
    }
  };

  const toggleMethod = (method: string) => {
    setSelectedMethods((prev) =>
      prev.includes(method) ? prev.filter((m) => m !== method) : [...prev, method]
    );
  };

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setCreating(true);
    try {
      await assetsApi.create(projectId, {
        name: name.trim(),
        assetType,
        canonicalTarget: canonicalTarget.trim(),
        parentAssetId: parentAssetId || null,
        ownerContact: ownerContact.trim(),
        approvedScope: approvedScope.trim() || undefined,
        exclusions: exclusions.trim() || undefined,
        allowedTestMethods: selectedMethods,
      });
      setName('');
      setCanonicalTarget('');
      setParentAssetId('');
      setOwnerContact('');
      setApprovedScope('');
      setExclusions('');
      setShowCreate(false);
      await load();
    } catch (err) {
      setError(extractApiError(err, 'Failed to register asset.'));
    } finally {
      setCreating(false);
    }
  };

  const handleAuthorise = async (e: FormEvent) => {
    if (!authTarget) return;
    e.preventDefault();
    setError(null);
    setAuthSaving(true);
    try {
      await assetsApi.recordAuthorisation(authTarget.id, {
        status: authStatus,
        evidenceReference: evidenceRef.trim(),
        approvedByName: approvedBy.trim(),
        notes: authNotes.trim() || undefined,
      });
      setAuthTarget(null);
      setEvidenceRef('');
      setApprovedBy('');
      setAuthNotes('');
      await load();
    } catch (err) {
      setError(extractApiError(err, 'Failed to record authorisation.'));
    } finally {
      setAuthSaving(false);
    }
  };

  const handleSafetyCheck = async (asset: Asset) => {
    setError(null);
    try {
      const preferredMethod = asset.allowedTestMethods[0];
      const result = await assetsApi.safetyCheck(asset.id, preferredMethod);
      setSafetyByAsset((prev) => ({ ...prev, [asset.id]: result }));
    } catch (err) {
      setError(extractApiError(err, 'Safety check failed.'));
    }
  };

  const toggleHistory = async (assetId: string) => {
    if (openHistoryId === assetId) {
      setOpenHistoryId(null);
      return;
    }
    try {
      const items = await assetsApi.history(assetId);
      setHistoryByAsset((prev) => ({ ...prev, [assetId]: items }));
      setOpenHistoryId(assetId);
    } catch (err) {
      setError(extractApiError(err, 'Unable to load authorisation history.'));
    }
  };

  const handleDelete = async (asset: Asset) => {
    if (!window.confirm(`Delete asset "${asset.name}"?`)) return;
    try {
      await assetsApi.remove(asset.id);
      await load();
    } catch (err) {
      setError(extractApiError(err, 'Unable to delete asset.'));
    }
  };

  return (
    <section className="space-y-4 rounded-xl border border-slate-800 bg-surface p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-white">Assets, Hierarchy & Authorisation Gate</h2>
          <p className="text-xs text-slate-400">
            Register repos, Maven child modules, APIs, or staging URLs. No scan may start without an
            <span className="text-emerald-300"> AUTHORISED</span> status and SSRF validation pass.
          </p>
        </div>
        {canModify && (
          <button
            type="button"
            onClick={() => setShowCreate((p) => !p)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400"
          >
            <Plus className="h-3.5 w-3.5" />
            Register Asset
          </button>
        )}
      </div>

      {error && (
        <div role="alert" className="rounded-lg border border-rose-800/70 bg-rose-950/40 px-3 py-2 text-sm text-rose-200">
          {error}
        </div>
      )}

      {showCreate && (
        <form onSubmit={(e) => void handleCreate(e)} className="space-y-3 rounded-lg border border-sky-900/60 bg-slatebg/70 p-4">
          <div className="grid gap-3 md:grid-cols-2">
            <div>
              <label htmlFor="asset-name" className="mb-1 block text-xs text-slate-300">Asset Name *</label>
              <input
                id="asset-name"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. employer-module"
                className="w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-1.5 text-sm text-white"
              />
            </div>
            <div>
              <label htmlFor="asset-type" className="mb-1 block text-xs text-slate-300">Asset Type *</label>
              <select
                id="asset-type"
                value={assetType}
                onChange={(e) => handleTypeChange(e.target.value as AssetType)}
                className="w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-1.5 text-sm text-white"
              >
                {ASSET_TYPES.map((t) => (
                  <option key={t} value={t}>{t}</option>
                ))}
              </select>
            </div>
          </div>
          <div className="grid gap-3 md:grid-cols-2">
            <div>
              <label htmlFor="asset-target" className="mb-1 block text-xs text-slate-300">
                Canonical Target (URL / repo / module path) *
              </label>
              <input
                id="asset-target"
                required
                value={canonicalTarget}
                onChange={(e) => setCanonicalTarget(e.target.value)}
                placeholder={assetType === 'WEBSITE' || assetType === 'API' ? 'https://staging.example.org' : 'unified-portal/employer'}
                className="w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-1.5 text-sm text-white"
              />
            </div>
            <div>
              <label htmlFor="asset-owner" className="mb-1 block text-xs text-slate-300">Owner Contact *</label>
              <input
                id="asset-owner"
                required
                value={ownerContact}
                onChange={(e) => setOwnerContact(e.target.value)}
                placeholder="team-security@example.org"
                className="w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-1.5 text-sm text-white"
              />
            </div>
          </div>
          <div className="grid gap-3 md:grid-cols-2">
            <div>
              <label htmlFor="asset-parent" className="mb-1 block text-xs text-slate-300">Parent Asset (optional, for monorepo modules)</label>
              <select
                id="asset-parent"
                value={parentAssetId}
                onChange={(e) => setParentAssetId(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-1.5 text-sm text-white"
              >
                <option value="">None (top-level asset)</option>
                {assets.map((a) => (
                  <option key={a.id} value={a.id}>{a.name} ({a.assetType})</option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="asset-scope" className="mb-1 block text-xs text-slate-300">Approved Scope</label>
              <input
                id="asset-scope"
                value={approvedScope}
                onChange={(e) => setApprovedScope(e.target.value)}
                placeholder="Passive checks on staging only"
                className="w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-1.5 text-sm text-white"
              />
            </div>
          </div>
          <div>
            <p className="mb-1 text-xs text-slate-300">Allowed Test Methods *</p>
            <div className="flex flex-wrap gap-2">
              {ALL_METHODS.map((m) => (
                <button
                  key={m}
                  type="button"
                  onClick={() => toggleMethod(m)}
                  className={`rounded border px-2 py-1 text-xs font-medium ${
                    selectedMethods.includes(m)
                      ? 'border-sky-500 bg-sky-500/20 text-sky-200'
                      : 'border-slate-700 bg-slatebg text-slate-400'
                  }`}
                >
                  {m}
                </button>
              ))}
            </div>
          </div>
          <div className="flex gap-2">
            <button
              type="submit"
              disabled={creating || selectedMethods.length === 0}
              className="rounded-lg bg-sky-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-60"
            >
              {creating ? 'Registering...' : 'Save Asset'}
            </button>
            <button
              type="button"
              onClick={() => setShowCreate(false)}
              className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300"
            >
              Cancel
            </button>
          </div>
        </form>
      )}

      {authTarget && (
        <form onSubmit={(e) => void handleAuthorise(e)} className="space-y-3 rounded-lg border border-emerald-900/60 bg-slatebg/70 p-4">
          <h3 className="text-sm font-semibold text-white">Record Authorisation Decision: {authTarget.name}</h3>
          <div className="grid gap-3 md:grid-cols-3">
            <select
              aria-label="Authorisation decision"
              value={authStatus}
              onChange={(e) => setAuthStatus(e.target.value as 'AUTHORISED' | 'REVOKED')}
              className="rounded-lg border border-slate-700 bg-slatebg px-3 py-1.5 text-sm text-white"
            >
              <option value="AUTHORISED">AUTHORISED</option>
              <option value="REVOKED">REVOKED</option>
            </select>
            <input
              required
              value={evidenceRef}
              onChange={(e) => setEvidenceRef(e.target.value)}
              placeholder="Evidence / Ticket Reference *"
              className="rounded-lg border border-slate-700 bg-slatebg px-3 py-1.5 text-sm text-white"
            />
            <input
              required
              value={approvedBy}
              onChange={(e) => setApprovedBy(e.target.value)}
              placeholder="Approved By Name *"
              className="rounded-lg border border-slate-700 bg-slatebg px-3 py-1.5 text-sm text-white"
            />
          </div>
          <input
            value={authNotes}
            onChange={(e) => setAuthNotes(e.target.value)}
            placeholder="Notes / conditions (optional)"
            className="w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-1.5 text-sm text-white"
          />
          <div className="flex gap-2">
            <button
              type="submit"
              disabled={authSaving}
              className="rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
            >
              {authSaving ? 'Saving...' : 'Submit Decision'}
            </button>
            <button
              type="button"
              onClick={() => setAuthTarget(null)}
              className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300"
            >
              Cancel
            </button>
          </div>
        </form>
      )}

      {loading ? (
        <p className="text-sm text-slate-400">Loading assets...</p>
      ) : assets.length === 0 ? (
        <p className="rounded-lg border border-dashed border-slate-700 p-6 text-center text-sm text-slate-400">
          No assets registered yet. Register a repository, child module, API, or staging URL to test the safety gate.
        </p>
      ) : (
        <div className="space-y-3">
          {assets.map((asset) => {
            const safety = safetyByAsset[asset.id];
            const history = historyByAsset[asset.id];
            return (
              <div key={asset.id} className="rounded-lg border border-slate-800 bg-slatebg/50 p-4 space-y-2">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-white">{asset.name}</span>
                      <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-sky-300">
                        {asset.assetType}
                      </span>
                      <span className={`rounded border px-2 py-0.5 text-[10px] font-semibold ${statusClasses(asset.authorisationStatus)}`}>
                        {asset.authorisationStatus}
                      </span>
                      {asset.parentAssetName && (
                        <span className="text-[11px] text-slate-400">↳ child of {asset.parentAssetName}</span>
                      )}
                    </div>
                    <p className="mt-1 font-mono text-xs text-slate-400">{asset.canonicalTarget}</p>
                    <p className="mt-0.5 text-xs text-slate-500">
                      Owner: {asset.ownerContact} · Methods: {asset.allowedTestMethods.join(', ')}
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => void handleSafetyCheck(asset)}
                      className="inline-flex items-center gap-1 rounded border border-sky-800/70 bg-sky-950/40 px-2.5 py-1 text-xs text-sky-200 hover:bg-sky-900/50"
                    >
                      <ShieldCheck className="h-3.5 w-3.5" />
                      Safety Check
                    </button>
                    {canModify && (
                      <button
                        type="button"
                        onClick={() => setAuthTarget(asset)}
                        className="rounded border border-emerald-800/70 bg-emerald-950/40 px-2.5 py-1 text-xs text-emerald-200 hover:bg-emerald-900/50"
                      >
                        Authorise / Revoke
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => void toggleHistory(asset.id)}
                      className="inline-flex items-center gap-1 rounded border border-slate-700 px-2 py-1 text-xs text-slate-300 hover:bg-slate-800"
                    >
                      <History className="h-3.5 w-3.5" />
                      History
                    </button>
                    {canModify && (
                      <button
                        type="button"
                        aria-label={`Delete ${asset.name}`}
                        onClick={() => void handleDelete(asset)}
                        className="rounded border border-rose-900/70 p-1 text-rose-300 hover:bg-rose-950/60"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                </div>

                {safety && (
                  <div
                    className={`rounded-lg border px-3 py-2 text-xs ${
                      safety.allowed
                        ? 'border-emerald-800/60 bg-emerald-950/30 text-emerald-200'
                        : 'border-rose-800/60 bg-rose-950/30 text-rose-200'
                    }`}
                  >
                    <div className="flex items-center gap-1.5 font-semibold">
                      {safety.allowed ? (
                        <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                      ) : (
                        <ShieldX className="h-4 w-4 text-rose-400" />
                      )}
                      <span>
                        Safety Gate ({safety.requestedMethod}): {safety.allowed ? 'ALLOWED' : 'BLOCKED'}
                      </span>
                    </div>
                    <ul className="mt-1 list-disc space-y-0.5 pl-5">
                      {safety.reasons.map((r, i) => (
                        <li key={i}>{r}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {openHistoryId === asset.id && history && (
                  <div className="rounded-lg border border-slate-800 bg-surface p-3 text-xs text-slate-300">
                    {history.length === 0 ? (
                      <p className="text-slate-500">No authorisation decisions recorded yet.</p>
                    ) : (
                      <ul className="space-y-1.5">
                        {history.map((rec) => (
                          <li key={rec.id} className="flex flex-wrap justify-between gap-2 border-b border-slate-800/70 pb-1 last:border-0">
                            <span>
                              <strong className={rec.status === 'AUTHORISED' ? 'text-emerald-300' : 'text-rose-300'}>
                                {rec.status}
                              </strong>{' '}
                              · ref <code>{rec.evidenceReference}</code> · approved by {rec.approvedByName}
                            </span>
                            <span className="text-slate-500">{new Date(rec.createdAt).toLocaleString()}</span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}
