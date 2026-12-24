import { GitBranch, Play, RefreshCw, ScanSearch, Upload, XCircle } from 'lucide-react';
import { FormEvent, useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { assetsApi } from '../api/assets';
import { extractApiError } from '../api/client';
import { projectsApi } from '../api/projects';
import { scansApi } from '../api/scans';
import { useAuth } from '../auth/AuthContext';
import { AnimatedProgressBar, computeScanProgress } from '../components/ScanProgressBar';
import { ErrorState, LoadingState } from '../components/StateViews';
import type { Asset, ScanJob, ScannerStatus, ScanStatus } from '../types';

const SOURCE_METHODS = ['SAST', 'SECRETS', 'SCA', 'SBOM'];

type AssetWithProject = Asset & { projectName: string; repositoryReference: string | null };

function statusBadge(status: ScanStatus): string {
  switch (status) {
    case 'COMPLETED':
      return 'bg-emerald-950/60 text-emerald-300';
    case 'PARTIAL':
      return 'bg-amber-950/60 text-amber-300';
    case 'FAILED':
      return 'bg-rose-950/60 text-rose-300';
    case 'RUNNING':
    case 'QUEUED':
      return 'bg-sky-950/60 text-sky-300';
    default:
      return 'bg-slate-800 text-slate-300';
  }
}

export function ScansPage() {
  const { canMutateProjects } = useAuth();
  const navigate = useNavigate();

  const [scanners, setScanners] = useState<ScannerStatus[]>([]);
  const [scans, setScans] = useState<ScanJob[]>([]);
  const [assets, setAssets] = useState<AssetWithProject[]>([]);
  const [webAssets, setWebAssets] = useState<AssetWithProject[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [sourceMode, setSourceMode] = useState<'GIT' | 'ZIP'>('GIT');
  const [selectedAssetId, setSelectedAssetId] = useState('');
  const [selectedWebAssetId, setSelectedWebAssetId] = useState('');
  const [selectedMethods, setSelectedMethods] = useState<string[]>(['SAST', 'SECRETS', 'SCA']);
  const [zipFile, setZipFile] = useState<File | null>(null);

  const [repoUrl, setRepoUrl] = useState('');
  const [branches, setBranches] = useState<string[]>([]);
  const [selectedBranch, setSelectedBranch] = useState('');
  const [scanGitHistory, setScanGitHistory] = useState(false);
  const [loadingBranches, setLoadingBranches] = useState(false);

  const [launchError, setLaunchError] = useState<string | null>(null);
  const [launching, setLaunching] = useState(false);
  const [uploadState, setUploadState] = useState<{
    percent: number;
    loadedMb: string;
    totalMb: string;
    speedMbps: string;
    stage: 'uploading' | 'unpacking';
  } | null>(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      const [statusList, scanPage, projPage] = await Promise.all([
        scansApi.scannerStatuses(),
        scansApi.list(0, 50),
        projectsApi.list('', 0, 50),
      ]);
      setScanners(statusList);
      setScans(scanPage.items);

      const assetLists = await Promise.all(
        projPage.items.map(async (p) => {
          const list = await assetsApi.listByProject(p.id);
          return list.map((a) => ({
            ...a,
            projectName: p.name,
            repositoryReference: p.repositoryReference,
          }));
        })
      );
      const allAssets = assetLists.flat();
      const sourceOnly = allAssets.filter((a) => a.assetType !== 'WEBSITE' && a.assetType !== 'API');
      const webOnly = allAssets.filter((a) => a.assetType === 'WEBSITE' || a.assetType === 'API');
      setAssets(sourceOnly);
      setWebAssets(webOnly);
      setSelectedAssetId((prev) => {
        const nextId = prev || sourceOnly.find((a) => a.authorisationStatus === 'AUTHORISED')?.id || '';
        const chosen = sourceOnly.find((a) => a.id === nextId);
        if (chosen?.repositoryReference && !prev) {
          setRepoUrl(chosen.repositoryReference);
        }
        return nextId;
      });
      setSelectedWebAssetId((prev) => prev || webOnly.find((a) => a.authorisationStatus === 'AUTHORISED')?.id || '');
    } catch (err) {
      setError(extractApiError(err, 'Unable to load scan center.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    const hasActive = scans.some((s) => s.status === 'QUEUED' || s.status === 'RUNNING');
    if (!hasActive) return;
    const timer = window.setInterval(() => void load(), 2000);
    return () => window.clearInterval(timer);
  }, [scans, load]);

  const handleSelectAsset = (id: string) => {
    setSelectedAssetId(id);
    const chosen = assets.find((a) => a.id === id);
    if (chosen?.repositoryReference) {
      setRepoUrl(chosen.repositoryReference);
      setBranches([]);
      setSelectedBranch('');
    }
  };

  const handleLoadBranches = async () => {
    setLaunchError(null);
    if (!repoUrl.trim()) {
      setLaunchError('Enter an HTTPS Git repository URL first.');
      return;
    }
    setLoadingBranches(true);
    try {
      const list = await scansApi.listGitBranches(repoUrl.trim());
      setBranches(list);
      if (list.length === 0) {
        setSelectedBranch('');
        setLaunchError('No branches returned for this repository.');
      } else {
        const preferred = list.find((b) => b === 'main' || b === 'master') ?? list[0];
        setSelectedBranch(preferred);
      }
    } catch (err) {
      setBranches([]);
      setSelectedBranch('');
      setLaunchError(extractApiError(err, 'Unable to load Git branches.'));
    } finally {
      setLoadingBranches(false);
    }
  };

  const toggleMethod = (m: string) => {
    setSelectedMethods((prev) => (prev.includes(m) ? prev.filter((x) => x !== m) : [...prev, m]));
  };

  const handleLaunch = async (e: FormEvent) => {
    e.preventDefault();
    setLaunchError(null);
    if (!selectedAssetId) {
      setLaunchError('Please select an authorised source/module asset.');
      return;
    }
    setLaunching(true);
    try {
      if (sourceMode === 'GIT') {
        if (!repoUrl.trim()) {
          setLaunchError('Enter an HTTPS Git repository URL.');
          return;
        }
        if (!selectedBranch.trim()) {
          setLaunchError('Load branches and select a branch to scan.');
          return;
        }
        const created = await scansApi.launchGitScan(selectedAssetId, {
          repoUrl: repoUrl.trim(),
          branch: selectedBranch.trim(),
          methods: selectedMethods,
          scanGitHistory,
        });
        navigate(`/scans/${created.id}`);
      } else {
        if (!zipFile) {
          setLaunchError('Please choose a .zip source archive to scan.');
          return;
        }
        const startedAt = Date.now();
        setUploadState({
          percent: 0,
          loadedMb: '0.0',
          totalMb: (zipFile.size / (1024 * 1024)).toFixed(1),
          speedMbps: '0.0',
          stage: 'uploading',
        });
        const created = await scansApi.uploadZipScan(
          selectedAssetId,
          zipFile,
          selectedMethods,
          ({ loaded, total, percent }) => {
            const elapsedSec = Math.max((Date.now() - startedAt) / 1000, 0.2);
            const speed = loaded / (1024 * 1024) / elapsedSec;
            setUploadState({
              percent,
              loadedMb: (loaded / (1024 * 1024)).toFixed(1),
              totalMb: (total / (1024 * 1024)).toFixed(1),
              speedMbps: speed.toFixed(1),
              stage: percent >= 100 ? 'unpacking' : 'uploading',
            });
          }
        );
        setZipFile(null);
        setUploadState(null);
        navigate(`/scans/${created.id}`);
      }
    } catch (err) {
      setUploadState(null);
      setLaunchError(extractApiError(err, 'Failed to launch scan.'));
    } finally {
      setLaunching(false);
    }
  };

  const handleLaunchWeb = async (e: FormEvent) => {
    e.preventDefault();
    setLaunchError(null);
    if (!selectedWebAssetId) {
      setLaunchError('Please select an authorised WEBSITE or API asset.');
      return;
    }
    setLaunching(true);
    try {
      const created = await scansApi.launchPassiveWeb(selectedWebAssetId);
      navigate(`/scans/${created.id}`);
    } catch (err) {
      setLaunchError(extractApiError(err, 'Failed to launch passive web assessment.'));
    } finally {
      setLaunching(false);
    }
  };

  const handleCancel = async (scanId: string) => {
    try {
      await scansApi.cancel(scanId);
      await load();
    } catch (err) {
      setError(extractApiError(err, 'Unable to cancel scan.'));
    }
  };

  if (loading) return <LoadingState message="Loading scanner engines and scan history..." />;
  if (error) return <ErrorState message={error} onRetry={() => void load()} />;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2 text-2xl font-bold text-white">
            <ScanSearch className="h-6 w-6 text-sky-400" aria-hidden="true" />
            Source, Secrets, SCA &amp; Web Scans
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Scan any branch directly from an HTTPS Git repository or upload a `.zip` archive. Untrusted code is never executed;
            discovered secrets are redacted before storage.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-surface px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
        >
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          Refresh
        </button>
      </div>

      <section className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
        {scanners.map((sc) => (
          <div key={sc.toolName} className="rounded-xl border border-slate-800 bg-surface p-4">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-xs font-semibold text-white">{sc.toolName}</span>
              <span
                className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                  sc.available ? 'bg-emerald-950/60 text-emerald-300' : 'bg-slate-800 text-slate-400'
                }`}
              >
                {sc.available ? 'READY' : 'UNAVAILABLE'}
              </span>
            </div>
            <p className="mt-1.5 text-[11px] text-slate-400">{sc.availabilityNote}</p>
          </div>
        ))}
      </section>

      {canMutateProjects && (
        <div className="grid gap-4 lg:grid-cols-2">
          <form
            onSubmit={(e) => void handleLaunch(e)}
            className="space-y-4 rounded-xl border border-slate-800 bg-surface p-6"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="flex items-center gap-2 text-base font-semibold text-white">
                {sourceMode === 'GIT' ? (
                  <GitBranch className="h-4 w-4 text-sky-400" aria-hidden="true" />
                ) : (
                  <Upload className="h-4 w-4 text-sky-400" aria-hidden="true" />
                )}
                Launch Source Scan
              </h2>
              <div className="inline-flex rounded-lg border border-slate-700 bg-slatebg p-0.5 text-xs">
                <button
                  type="button"
                  onClick={() => setSourceMode('GIT')}
                  className={`rounded-md px-2.5 py-1 font-medium transition ${
                    sourceMode === 'GIT' ? 'bg-sky-500 text-slate-950' : 'text-slate-300 hover:text-white'
                  }`}
                >
                  Git Branch
                </button>
                <button
                  type="button"
                  onClick={() => setSourceMode('ZIP')}
                  className={`rounded-md px-2.5 py-1 font-medium transition ${
                    sourceMode === 'ZIP' ? 'bg-sky-500 text-slate-950' : 'text-slate-300 hover:text-white'
                  }`}
                >
                  Upload ZIP
                </button>
              </div>
            </div>

            {launchError && (
              <div role="alert" className="rounded-lg border border-rose-800/70 bg-rose-950/40 px-3 py-2 text-sm text-rose-200">
                {launchError}
              </div>
            )}

            <div className="grid gap-3">
              <div>
                <label htmlFor="scan-asset" className="mb-1 block text-xs font-medium text-slate-300">
                  Target Asset *
                </label>
                <select
                  id="scan-asset"
                  value={selectedAssetId}
                  onChange={(e) => handleSelectAsset(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-2 text-sm text-white"
                >
                  <option value="">Select a source/module asset...</option>
                  {assets.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.projectName} / {a.name} ({a.authorisationStatus})
                    </option>
                  ))}
                </select>
              </div>

              {sourceMode === 'GIT' ? (
                <>
                  <div>
                    <label htmlFor="scan-repo-url" className="mb-1 block text-xs font-medium text-slate-300">
                      HTTPS Git Repository URL *
                    </label>
                    <div className="flex gap-2">
                      <input
                        id="scan-repo-url"
                        type="url"
                        value={repoUrl}
                        onChange={(e) => setRepoUrl(e.target.value)}
                        placeholder="https://github.com/org/repo.git"
                        className="flex-1 rounded-lg border border-slate-700 bg-slatebg px-3 py-2 text-sm text-white placeholder-slate-500"
                      />
                      <button
                        type="button"
                        onClick={() => void handleLoadBranches()}
                        disabled={loadingBranches || !repoUrl.trim()}
                        className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-500/10 px-3 py-2 text-xs font-semibold text-sky-300 hover:bg-sky-500/20 disabled:opacity-50"
                      >
                        <GitBranch className="h-3.5 w-3.5" aria-hidden="true" />
                        {loadingBranches ? 'Loading...' : 'Load Branches'}
                      </button>
                    </div>
                  </div>

                  <div>
                    <label htmlFor="scan-branch" className="mb-1 block text-xs font-medium text-slate-300">
                      Branch *
                    </label>
                    {branches.length > 0 ? (
                      <select
                        id="scan-branch"
                        value={selectedBranch}
                        onChange={(e) => setSelectedBranch(e.target.value)}
                        className="w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-2 text-sm text-white"
                      >
                        {branches.map((b) => (
                          <option key={b} value={b}>{b}</option>
                        ))}
                      </select>
                    ) : (
                      <input
                        id="scan-branch"
                        type="text"
                        value={selectedBranch}
                        onChange={(e) => setSelectedBranch(e.target.value)}
                        placeholder="Click 'Load Branches' or type branch (e.g. main)"
                        className="w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-2 text-sm text-white placeholder-slate-500"
                      />
                    )}
                    <p className="mt-1 text-[11px] text-slate-500">
                      {scanGitHistory
                        ? 'Full single-branch clone so Gitleaks can scan commit history for deleted secrets (.git removed afterward).'
                        : 'Shallow single-branch clone (--depth 1), SSRF-guarded, .git stripped before scanning, workspace deleted after finish.'}
                    </p>
                    <label className="mt-2 inline-flex cursor-pointer items-center gap-2 text-xs text-slate-300">
                      <input
                        type="checkbox"
                        checked={scanGitHistory}
                        onChange={(e) => setScanGitHistory(e.target.checked)}
                        className="rounded border-slate-600"
                      />
                      Scan Git commit history for deleted secrets (Gitleaks)
                    </label>
                  </div>
                </>
              ) : (
                <div>
                  <label htmlFor="scan-zip" className="mb-1 block text-xs font-medium text-slate-300">
                    Source Archive (.zip, max 500 MB) *
                  </label>
                  <input
                    id="scan-zip"
                    type="file"
                    accept=".zip"
                    onChange={(e) => setZipFile(e.target.files?.[0] ?? null)}
                    className="w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-1.5 text-sm text-slate-200"
                  />
                  {uploadState && (
                    <div className="mt-3 rounded-lg border border-sky-800/60 bg-sky-950/25 p-3">
                      <AnimatedProgressBar
                        percent={uploadState.percent}
                        label={
                          uploadState.stage === 'unpacking'
                            ? 'Upload complete — unpacking & starting isolated scanners...'
                            : 'Uploading source archive...'
                        }
                        sublabel={`${uploadState.loadedMb} / ${uploadState.totalMb} MB · ${uploadState.speedMbps} MB/s`}
                        tone={uploadState.stage === 'unpacking' ? 'emerald' : 'sky'}
                        active
                      />
                    </div>
                  )}
                </div>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap gap-2">
                {SOURCE_METHODS.map((m) => (
                  <button
                    key={m}
                    type="button"
                    onClick={() => toggleMethod(m)}
                    className={`rounded border px-2.5 py-1 text-xs font-medium ${
                      selectedMethods.includes(m)
                        ? 'border-sky-500 bg-sky-500/20 text-sky-200'
                        : 'border-slate-700 bg-slatebg text-slate-400'
                    }`}
                  >
                    {m}
                  </button>
                ))}
              </div>
              <button
                type="submit"
                disabled={launching || selectedMethods.length === 0}
                className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-60"
              >
                <Play className="h-4 w-4" aria-hidden="true" />
                {launching ? 'Launching...' : sourceMode === 'GIT' ? 'Scan Branch' : 'Start ZIP Scan'}
              </button>
            </div>
          </form>

          <form
            onSubmit={(e) => void handleLaunchWeb(e)}
            className="flex flex-col justify-between space-y-4 rounded-xl border border-slate-800 bg-surface p-6"
          >
            <div className="space-y-3">
              <h2 className="flex items-center gap-2 text-base font-semibold text-white">
                <ScanSearch className="h-4 w-4 text-emerald-400" aria-hidden="true" />
                Launch Passive Web / Staging Assessment
              </h2>
              <p className="text-xs text-slate-400">
                Safe read-only GET checks for HTTPS/TLS, security headers, cookies (values redacted), CORS,
                info disclosure, and rate-limit header observations. Every redirect hop is revalidated by the
                SSRF guard. Active tests are disabled.
              </p>
              <div>
                <label htmlFor="scan-web-asset" className="mb-1 block text-xs font-medium text-slate-300">
                  Website / API Asset *
                </label>
                <select
                  id="scan-web-asset"
                  value={selectedWebAssetId}
                  onChange={(e) => setSelectedWebAssetId(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-2 text-sm text-white"
                >
                  <option value="">Select a WEBSITE or API asset...</option>
                  {webAssets.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.projectName} / {a.name} ({a.authorisationStatus})
                    </option>
                  ))}
                </select>
              </div>
            </div>
            <div className="flex justify-end">
              <button
                type="submit"
                disabled={launching || !selectedWebAssetId}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-60"
              >
                <Play className="h-4 w-4" aria-hidden="true" />
                {launching ? 'Launching...' : 'Start Passive Web Check'}
              </button>
            </div>
          </form>
        </div>
      )}

      <div className="overflow-x-auto rounded-xl border border-slate-800 bg-surface">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-800 text-xs uppercase text-slate-400">
            <tr>
              <th className="px-4 py-3">Asset</th>
              <th className="px-4 py-3">Source / Branch</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Findings</th>
              <th className="px-4 py-3">Created</th>
              <th className="px-4 py-3 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {scans.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-10 text-center text-sm text-slate-400">
                  No scans launched yet. Select a Git branch or upload a ZIP archive above.
                </td>
              </tr>
            ) : (
              scans.map((scan) => (
                <tr key={scan.id} className="text-slate-300">
                  <td className="px-4 py-3">
                    <Link to={`/scans/${scan.id}`} className="font-medium text-sky-300 hover:underline">
                      {scan.projectName} / {scan.assetName}
                    </Link>
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-slate-400">
                    {scan.sourceKind === 'GIT_BRANCH' && (
                      <span className="mr-1.5 rounded bg-sky-950/60 px-1.5 py-0.5 text-[10px] font-semibold text-sky-300">
                        GIT
                      </span>
                    )}
                    {scan.sourceLabel}
                  </td>
                  <td className="px-4 py-3">
                    <div className="min-w-[140px] space-y-1.5">
                      <span className={`inline-flex items-center gap-1.5 rounded px-2 py-0.5 text-xs font-semibold ${statusBadge(scan.status)}`}>
                        {(scan.status === 'QUEUED' || scan.status === 'RUNNING') && (
                          <span className="h-1.5 w-1.5 rounded-full bg-sky-300 cg-glow-pulse" aria-hidden="true" />
                        )}
                        {scan.status}
                      </span>
                      {(scan.status === 'QUEUED' || scan.status === 'RUNNING') && (() => {
                        const prog = computeScanProgress(scan);
                        return (
                          <AnimatedProgressBar
                            percent={prog.percent}
                            sublabel={`${prog.completedTools}/${prog.expectedTools.length}`}
                            label="Scanning"
                            tone="sky"
                            active
                            compact
                          />
                        );
                      })()}
                    </div>
                  </td>
                  <td className="px-4 py-3 text-xs">
                    {scan.totalFindings} (C:{scan.criticalCount} H:{scan.highCount} M:{scan.mediumCount})
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-400">
                    {new Date(scan.createdAt).toLocaleString()}
                  </td>
                  <td className="px-4 py-3 text-right">
                    {(scan.status === 'QUEUED' || scan.status === 'RUNNING') && (
                      <button
                        type="button"
                        onClick={() => void handleCancel(scan.id)}
                        className="inline-flex items-center gap-1 rounded border border-rose-800/70 px-2 py-1 text-xs text-rose-200 hover:bg-rose-950/60"
                      >
                        <XCircle className="h-3.5 w-3.5" aria-hidden="true" />
                        Cancel
                      </button>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
