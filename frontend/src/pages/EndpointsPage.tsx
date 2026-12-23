import { FileCode2, Route as RouteIcon, Upload } from 'lucide-react';
import { FormEvent, useCallback, useEffect, useState } from 'react';
import { assetsApi } from '../api/assets';
import { extractApiError } from '../api/client';
import { endpointsApi } from '../api/endpoints';
import { projectsApi } from '../api/projects';
import { useAuth } from '../auth/AuthContext';
import { ErrorState, LoadingState } from '../components/StateViews';
import type {
  Asset,
  EndpointAuthStatus,
  EndpointEntry,
  EndpointImportResult,
  EndpointSourceKind,
  EndpointSummary,
} from '../types';

function authBadge(status: EndpointAuthStatus): string {
  switch (status) {
    case 'DECLARED':
      return 'bg-emerald-950/60 text-emerald-300';
    case 'ANON_OR_PUBLIC':
      return 'bg-amber-950/60 text-amber-300';
    case 'MISSING':
      return 'bg-rose-950/60 text-rose-300';
    default:
      return 'bg-slate-800 text-slate-300';
  }
}

export function EndpointsPage() {
  const { canMutateProjects } = useAuth();
  const [summary, setSummary] = useState<EndpointSummary | null>(null);
  const [endpoints, setEndpoints] = useState<EndpointEntry[]>([]);
  const [assets, setAssets] = useState<(Asset & { projectName: string })[]>([]);
  const [sourceFilter, setSourceFilter] = useState<EndpointSourceKind | ''>('');
  const [authFilter, setAuthFilter] = useState<EndpointAuthStatus | ''>('');
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [selectedAssetId, setSelectedAssetId] = useState('');
  const [openApiText, setOpenApiText] = useState('');
  const [routeZip, setRouteZip] = useState<File | null>(null);
  const [importMsg, setImportMsg] = useState<EndpointImportResult | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [sum, page, projPage] = await Promise.all([
        endpointsApi.summary(),
        endpointsApi.list({ sourceKind: sourceFilter, authStatus: authFilter, search }),
        projectsApi.list('', 0, 50),
      ]);
      setSummary(sum);
      setEndpoints(page.items);
      const lists = await Promise.all(
        projPage.items.map(async (p) => (await assetsApi.listByProject(p.id)).map((a) => ({ ...a, projectName: p.name })))
      );
      const flat = lists.flat();
      setAssets(flat);
      setSelectedAssetId((prev) => prev || flat[0]?.id || '');
    } catch (err) {
      setError(extractApiError(err, 'Unable to load endpoint inventory.'));
    } finally {
      setLoading(false);
    }
  }, [sourceFilter, authFilter, search]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleOpenApi = async (e: FormEvent) => {
    e.preventDefault();
    if (!selectedAssetId || !openApiText.trim()) return;
    setBusy(true);
    setError(null);
    setImportMsg(null);
    try {
      const res = await endpointsApi.importOpenApi(selectedAssetId, openApiText, 'pasted-openapi');
      setImportMsg(res);
      setOpenApiText('');
      await load();
    } catch (err) {
      setError(extractApiError(err, 'OpenAPI import failed.'));
    } finally {
      setBusy(false);
    }
  };

  const handleDiscover = async (e: FormEvent) => {
    e.preventDefault();
    if (!selectedAssetId || !routeZip) return;
    setBusy(true);
    setError(null);
    setImportMsg(null);
    try {
      const res = await endpointsApi.discoverRoutes(selectedAssetId, routeZip);
      setImportMsg(res);
      setRouteZip(null);
      await load();
    } catch (err) {
      setError(extractApiError(err, 'Route discovery failed.'));
    } finally {
      setBusy(false);
    }
  };

  if (loading && !summary) return <LoadingState message="Loading endpoint inventory..." />;
  if (error && !summary) return <ErrorState message={error} onRetry={() => void load()} />;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="flex items-center gap-2 text-2xl font-bold text-white">
          <RouteIcon className="h-6 w-6 text-sky-400" />
          Endpoint Inventory & API Review
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Import OpenAPI 3.x specs or discover routes directly from legacy Spring MVC source archives
          (cross-referenced with <code className="text-slate-300">shiro.xml</code> and{' '}
          <code className="text-slate-300">hdiv.xml</code>). Declarations do not prove runtime auth enforcement or
          BOLA/IDOR vulnerabilities.
        </p>
      </div>

      {summary && (
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
          {[
            { label: 'Total Endpoints', value: summary.totalEndpoints },
            { label: 'OpenAPI 3.x', value: summary.openApiCount },
            { label: 'Spring MVC Source', value: summary.springMvcCount },
            { label: 'Missing / Anon Auth', value: summary.missingAuthCount + summary.anonOrPublicCount },
            { label: 'BOLA Manual Checklist', value: summary.bolaReviewCount },
          ].map((c) => (
            <div key={c.label} className="rounded-xl border border-slate-800 bg-surface p-4">
              <p className="text-[11px] uppercase tracking-wider text-slate-400">{c.label}</p>
              <p className="mt-1 text-2xl font-bold text-white">{c.value}</p>
            </div>
          ))}
        </div>
      )}

      {error && (
        <div role="alert" className="rounded-lg border border-rose-800/70 bg-rose-950/40 px-3 py-2 text-sm text-rose-200">
          {error}
        </div>
      )}

      {importMsg && (
        <div className="rounded-lg border border-emerald-800/70 bg-emerald-950/30 px-4 py-3 text-xs text-emerald-200">
          <strong>{importMsg.sourceKind}:</strong> Discovered {importMsg.discoveredCount} endpoints (
          {importMsg.anonOrMissingAuthCount} anon/missing auth, {importMsg.bolaReviewCount} flagged for BOLA manual
          review).
          <ul className="mt-1 list-disc pl-5 text-emerald-200/80">
            {importMsg.notes.map((n, i) => (
              <li key={i}>{n}</li>
            ))}
          </ul>
        </div>
      )}

      {canMutateProjects && (
        <div className="grid gap-4 lg:grid-cols-2">
          <form onSubmit={(e) => void handleOpenApi(e)} className="space-y-3 rounded-xl border border-slate-800 bg-surface p-5">
            <h2 className="flex items-center gap-2 text-sm font-semibold text-white">
              <FileCode2 className="h-4 w-4 text-sky-400" />
              Import OpenAPI 3.x (JSON / YAML)
            </h2>
            <select
              aria-label="Target asset for import"
              value={selectedAssetId}
              onChange={(e) => setSelectedAssetId(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-1.5 text-xs text-white"
            >
              <option value="">Select asset...</option>
              {assets.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.projectName} / {a.name} ({a.assetType})
                </option>
              ))}
            </select>
            <textarea
              rows={4}
              value={openApiText}
              onChange={(e) => setOpenApiText(e.target.value)}
              placeholder="Paste OpenAPI 3.x YAML or JSON here..."
              className="w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-2 font-mono text-xs text-white"
            />
            <button
              type="submit"
              disabled={busy || !selectedAssetId || !openApiText.trim()}
              className="rounded-lg bg-sky-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-60"
            >
              Import Spec
            </button>
          </form>

          <form onSubmit={(e) => void handleDiscover(e)} className="space-y-3 rounded-xl border border-slate-800 bg-surface p-5">
            <h2 className="flex items-center gap-2 text-sm font-semibold text-white">
              <Upload className="h-4 w-4 text-emerald-400" />
              Discover Spring MVC Routes from ZIP
            </h2>
            <p className="text-xs text-slate-400">
              For legacy spec-less Java portals: extracts <code>@RequestMapping</code>, <code>@GetMapping</code>,{' '}
              <code>@PostMapping</code>, <code>@RestController</code>, and cross-references <code>shiro.xml</code>{' '}
              &amp; <code>hdiv.xml</code>.
            </p>
            <input
              type="file"
              accept=".zip"
              aria-label="Spring MVC source zip"
              onChange={(e) => setRouteZip(e.target.files?.[0] ?? null)}
              className="w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-1.5 text-xs text-slate-200"
            />
            <button
              type="submit"
              disabled={busy || !selectedAssetId || !routeZip}
              className="rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-60"
            >
              Discover Routes
            </button>
          </form>
        </div>
      )}

      <div className="flex flex-wrap gap-2">
        <input
          type="text"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Filter by path or controller..."
          className="rounded-lg border border-slate-700 bg-surface px-3 py-1.5 text-xs text-white"
        />
        <select
          aria-label="Filter by source"
          value={sourceFilter}
          onChange={(e) => setSourceFilter(e.target.value as EndpointSourceKind | '')}
          className="rounded-lg border border-slate-700 bg-surface px-3 py-1.5 text-xs text-white"
        >
          <option value="">All sources</option>
          <option value="OPENAPI_3">OPENAPI_3</option>
          <option value="SPRING_MVC_SOURCE">SPRING_MVC_SOURCE</option>
        </select>
        <select
          aria-label="Filter by auth status"
          value={authFilter}
          onChange={(e) => setAuthFilter(e.target.value as EndpointAuthStatus | '')}
          className="rounded-lg border border-slate-700 bg-surface px-3 py-1.5 text-xs text-white"
        >
          <option value="">All auth statuses</option>
          <option value="DECLARED">DECLARED</option>
          <option value="MISSING">MISSING</option>
          <option value="ANON_OR_PUBLIC">ANON_OR_PUBLIC</option>
        </select>
      </div>

      <div className="overflow-x-auto rounded-xl border border-slate-800 bg-surface">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 uppercase text-slate-400">
            <tr>
              <th className="px-4 py-3">Method</th>
              <th className="px-4 py-3">Path</th>
              <th className="px-4 py-3">Source</th>
              <th className="px-4 py-3">Auth Status</th>
              <th className="px-4 py-3">Review Flags</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {endpoints.length === 0 ? (
              <tr>
                <td colSpan={5} className="px-4 py-10 text-center text-sm text-slate-400">
                  No endpoints in inventory yet. Import an OpenAPI 3.x document or upload a Spring MVC source ZIP above.
                </td>
              </tr>
            ) : (
              endpoints.map((ep) => (
                <tr key={ep.id} className="text-slate-300">
                  <td className="whitespace-nowrap px-4 py-2.5 font-mono font-semibold text-sky-300">
                    {ep.httpMethod}
                  </td>
                  <td className="px-4 py-2.5">
                    <p className="font-mono text-white">{ep.path}</p>
                    <p className="text-[11px] text-slate-500">
                      {ep.assetName}
                      {ep.controllerClass ? ` · ${ep.controllerClass}` : ''}
                      {ep.handlerMethod ? `.${ep.handlerMethod}()` : ''} · {ep.responseMode}
                    </p>
                  </td>
                  <td className="whitespace-nowrap px-4 py-2.5 text-[11px] text-slate-400">{ep.sourceKind}</td>
                  <td className="whitespace-nowrap px-4 py-2.5">
                    <span className={`rounded px-2 py-0.5 font-semibold ${authBadge(ep.authStatus)}`}>
                      {ep.authStatus}
                    </span>
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="flex flex-wrap gap-1">
                      {ep.reviewFlags.length === 0 ? (
                        <span className="text-slate-600">—</span>
                      ) : (
                        ep.reviewFlags.map((flag) => (
                          <span key={flag} className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-amber-200">
                            {flag}
                          </span>
                        ))
                      )}
                    </div>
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
