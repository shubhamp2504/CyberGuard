import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  Gauge,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { FormEvent, useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { extractApiError } from '../api/client';
import { projectsApi } from '../api/projects';
import { releaseGateApi } from '../api/releaseGate';
import { useAuth } from '../auth/AuthContext';
import { ErrorState, LoadingState } from '../components/StateViews';
import type { Project, ReleaseGateReport } from '../types';

const VERDICT_META = {
  GO: {
    label: 'GO — Ready for Production',
    classes: 'border-emerald-700/80 bg-emerald-950/35 text-emerald-100',
    badge: 'bg-emerald-500 text-slate-950',
    icon: ShieldCheck,
  },
  CONDITIONAL_GO: {
    label: 'CONDITIONAL GO — Review Warnings',
    classes: 'border-amber-700/80 bg-amber-950/30 text-amber-100',
    badge: 'bg-amber-400 text-slate-950',
    icon: AlertTriangle,
  },
  NO_GO: {
    label: 'NO-GO — Blockers Open',
    classes: 'border-rose-700/80 bg-rose-950/35 text-rose-100',
    badge: 'bg-rose-500 text-white',
    icon: XCircle,
  },
} as const;

const CHECK_BADGE = {
  PASS: 'border-emerald-700/80 bg-emerald-950/60 text-emerald-300',
  WARN: 'border-amber-700/80 bg-amber-950/60 text-amber-300',
  FAIL: 'border-rose-800/80 bg-rose-950/60 text-rose-300',
} as const;

export function ReleaseGatePage() {
  const { canMutateProjects } = useAuth();
  const [projects, setProjects] = useState<Project[]>([]);
  const [selectedProjectId, setSelectedProjectId] = useState('');
  const [report, setReport] = useState<ReleaseGateReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [sonarKey, setSonarKey] = useState('');
  const [sonarToken, setSonarToken] = useState('');
  const [syncing, setSyncing] = useState(false);
  const [syncNotice, setSyncNotice] = useState<{ ok: boolean; text: string } | null>(null);

  const loadReport = useCallback(async (projectId: string) => {
    if (!projectId) return;
    setLoading(true);
    setError(null);
    try {
      const r = await releaseGateApi.evaluate(projectId);
      setReport(r);
      if (r.sonarSnapshot?.sonarProjectKey) {
        setSonarKey(r.sonarSnapshot.sonarProjectKey);
      }
    } catch (err) {
      setError(extractApiError(err, 'Failed to evaluate release gate.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void projectsApi
      .list('', 0, 100)
      .then((page) => {
        setProjects(page.items);
        if (page.items.length > 0) {
          setSelectedProjectId(page.items[0].id);
        } else {
          setLoading(false);
        }
      })
      .catch((err) => {
        setError(extractApiError(err, 'Unable to load projects.'));
        setLoading(false);
      });
  }, []);

  useEffect(() => {
    if (selectedProjectId) {
      void loadReport(selectedProjectId);
    }
  }, [selectedProjectId, loadReport]);

  const handleSonarSync = async (e: FormEvent) => {
    e.preventDefault();
    if (!selectedProjectId || !sonarKey.trim()) return;
    setSyncing(true);
    setSyncNotice(null);
    try {
      const updated = await releaseGateApi.syncSonarQube(selectedProjectId, sonarKey.trim(), sonarToken);
      setReport(updated);
      setSonarToken(''); // Never keep token in React state after submit.
      setSyncNotice({
        ok: true,
        text: `Synced SonarQube Quality Gate (${updated.sonarSnapshot?.qualityGateStatus ?? 'OK'}). ${updated.sonarSnapshot?.message ?? ''}`,
      });
    } catch (err) {
      setSyncNotice({ ok: false, text: extractApiError(err, 'SonarQube sync failed.') });
    } finally {
      setSyncing(false);
    }
  };

  if (loading && !report) return <LoadingState message="Evaluating pre-production release gate..." />;
  if (error) return <ErrorState message={error} onRetry={() => void loadReport(selectedProjectId)} />;

  const verdictMeta = report ? VERDICT_META[report.verdict] : null;
  const VerdictIcon = verdictMeta?.icon ?? Gauge;
  const snap = report?.sonarSnapshot ?? null;

  return (
    <div className="space-y-6 cg-fade-up">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2 text-2xl font-bold tracking-tight text-white">
            <Gauge className="h-6 w-6 text-sky-400" aria-hidden="true" />
            Pre-Production Release Gate
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Unified GO / NO-GO checklist combining CyberGuard security findings, CISA KEV exploits, secrets, API authz, SLA, license risk, and SonarQube Quality Gate.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Select project"
            value={selectedProjectId}
            onChange={(e) => setSelectedProjectId(e.target.value)}
            className="rounded-lg border border-slate-700 bg-surface px-3 py-2 text-xs text-white"
          >
            {projects.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name} ({p.environmentType})
              </option>
            ))}
          </select>
          <button
            type="button"
            disabled={!selectedProjectId || loading}
            onClick={() => void loadReport(selectedProjectId)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slatebg px-3 py-2 text-xs font-medium text-slate-200 hover:border-slate-500 disabled:opacity-60"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            Re-evaluate
          </button>
        </div>
      </div>

      {projects.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-800 bg-surface p-8 text-center text-sm text-slate-400">
          Create a project and run a scan to evaluate the release gate.
        </div>
      ) : report && verdictMeta && (
        <>
          {/* Verdict Banner */}
          <div className={`flex flex-wrap items-center justify-between gap-4 rounded-2xl border p-5 ${verdictMeta.classes}`}>
            <div className="flex items-center gap-3.5">
              <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-black/25">
                <VerdictIcon className="h-6 w-6" aria-hidden="true" />
              </div>
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <span className={`rounded-full px-2.5 py-0.5 text-[11px] font-bold tracking-wide ${verdictMeta.badge}`}>
                    {report.verdict.replace('_', ' ')}
                  </span>
                  <span className="text-sm font-semibold">{report.projectName}</span>
                </div>
                <p className="mt-1 text-base font-bold">{verdictMeta.label}</p>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-3 text-xs tabular-nums">
              <span className="rounded-lg border border-emerald-700/60 bg-black/25 px-3 py-1.5">
                <strong className="text-emerald-300">{report.passCount}</strong> Pass
              </span>
              <span className="rounded-lg border border-amber-700/60 bg-black/25 px-3 py-1.5">
                <strong className="text-amber-300">{report.warnCount}</strong> Warn
              </span>
              <span className="rounded-lg border border-rose-700/60 bg-black/25 px-3 py-1.5">
                <strong className="text-rose-300">{report.failCount}</strong> Fail
              </span>
            </div>
          </div>

          {/* SonarQube Connector Card */}
          <section className="rounded-xl border border-slate-800/90 bg-surface p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h2 className="text-base font-semibold text-white">SonarQube Quality Gate Connector</h2>
                <p className="text-xs text-slate-400">
                  Server: <span className="font-mono text-slate-300">{report.sonarDefaultBaseUrl}</span> ·{' '}
                  {report.sonarServerTokenConfigured
                    ? 'Server env token configured'
                    : 'Supply a one-time token (never stored in DB)'}
                </p>
              </div>
              {snap && (
                <a
                  href={snap.dashboardUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 rounded-lg border border-sky-700/70 bg-sky-950/40 px-3 py-1.5 text-xs font-medium text-sky-200 hover:bg-sky-900/50"
                >
                  Open in SonarQube
                  <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
                </a>
              )}
            </div>

            {canMutateProjects && (
              <form onSubmit={(e) => void handleSonarSync(e)} className="mt-4 flex flex-wrap items-end gap-3 text-xs">
                <label className="flex flex-col gap-1">
                  <span className="text-slate-400">SonarQube Project Key</span>
                  <input
                    type="text"
                    required
                    value={sonarKey}
                    onChange={(e) => setSonarKey(e.target.value)}
                    placeholder="e.g. egovernance_epfo_..."
                    className="w-80 max-w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-1.5 font-mono text-white placeholder-slate-500"
                  />
                </label>
                <label className="flex flex-col gap-1">
                  <span className="text-slate-400">
                    Token {report.sonarServerTokenConfigured ? '(optional override)' : '(one-time, squ_ preferred)'}
                  </span>
                  <input
                    type="password"
                    autoComplete="off"
                    value={sonarToken}
                    onChange={(e) => setSonarToken(e.target.value)}
                    placeholder="squ_... or sqp_..."
                    className="w-60 max-w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-1.5 font-mono text-white placeholder-slate-500"
                  />
                </label>
                <button
                  type="submit"
                  disabled={syncing || !sonarKey.trim()}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3.5 py-2 text-xs font-semibold text-slate-950 transition hover:bg-sky-400 disabled:opacity-50"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${syncing ? 'animate-spin' : ''}`} aria-hidden="true" />
                  {syncing ? 'Syncing...' : 'Sync SonarQube'}
                </button>
              </form>
            )}

            {syncNotice && (
              <p
                role={syncNotice.ok ? 'status' : 'alert'}
                className={`mt-3 rounded-lg border px-3 py-2 text-xs ${
                  syncNotice.ok
                    ? 'border-emerald-800/70 bg-emerald-950/35 text-emerald-200'
                    : 'border-rose-800/70 bg-rose-950/35 text-rose-200'
                }`}
              >
                {syncNotice.text}
              </p>
            )}

            {snap && (
              <div className="mt-4 space-y-3 border-t border-slate-800 pt-4">
                <div className="grid gap-2.5 sm:grid-cols-3 lg:grid-cols-6">
                  <div className="rounded-lg border border-slate-800 bg-slatebg/60 p-2.5 text-center">
                    <p className="text-[10px] uppercase tracking-wider text-slate-400">Quality Gate</p>
                    <p className={`mt-1 text-base font-bold ${snap.qualityGateStatus === 'OK' ? 'text-emerald-300' : snap.qualityGateStatus === 'ERROR' ? 'text-rose-300' : 'text-amber-300'}`}>
                      {snap.qualityGateStatus}
                    </p>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-slatebg/60 p-2.5 text-center">
                    <p className="text-[10px] uppercase tracking-wider text-slate-400">Bugs</p>
                    <p className="mt-1 text-base font-bold tabular-nums text-white">{snap.bugs ?? '—'}</p>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-slatebg/60 p-2.5 text-center">
                    <p className="text-[10px] uppercase tracking-wider text-slate-400">Vulns</p>
                    <p className="mt-1 text-base font-bold tabular-nums text-rose-300">{snap.vulnerabilities ?? '—'}</p>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-slatebg/60 p-2.5 text-center">
                    <p className="text-[10px] uppercase tracking-wider text-slate-400">Hotspots</p>
                    <p className="mt-1 text-base font-bold tabular-nums text-amber-300">{snap.securityHotspots ?? '—'}</p>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-slatebg/60 p-2.5 text-center">
                    <p className="text-[10px] uppercase tracking-wider text-slate-400">Coverage</p>
                    <p className="mt-1 text-base font-bold tabular-nums text-sky-300">
                      {snap.coverage !== null ? `${snap.coverage}%` : '—'}
                    </p>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-slatebg/60 p-2.5 text-center">
                    <p className="text-[10px] uppercase tracking-wider text-slate-400">Duplication</p>
                    <p className="mt-1 text-base font-bold tabular-nums text-slate-200">
                      {snap.duplicatedLinesDensity !== null ? `${snap.duplicatedLinesDensity}%` : '—'}
                    </p>
                  </div>
                </div>
                {!snap.measuresAvailable && (
                  <p className="flex items-center gap-2 rounded-lg border border-amber-800/60 bg-amber-950/25 px-3 py-2 text-[11px] text-amber-200">
                    <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden="true" />
                    {snap.message}
                  </p>
                )}
                {snap.conditions.length > 0 && (
                  <div className="flex flex-wrap gap-1.5">
                    {snap.conditions.map((c) => (
                      <span
                        key={c.metricKey}
                        className={`rounded border px-2 py-0.5 font-mono text-[10px] ${
                          c.status === 'OK'
                            ? 'border-emerald-800/60 bg-emerald-950/40 text-emerald-300'
                            : 'border-rose-800/70 bg-rose-950/40 text-rose-300'
                        }`}
                      >
                        {c.metricKey}: {c.actualValue} ({c.status})
                      </span>
                    ))}
                  </div>
                )}
              </div>
            )}
          </section>

          {/* Checklist Table */}
          <section className="overflow-x-auto rounded-xl border border-slate-800/90 bg-surface">
            <table className="w-full min-w-[700px] border-collapse text-left text-xs">
              <caption className="visually-hidden">Pre-production release gate checks</caption>
              <thead>
                <tr className="border-b border-slate-800 bg-slatebg/50 text-[11px] uppercase tracking-wider text-slate-400">
                  <th scope="col" className="px-4 py-3 font-semibold">Status</th>
                  <th scope="col" className="px-4 py-3 font-semibold">Gate Check</th>
                  <th scope="col" className="px-4 py-3 font-semibold">Actual</th>
                  <th scope="col" className="px-4 py-3 font-semibold">Threshold</th>
                  <th scope="col" className="px-4 py-3 font-semibold">Details</th>
                  <th scope="col" className="px-4 py-3 text-right font-semibold">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {report.checks.map((check) => {
                  const isExternal = check.linkTo.startsWith('http');
                  return (
                    <tr key={check.id} className="transition hover:bg-slatebg/40">
                      <td className="px-4 py-3">
                        <span className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[10px] font-semibold ${CHECK_BADGE[check.status]}`}>
                          {check.status === 'PASS' && <CheckCircle2 className="h-3 w-3" aria-hidden="true" />}
                          {check.status}
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        <p className="font-semibold text-white">{check.title}</p>
                        <p className="text-[10px] uppercase tracking-wider text-slate-500">{check.category}</p>
                      </td>
                      <td className="px-4 py-3 font-mono font-semibold tabular-nums text-white">{check.actualValue}</td>
                      <td className="px-4 py-3 font-mono text-slate-400">{check.threshold}</td>
                      <td className="max-w-xs px-4 py-3 text-slate-300">{check.detail}</td>
                      <td className="px-4 py-3 text-right">
                        {isExternal ? (
                          <a
                            href={check.linkTo}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1 font-medium text-sky-400 hover:underline"
                          >
                            Open <ExternalLink className="h-3 w-3" aria-hidden="true" />
                          </a>
                        ) : (
                          <Link to={check.linkTo} className="font-medium text-sky-400 hover:underline">
                            View →
                          </Link>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </section>
        </>
      )}
    </div>
  );
}
