import { Activity, FolderGit2, ShieldAlert, ShieldCheck } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { extractApiError } from '../api/client';
import { dashboardApi } from '../api/dashboard';
import { useAuth } from '../auth/AuthContext';
import { ErrorState, LoadingState } from '../components/StateViews';
import type { DashboardSummary, HealthResponse } from '../types';

export function DashboardPage() {
  const { user, canMutateProjects } = useAuth();
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [s, h] = await Promise.all([
        dashboardApi.summary(),
        dashboardApi.health().catch(() => null),
      ]);
      setSummary(s);
      setHealth(h);
    } catch (err) {
      setError(extractApiError(err, 'Failed to load dashboard summary.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  if (loading) {
    return <LoadingState message="Loading security dashboard..." />;
  }
  if (error || !summary) {
    return <ErrorState message={error ?? 'Dashboard data unavailable.'} onRetry={() => void load()} />;
  }

  const cards = [
    {
      label: 'Projects',
      value: summary.totalProjects,
      hint: summary.scopeLabel,
      icon: FolderGit2,
      color: 'text-sky-400',
    },
    {
      label: 'Authorised Assets',
      value: summary.authorisedAssets,
      hint: 'Registration arrives in Phase 2',
      icon: ShieldCheck,
      color: 'text-emerald-400',
    },
    {
      label: 'Completed Scans',
      value: summary.completedScans,
      hint: 'Scanners land in Phase 3',
      icon: Activity,
      color: 'text-indigo-400',
    },
    {
      label: 'Open Findings',
      value: summary.openFindings,
      hint: 'No mock findings generated',
      icon: ShieldAlert,
      color: 'text-amber-400',
    },
  ];

  const dbStatus = health?.components?.db?.status ?? health?.status ?? 'UNKNOWN';
  const redisStatus = health?.components?.redis?.status ?? 'UNKNOWN';

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Welcome back, {user?.fullName}</h1>
          <p className="mt-1 text-sm text-slate-400">
            CyberGuard Phase 1 foundation is active. Metrics below reflect live database records only.
          </p>
        </div>
        {canMutateProjects && (
          <Link
            to="/projects"
            className="rounded-lg bg-sky-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-sky-400"
          >
            Manage Projects
          </Link>
        )}
      </div>

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {cards.map((card) => (
          <div key={card.label} className="rounded-xl border border-slate-800 bg-surface p-5">
            <div className="flex items-center justify-between">
              <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
                {card.label}
              </p>
              <card.icon className={`h-4 w-4 ${card.color}`} />
            </div>
            <p className="mt-3 text-3xl font-bold text-white">{card.value}</p>
            <p className="mt-1 text-xs text-slate-500">{card.hint}</p>
          </div>
        ))}
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <section className="rounded-xl border border-slate-800 bg-surface p-6">
          <h2 className="text-base font-semibold text-white">Platform Health</h2>
          <p className="mt-1 text-xs text-slate-400">Live status from Spring Boot Actuator</p>
          <div className="mt-4 space-y-2.5">
            {[
              { name: 'Backend API', status: health?.status ?? 'UNKNOWN' },
              { name: 'PostgreSQL', status: dbStatus },
              { name: 'Redis Queue Store', status: redisStatus },
            ].map((svc) => (
              <div
                key={svc.name}
                className="flex items-center justify-between rounded-lg border border-slate-800/80 bg-slatebg/60 px-3 py-2 text-sm"
              >
                <span className="text-slate-300">{svc.name}</span>
                <span
                  className={`rounded-full px-2 py-0.5 text-xs font-semibold ${
                    svc.status === 'UP'
                      ? 'bg-emerald-950/60 text-emerald-300'
                      : 'bg-amber-950/60 text-amber-300'
                  }`}
                >
                  {svc.status}
                </span>
              </div>
            ))}
          </div>
        </section>

        <section className="rounded-xl border border-slate-800 bg-surface p-6">
          <h2 className="text-base font-semibold text-white">Implementation Status</h2>
          <p className="mt-1 text-xs text-slate-400">Current build milestone</p>
          <ul className="mt-4 space-y-2 text-sm text-slate-300">
            {summary.phaseStatusNotes.map((note) => (
              <li key={note} className="rounded-lg border border-slate-800/80 bg-slatebg/60 px-3 py-2">
                {note}
              </li>
            ))}
          </ul>
        </section>
      </div>
    </div>
  );
}
