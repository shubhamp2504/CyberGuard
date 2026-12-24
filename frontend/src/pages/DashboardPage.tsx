import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ClipboardList,
  Clock,
  FileText,
  FolderGit2,
  Radar,
  RefreshCw,
  Route as RouteIcon,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  ShieldEllipsis,
  TrendingUp,
} from 'lucide-react';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { extractApiError } from '../api/client';
import { dashboardApi } from '../api/dashboard';
import { scansApi } from '../api/scans';
import { threatIntelApi } from '../api/threatIntel';
import { useAuth } from '../auth/AuthContext';
import {
  AnimatedProgressBar,
  RadialPostureGauge,
  computeScanProgress,
} from '../components/ScanProgressBar';
import { ErrorState, LoadingState } from '../components/StateViews';
import type {
  DashboardSummary,
  FindingSeverity,
  HealthResponse,
  ScanJob,
  ScanStatus,
  ThreatIntelSummary,
} from '../types';

const SEVERITY_META: Record<
  FindingSeverity,
  { label: string; color: string; badge: string; bar: string }
> = {
  CRITICAL: {
    label: 'Critical',
    color: '#f43f5e',
    badge: 'border-rose-800/80 bg-rose-950/70 text-rose-300',
    bar: 'bg-rose-500',
  },
  HIGH: {
    label: 'High',
    color: '#f97316',
    badge: 'border-orange-800/80 bg-orange-950/70 text-orange-300',
    bar: 'bg-orange-500',
  },
  MEDIUM: {
    label: 'Medium',
    color: '#f59e0b',
    badge: 'border-amber-800/80 bg-amber-950/70 text-amber-300',
    bar: 'bg-amber-400',
  },
  LOW: {
    label: 'Low',
    color: '#38bdf8',
    badge: 'border-sky-800/80 bg-sky-950/70 text-sky-300',
    bar: 'bg-sky-400',
  },
  INFORMATIONAL: {
    label: 'Info',
    color: '#94a3b8',
    badge: 'border-slate-700 bg-slate-800 text-slate-300',
    bar: 'bg-slate-400',
  },
};

const SCAN_STATUS_BADGE: Record<ScanStatus, string> = {
  COMPLETED: 'border-emerald-800/70 bg-emerald-950/60 text-emerald-300',
  PARTIAL: 'border-amber-800/70 bg-amber-950/60 text-amber-300',
  RUNNING: 'border-sky-800/70 bg-sky-950/60 text-sky-300',
  QUEUED: 'border-slate-700 bg-slate-800 text-slate-300',
  FAILED: 'border-rose-800/70 bg-rose-950/60 text-rose-300',
  CANCELLED: 'border-slate-700 bg-slate-800 text-slate-400',
};

const STATUS_LABEL: Record<string, { label: string; color: string }> = {
  OPEN: { label: 'Open', color: 'bg-amber-400' },
  IN_PROGRESS: { label: 'In Progress', color: 'bg-sky-400' },
  REOPENED: { label: 'Reopened', color: 'bg-orange-400' },
  FIXED: { label: 'Fixed', color: 'bg-emerald-400' },
  FALSE_POSITIVE: { label: 'False Positive', color: 'bg-slate-500' },
  ACCEPTED_RISK: { label: 'Accepted Risk', color: 'bg-indigo-400' },
};

function formatCategory(raw: string): string {
  return raw
    .split('_')
    .map((part) => (part.length <= 4 ? part : part[0] + part.slice(1).toLowerCase()))
    .join(' ');
}

function formatTimestamp(iso: string | null): string {
  if (!iso) return '—';
  const date = new Date(iso);
  return date.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function percent(part: number, total: number): number {
  if (total <= 0) return 0;
  return Math.round((part / total) * 100);
}

const VECTOR_STATUS_BADGE = {
  EXPOSED: 'border-rose-800/80 bg-rose-950/70 text-rose-300',
  REVIEW: 'border-amber-800/70 bg-amber-950/60 text-amber-300',
  CLEAR: 'border-emerald-800/70 bg-emerald-950/60 text-emerald-300',
} as const;

export function DashboardPage() {
  const { user, canMutateProjects, canViewAudit, isAdmin } = useAuth();
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [threatSummary, setThreatSummary] = useState<ThreatIntelSummary | null>(null);
  const [activeScans, setActiveScans] = useState<ScanJob[]>([]);
  const [syncingKev, setSyncingKev] = useState(false);
  const [kevError, setKevError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async (isManualRefresh = false) => {
    if (isManualRefresh) {
      setRefreshing(true);
    } else {
      setLoading(true);
    }
    setError(null);
    try {
      const [s, h, t, scanPage] = await Promise.all([
        dashboardApi.summary(),
        dashboardApi.health().catch(() => null),
        threatIntelApi.summary().catch(() => null),
        scansApi.list(0, 10).catch(() => null),
      ]);
      setSummary(s);
      setHealth(h);
      setThreatSummary(t);
      if (scanPage) {
        setActiveScans(
          scanPage.items.filter((sc) => sc.status === 'QUEUED' || sc.status === 'RUNNING')
        );
      }
      setLastUpdated(new Date());
    } catch (err) {
      setError(extractApiError(err, 'Failed to load dashboard summary.'));
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  const handleQuickKevSync = async () => {
    setSyncingKev(true);
    setKevError(null);
    try {
      await threatIntelApi.sync();
      const updated = await threatIntelApi.summary();
      setThreatSummary(updated);
    } catch (err) {
      setKevError(extractApiError(err, 'Could not sync CISA KEV feed.'));
    } finally {
      setSyncingKev(false);
    }
  };

  useEffect(() => {
    void load(false);
  }, [load]);

  useEffect(() => {
    if (activeScans.length === 0) return;
    const timer = window.setInterval(() => {
      void scansApi
        .list(0, 10)
        .then((page) => {
          const running = page.items.filter((sc) => sc.status === 'QUEUED' || sc.status === 'RUNNING');
          setActiveScans(running);
          if (running.length === 0) {
            void load(true);
          }
        })
        .catch(() => {});
    }, 2000);
    return () => window.clearInterval(timer);
  }, [activeScans.length, load]);

  const severityRows = useMemo(() => {
    if (!summary) return [];
    const map = new Map(summary.findingsBySeverity.map((m) => [m.severity, m.count]));
    return (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL'] as FindingSeverity[]).map(
      (sev) => ({
        severity: sev,
        name: SEVERITY_META[sev].label,
        count: map.get(sev) ?? 0,
        color: SEVERITY_META[sev].color,
      }),
    );
  }, [summary]);

  const nonZeroSeverity = useMemo(
    () => severityRows.filter((item) => item.count > 0),
    [severityRows],
  );

  const categoryChartData = useMemo(
    () =>
      (summary?.findingsByCategory ?? []).map((item) => ({
        name: formatCategory(item.category),
        rawCategory: item.category,
        count: item.count,
      })),
    [summary],
  );

  if (loading) {
    return <LoadingState message="Loading security posture dashboard..." />;
  }
  if (error || !summary) {
    return (
      <ErrorState
        message={error ?? 'Dashboard data unavailable.'}
        onRetry={() => void load(false)}
      />
    );
  }

  const criticalCount = severityRows.find((r) => r.severity === 'CRITICAL')?.count ?? 0;
  const highCount = severityRows.find((r) => r.severity === 'HIGH')?.count ?? 0;
  const overdueSlaCount = summary.overdueSlaFindings ?? 0;
  const avgMttrDays = summary.avgMttrDays ?? null;
  const trendData = (summary.trend30Days ?? []).map((pt) => ({
    ...pt,
    label: pt.date.slice(5),
  }));
  const authCoveragePct = percent(summary.authorisedAssets, summary.totalAssets);
  const remediationPct = percent(summary.fixedFindings, summary.totalFindings);
  const declaredPct = percent(summary.declaredAuthEndpoints, summary.totalEndpoints);
  const anonPct = percent(summary.anonEndpoints, summary.totalEndpoints);
  const missingPct = percent(summary.missingAuthEndpoints, summary.totalEndpoints);

  const dbStatus = health?.components?.db?.status ?? health?.status ?? 'UNKNOWN';
  const redisStatus = health?.components?.redis?.status ?? 'UNKNOWN';
  const allServicesUp =
    health?.status === 'UP' && dbStatus === 'UP' && redisStatus === 'UP';

  const quickActions = [
    {
      to: '/projects',
      label: 'Projects & Assets',
      description: 'Register targets & record approvals',
      icon: FolderGit2,
      accent: 'text-sky-300',
    },
    {
      to: '/scans',
      label: 'Launch Scan',
      description: 'Source ZIP or passive web check',
      icon: ScanSearch,
      accent: 'text-indigo-300',
    },
    {
      to: '/endpoints',
      label: 'Endpoint Inventory',
      description: 'Inspect OpenAPI & Spring MVC routes',
      icon: RouteIcon,
      accent: 'text-emerald-300',
    },
    {
      to: '/reports',
      label: 'Reports & Export',
      description: 'Download redacted PDF or CSV',
      icon: FileText,
      accent: 'text-amber-300',
    },
    ...(canViewAudit
      ? [
          {
            to: '/allowlist',
            label: 'Staging Allowlist',
            description: 'Manage internal web target grants',
            icon: ShieldEllipsis,
            accent: 'text-cyan-300',
          },
          {
            to: '/audit-events',
            label: 'Audit Log',
            description: 'Review immutable security events',
            icon: ClipboardList,
            accent: 'text-slate-300',
          },
        ]
      : []),
  ];

  return (
    <div className="space-y-6 cg-fade-up">
      {/* Executive Hero Command Card with Animated Radial Gauges */}
      <div className="cg-hero-mesh rounded-2xl border border-slate-800/90 bg-surface p-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2.5">
              <h1 className="text-2xl font-bold tracking-tight text-white">
                Security Posture Overview
              </h1>
              <span className="inline-flex items-center gap-1.5 rounded-full border border-sky-500/30 bg-sky-950/60 px-2.5 py-0.5 text-[11px] font-medium text-sky-300">
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-400 cg-glow-pulse" aria-hidden="true" />
                {summary.scopeLabel}
              </span>
            </div>
            <p className="mt-1 text-sm text-slate-400">
              Welcome back, <span className="font-medium text-slate-200">{user?.fullName}</span>.
              Live posture gauges and threat metrics synced directly from PostgreSQL
              {lastUpdated ? ` · Updated ${lastUpdated.toLocaleTimeString()}` : ''}.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void load(true)}
              disabled={refreshing}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slatebg/80 px-3 py-2 text-xs font-medium text-slate-200 transition hover:border-slate-500 hover:bg-surfacealt disabled:opacity-60"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`} aria-hidden="true" />
              Refresh
            </button>
            <Link
              to="/reports"
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slatebg/80 px-3 py-2 text-xs font-medium text-slate-200 transition hover:border-slate-500 hover:bg-surfacealt"
            >
              <FileText className="h-3.5 w-3.5" aria-hidden="true" />
              Export Reports
            </Link>
            {canMutateProjects && (
              <Link
                to="/scans"
                className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3.5 py-2 text-xs font-semibold text-slate-950 transition hover:bg-sky-400"
              >
                <ScanSearch className="h-3.5 w-3.5" aria-hidden="true" />
                Run Assessment
              </Link>
            )}
          </div>
        </div>

        {/* Animated Radial Posture Gauges */}
        <div className="mt-6 grid gap-6 border-t border-slate-800/70 pt-5 sm:grid-cols-3">
          <RadialPostureGauge
            value={authCoveragePct}
            label="Asset Authorisation"
            caption={`${summary.authorisedAssets} of ${summary.totalAssets} approved`}
            color="#34d399"
          />
          <RadialPostureGauge
            value={declaredPct}
            label="Protected Endpoints"
            caption={`${summary.declaredAuthEndpoints.toLocaleString()} of ${summary.totalEndpoints.toLocaleString()} routes`}
            color="#38bdf8"
          />
          <RadialPostureGauge
            value={remediationPct}
            label="Remediation Progress"
            caption={`${summary.fixedFindings} of ${summary.totalFindings} fixed`}
            color={remediationPct >= 75 ? '#34d399' : remediationPct >= 30 ? '#f59e0b' : '#f43f5e'}
          />
        </div>
      </div>

      {/* Live Active Scans Monitor */}
      {activeScans.length > 0 && (
        <section
          aria-label="Active scan progress"
          className="space-y-3 rounded-xl border border-sky-700/70 bg-sky-950/25 p-4"
        >
          <div className="flex items-center justify-between gap-2">
            <p className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-sky-200">
              <span className="h-2 w-2 rounded-full bg-sky-400 cg-glow-pulse" aria-hidden="true" />
              Live Assessments In Progress ({activeScans.length})
            </p>
            <Link to="/scans" className="text-xs font-medium text-sky-300 hover:underline">
              Open Scan Center →
            </Link>
          </div>
          {activeScans.map((scan) => {
            const prog = computeScanProgress(scan);
            return (
              <Link
                key={scan.id}
                to={`/scans/${scan.id}`}
                className="block rounded-lg border border-sky-800/60 bg-slatebg/70 p-3 transition hover:border-sky-500"
              >
                <AnimatedProgressBar
                  percent={prog.percent}
                  label={`${scan.projectName} / ${scan.assetName} — ${prog.stageLabel}`}
                  sublabel={`${prog.completedTools}/${prog.expectedTools.length} engines`}
                  tone="sky"
                  active
                />
              </Link>
            );
          })}
        </section>
      )}

      {/* Critical Attention Banner */}
      {criticalCount > 0 && (
        <div
          role="region"
          aria-label="Critical security alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-800/70 bg-rose-950/35 px-4 py-3"
        >
          <div className="flex items-center gap-3">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-rose-500/20 text-rose-300">
              <AlertTriangle className="h-4 w-4" aria-hidden="true" />
            </div>
            <p className="text-sm text-rose-100">
              <strong className="font-semibold text-rose-200">
                {criticalCount} critical {criticalCount === 1 ? 'finding requires' : 'findings require'} immediate attention
              </strong>
              {highCount > 0 ? ` — plus ${highCount} high severity open issues across your authorised assets.` : '.'}
            </p>
          </div>
          <Link
            to="/findings?severity=CRITICAL"
            className="inline-flex items-center gap-1 rounded-lg border border-rose-700/80 bg-rose-900/50 px-3 py-1.5 text-xs font-semibold text-rose-100 transition hover:bg-rose-800/70"
          >
            Triage Critical
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </Link>
        </div>
      )}

      {/* Overdue SLA Alert Banner */}
      {overdueSlaCount > 0 && (
        <div
          role="region"
          aria-label="Overdue SLA alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-700/70 bg-amber-950/30 px-4 py-3"
        >
          <div className="flex items-center gap-3">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-amber-500/20 text-amber-300">
              <Clock className="h-4 w-4" aria-hidden="true" />
            </div>
            <p className="text-sm text-amber-100">
              <strong className="font-semibold text-amber-200">
                {overdueSlaCount} open {overdueSlaCount === 1 ? 'finding is' : 'findings are'} past SLA target
              </strong>
              {' '}— remediation SLA is 7d Critical · 30d High · 90d Medium · 180d Low (or task due date).
            </p>
          </div>
          <Link
            to="/findings?status=OPEN"
            className="inline-flex items-center gap-1 rounded-lg border border-amber-700/80 bg-amber-900/50 px-3 py-1.5 text-xs font-semibold text-amber-100 transition hover:bg-amber-800/70"
          >
            Review Overdue
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </Link>
        </div>
      )}

      {/* KPI Strip */}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-5">
        <div className="cg-card-hover relative overflow-hidden rounded-xl border border-slate-800/90 bg-surface p-4">
          <div className="h-0.5 w-full bg-gradient-to-r from-sky-500 to-sky-400/20" aria-hidden="true" />
          <div className="mt-3 flex items-center justify-between">
            <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Projects
            </p>
            <FolderGit2 className="h-4 w-4 text-sky-400" aria-hidden="true" />
          </div>
          <p className="mt-2 text-3xl font-bold tabular-nums text-white">{summary.totalProjects}</p>
          <p className="mt-1.5 text-xs text-slate-400">
            <Link to="/projects" className="text-sky-400 hover:underline">
              Manage workspace →
            </Link>
          </p>
        </div>

        <div className="cg-card-hover relative overflow-hidden rounded-xl border border-slate-800/90 bg-surface p-4">
          <div className="h-0.5 w-full bg-gradient-to-r from-emerald-500 to-emerald-400/20" aria-hidden="true" />
          <div className="mt-3 flex items-center justify-between">
            <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Authorised Assets
            </p>
            <ShieldCheck className="h-4 w-4 text-emerald-400" aria-hidden="true" />
          </div>
          <p className="mt-2 flex items-baseline gap-1.5 text-3xl font-bold tabular-nums text-white">
            <span>{summary.authorisedAssets}</span>
            <span className="text-sm font-medium text-slate-500">/ {summary.totalAssets}</span>
          </p>
          <div className="mt-2 flex items-center gap-2">
            <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-slate-800">
              <div
                className="h-1.5 rounded-full bg-gradient-to-r from-emerald-500 to-teal-300 transition-all duration-700"
                style={{ width: `${authCoveragePct}%` }}
              />
            </div>
            <span className="text-[11px] font-medium tabular-nums text-emerald-300">
              {authCoveragePct}%
            </span>
          </div>
        </div>

        <div className="cg-card-hover relative overflow-hidden rounded-xl border border-slate-800/90 bg-surface p-4">
          <div className="h-0.5 w-full bg-gradient-to-r from-rose-500 to-amber-400/20" aria-hidden="true" />
          <div className="mt-3 flex items-center justify-between">
            <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Open Findings
            </p>
            <ShieldAlert className="h-4 w-4 text-rose-400" aria-hidden="true" />
          </div>
          <p className="mt-2 text-3xl font-bold tabular-nums text-white">{summary.openFindings}</p>
          <p className="mt-1.5 text-xs tabular-nums text-slate-400">
            <span className="font-semibold text-rose-300">{criticalCount}</span> critical ·{' '}
            <span className="font-semibold text-orange-300">{highCount}</span> high
          </p>
        </div>

        <div className="cg-card-hover relative overflow-hidden rounded-xl border border-slate-800/90 bg-surface p-4">
          <div className="h-0.5 w-full bg-gradient-to-r from-indigo-500 to-indigo-400/20" aria-hidden="true" />
          <div className="mt-3 flex items-center justify-between">
            <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Endpoint Surface
            </p>
            <RouteIcon className="h-4 w-4 text-indigo-400" aria-hidden="true" />
          </div>
          <p className="mt-2 text-3xl font-bold tabular-nums text-white">
            {summary.totalEndpoints.toLocaleString()}
          </p>
          <p className="mt-1.5 text-xs tabular-nums text-slate-400">
            <span className="text-amber-300">{summary.anonEndpoints}</span> anon ·{' '}
            <span className="text-sky-300">{summary.bolaReviewEndpoints}</span> BOLA review
          </p>
        </div>

        <div className="cg-card-hover relative overflow-hidden rounded-xl border border-slate-800/90 bg-surface p-4">
          <div className="h-0.5 w-full bg-gradient-to-r from-cyan-500 to-cyan-400/20" aria-hidden="true" />
          <div className="mt-3 flex items-center justify-between">
            <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Scans & Fixes
            </p>
            <Activity className="h-4 w-4 text-cyan-400" aria-hidden="true" />
          </div>
          <p className="mt-2 text-3xl font-bold tabular-nums text-white">{summary.completedScans}</p>
          <p className="mt-1.5 text-xs tabular-nums text-slate-400">
            <span className="font-semibold text-emerald-300">{remediationPct}%</span> remediated (
            {summary.fixedFindings}/{summary.totalFindings})
          </p>
        </div>
      </div>

      {/* Analytics Row */}
      <div className="grid gap-4 lg:grid-cols-12">
        {/* Severity Donut + Legend */}
        <section className="rounded-xl border border-slate-800/90 bg-surface p-5 lg:col-span-5">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-white">Open Findings by Severity</h2>
              <p className="text-xs text-slate-400">No fabricated CVSS — click any tier to triage</p>
            </div>
            <Link to="/findings" className="text-xs font-medium text-sky-400 hover:underline">
              View all →
            </Link>
          </div>

          {summary.openFindings === 0 ? (
            <div className="mt-6 flex flex-col items-center justify-center rounded-lg border border-dashed border-slate-800 bg-slatebg/40 py-10 text-center">
              <CheckCircle2 className="h-8 w-8 text-emerald-400" aria-hidden="true" />
              <p className="mt-2 text-sm font-medium text-white">No open findings</p>
              <p className="mt-0.5 text-xs text-slate-400">
                Run a source or passive web scan to populate risk metrics.
              </p>
            </div>
          ) : (
            <div className="mt-4 grid items-center gap-4 sm:grid-cols-2">
              <figure className="relative h-52 min-w-0">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={nonZeroSeverity}
                      dataKey="count"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={56}
                      outerRadius={82}
                      paddingAngle={2}
                      stroke="#111827"
                      strokeWidth={2}
                    >
                      {nonZeroSeverity.map((entry) => (
                        <Cell key={entry.severity} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0f172a',
                        borderColor: '#334155',
                        borderRadius: '0.5rem',
                        color: '#f8fafc',
                        fontSize: '12px',
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
                <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                  <span className="text-2xl font-bold tabular-nums text-white">
                    {summary.openFindings}
                  </span>
                  <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                    Open
                  </span>
                </div>
                <figcaption className="visually-hidden">
                  Distribution of {summary.openFindings} open findings across severity levels.
                </figcaption>
              </figure>

              <ul className="space-y-2">
                {severityRows.map((row) => (
                  <li key={row.severity}>
                    <Link
                      to={`/findings?severity=${row.severity}`}
                      className="flex items-center justify-between rounded-lg border border-slate-800/80 bg-slatebg/50 px-3 py-1.5 text-xs transition hover:border-slate-700 hover:bg-surfacealt"
                    >
                      <span className="flex items-center gap-2 text-slate-200">
                        <span
                          className="h-2.5 w-2.5 shrink-0 rounded-full"
                          style={{ backgroundColor: row.color }}
                          aria-hidden="true"
                        />
                        {row.name}
                      </span>
                      <span className="flex items-center gap-2 tabular-nums">
                        <span className="font-semibold text-white">{row.count}</span>
                        <span className="w-8 text-right text-slate-500">
                          {percent(row.count, summary.openFindings)}%
                        </span>
                      </span>
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>

        {/* Category Horizontal Bar Chart */}
        <section className="rounded-xl border border-slate-800/90 bg-surface p-5 lg:col-span-7">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-white">Exposure by Category</h2>
              <p className="text-xs text-slate-400">
                Top open issue domains across scanned code, configs, and dependencies
              </p>
            </div>
            <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] font-medium tabular-nums text-slate-300">
              {categoryChartData.length} categories
            </span>
          </div>

          {categoryChartData.length === 0 ? (
            <div className="mt-6 flex flex-col items-center justify-center rounded-lg border border-dashed border-slate-800 bg-slatebg/40 py-10 text-center">
              <ShieldCheck className="h-8 w-8 text-slate-500" aria-hidden="true" />
              <p className="mt-2 text-sm font-medium text-slate-200">No category data yet</p>
              <p className="mt-0.5 text-xs text-slate-400">
                Findings grouped by SAST, Secrets, Config, and SCA will appear here.
              </p>
            </div>
          ) : (
            <figure className="mt-4 h-56 min-w-0">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={categoryChartData}
                  layout="vertical"
                  margin={{ top: 4, right: 20, bottom: 4, left: 8 }}
                >
                  <XAxis type="number" stroke="#64748b" fontSize={11} allowDecimals={false} />
                  <YAxis
                    type="category"
                    dataKey="name"
                    width={126}
                    stroke="#94a3b8"
                    fontSize={11}
                    tickLine={false}
                  />
                  <Tooltip
                    cursor={{ fill: 'rgba(148, 163, 184, 0.08)' }}
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      borderColor: '#334155',
                      borderRadius: '0.5rem',
                      color: '#f8fafc',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="count" radius={[0, 4, 4, 0]} maxBarSize={24}>
                    {categoryChartData.map((_, idx) => {
                      const palette = ['#38bdf8', '#818cf8', '#f59e0b', '#34d399', '#f97316', '#94a3b8'];
                      return <Cell key={idx} fill={palette[idx % palette.length]} />;
                    })}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
              <figcaption className="visually-hidden">
                Open finding counts by category:{' '}
                {categoryChartData.map((c) => `${c.name} ${c.count}`).join(', ')}.
              </figcaption>
            </figure>
          )}
        </section>
      </div>

      {/* 30-Day Activity & MTTR Trend */}
      {trendData.length > 0 && (
        <section className="rounded-xl border border-slate-800/90 bg-surface p-5">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 className="flex items-center gap-2 text-base font-semibold text-white">
                <TrendingUp className="h-4 w-4 text-sky-400" aria-hidden="true" />
                30-Day Open vs Fixed Trend
              </h2>
              <p className="text-xs text-slate-400">
                Daily UTC counts of newly detected findings compared with findings marked FIXED
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1.5 rounded-full border border-slate-700 bg-slatebg/70 px-3 py-1 text-xs font-medium text-slate-200">
                <Clock className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
                MTTR:{' '}
                <strong className="tabular-nums text-white">
                  {avgMttrDays !== null ? `${avgMttrDays}d avg` : 'No fixes yet'}
                </strong>
              </span>
              <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-800/70 bg-amber-950/40 px-3 py-1 text-xs font-medium text-amber-200">
                SLA overdue:{' '}
                <strong className="tabular-nums">{overdueSlaCount}</strong>
              </span>
            </div>
          </div>

          <figure className="mt-4 h-52 min-w-0">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={trendData} margin={{ top: 8, right: 16, bottom: 0, left: -12 }}>
                <defs>
                  <linearGradient id="cgDetectedGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#f97316" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#f97316" stopOpacity={0.02} />
                  </linearGradient>
                  <linearGradient id="cgFixedGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#34d399" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#34d399" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis
                  dataKey="label"
                  stroke="#64748b"
                  fontSize={11}
                  minTickGap={24}
                  tickLine={false}
                />
                <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0f172a',
                    borderColor: '#334155',
                    borderRadius: '0.5rem',
                    color: '#f8fafc',
                    fontSize: '12px',
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="detected"
                  name="Detected"
                  stroke="#f97316"
                  strokeWidth={2}
                  fill="url(#cgDetectedGrad)"
                />
                <Area
                  type="monotone"
                  dataKey="fixed"
                  name="Fixed"
                  stroke="#34d399"
                  strokeWidth={2}
                  fill="url(#cgFixedGrad)"
                />
              </AreaChart>
            </ResponsiveContainer>
            <figcaption className="visually-hidden">
              30-day daily count of newly detected findings versus fixed findings.
            </figcaption>
          </figure>
        </section>
      )}

      {/* Attack-Vector Readiness & Active Exploited Threats */}
      <div className="grid gap-4 lg:grid-cols-12">
        <section className="rounded-xl border border-slate-800/90 bg-surface p-5 lg:col-span-7">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-white">Attack-Vector Readiness Matrix</h2>
              <p className="text-xs text-slate-400">
                100% local correlation of your live findings and endpoints against active attack techniques
              </p>
            </div>
            <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] font-medium tabular-nums text-slate-300">
              {summary.attackVectors.filter((v) => v.status === 'EXPOSED').length} exposed
            </span>
          </div>

          <div className="mt-4 grid gap-2.5 sm:grid-cols-2">
            {summary.attackVectors.map((vec) => (
              <Link
                key={vec.id}
                to={vec.linkTo}
                className="group flex flex-col justify-between rounded-lg border border-slate-800/80 bg-slatebg/50 p-3 transition hover:border-slate-700 hover:bg-surfacealt"
              >
                <div className="flex items-start justify-between gap-2">
                  <p className="text-xs font-semibold text-white group-hover:text-sky-200">
                    {vec.name}
                  </p>
                  <span
                    className={`shrink-0 rounded border px-1.5 py-0.5 text-[10px] font-semibold ${VECTOR_STATUS_BADGE[vec.status]}`}
                  >
                    {vec.status}
                  </span>
                </div>
                <p className="mt-1 text-[11px] text-slate-400">{vec.description}</p>
                <p className="mt-2 text-[11px] tabular-nums text-slate-300">
                  {vec.findingCount > 0 && (
                    <span>
                      <strong className="text-white">{vec.findingCount}</strong> findings
                    </span>
                  )}
                  {vec.findingCount > 0 && vec.endpointCount > 0 && ' · '}
                  {vec.endpointCount > 0 && (
                    <span>
                      <strong className="text-white">{vec.endpointCount}</strong> endpoints
                    </span>
                  )}
                  {vec.findingCount === 0 && vec.endpointCount === 0 && (
                    <span className="text-emerald-300">No active signals</span>
                  )}
                </p>
              </Link>
            ))}
          </div>
        </section>

        <section className="rounded-xl border border-slate-800/90 bg-surface p-5 lg:col-span-5">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <h2 className="flex items-center gap-2 text-base font-semibold text-white">
                <Radar className="h-4 w-4 text-rose-400" aria-hidden="true" />
                Active Exploited Threats
              </h2>
              <p className="text-xs text-slate-400">
                CISA KEV feed cached locally ·{' '}
                {threatSummary?.catalogVersion ? `v${threatSummary.catalogVersion}` : 'not synced'}
              </p>
            </div>
            <div className="flex items-center gap-2">
              {isAdmin && (
                <button
                  type="button"
                  onClick={() => void handleQuickKevSync()}
                  disabled={syncingKev}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slatebg px-2.5 py-1 text-[11px] font-medium text-slate-200 transition hover:border-slate-600 disabled:opacity-60"
                >
                  <RefreshCw className={`h-3 w-3 ${syncingKev ? 'animate-spin' : ''}`} aria-hidden="true" />
                  {syncingKev ? 'Syncing' : 'Sync'}
                </button>
              )}
              <Link to="/threat-intel" className="text-xs font-medium text-sky-400 hover:underline">
                Watchlist →
              </Link>
            </div>
          </div>

          {kevError && (
            <p className="mt-3 rounded-lg border border-rose-800/70 bg-rose-950/40 px-3 py-2 text-[11px] text-rose-200">
              {kevError}
            </p>
          )}

          {!threatSummary || !threatSummary.synced ? (
            <div className="mt-4 rounded-lg border border-dashed border-slate-800 bg-slatebg/40 p-6 text-center">
              <p className="text-sm font-medium text-slate-200">CISA KEV not synced yet</p>
              <p className="mt-1 text-xs text-slate-400">
                {isAdmin
                  ? 'Click Sync to pull official actively exploited vulnerabilities and highlight matches for your Java/Spring/web stack.'
                  : 'An admin can sync the official CISA KEV catalog from Threat Intel.'}
              </p>
            </div>
          ) : (
            <div className="mt-4 space-y-3">
              <div className="grid grid-cols-3 gap-2 text-center">
                <div className="rounded-lg border border-slate-800/80 bg-slatebg/60 p-2">
                  <p className="text-[10px] uppercase tracking-wider text-slate-400">Active KEVs</p>
                  <p className="mt-0.5 text-lg font-bold tabular-nums text-white">
                    {threatSummary.totalAdvisories.toLocaleString()}
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800/80 bg-slatebg/60 p-2">
                  <p className="text-[10px] uppercase tracking-wider text-slate-400">Stack Match</p>
                  <p className="mt-0.5 text-lg font-bold tabular-nums text-amber-300">
                    {threatSummary.stackMatchedCount.toLocaleString()}
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800/80 bg-slatebg/60 p-2">
                  <p className="text-[10px] uppercase tracking-wider text-slate-400">Ransomware</p>
                  <p className="mt-0.5 text-lg font-bold tabular-nums text-rose-300">
                    {threatSummary.ransomwareCount.toLocaleString()}
                  </p>
                </div>
              </div>

              <ul className="space-y-2">
                {threatSummary.recentStackMatches.slice(0, 4).map((adv) => (
                  <li key={adv.cveId}>
                    <Link
                      to="/threat-intel"
                      className="block rounded-lg border border-slate-800/80 bg-slatebg/50 px-3 py-2 text-xs transition hover:border-slate-700 hover:bg-surfacealt"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-sky-300">{adv.cveId}</span>
                        <span className="flex flex-wrap gap-1">
                          {adv.knownRansomwareUse && (
                            <span className="rounded bg-rose-950/70 px-1.5 py-0.5 text-[9px] font-semibold text-rose-300">
                              RANSOMWARE
                            </span>
                          )}
                          {adv.stackMatches.slice(0, 2).map((tag) => (
                            <span
                              key={tag}
                              className="rounded bg-amber-950/60 px-1.5 py-0.5 text-[9px] font-semibold text-amber-300"
                            >
                              {tag}
                            </span>
                          ))}
                        </span>
                      </div>
                      <p className="mt-1 truncate font-medium text-slate-200">
                        {adv.vulnerabilityName}
                      </p>
                      <p className="text-[11px] text-slate-500">
                        {adv.vendorProject} · Added {adv.dateAdded ?? '—'}
                      </p>
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>
      </div>

      {/* Priority Findings & Posture Breakdown */}
      <div className="grid gap-4 lg:grid-cols-12">
        <section className="min-w-0 rounded-xl border border-slate-800/90 bg-surface p-5 lg:col-span-8">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-white">Priority Open Findings</h2>
              <p className="text-xs text-slate-400">
                Highest-severity active issues awaiting triage or remediation (evidence redacted)
              </p>
            </div>
            <Link to="/remediation" className="text-xs font-medium text-sky-400 hover:underline">
              Remediation Board →
            </Link>
          </div>

          {summary.priorityFindings.length === 0 ? (
            <p className="mt-4 rounded-lg border border-dashed border-slate-800 bg-slatebg/40 p-6 text-center text-xs text-slate-400">
              No open priority findings found.
            </p>
          ) : (
            <div className="mt-4 overflow-x-auto">
              <table className="w-full min-w-[600px] border-collapse text-left text-xs">
                <caption className="visually-hidden">Top priority open security findings</caption>
                <thead>
                  <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                    <th scope="col" className="pb-2.5 pr-3 font-semibold">
                      Severity
                    </th>
                    <th scope="col" className="pb-2.5 pr-3 font-semibold">
                      Finding & Location
                    </th>
                    <th scope="col" className="pb-2.5 pr-3 font-semibold">
                      Asset
                    </th>
                    <th scope="col" className="pb-2.5 text-right font-semibold">
                      Action
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {summary.priorityFindings.map((f) => {
                    const meta = SEVERITY_META[f.severity];
                    return (
                      <tr key={f.id} className="transition hover:bg-slatebg/60">
                        <td className="py-2.5 pr-3 align-top">
                          <span
                            className={`inline-flex rounded border px-1.5 py-0.5 text-[10px] font-semibold tracking-wide ${meta.badge}`}
                          >
                            {meta.label.toUpperCase()}
                          </span>
                        </td>
                        <td className="min-w-0 py-2.5 pr-3 align-top">
                          <p className="font-medium text-slate-100">{f.title}</p>
                          <p className="mt-0.5 truncate font-mono text-[11px] text-slate-400">
                            {f.ruleId}
                            {f.filePath ? ` · ${f.filePath}${f.lineNumber ? `:${f.lineNumber}` : ''}` : ''}
                          </p>
                        </td>
                        <td className="py-2.5 pr-3 align-top text-slate-300">
                          <p className="font-medium">{f.assetName}</p>
                          <p className="text-[11px] text-slate-500">{f.projectName}</p>
                        </td>
                        <td className="py-2.5 text-right align-top">
                          <Link
                            to={`/findings?severity=${f.severity}`}
                            className="inline-flex items-center gap-1 whitespace-nowrap font-medium text-sky-400 hover:text-sky-300"
                          >
                            Inspect
                            <ArrowRight className="h-3 w-3" aria-hidden="true" />
                          </Link>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* Endpoint Posture + Finding Status */}
        <section className="flex flex-col gap-4 lg:col-span-4">
          <div className="rounded-xl border border-slate-800/90 bg-surface p-5">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-base font-semibold text-white">Endpoint Auth Posture</h2>
              <Link to="/endpoints" className="text-xs font-medium text-sky-400 hover:underline">
                Explore →
              </Link>
            </div>
            <p className="mt-0.5 text-xs text-slate-400">
              {summary.totalEndpoints.toLocaleString()} discovered routes cross-checked with auth rules
            </p>

            <div className="mt-4 space-y-3 text-xs">
              <div>
                <div className="mb-1 flex justify-between">
                  <span className="text-slate-300">Auth Declared</span>
                  <span className="tabular-nums font-medium text-white">
                    {summary.declaredAuthEndpoints.toLocaleString()} ({declaredPct}%)
                  </span>
                </div>
                <div className="h-2 rounded-full bg-slate-800">
                  <div
                    className="h-2 rounded-full bg-emerald-400"
                    style={{ width: `${declaredPct}%` }}
                  />
                </div>
              </div>

              <div>
                <div className="mb-1 flex justify-between">
                  <span className="text-slate-300">Anonymous / Public</span>
                  <span className="tabular-nums font-medium text-amber-300">
                    {summary.anonEndpoints.toLocaleString()} ({anonPct}%)
                  </span>
                </div>
                <div className="h-2 rounded-full bg-slate-800">
                  <div
                    className="h-2 rounded-full bg-amber-400"
                    style={{ width: `${anonPct}%` }}
                  />
                </div>
              </div>

              <div>
                <div className="mb-1 flex justify-between">
                  <span className="text-slate-300">Missing Auth Rule</span>
                  <span className="tabular-nums font-medium text-rose-300">
                    {summary.missingAuthEndpoints.toLocaleString()} ({missingPct}%)
                  </span>
                </div>
                <div className="h-2 rounded-full bg-slate-800">
                  <div
                    className="h-2 rounded-full bg-rose-400"
                    style={{ width: `${missingPct}%` }}
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-2 pt-1">
                <div className="rounded-lg border border-slate-800/80 bg-slatebg/60 p-2.5">
                  <p className="text-[10px] uppercase tracking-wider text-slate-400">BOLA Review</p>
                  <p className="mt-0.5 text-lg font-bold tabular-nums text-sky-300">
                    {summary.bolaReviewEndpoints}
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800/80 bg-slatebg/60 p-2.5">
                  <p className="text-[10px] uppercase tracking-wider text-slate-400">HDIV Exempt</p>
                  <p className="mt-0.5 text-lg font-bold tabular-nums text-amber-300">
                    {summary.hdivExemptionEndpoints}
                  </p>
                </div>
              </div>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800/90 bg-surface p-5">
            <h2 className="text-base font-semibold text-white">Finding Lifecycle</h2>
            <p className="mt-0.5 text-xs text-slate-400">
              {summary.totalFindings} deduplicated records across visible assets
            </p>
            <ul className="mt-3 space-y-2 text-xs">
              {summary.findingsByStatus
                .filter((st) => st.count > 0 || st.status === 'OPEN' || st.status === 'FIXED')
                .map((st) => {
                  const meta = STATUS_LABEL[st.status] ?? { label: st.status, color: 'bg-slate-400' };
                  return (
                    <li key={st.status}>
                      <Link
                        to={`/findings?status=${st.status}`}
                        className="flex items-center justify-between rounded-lg bg-slatebg/50 px-2.5 py-1.5 transition hover:bg-surfacealt"
                      >
                        <span className="flex items-center gap-2 text-slate-300">
                          <span className={`h-2 w-2 rounded-full ${meta.color}`} aria-hidden="true" />
                          {meta.label}
                        </span>
                        <span className="font-semibold tabular-nums text-white">{st.count}</span>
                      </Link>
                    </li>
                  );
                })}
            </ul>
          </div>
        </section>
      </div>

      {/* Operations Row */}
      <div className="grid gap-4 lg:grid-cols-12">
        {/* Recent Scans */}
        <section className="rounded-xl border border-slate-800/90 bg-surface p-5 lg:col-span-7">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-white">Recent Assessments</h2>
              <p className="text-xs text-slate-400">Latest source archive and passive web scans</p>
            </div>
            <Link to="/scans" className="text-xs font-medium text-sky-400 hover:underline">
              All scans →
            </Link>
          </div>

          {summary.recentScans.length === 0 ? (
            <div className="mt-4 rounded-lg border border-dashed border-slate-800 bg-slatebg/40 p-6 text-center">
              <p className="text-sm font-medium text-slate-200">No scans executed yet</p>
              <p className="mt-1 text-xs text-slate-400">
                Create a project, authorise an asset, and launch your first scan.
              </p>
            </div>
          ) : (
            <ul className="mt-4 space-y-2">
              {summary.recentScans.map((scan) => (
                <li key={scan.id}>
                  <Link
                    to={`/scans/${scan.id}`}
                    className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800/80 bg-slatebg/50 px-3.5 py-2.5 text-xs transition hover:border-slate-700 hover:bg-surfacealt"
                  >
                    <div className="min-w-0">
                      <p className="font-semibold text-white">
                        {scan.assetName}{' '}
                        <span className="font-normal text-slate-400">· {scan.projectName}</span>
                      </p>
                      <p className="mt-0.5 text-[11px] text-slate-400">
                        {scan.scanProfile} · {formatTimestamp(scan.finishedAt ?? scan.createdAt)}
                      </p>
                    </div>
                    <div className="flex items-center gap-2.5">
                      <span className="tabular-nums text-slate-300">
                        <strong className="text-white">{scan.totalFindings}</strong> findings
                      </span>
                      <span
                        className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${SCAN_STATUS_BADGE[scan.status]}`}
                      >
                        {scan.status}
                      </span>
                    </div>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </section>

        {/* Platform Health & Quick Actions */}
        <section className="flex flex-col gap-4 lg:col-span-5">
          <div className="rounded-xl border border-slate-800/90 bg-surface p-5">
            <div className="flex items-center justify-between gap-2">
              <div>
                <h2 className="text-base font-semibold text-white">Platform Health</h2>
                <p className="text-xs text-slate-400">Live Spring Boot Actuator status</p>
              </div>
              <span
                className={`rounded-full border px-2.5 py-0.5 text-[10px] font-semibold ${
                  allServicesUp
                    ? 'border-emerald-800/70 bg-emerald-950/60 text-emerald-300'
                    : 'border-amber-800/70 bg-amber-950/60 text-amber-300'
                }`}
              >
                {allServicesUp ? 'ALL SYSTEMS UP' : 'CHECK STATUS'}
              </span>
            </div>

            <div className="mt-3 grid grid-cols-3 gap-2">
              {[
                { name: 'API', status: health?.status ?? 'UNKNOWN' },
                { name: 'PostgreSQL', status: dbStatus },
                { name: 'Redis', status: redisStatus },
              ].map((svc) => (
                <div
                  key={svc.name}
                  className="rounded-lg border border-slate-800/80 bg-slatebg/60 px-2.5 py-2 text-center"
                >
                  <p className="text-[11px] text-slate-400">{svc.name}</p>
                  <p
                    className={`mt-1 flex items-center justify-center gap-1.5 text-xs font-semibold ${
                      svc.status === 'UP' ? 'text-emerald-300' : 'text-amber-300'
                    }`}
                  >
                    <span
                      className={`h-2 w-2 rounded-full ${
                        svc.status === 'UP' ? 'bg-emerald-400' : 'bg-amber-400'
                      }`}
                      aria-hidden="true"
                    />
                    {svc.status}
                  </p>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-xl border border-slate-800/90 bg-surface p-5">
            <h2 className="text-base font-semibold text-white">Quick Actions</h2>
            <div className="mt-3 grid gap-2 sm:grid-cols-2">
              {quickActions.map((action) => (
                <Link
                  key={action.to}
                  to={action.to}
                  className="group flex items-start gap-2.5 rounded-lg border border-slate-800/80 bg-slatebg/50 p-2.5 transition hover:border-slate-700 hover:bg-surfacealt"
                >
                  <action.icon
                    className={`mt-0.5 h-4 w-4 shrink-0 ${action.accent}`}
                    aria-hidden="true"
                  />
                  <div className="min-w-0">
                    <p className="text-xs font-semibold text-white group-hover:text-sky-200">
                      {action.label}
                    </p>
                    <p className="text-[11px] text-slate-400">{action.description}</p>
                  </div>
                </Link>
              ))}
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
