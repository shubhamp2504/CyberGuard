import {
  CheckCircle2,
  Clock,
  ExternalLink,
  FileCode2,
  FolderOpen,
  Layers,
  List,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
  Users,
  Wrench,
  X,
} from 'lucide-react';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { assetsApi } from '../api/assets';
import { extractApiError } from '../api/client';
import { findingsApi } from '../api/findings';
import { projectsApi } from '../api/projects';
import { remediationApi } from '../api/remediation';
import { useAuth } from '../auth/AuthContext';
import { AutoPatchModal } from '../components/AutoPatchModal';
import { FindingRemediationDrawer } from '../components/FindingRemediationDrawer';
import { ErrorState, LoadingState } from '../components/StateViews';
import type {
  Asset,
  Finding,
  FindingSeverity,
  FindingStatus,
  Project,
  RemediationPriority,
  RemediationTask,
  User,
} from '../types';

const SEVERITIES: FindingSeverity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL'];
const SEVERITY_RANK: Record<FindingSeverity, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  INFORMATIONAL: 4,
};
const STATUSES: FindingStatus[] = [
  'OPEN',
  'IN_PROGRESS',
  'FIXED',
  'ACCEPTED_RISK',
  'FALSE_POSITIVE',
  'REOPENED',
];
const PRIORITIES: RemediationPriority[] = ['P1_CRITICAL', 'P2_HIGH', 'P3_MEDIUM', 'P4_LOW'];
const CATEGORIES = [
  'SECRETS',
  'SAST',
  'CONFIG_MISCONFIG',
  'SCA_DEPENDENCY',
  'LICENSE_RISK',
  'TRANSPORT_TLS',
  'WEB_HEADERS',
  'WEB_CORS',
  'INFO_DISCLOSURE',
  'API_OBSERVATION',
];

function severityBadge(s: FindingSeverity): string {
  switch (s) {
    case 'CRITICAL':
      return 'bg-rose-950/70 text-rose-300 border-rose-800/70';
    case 'HIGH':
      return 'bg-orange-950/70 text-orange-300 border-orange-800/70';
    case 'MEDIUM':
      return 'bg-amber-950/70 text-amber-300 border-amber-800/70';
    case 'LOW':
      return 'bg-sky-950/70 text-sky-300 border-sky-800/70';
    default:
      return 'bg-slate-800 text-slate-300 border-slate-700';
  }
}

type ViewMode = 'FILE' | 'RULE' | 'LIST';
type OwnershipChip = 'ALL' | 'MINE' | 'UNASSIGNED';

export function FindingsPage() {
  const { canMutateProjects } = useAuth();
  const [searchParams, setSearchParams] = useSearchParams();
  const initialSeverity = searchParams.get('severity');
  const initialStatus = searchParams.get('status');
  const initialCategory = searchParams.get('category') ?? '';
  const initialRule = searchParams.get('rule') ?? '';
  const initialProjectId = searchParams.get('projectId') ?? '';
  const initialAssetId = searchParams.get('assetId') ?? '';
  const initialPath = searchParams.get('path') ?? '';
  const initialMine = searchParams.get('assignedToMe') === 'true';

  const [findings, setFindings] = useState<Finding[]>([]);
  const [totalItems, setTotalItems] = useState(0);
  const [users, setUsers] = useState<User[]>([]);
  const [projects, setProjects] = useState<Project[]>([]);
  const [assets, setAssets] = useState<(Asset & { projectName: string })[]>([]);
  const [projectId, setProjectId] = useState<string>(initialProjectId);
  const [assetId, setAssetId] = useState<string>(initialAssetId);
  const [pathFilter, setPathFilter] = useState<string>(initialPath);
  const [severity, setSeverity] = useState<FindingSeverity | ''>(
    SEVERITIES.includes(initialSeverity as FindingSeverity) ? (initialSeverity as FindingSeverity) : '',
  );
  const [status, setStatus] = useState<FindingStatus | ''>(
    STATUSES.includes(initialStatus as FindingStatus) ? (initialStatus as FindingStatus) : '',
  );
  const [category, setCategory] = useState<string>(initialCategory);
  const [rule, setRule] = useState<string>(initialRule);
  const [ownershipChip, setOwnershipChip] = useState<OwnershipChip>(initialMine ? 'MINE' : 'ALL');
  const [viewMode, setViewMode] = useState<ViewMode>('FILE');
  const [openGroups, setOpenGroups] = useState<Set<string>>(new Set());

  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [bulkAssignee, setBulkAssignee] = useState('');
  const [bulkPriority, setBulkPriority] = useState<RemediationPriority>('P2_HIGH');
  const [bulkDueDate, setBulkDueDate] = useState('');
  const [bulkStatus, setBulkStatus] = useState<FindingStatus>('FALSE_POSITIVE');
  const [bulkBusy, setBulkBusy] = useState(false);
  const [bulkNotice, setBulkNotice] = useState<{ text: string; ok: boolean } | null>(null);
  const [patchModalOpen, setPatchModalOpen] = useState(false);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(null);

  useEffect(() => {
    if (!canMutateProjects) return;
    void remediationApi
      .assignableUsers()
      .then((list) => setUsers(list))
      .catch(() => {});
  }, [canMutateProjects]);

  useEffect(() => {
    void projectsApi
      .list('', 0, 100)
      .then(async (projPage) => {
        setProjects(projPage.items);
        const lists = await Promise.all(
          projPage.items.map(async (p) => {
            const list = await assetsApi.listByProject(p.id).catch(() => []);
            return list.map((a) => ({ ...a, projectName: p.name }));
          }),
        );
        setAssets(lists.flat());
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    const next = new URLSearchParams();
    if (projectId) next.set('projectId', projectId);
    if (assetId) next.set('assetId', assetId);
    if (pathFilter.trim()) next.set('path', pathFilter.trim());
    if (severity) next.set('severity', severity);
    if (status) next.set('status', status);
    if (category) next.set('category', category);
    if (rule.trim()) next.set('rule', rule.trim());
    if (ownershipChip === 'MINE') next.set('assignedToMe', 'true');
    setSearchParams(next, { replace: true });
  }, [projectId, assetId, pathFilter, severity, status, category, rule, ownershipChip, setSearchParams]);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const page = await findingsApi.list({
        projectId: projectId || undefined,
        assetId: assetId || undefined,
        path: pathFilter.trim() || undefined,
        severity,
        status,
        category: category || undefined,
        rule: rule.trim() || undefined,
        assignedToMe: ownershipChip === 'MINE',
        unassignedOnly: ownershipChip === 'UNASSIGNED',
        size: 200,
      });
      setFindings(page.items);
      setTotalItems(page.totalItems);
      setSelectedIds(new Set());
    } catch (err) {
      setError(extractApiError(err, 'Unable to load findings.'));
    } finally {
      setLoading(false);
    }
  }, [projectId, assetId, pathFilter, severity, status, category, rule, ownershipChip]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void load();
    }, rule || pathFilter ? 200 : 0);
    return () => window.clearTimeout(timer);
  }, [load, rule, pathFilter]);

  const groups = useMemo(() => {
    if (viewMode === 'LIST') return [];
    const map = new Map<string, Finding[]>();
    for (const f of findings) {
      const key =
        viewMode === 'FILE'
          ? f.filePath ?? '(No file path)'
          : `${f.ruleId} — ${f.title}`;
      const bucket = map.get(key) ?? [];
      bucket.push(f);
      map.set(key, bucket);
    }
    return Array.from(map.entries())
      .map(([key, items]) => {
        const sorted = [...items].sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]);
        const highest = sorted[0]?.severity ?? 'INFORMATIONAL';
        const lines = items
          .map((i) => i.lineNumber)
          .filter((n): n is number => n != null)
          .sort((a, b) => a - b);
        return { key, items: sorted, highest, lines };
      })
      .sort((a, b) => SEVERITY_RANK[a.highest] - SEVERITY_RANK[b.highest] || b.items.length - a.items.length);
  }, [findings, viewMode]);

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleSelectGroup = (items: Finding[]) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      const allSelected = items.every((i) => next.has(i.id));
      for (const i of items) {
        if (allSelected) next.delete(i.id);
        else next.add(i.id);
      }
      return next;
    });
  };

  const toggleGroupOpen = (key: string) => {
    setOpenGroups((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const selectAllVisible = () => {
    if (selectedIds.size === findings.length && findings.length > 0) {
      setSelectedIds(new Set());
    } else {
      setSelectedIds(new Set(findings.map((f) => f.id)));
    }
  };

  const handleStatusChange = async (findingId: string, nextStatus: FindingStatus) => {
    try {
      const updated = await findingsApi.updateStatus(findingId, nextStatus);
      setFindings((prev) => prev.map((f) => (f.id === findingId ? updated : f)));
    } catch (err) {
      setError(extractApiError(err, 'Unable to update finding status.'));
    }
  };

  const handleAssignedInline = (findingId: string, task: RemediationTask) => {
    setFindings((prev) =>
      prev.map((f) =>
        f.id === findingId
          ? {
              ...f,
              assigneeEmail: task.assigneeEmail,
              assignedPriority: task.priority,
              assignedDueDate: task.dueDate,
            }
          : f,
      ),
    );
  };

  const handleBulkAssign = async () => {
    if (selectedIds.size === 0) return;
    setBulkBusy(true);
    setBulkNotice(null);
    try {
      const res = await remediationApi.bulkAssign({
        findingIds: Array.from(selectedIds),
        assigneeEmail: bulkAssignee || undefined,
        priority: bulkPriority,
        dueDate: bulkDueDate || undefined,
      });
      setBulkNotice({
        text: `Assigned ${res.updatedCount} finding(s) to ${res.assigneeEmail ?? 'Unassigned'} (${res.priority}).`,
        ok: true,
      });
      await load();
    } catch (err) {
      setBulkNotice({ text: extractApiError(err, 'Bulk assignment failed.'), ok: false });
    } finally {
      setBulkBusy(false);
    }
  };

  const handleBulkStatus = async () => {
    if (selectedIds.size === 0) return;
    setBulkBusy(true);
    setBulkNotice(null);
    try {
      const res = await findingsApi.bulkUpdateStatus(Array.from(selectedIds), bulkStatus);
      setBulkNotice({
        text: `Updated ${res.updatedCount} finding(s) to ${res.status}.`,
        ok: true,
      });
      await load();
    } catch (err) {
      setBulkNotice({ text: extractApiError(err, 'Bulk status update failed.'), ok: false });
    } finally {
      setBulkBusy(false);
    }
  };

  const visibleAssets = useMemo(
    () => (projectId ? assets.filter((a) => a.projectId === projectId) : assets),
    [assets, projectId],
  );

  const hasFilters = Boolean(
    projectId || assetId || pathFilter.trim() || severity || status || category || rule.trim() || ownershipChip !== 'ALL',
  );
  const clearFilters = () => {
    setProjectId('');
    setAssetId('');
    setPathFilter('');
    setSeverity('');
    setStatus('');
    setCategory('');
    setRule('');
    setOwnershipChip('ALL');
  };

  const renderFindingCard = (f: Finding) => {
    const expanded = expandedId === f.id;
    const checked = selectedIds.has(f.id);
    const g = f.guidance;
    return (
      <div
        key={f.id}
        className={`rounded-xl border p-4 transition ${
          checked
            ? 'border-sky-500/70 bg-sky-950/15'
            : 'border-slate-800 bg-surface hover:border-slate-700'
        }`}
      >
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex min-w-0 flex-1 items-start gap-3">
            {canMutateProjects && (
              <input
                type="checkbox"
                aria-label={`Select ${f.title} at ${f.filePath ?? 'n/a'}${f.lineNumber ? `:${f.lineNumber}` : ''}`}
                checked={checked}
                onChange={() => toggleSelect(f.id)}
                className="mt-1 h-4 w-4 rounded border-slate-600"
              />
            )}
            <button
              type="button"
              aria-expanded={expanded}
              onClick={() => setExpandedId(expanded ? null : f.id)}
              className="min-w-0 flex-1 text-left"
            >
              <div className="flex flex-wrap items-center gap-2">
                <span className={`rounded border px-2 py-0.5 text-[10px] font-semibold ${severityBadge(f.severity)}`}>
                  {f.severity}
                </span>
                {f.kevMatched && (
                  <span className="inline-flex items-center gap-1 rounded border border-rose-500/80 bg-rose-950/80 px-1.5 py-0.5 text-[10px] font-bold tracking-wide text-rose-200">
                    <span className="h-1.5 w-1.5 rounded-full bg-rose-400 cg-glow-pulse" aria-hidden="true" />
                    CISA KEV{f.kevCveId ? ` · ${f.kevCveId}` : ''}
                    {f.kevRansomwareUse ? ' · RANSOMWARE' : ''}
                  </span>
                )}
                {g && g.slaDays > 0 && (
                  <span className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slatebg px-1.5 py-0.5 text-[10px] font-medium text-slate-300">
                    <Clock className="h-2.5 w-2.5 text-sky-400" aria-hidden="true" />
                    SLA: {g.slaDays}d
                  </span>
                )}
                {f.assigneeEmail && (
                  <span className="inline-flex items-center gap-1 rounded border border-emerald-800/70 bg-emerald-950/40 px-1.5 py-0.5 text-[10px] font-medium text-emerald-200">
                    <UserCheck className="h-2.5 w-2.5" aria-hidden="true" />
                    {f.assigneeEmail}
                  </span>
                )}
                <span className="font-semibold text-white">{f.title}</span>
              </div>

              <p className="mt-1 text-xs text-slate-400">
                {f.projectName} / {f.assetName} · {f.toolName} · {f.category} · Confidence: {f.confidence}
              </p>
              <p className="mt-0.5 break-all font-mono text-[11px] text-sky-300/90">
                {f.filePath ?? 'n/a'}{f.lineNumber ? `:${f.lineNumber}` : ''} <span className="text-slate-500">· {f.ruleId}</span>
              </p>

              {g && g.standards.length > 0 && (
                <div className="mt-2 flex flex-wrap gap-1">
                  {g.standards.map((tag) => (
                    <span
                      key={tag}
                      className="rounded border border-indigo-800/60 bg-indigo-950/40 px-1.5 py-0.5 text-[10px] font-medium text-indigo-200"
                    >
                      {tag}
                    </span>
                  ))}
                </div>
              )}
            </button>
          </div>

          {canMutateProjects ? (
            <select
              aria-label={`Status for ${f.title}`}
              value={f.status}
              onChange={(e) => void handleStatusChange(f.id, e.target.value as FindingStatus)}
              className="rounded-lg border border-slate-700 bg-slatebg px-2.5 py-1 text-xs text-white"
            >
              {STATUSES.map((st) => (
                <option key={st} value={st}>{st}</option>
              ))}
            </select>
          ) : (
            <span className="rounded bg-slate-800 px-2 py-1 text-xs text-slate-300">{f.status}</span>
          )}
        </div>

        {expanded && (
          <div className="mt-4 space-y-4 border-t border-slate-800 pt-4 text-xs text-slate-300">
            <div className="grid gap-3 md:grid-cols-2">
              <div className="rounded-lg border border-slate-800/80 bg-slatebg/50 p-3">
                <p className="font-semibold text-white">What was detected</p>
                <p className="mt-1 leading-relaxed text-slate-300">{f.description}</p>
              </div>
              <div className="rounded-lg border border-amber-900/50 bg-amber-950/20 p-3">
                <p className="font-semibold text-amber-200">Why this matters (Risk / Attack Scenario)</p>
                <p className="mt-1 leading-relaxed text-slate-300">
                  {g?.whyItMatters ?? f.impact ?? 'Review the flagged location and apply least-privilege controls.'}
                </p>
              </div>
            </div>

            {f.redactedEvidence && (
              <div>
                <p className="mb-1 font-semibold text-slate-400">Evidence (redacted)</p>
                <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-2.5 text-[11px] text-amber-200">
                  {f.redactedEvidence}
                </pre>
              </div>
            )}

            {g && (
              <div className="grid gap-3 lg:grid-cols-2">
                <div className="overflow-hidden rounded-lg border border-rose-900/60 bg-slate-950">
                  <div className="border-b border-rose-900/50 bg-rose-950/40 px-3 py-1.5 text-[11px] font-semibold text-rose-200">
                    Before — Noncompliant Pattern ({g.codeLanguage})
                  </div>
                  <pre className="overflow-x-auto p-3 text-[11px] leading-relaxed text-rose-100/90">
                    {g.vulnerableExample}
                  </pre>
                </div>
                <div className="overflow-hidden rounded-lg border border-emerald-900/60 bg-slate-950">
                  <div className="border-b border-emerald-900/50 bg-emerald-950/40 px-3 py-1.5 text-[11px] font-semibold text-emerald-200">
                    After — Compliant Fix ({g.codeLanguage})
                  </div>
                  <pre className="overflow-x-auto p-3 text-[11px] leading-relaxed text-emerald-100/90">
                    {g.secureExample}
                  </pre>
                </div>
              </div>
            )}

            {g && (
              <div className="grid gap-3 md:grid-cols-2">
                <div className="rounded-lg border border-slate-800/80 bg-slatebg/50 p-3">
                  <p className="flex items-center gap-1.5 font-semibold text-emerald-300">
                    <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                    How to Verify the Fix
                  </p>
                  <ol className="mt-2 list-decimal space-y-1 pl-4 text-slate-300">
                    {g.verificationSteps.map((step) => (
                      <li key={step}>{step}</li>
                    ))}
                  </ol>
                </div>
                <div className="rounded-lg border border-slate-800/80 bg-slatebg/50 p-3">
                  <p className="flex items-center gap-1.5 font-semibold text-sky-300">
                    <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                    Standards &amp; Official References
                  </p>
                  <ul className="mt-2 space-y-1.5">
                    {g.references.map((ref) => (
                      <li key={ref.url}>
                        <a
                          href={ref.url}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 text-sky-400 hover:underline"
                        >
                          {ref.label}
                          <ExternalLink className="h-3 w-3" aria-hidden="true" />
                        </a>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            )}

            {f.remediation && (
              <p className="rounded-lg border border-slate-800 bg-slatebg/40 px-3 py-2">
                <strong className="text-slate-200">Scanner remediation note:</strong> {f.remediation}
              </p>
            )}

            <FindingRemediationDrawer
              findingId={f.id}
              canModify={canMutateProjects}
              users={users}
              onAssigned={(task) => handleAssignedInline(f.id, task)}
            />
          </div>
        )}
      </div>
    );
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-slate-800/80 pb-5">
        <div>
          <h1 className="flex items-center gap-2 text-2xl font-bold text-white">
            <ShieldAlert className="h-6 w-6 text-amber-400" aria-hidden="true" />
            Findings &amp; Remediation Playbooks
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Group by file or rule to spot hotspots fast, select multiple issues to assign or triage in one click,
            and open any finding for OWASP/CWE standards and Before/After fixes.
          </p>
        </div>

        {/* View Switcher */}
        <div className="inline-flex rounded-lg border border-slate-700 bg-surface p-0.5 text-xs">
          {(
            [
              { id: 'FILE', label: 'By File', icon: FileCode2 },
              { id: 'RULE', label: 'By Rule', icon: Layers },
              { id: 'LIST', label: 'List', icon: List },
            ] as const
          ).map((mode) => (
            <button
              key={mode.id}
              type="button"
              onClick={() => setViewMode(mode.id)}
              className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 font-medium transition ${
                viewMode === mode.id
                  ? 'bg-sky-500 text-slate-950'
                  : 'text-slate-300 hover:text-white'
              }`}
            >
              <mode.icon className="h-3.5 w-3.5" aria-hidden="true" />
              {mode.label}
            </button>
          ))}
        </div>
      </div>

      {/* Filters & Ownership Chips */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap gap-1.5">
          {(
            [
              { id: 'ALL', label: 'All Visible' },
              { id: 'MINE', label: 'Assigned to Me' },
              { id: 'UNASSIGNED', label: 'Unassigned' },
            ] as const
          ).map((chip) => (
            <button
              key={chip.id}
              type="button"
              onClick={() => setOwnershipChip(chip.id)}
              className={`rounded-full border px-3 py-1 text-xs font-medium transition ${
                ownershipChip === chip.id
                  ? 'border-sky-400 bg-sky-500/20 text-sky-200'
                  : 'border-slate-700 bg-surface text-slate-300 hover:text-white'
              }`}
            >
              {chip.label}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Filter by project"
            value={projectId}
            onChange={(e) => {
              setProjectId(e.target.value);
              setAssetId('');
            }}
            className="rounded-lg border border-slate-700 bg-surface px-2.5 py-1.5 text-xs text-white"
          >
            <option value="">All projects</option>
            {projects.map((p) => (
              <option key={p.id} value={p.id}>{p.name}</option>
            ))}
          </select>

          <select
            aria-label="Filter by module or asset"
            value={assetId}
            onChange={(e) => setAssetId(e.target.value)}
            className="rounded-lg border border-slate-700 bg-surface px-2.5 py-1.5 text-xs text-white"
          >
            <option value="">All modules / assets</option>
            {visibleAssets.map((a) => (
              <option key={a.id} value={a.id}>
                {projectId ? a.name : `${a.projectName} / ${a.name}`}
              </option>
            ))}
          </select>

          <input
            type="search"
            aria-label="Filter by module folder or file path"
            value={pathFilter}
            onChange={(e) => setPathFilter(e.target.value)}
            placeholder="Folder / module path (e.g. cenOTCP)"
            className="w-56 rounded-lg border border-slate-700 bg-surface px-2.5 py-1.5 text-xs text-white placeholder-slate-500"
          />

          <select
            aria-label="Filter by severity"
            value={severity}
            onChange={(e) => setSeverity(e.target.value as FindingSeverity | '')}
            className="rounded-lg border border-slate-700 bg-surface px-2.5 py-1.5 text-xs text-white"
          >
            <option value="">All severities</option>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>

          <select
            aria-label="Filter by category"
            value={category}
            onChange={(e) => setCategory(e.target.value)}
            className="rounded-lg border border-slate-700 bg-surface px-2.5 py-1.5 text-xs text-white"
          >
            <option value="">All categories</option>
            {CATEGORIES.map((c) => (
              <option key={c} value={c}>{c}</option>
            ))}
          </select>

          <select
            aria-label="Filter by status"
            value={status}
            onChange={(e) => setStatus(e.target.value as FindingStatus | '')}
            className="rounded-lg border border-slate-700 bg-surface px-2.5 py-1.5 text-xs text-white"
          >
            <option value="">All statuses</option>
            {STATUSES.map((st) => (
              <option key={st} value={st}>{st}</option>
            ))}
          </select>

          <input
            type="search"
            aria-label="Filter by rule keyword"
            value={rule}
            onChange={(e) => setRule(e.target.value)}
            placeholder="Rule (SQL, DOM, HDIV)"
            className="w-40 rounded-lg border border-slate-700 bg-surface px-2.5 py-1.5 text-xs text-white placeholder-slate-500"
          />

          {hasFilters && (
            <button
              type="button"
              onClick={clearFilters}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 px-2.5 py-1.5 text-xs text-slate-300 hover:bg-slate-800 hover:text-white"
            >
              <X className="h-3.5 w-3.5" aria-hidden="true" />
              Clear
            </button>
          )}
        </div>
      </div>

      {bulkNotice && (
        <div
          role="status"
          className={`rounded-xl border px-4 py-2.5 text-xs ${
            bulkNotice.ok
              ? 'border-emerald-800/70 bg-emerald-950/40 text-emerald-200'
              : 'border-rose-800/70 bg-rose-950/40 text-rose-200'
          }`}
        >
          {bulkNotice.text}
        </div>
      )}

      {/* Bulk Assignment & Status Bar */}
      {canMutateProjects && findings.length > 0 && (
        <div className="sticky top-14 z-10 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-700/90 bg-surface/95 p-3 shadow-lg backdrop-blur">
          <div className="flex items-center gap-3 text-xs">
            <button
              type="button"
              onClick={selectAllVisible}
              className="rounded border border-slate-600 px-2.5 py-1 font-medium text-slate-200 hover:bg-slate-800"
            >
              {selectedIds.size === findings.length ? 'Clear selection' : `Select all (${findings.length})`}
            </button>
            <span aria-live="polite" className="text-slate-300">
              <strong className="text-white">{selectedIds.size}</strong> selected · {totalItems} total
            </span>
          </div>

          {selectedIds.size > 0 && (
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <Users className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
              <select
                aria-label="Bulk assignee"
                value={bulkAssignee}
                onChange={(e) => setBulkAssignee(e.target.value)}
                className="rounded border border-slate-600 bg-slatebg px-2 py-1 text-white"
              >
                <option value="">Unassigned</option>
                {users.map((u) => (
                  <option key={u.id} value={u.email}>
                    {u.fullName} ({u.email})
                  </option>
                ))}
              </select>
              <select
                aria-label="Bulk priority"
                value={bulkPriority}
                onChange={(e) => setBulkPriority(e.target.value as RemediationPriority)}
                className="rounded border border-slate-600 bg-slatebg px-2 py-1 text-white"
              >
                {PRIORITIES.map((p) => (
                  <option key={p} value={p}>{p}</option>
                ))}
              </select>
              <input
                type="date"
                aria-label="Bulk due date"
                value={bulkDueDate}
                onChange={(e) => setBulkDueDate(e.target.value)}
                className="rounded border border-slate-600 bg-slatebg px-2 py-1 text-white"
              />
              <button
                type="button"
                disabled={bulkBusy}
                onClick={() => void handleBulkAssign()}
                className="rounded bg-emerald-500 px-3 py-1 font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50"
              >
                Assign ({selectedIds.size})
              </button>

              <span className="mx-1 text-slate-600">|</span>

              <select
                aria-label="Bulk status"
                value={bulkStatus}
                onChange={(e) => setBulkStatus(e.target.value as FindingStatus)}
                className="rounded border border-slate-600 bg-slatebg px-2 py-1 text-white"
              >
                {STATUSES.map((st) => (
                  <option key={st} value={st}>{st}</option>
                ))}
              </select>
              <button
                type="button"
                disabled={bulkBusy}
                onClick={() => void handleBulkStatus()}
                className="rounded border border-sky-500/60 bg-sky-500/15 px-3 py-1 font-semibold text-sky-200 hover:bg-sky-500/25 disabled:opacity-50"
              >
                Apply Status
              </button>

              <span className="mx-1 text-slate-600">|</span>

              <button
                type="button"
                disabled={bulkBusy}
                onClick={() => setPatchModalOpen(true)}
                className="inline-flex items-center gap-1 rounded border border-amber-500/60 bg-amber-500/15 px-3 py-1 font-semibold text-amber-200 hover:bg-amber-500/25 disabled:opacity-50"
              >
                <Wrench className="h-3.5 w-3.5" aria-hidden="true" />
                Fix Patch ({selectedIds.size})
              </button>
            </div>
          )}
        </div>
      )}

      {loading ? (
        <LoadingState message="Loading findings..." />
      ) : error ? (
        <ErrorState message={error} onRetry={() => void load()} />
      ) : findings.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-700 bg-surface p-10 text-center text-sm text-slate-400">
          No findings match the current filters.
        </div>
      ) : viewMode === 'LIST' ? (
        <div className="space-y-3">{findings.map((f) => renderFindingCard(f))}</div>
      ) : (
        <div className="space-y-3">
          {groups.map((grp) => {
            const isOpen = openGroups.has(grp.key);
            const allGroupSelected = grp.items.every((i) => selectedIds.has(i.id));
            return (
              <div key={grp.key} className="overflow-hidden rounded-xl border border-slate-800 bg-surface">
                <div className="flex flex-wrap items-center justify-between gap-3 bg-surfacealt/40 px-4 py-3">
                  <div className="flex min-w-0 flex-1 items-center gap-3">
                    {canMutateProjects && (
                      <input
                        type="checkbox"
                        aria-label={`Select all findings in ${grp.key}`}
                        checked={allGroupSelected}
                        onChange={() => toggleSelectGroup(grp.items)}
                        className="h-4 w-4 rounded border-slate-600"
                      />
                    )}
                    <button
                      type="button"
                      onClick={() => toggleGroupOpen(grp.key)}
                      aria-expanded={isOpen}
                      className="flex min-w-0 flex-1 flex-wrap items-center gap-2 text-left"
                    >
                      <FolderOpen className="h-4 w-4 shrink-0 text-sky-400" aria-hidden="true" />
                      <span className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold ${severityBadge(grp.highest)}`}>
                        {grp.highest}
                      </span>
                      <span className="truncate font-mono text-xs font-semibold text-white">
                        {grp.key}
                      </span>
                      <span className="rounded-full bg-slate-800 px-2 py-0.5 text-[11px] font-semibold tabular-nums text-slate-200">
                        {grp.items.length} {grp.items.length === 1 ? 'issue' : 'issues'}
                      </span>
                    </button>
                  </div>
                  {viewMode === 'FILE' && grp.lines.length > 0 && (
                    <span className="font-mono text-[11px] text-slate-400">
                      Lines: {grp.lines.slice(0, 6).join(', ')}
                      {grp.lines.length > 6 ? ` +${grp.lines.length - 6}` : ''}
                    </span>
                  )}
                </div>

                {isOpen && (
                  <div className="space-y-2 border-t border-slate-800 p-3">
                    {grp.items.map((f) => renderFindingCard(f))}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {patchModalOpen && (
        <AutoPatchModal
          findingIds={Array.from(selectedIds)}
          onClose={() => setPatchModalOpen(false)}
          onApplied={(msg) => {
            setBulkNotice({ text: msg, ok: true });
            void load();
          }}
        />
      )}
    </div>
  );
}
