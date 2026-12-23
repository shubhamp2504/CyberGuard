import { Download, FileText } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { extractApiError } from '../api/client';
import { reportsApi } from '../api/reports';
import { scansApi } from '../api/scans';
import { ErrorState, LoadingState } from '../components/StateViews';
import type { ScanJob, ScanReport } from '../types';

export function ReportsPage() {
  const [scans, setScans] = useState<ScanJob[]>([]);
  const [selectedScanId, setSelectedScanId] = useState('');
  const [report, setReport] = useState<ScanReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadScans = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const page = await scansApi.list(0, 50);
      const finished = page.items.filter((s) => s.status === 'COMPLETED' || s.status === 'PARTIAL');
      setScans(finished);
      if (finished.length > 0) {
        setSelectedScanId((prev) => prev || finished[0].id);
      }
    } catch (err) {
      setError(extractApiError(err, 'Unable to load completed scans.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadScans();
  }, [loadScans]);

  useEffect(() => {
    if (!selectedScanId) {
      setReport(null);
      return;
    }
    let cancelled = false;
    reportsApi
      .get(selectedScanId)
      .then((data) => {
        if (!cancelled) setReport(data);
      })
      .catch((err) => {
        if (!cancelled) setError(extractApiError(err, 'Unable to load report.'));
      });
    return () => {
      cancelled = true;
    };
  }, [selectedScanId]);

  if (loading) return <LoadingState message="Loading available reports..." />;
  if (error && !report) return <ErrorState message={error} onRetry={() => void loadScans()} />;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2 text-2xl font-bold text-white">
            <FileText className="h-6 w-6 text-sky-400" />
            Reports & Export
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Download audit-ready PDF or formula-safe CSV reports including scope, tool versions, limitations,
            rescan diffs, and CWE/OWASP review mapping tags.
          </p>
        </div>
        {report && (
          <div className="flex gap-2">
            <a
              href={reportsApi.csvDownloadUrl(report.scanId)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-surface px-3 py-2 text-xs font-semibold text-slate-200 hover:bg-slate-800"
            >
              <Download className="h-3.5 w-3.5" />
              Export CSV
            </a>
            <a
              href={reportsApi.pdfDownloadUrl(report.scanId)}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400"
            >
              <Download className="h-3.5 w-3.5" />
              Export PDF
            </a>
          </div>
        )}
      </div>

      <div>
        <label htmlFor="report-scan" className="mb-1 block text-xs font-medium text-slate-300">
          Select Scan Assessment
        </label>
        <select
          id="report-scan"
          value={selectedScanId}
          onChange={(e) => setSelectedScanId(e.target.value)}
          className="w-full max-w-xl rounded-lg border border-slate-700 bg-surface px-3 py-2 text-sm text-white"
        >
          <option value="">Choose a completed scan...</option>
          {scans.map((s) => (
            <option key={s.id} value={s.id}>
              {s.projectName} / {s.assetName} — {s.scanProfile} ({s.status}, {s.totalFindings} findings)
            </option>
          ))}
        </select>
      </div>

      {!report ? (
        <div className="rounded-xl border border-dashed border-slate-700 bg-surface p-10 text-center text-sm text-slate-400">
          {scans.length === 0
            ? 'No completed or partial scans yet. Run a source or passive web scan first.'
            : 'Select a scan above to inspect its report.'}
        </div>
      ) : (
        <div className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-3 lg:grid-cols-6">
            {[
              { label: 'Total', value: report.totalFindings },
              { label: 'Critical', value: report.criticalCount },
              { label: 'High', value: report.highCount },
              { label: 'Medium', value: report.mediumCount },
              { label: 'Low', value: report.lowCount },
              { label: 'Info', value: report.infoCount },
            ].map((c) => (
              <div key={c.label} className="rounded-xl border border-slate-800 bg-surface p-4">
                <p className="text-[11px] uppercase text-slate-400">{c.label}</p>
                <p className="mt-1 text-2xl font-bold text-white">{c.value}</p>
              </div>
            ))}
          </div>

          {report.rescanDiff && (
            <div className="rounded-xl border border-sky-900/60 bg-sky-950/20 p-4 text-xs text-sky-200">
              <strong>Rescan Comparison:</strong> New={report.rescanDiff.newFindingsCount} · Persisting=
              {report.rescanDiff.persistingFindingsCount} · Resolved since previous=
              {report.rescanDiff.resolvedSincePreviousCount}
            </div>
          )}

          <section className="rounded-xl border border-slate-800 bg-surface p-5">
            <h2 className="text-sm font-semibold text-white">Limitations &amp; Scope</h2>
            <p className="mt-1 font-mono text-xs text-slate-400">Scope: {report.targetScope}</p>
            <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-slate-300">
              {report.limitations.map((l, i) => (
                <li key={i}>{l}</li>
              ))}
            </ul>
          </section>

          <section className="space-y-2 rounded-xl border border-slate-800 bg-surface p-5">
            <h2 className="text-sm font-semibold text-white">Report Findings ({report.findings.length})</h2>
            {report.findings.map((f) => (
              <div key={f.id} className="rounded-lg border border-slate-800 bg-slatebg/60 p-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-white">
                    [{f.severity}] {f.title}
                  </span>
                  <span className="text-slate-400">{f.toolName}</span>
                </div>
                <div className="mt-1.5 flex flex-wrap gap-1">
                  {f.complianceTags.map((tag) => (
                    <span key={tag} className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-sky-300">
                      {tag}
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </section>
        </div>
      )}
    </div>
  );
}
