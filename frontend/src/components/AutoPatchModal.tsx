import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  Download,
  FileCode2,
  ShieldAlert,
  Upload,
  Wrench,
  X,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { autopatchApi } from '../api/autopatch';
import { extractApiError } from '../api/client';
import type { AutoPatchEligibilityItem, PatchPreviewResponse, PatchTier } from '../types';

const TIER_META: Record<PatchTier, { label: string; badge: string }> = {
  AUTO_SAFE: {
    label: 'Tier A · Safe Fix',
    badge: 'border-emerald-700/80 bg-emerald-950/60 text-emerald-300',
  },
  REVIEW_REQUIRED: {
    label: 'Tier B · Review Comment',
    badge: 'border-sky-700/80 bg-sky-950/60 text-sky-300',
  },
  OPT_IN_SECRET: {
    label: 'Tier C · Opt-in Env Var',
    badge: 'border-amber-700/80 bg-amber-950/60 text-amber-300',
  },
  BLOCKED: {
    label: 'Tier C · Manual Only',
    badge: 'border-rose-800/80 bg-rose-950/60 text-rose-300',
  },
};

const OUTCOME_BADGE: Record<'WILL_APPLY' | 'BLOCKED' | 'SKIPPED', string> = {
  WILL_APPLY: 'border-emerald-700/80 bg-emerald-950/60 text-emerald-300',
  BLOCKED: 'border-rose-800/80 bg-rose-950/60 text-rose-300',
  SKIPPED: 'border-slate-700 bg-slate-800 text-slate-300',
};

interface AutoPatchModalProps {
  findingIds: string[];
  onClose: () => void;
  onApplied: (message: string) => void;
}

export function AutoPatchModal({ findingIds, onClose, onApplied }: AutoPatchModalProps) {
  const [eligibility, setEligibility] = useState<AutoPatchEligibilityItem[]>([]);
  const [loadingEligibility, setLoadingEligibility] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [zipFile, setZipFile] = useState<File | null>(null);
  const [confirmSecret, setConfirmSecret] = useState(false);
  const [envOverrides, setEnvOverrides] = useState<Record<string, string>>({});
  const [markInProgress, setMarkInProgress] = useState(true);

  const [busyMode, setBusyMode] = useState<'preview' | 'apply' | null>(null);
  const [uploadPct, setUploadPct] = useState(0);
  const [preview, setPreview] = useState<PatchPreviewResponse | null>(null);
  const [copiedPatch, setCopiedPatch] = useState(false);

  const tooMany = findingIds.length > 25;

  useEffect(() => {
    if (tooMany) {
      setLoadingEligibility(false);
      setError('Maximum 25 findings per remediation batch. Narrow your selection for safer diff review.');
      return;
    }
    let cancelled = false;
    setLoadingEligibility(true);
    setError(null);
    void autopatchApi
      .checkEligibility(findingIds)
      .then((items) => {
        if (cancelled) return;
        setEligibility(items);
        const defaults: Record<string, string> = {};
        for (const it of items) {
          if (it.tier === 'OPT_IN_SECRET' && it.suggestedEnvVar) {
            defaults[it.findingId] = it.suggestedEnvVar;
          }
        }
        setEnvOverrides(defaults);
      })
      .catch((err) => {
        if (!cancelled) setError(extractApiError(err, 'Unable to check patch eligibility.'));
      })
      .finally(() => {
        if (!cancelled) setLoadingEligibility(false);
      });
    return () => {
      cancelled = true;
    };
  }, [findingIds, tooMany]);

  const secretItems = eligibility.filter((e) => e.tier === 'OPT_IN_SECRET');
  const autoSafeCount = eligibility.filter((e) => e.tier === 'AUTO_SAFE').length;
  const reviewCount = eligibility.filter((e) => e.tier === 'REVIEW_REQUIRED').length;
  const blockedCount = eligibility.filter((e) => e.tier === 'BLOCKED').length;

  const buildPayload = () => ({
    findingIds,
    confirmSecretExternalization: confirmSecret,
    secretEnvVarNames: envOverrides,
    markInProgress,
  });

  const handlePreview = async () => {
    if (!zipFile) {
      setError('Select the matching source .zip archive first.');
      return;
    }
    setBusyMode('preview');
    setUploadPct(0);
    setError(null);
    try {
      const res = await autopatchApi.preview(zipFile, buildPayload(), setUploadPct);
      setPreview(res);
    } catch (err) {
      setError(extractApiError(err, 'Dry-run diff preview failed.'));
    } finally {
      setBusyMode(null);
    }
  };

  const handleDownloadZip = async () => {
    if (!zipFile) return;
    setBusyMode('apply');
    setUploadPct(0);
    setError(null);
    try {
      const result = await autopatchApi.applyAndDownloadZip(zipFile, buildPayload(), setUploadPct);
      onApplied(
        `Downloaded ${result.filename} (${result.appliedCount} patch${result.appliedCount === 1 ? '' : 'es'} applied · SHA-256 ${result.sha256.slice(0, 12)}).`,
      );
      onClose();
    } catch (err) {
      setError(extractApiError(err, 'Failed to generate patched ZIP archive.'));
    } finally {
      setBusyMode(null);
    }
  };

  const handleCopyDiff = async () => {
    if (!preview?.combinedUnifiedDiff) return;
    await navigator.clipboard.writeText(preview.combinedUnifiedDiff);
    setCopiedPatch(true);
    window.setTimeout(() => setCopiedPatch(false), 2000);
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Safe Fix Patch Generator"
    >
      <div className="flex max-h-[90vh] w-full max-w-4xl flex-col overflow-hidden rounded-2xl border border-slate-700 bg-surface shadow-2xl">
        <div className="flex items-start justify-between gap-3 border-b border-slate-800 px-5 py-4">
          <div>
            <h2 className="flex items-center gap-2 text-lg font-bold text-white">
              <Wrench className="h-5 w-5 text-sky-400" aria-hidden="true" />
              Safe Remediation Patch (Phase 1 · ZIP + Unified Diff)
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Generates deterministic Tier A fixes, idempotent inline review comments (zero logic changes), and optional secret externalization. Never modifies any Git branch.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close patch modal"
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>

        <div className="flex-1 space-y-5 overflow-y-auto px-5 py-4 text-xs">
          {error && (
            <div role="alert" className="flex items-start gap-2 rounded-xl border border-rose-800/80 bg-rose-950/40 px-3.5 py-2.5 text-rose-200">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{error}</span>
            </div>
          )}

          {loadingEligibility ? (
            <p className="py-6 text-center text-slate-400">Checking tier eligibility for {findingIds.length} finding(s)...</p>
          ) : !tooMany && (
            <>
              <div className="grid gap-2 sm:grid-cols-4">
                <div className="rounded-lg border border-emerald-800/60 bg-emerald-950/25 p-2.5 text-center">
                  <p className="text-[10px] uppercase tracking-wider text-emerald-300">Tier A · Safe Fix</p>
                  <p className="mt-0.5 text-xl font-bold tabular-nums text-white">{autoSafeCount}</p>
                </div>
                <div className="rounded-lg border border-sky-800/60 bg-sky-950/25 p-2.5 text-center">
                  <p className="text-[10px] uppercase tracking-wider text-sky-300">Tier B · Comment</p>
                  <p className="mt-0.5 text-xl font-bold tabular-nums text-white">{reviewCount}</p>
                </div>
                <div className="rounded-lg border border-amber-800/60 bg-amber-950/25 p-2.5 text-center">
                  <p className="text-[10px] uppercase tracking-wider text-amber-300">Tier C · Opt-in Secret</p>
                  <p className="mt-0.5 text-xl font-bold tabular-nums text-white">{secretItems.length}</p>
                </div>
                <div className="rounded-lg border border-rose-800/60 bg-rose-950/25 p-2.5 text-center">
                  <p className="text-[10px] uppercase tracking-wider text-rose-300">Manual Only</p>
                  <p className="mt-0.5 text-xl font-bold tabular-nums text-white">{blockedCount}</p>
                </div>
              </div>

              {secretItems.length > 0 && (
                <div className="space-y-2.5 rounded-xl border border-amber-700/70 bg-amber-950/25 p-3.5">
                  <label className="flex cursor-pointer items-start gap-2.5">
                    <input
                      type="checkbox"
                      checked={confirmSecret}
                      onChange={(e) => {
                        setConfirmSecret(e.target.checked);
                        setPreview(null);
                      }}
                      className="mt-0.5 accent-amber-400"
                    />
                    <span className="text-amber-100">
                      <strong className="font-semibold">Opt-in secret externalization:</strong> I understand replacing hardcoded values with{' '}
                      <code className="font-mono text-amber-200">${'{ENV_VAR}'}</code> requires rotating the exposed credentials and configuring the env vars before deploying.
                    </span>
                  </label>

                  {confirmSecret && (
                    <div className="grid gap-2 pt-1 sm:grid-cols-2">
                      {secretItems.map((item) => (
                        <div key={item.findingId} className="rounded-lg border border-amber-800/60 bg-slatebg/70 p-2">
                          <p className="truncate font-mono text-[11px] text-slate-300">
                            {item.filePath}:{item.lineNumber}
                          </p>
                          <input
                            type="text"
                            aria-label={`Environment variable for ${item.filePath}:${item.lineNumber}`}
                            value={envOverrides[item.findingId] ?? ''}
                            onChange={(e) => {
                              const val = e.target.value.toUpperCase();
                              setEnvOverrides((prev) => ({ ...prev, [item.findingId]: val }));
                              setPreview(null);
                            }}
                            placeholder="UPPER_SNAKE_CASE"
                            className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-[11px] text-amber-200"
                          />
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {/* Source ZIP selector */}
              <div className="rounded-xl border border-slate-800 bg-slatebg/60 p-4">
                <p className="font-semibold text-white">1. Upload matching source archive (.zip)</p>
                <p className="mt-0.5 text-[11px] text-slate-400">
                  For security, CyberGuard deletes uploaded source archives after scanning. Re-upload the same ZIP to generate a dry-run diff and download the patched copy.
                </p>
                <div className="mt-3 flex flex-wrap items-center gap-3">
                  <label className="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-slate-600 bg-surface px-3 py-2 text-xs font-medium text-slate-200 transition hover:border-sky-500 hover:text-white">
                    <Upload className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
                    <span>{zipFile ? zipFile.name : 'Choose .zip archive'}</span>
                    <input
                      type="file"
                      accept=".zip,application/zip"
                      className="sr-only"
                      onChange={(e) => {
                        setZipFile(e.target.files?.[0] ?? null);
                        setPreview(null);
                        setError(null);
                      }}
                    />
                  </label>
                  <button
                    type="button"
                    disabled={!zipFile || busyMode !== null}
                    onClick={() => void handlePreview()}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3.5 py-2 text-xs font-semibold text-slate-950 transition hover:bg-sky-400 disabled:opacity-50"
                  >
                    <FileCode2 className="h-3.5 w-3.5" aria-hidden="true" />
                    {busyMode === 'preview' ? `Previewing (${uploadPct}%)...` : 'Preview Diff'}
                  </button>
                </div>
              </div>

              {/* Dry-run diff preview */}
              {preview && (
                <div className="space-y-3 rounded-xl border border-slate-700 bg-slatebg/50 p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h3 className="flex items-center gap-1.5 text-sm font-semibold text-white">
                        <CheckCircle2 className="h-4 w-4 text-emerald-400" aria-hidden="true" />
                        2. Dry-Run Preview ({preview.applicableCount} will apply · {preview.blockedCount} blocked · {preview.skippedCount} skipped)
                      </h3>
                      <p className="mt-0.5 font-mono text-[10px] text-slate-400">
                        SHA-256: {preview.patchSha256}
                      </p>
                    </div>
                    {preview.combinedUnifiedDiff && (
                      <button
                        type="button"
                        onClick={() => void handleCopyDiff()}
                        className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-surface px-2.5 py-1.5 text-[11px] text-slate-200 hover:border-slate-500"
                      >
                        <Copy className="h-3 w-3" aria-hidden="true" />
                        {copiedPatch ? 'Copied!' : 'Copy .patch'}
                      </button>
                    )}
                  </div>

                  {preview.containsRedactedSecrets && (
                    <div className="flex items-center gap-2 rounded-lg border border-amber-800/70 bg-amber-950/35 px-3 py-2 text-[11px] text-amber-200">
                      <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden="true" />
                      Raw secret values are redacted in this preview and in CYBERGUARD_REMEDIATION.patch. Use the downloaded Patched ZIP as the clean replacement.
                    </div>
                  )}

                  <ul className="space-y-2.5">
                    {preview.items.map((item) => (
                      <li key={item.findingId} className="rounded-lg border border-slate-800 bg-surface p-3">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold ${OUTCOME_BADGE[item.outcome]}`}>
                              {item.outcome}
                            </span>
                            <span className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold ${TIER_META[item.tier].badge}`}>
                              {TIER_META[item.tier].label}
                            </span>
                            <span className="font-mono text-[11px] text-sky-300">
                              {item.ruleId}
                            </span>
                          </div>
                          <span className="font-mono text-[11px] text-slate-400">
                            {item.filePath ?? 'n/a'}{item.lineNumber ? `:${item.lineNumber}` : ''}
                          </span>
                        </div>
                        <p className="mt-1.5 text-[11px] text-slate-300">{item.reason}</p>
                        {item.unifiedDiff && (
                          <pre className="mt-2 overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-2.5 font-mono text-[11px] leading-relaxed">
                            {item.unifiedDiff.split('\n').map((line, i) => {
                              let cls = 'text-slate-400';
                              if (line.startsWith('+') && !line.startsWith('+++')) cls = 'text-emerald-300';
                              else if (line.startsWith('-') && !line.startsWith('---')) cls = 'text-rose-300';
                              else if (line.startsWith('@@')) cls = 'text-sky-300';
                              return (
                                <span key={i} className={`block ${cls}`}>
                                  {line}
                                </span>
                              );
                            })}
                          </pre>
                        )}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {!preview && eligibility.length > 0 && (
                <div className="space-y-1.5">
                  <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Selected findings ({eligibility.length})
                  </p>
                  <ul className="max-h-48 space-y-1.5 overflow-y-auto pr-1">
                    {eligibility.map((e) => (
                      <li
                        key={e.findingId}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slatebg/50 px-3 py-2"
                      >
                        <div className="min-w-0">
                          <span className={`mr-2 inline-block rounded border px-1.5 py-0.5 text-[9px] font-semibold ${TIER_META[e.tier].badge}`}>
                            {TIER_META[e.tier].label}
                          </span>
                          <span className="font-mono text-[11px] text-white">{e.ruleId}</span>
                          <p className="mt-0.5 truncate font-mono text-[10px] text-slate-400">
                            {e.filePath ?? 'n/a'}{e.lineNumber ? `:${e.lineNumber}` : ''} — {e.explanation}
                          </p>
                        </div>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-800 bg-slatebg/50 px-5 py-3">
          <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={markInProgress}
              onChange={(e) => setMarkInProgress(e.target.checked)}
              className="accent-sky-400"
            />
            <span>Mark applied OPEN findings as <strong>IN_PROGRESS</strong> (re-scan to mark FIXED)</span>
          </label>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={!preview || preview.applicableCount === 0 || busyMode !== null}
              onClick={() => void handleDownloadZip()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              {busyMode === 'apply'
                ? `Packaging (${uploadPct}%)...`
                : `Download Patched ZIP${preview ? ` (${preview.applicableCount})` : ''}`}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
