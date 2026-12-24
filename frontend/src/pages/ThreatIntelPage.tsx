import {
  ChevronDown,
  ChevronUp,
  ExternalLink,
  Radar,
  RefreshCw,
  Search,
  ShieldAlert,
} from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { extractApiError } from '../api/client';
import { threatIntelApi } from '../api/threatIntel';
import { useAuth } from '../auth/AuthContext';
import { ErrorState, LoadingState } from '../components/StateViews';
import type { ThreatAdvisory, ThreatIntelSummary } from '../types';

export function ThreatIntelPage() {
  const { isAdmin } = useAuth();
  const [summary, setSummary] = useState<ThreatIntelSummary | null>(null);
  const [items, setItems] = useState<ThreatAdvisory[]>([]);
  const [totalItems, setTotalItems] = useState(0);
  const [totalPages, setTotalPages] = useState(0);
  const [page, setPage] = useState(0);
  const [search, setSearch] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [stackOnly, setStackOnly] = useState(true);
  const [ransomwareOnly, setRansomwareOnly] = useState(false);
  const [expandedCve, setExpandedCve] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const requestSeq = useRef(0);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedSearch(search);
      setPage(0);
    }, 250);
    return () => window.clearTimeout(timer);
  }, [search]);

  const loadSummary = useCallback(async () => {
    const s = await threatIntelApi.summary();
    setSummary(s);
    return s;
  }, []);

  const loadList = useCallback(async () => {
    const seq = ++requestSeq.current;
    const res = await threatIntelApi.list({
      search: debouncedSearch,
      stackOnly,
      ransomwareOnly,
      page,
      size: 25,
    });
    if (seq !== requestSeq.current) return;
    setItems(res.items);
    setTotalItems(res.totalItems);
    setTotalPages(res.totalPages);
  }, [debouncedSearch, stackOnly, ransomwareOnly, page]);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      await Promise.all([loadSummary(), loadList()]);
    } catch (err) {
      setError(extractApiError(err, 'Unable to load threat intelligence catalog.'));
    } finally {
      setLoading(false);
    }
  }, [loadSummary, loadList]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleSync = async () => {
    setSyncing(true);
    setNotice(null);
    setError(null);
    try {
      const result = await threatIntelApi.sync();
      setNotice(result.message);
      setPage(0);
      await Promise.all([loadSummary(), loadList()]);
    } catch (err) {
      setError(extractApiError(err, 'Failed to sync CISA KEV threat feed.'));
    } finally {
      setSyncing(false);
    }
  };

  const changePage = (nextPage: number) => {
    setPage(nextPage);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  if (loading && !summary) {
    return <LoadingState message="Loading threat intelligence watchlist..." />;
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800/80 pb-5">
        <div>
          <h1 className="flex items-center gap-2 text-2xl font-bold text-white">
            <Radar className="h-6 w-6 text-rose-400" aria-hidden="true" />
            Threat Intel — CISA KEV Watchlist
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Official CISA Known Exploited Vulnerabilities cached in PostgreSQL for offline-safe review.
            Primary stack matching checks vendor, product, and advisory title (not description prose) for higher precision.
          </p>
        </div>

        {isAdmin && (
          <button
            type="button"
            onClick={() => void handleSync()}
            disabled={syncing}
            className="inline-flex items-center gap-2 rounded-lg bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 transition hover:bg-sky-400 disabled:opacity-60"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${syncing ? 'animate-spin' : ''}`} aria-hidden="true" />
            {syncing ? 'Syncing CISA KEV...' : 'Sync Threat Feed'}
          </button>
        )}
      </div>

      {notice && (
        <div role="status" className="rounded-xl border border-emerald-800/70 bg-emerald-950/40 px-4 py-3 text-sm text-emerald-200">
          {notice}
        </div>
      )}

      {error && <ErrorState message={error} onRetry={() => void loadAll()} />}

      {summary && (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-xl border border-slate-800 bg-surface p-4">
            <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Active Exploited CVEs
            </p>
            <p className="mt-2 text-3xl font-bold tabular-nums text-white">
              {summary.totalAdvisories.toLocaleString()}
            </p>
            <p className="mt-1 text-xs text-slate-500">
              {summary.catalogVersion ? `Catalog v${summary.catalogVersion}` : 'Not synced yet'}
            </p>
          </div>

          <div className="rounded-xl border border-slate-800 bg-surface p-4">
            <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Stack-Matched Alerts
            </p>
            <p className="mt-2 text-3xl font-bold tabular-nums text-amber-300">
              {summary.stackMatchedCount.toLocaleString()}
            </p>
            <p className="mt-1 text-xs text-slate-500">Matched by vendor/product/title</p>
          </div>

          <div className="rounded-xl border border-slate-800 bg-surface p-4">
            <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Known Ransomware Use
            </p>
            <p className="mt-2 text-3xl font-bold tabular-nums text-rose-300">
              {summary.ransomwareCount.toLocaleString()}
            </p>
            <p className="mt-1 text-xs text-slate-500">Reported by CISA KEV</p>
          </div>

          <div className="rounded-xl border border-slate-800 bg-surface p-4">
            <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Added Last 30 Days
            </p>
            <p className="mt-2 text-3xl font-bold tabular-nums text-sky-300">
              {summary.addedLast30Days.toLocaleString()}
            </p>
            <p className="mt-1 text-xs text-slate-500">
              Status: <span className="text-slate-300">{summary.lastSyncStatus}</span>
            </p>
          </div>
        </div>
      )}

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-800 bg-surface p-4">
        <div className="relative min-w-[220px] flex-1">
          <Search
            className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500"
            aria-hidden="true"
          />
          <label htmlFor="kev-search" className="visually-hidden">
            Search CVEs, vendors, products, or stack tags
          </label>
          <input
            id="kev-search"
            type="search"
            maxLength={200}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search CVE ID, vendor, product, Spring, Apache, Tomcat..."
            className="w-full rounded-lg border border-slate-700 bg-slatebg py-2 pl-9 pr-3 text-xs text-white placeholder-slate-500"
          />
        </div>

        <label className="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-slate-700 bg-slatebg px-3 py-2 text-xs text-slate-200">
          <input
            type="checkbox"
            checked={stackOnly}
            onChange={(e) => {
              setStackOnly(e.target.checked);
              setPage(0);
            }}
            className="rounded border-slate-600"
          />
          Stack matches only
        </label>

        <label className="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-slate-700 bg-slatebg px-3 py-2 text-xs text-slate-200">
          <input
            type="checkbox"
            checked={ransomwareOnly}
            onChange={(e) => {
              setRansomwareOnly(e.target.checked);
              setPage(0);
            }}
            className="rounded border-slate-600"
          />
          Known ransomware use
        </label>
      </div>

      {/* Results */}
      {items.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-800 bg-surface p-10 text-center">
          <ShieldAlert className="mx-auto h-8 w-8 text-slate-500" aria-hidden="true" />
          <p className="mt-3 text-sm font-semibold text-white">
            {summary?.synced ? 'No matching advisories for current filters' : 'Threat feed not synced yet'}
          </p>
          <p className="mt-1 text-xs text-slate-400">
            {summary?.synced
              ? 'Try clearing the search query or unchecking "Stack matches only".'
              : isAdmin
              ? 'Click "Sync Threat Feed" above to pull the official CISA KEV catalog.'
              : 'Ask an ADMIN to sync the official CISA KEV catalog.'}
          </p>
        </div>
      ) : (
        <div className="space-y-2.5">
          <p aria-live="polite" className="text-xs text-slate-400">
            Showing <strong className="text-white">{items.length}</strong> of{' '}
            <strong className="text-white">{totalItems.toLocaleString()}</strong> advisories
          </p>

          {items.map((adv) => {
            const expanded = expandedCve === adv.cveId;
            return (
              <div
                key={adv.cveId}
                className="rounded-xl border border-slate-800 bg-surface transition hover:border-slate-700"
              >
                <button
                  type="button"
                  onClick={() => setExpandedCve(expanded ? null : adv.cveId)}
                  aria-expanded={expanded}
                  className="flex w-full flex-wrap items-center justify-between gap-3 p-4 text-left"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-xs font-bold text-sky-300">{adv.cveId}</span>
                      {adv.knownRansomwareUse && (
                        <span className="rounded border border-rose-800/80 bg-rose-950/70 px-1.5 py-0.5 text-[10px] font-semibold text-rose-300">
                          RANSOMWARE
                        </span>
                      )}
                      {adv.stackMatches.map((tag) => (
                        <span
                          key={tag}
                          className="rounded border border-amber-800/70 bg-amber-950/60 px-1.5 py-0.5 text-[10px] font-semibold text-amber-300"
                        >
                          {tag}
                        </span>
                      ))}
                    </div>
                    <p className="mt-1 text-sm font-semibold text-white">{adv.vulnerabilityName}</p>
                    <p className="mt-0.5 text-xs text-slate-400">
                      {adv.vendorProject} · {adv.product}
                    </p>
                  </div>

                  <div className="flex items-center gap-3 text-right text-xs">
                    <div>
                      <p className="text-slate-400">Added: {adv.dateAdded ?? '—'}</p>
                      <p className="text-slate-500">Due: {adv.dueDate ?? '—'}</p>
                    </div>
                    {expanded ? (
                      <ChevronUp className="h-4 w-4 text-slate-400" aria-hidden="true" />
                    ) : (
                      <ChevronDown className="h-4 w-4 text-slate-400" aria-hidden="true" />
                    )}
                  </div>
                </button>

                {expanded && (
                  <div className="space-y-3 border-t border-slate-800/80 bg-slatebg/50 px-4 py-3 text-xs">
                    {adv.shortDescription && (
                      <div>
                        <p className="font-semibold text-slate-300">Description</p>
                        <p className="mt-0.5 text-slate-400">{adv.shortDescription}</p>
                      </div>
                    )}
                    {adv.requiredAction && (
                      <div>
                        <p className="font-semibold text-emerald-300">Recommended Mitigation</p>
                        <p className="mt-0.5 text-slate-300">{adv.requiredAction}</p>
                      </div>
                    )}
                    {adv.cwes.length > 0 && (
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-semibold text-slate-400">CWEs:</span>
                        {adv.cwes.map((cwe) => (
                          <span key={cwe} className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-slate-200">
                            {cwe}
                          </span>
                        ))}
                      </div>
                    )}
                    {adv.referenceUrls && adv.referenceUrls.length > 0 && (
                      <div>
                        <p className="font-semibold text-slate-300">Official Advisory References</p>
                        <ul className="mt-1 space-y-1">
                          {adv.referenceUrls.map((url) => (
                            <li key={url}>
                              <a
                                href={url}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="inline-flex items-center gap-1 break-all text-sky-400 hover:underline"
                              >
                                {url}
                                <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
                              </a>
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}

          {totalPages > 1 && (
            <div className="flex items-center justify-between pt-2 text-xs text-slate-400">
              <span>
                Page {page + 1} of {totalPages}
              </span>
              <div className="flex gap-2">
                <button
                  type="button"
                  disabled={page === 0}
                  onClick={() => changePage(Math.max(0, page - 1))}
                  className="rounded-lg border border-slate-700 bg-surface px-3 py-1.5 text-slate-200 disabled:opacity-40"
                >
                  Previous
                </button>
                <button
                  type="button"
                  disabled={page + 1 >= totalPages}
                  onClick={() => changePage(page + 1)}
                  className="rounded-lg border border-slate-700 bg-surface px-3 py-1.5 text-slate-200 disabled:opacity-40"
                >
                  Next
                </button>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
