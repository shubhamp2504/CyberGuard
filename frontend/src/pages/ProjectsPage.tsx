import { FolderGit2, Plus, Search } from 'lucide-react';
import { FormEvent, useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { extractApiError } from '../api/client';
import { projectsApi } from '../api/projects';
import { useAuth } from '../auth/AuthContext';
import { ErrorState, LoadingState } from '../components/StateViews';
import type { EnvironmentType, Project } from '../types';

const ENVIRONMENTS: EnvironmentType[] = ['DEVELOPMENT', 'STAGING', 'PRODUCTION', 'LAB'];

export function ProjectsPage() {
  const { canMutateProjects } = useAuth();
  const [projects, setProjects] = useState<Project[]>([]);
  const [totalItems, setTotalItems] = useState(0);
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [showCreate, setShowCreate] = useState(false);
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [repoRef, setRepoRef] = useState('');
  const [environmentType, setEnvironmentType] = useState<EnvironmentType>('STAGING');
  const [formError, setFormError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);

  const load = useCallback(async (query: string) => {
    setLoading(true);
    setError(null);
    try {
      const page = await projectsApi.list(query, 0, 50);
      setProjects(page.items);
      setTotalItems(page.totalItems);
    } catch (err) {
      setError(extractApiError(err, 'Failed to load projects.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load('');
  }, [load]);

  const handleSearch = (e: FormEvent) => {
    e.preventDefault();
    void load(search);
  };

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setFormError(null);
    setCreating(true);
    try {
      await projectsApi.create({
        name: name.trim(),
        description: description.trim() || undefined,
        repositoryReference: repoRef.trim() || undefined,
        environmentType,
      });
      setName('');
      setDescription('');
      setRepoRef('');
      setEnvironmentType('STAGING');
      setShowCreate(false);
      await load(search);
    } catch (err) {
      setFormError(extractApiError(err, 'Unable to create project.'));
    } finally {
      setCreating(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Projects</h1>
          <p className="mt-1 text-sm text-slate-400">
            Register applications and repositories before attaching authorised assets in Phase 2.
          </p>
        </div>
        {canMutateProjects && (
          <button
            type="button"
            onClick={() => setShowCreate((prev) => !prev)}
            className="inline-flex items-center gap-2 rounded-lg bg-sky-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-sky-400"
          >
            <Plus className="h-4 w-4" />
            New Project
          </button>
        )}
      </div>

      {showCreate && (
        <form
          onSubmit={(e) => void handleCreate(e)}
          className="space-y-4 rounded-xl border border-sky-900/60 bg-surface p-6"
        >
          <h2 className="text-base font-semibold text-white">Create Project</h2>
          {formError && (
            <div role="alert" className="rounded-lg border border-rose-800/70 bg-rose-950/40 px-3 py-2 text-sm text-rose-200">
              {formError}
            </div>
          )}
          <div className="grid gap-4 md:grid-cols-2">
            <div>
              <label htmlFor="proj-name" className="mb-1 block text-xs font-medium text-slate-300">
                Project Name *
              </label>
              <input
                id="proj-name"
                type="text"
                required
                minLength={2}
                maxLength={120}
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-2 text-sm text-white"
                placeholder="e.g. Employer Portal"
              />
            </div>
            <div>
              <label htmlFor="proj-env" className="mb-1 block text-xs font-medium text-slate-300">
                Environment *
              </label>
              <select
                id="proj-env"
                value={environmentType}
                onChange={(e) => setEnvironmentType(e.target.value as EnvironmentType)}
                className="w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-2 text-sm text-white"
              >
                {ENVIRONMENTS.map((env) => (
                  <option key={env} value={env}>
                    {env}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <div>
            <label htmlFor="proj-repo" className="mb-1 block text-xs font-medium text-slate-300">
              Repository Reference (optional)
            </label>
            <input
              id="proj-repo"
              type="text"
              maxLength={500}
              value={repoRef}
              onChange={(e) => setRepoRef(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-2 text-sm text-white"
              placeholder="e.g. https://git.internal/org/repo.git"
            />
          </div>
          <div>
            <label htmlFor="proj-desc" className="mb-1 block text-xs font-medium text-slate-300">
              Description (optional)
            </label>
            <textarea
              id="proj-desc"
              rows={3}
              maxLength={2000}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-2 text-sm text-white"
              placeholder="Brief overview of scope and owning team"
            />
          </div>
          <div className="flex gap-2">
            <button
              type="submit"
              disabled={creating}
              className="rounded-lg bg-sky-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-60"
            >
              {creating ? 'Creating...' : 'Create Project'}
            </button>
            <button
              type="button"
              onClick={() => setShowCreate(false)}
              className="rounded-lg border border-slate-700 px-4 py-2 text-sm text-slate-300 hover:bg-slate-800"
            >
              Cancel
            </button>
          </div>
        </form>
      )}

      <form onSubmit={handleSearch} className="flex gap-2">
        <div className="relative flex-1 max-w-md">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search projects..."
            aria-label="Search projects"
            className="w-full rounded-lg border border-slate-700 bg-surface pl-9 pr-3 py-2 text-sm text-white placeholder-slate-500"
          />
        </div>
        <button
          type="submit"
          className="rounded-lg border border-slate-700 bg-surface px-4 py-2 text-sm text-slate-200 hover:bg-slate-800"
        >
          Search
        </button>
      </form>

      {loading ? (
        <LoadingState message="Loading projects..." />
      ) : error ? (
        <ErrorState message={error} onRetry={() => void load(search)} />
      ) : projects.length === 0 ? (
        <div className="flex flex-col items-center gap-3 rounded-xl border border-dashed border-slate-700 bg-surface p-12 text-center">
          <FolderGit2 className="h-9 w-9 text-slate-500" />
          <h2 className="text-base font-semibold text-slate-200">No projects found</h2>
          <p className="max-w-sm text-sm text-slate-400">
            {canMutateProjects
              ? 'Create your first project to organize future assets, scans, and findings.'
              : 'No projects are currently visible to your account.'}
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          <p className="text-xs text-slate-400">
            Showing {projects.length} of {totalItems} project{totalItems === 1 ? '' : 's'}
          </p>
          <div className="grid gap-4 md:grid-cols-2">
            {projects.map((project) => (
              <Link
                key={project.id}
                to={`/projects/${project.id}`}
                className="group rounded-xl border border-slate-800 bg-surface p-5 transition hover:border-sky-600/60"
              >
                <div className="flex items-start justify-between gap-2">
                  <h3 className="text-base font-semibold text-white group-hover:text-sky-300">
                    {project.name}
                  </h3>
                  <span className="shrink-0 rounded bg-slate-800 px-2 py-0.5 text-[11px] font-medium text-sky-300">
                    {project.environmentType}
                  </span>
                </div>
                <p className="mt-2 line-clamp-2 text-sm text-slate-400">
                  {project.description ?? 'No description provided.'}
                </p>
                <div className="mt-4 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500">
                  <span>Owner: {project.ownerName}</span>
                  <span>{new Date(project.createdAt).toLocaleDateString()}</span>
                </div>
              </Link>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
