import axios from 'axios';
import { ArrowLeft, Trash2 } from 'lucide-react';
import { FormEvent, useCallback, useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { extractApiError } from '../api/client';
import { projectsApi } from '../api/projects';
import { useAuth } from '../auth/AuthContext';
import { ErrorState, LoadingState, PermissionDeniedState } from '../components/StateViews';
import type { EnvironmentType, Project } from '../types';

export function ProjectDetailPage() {
  const { projectId } = useParams<{ projectId: string }>();
  const navigate = useNavigate();
  const { user } = useAuth();

  const [project, setProject] = useState<Project | null>(null);
  const [loading, setLoading] = useState(true);
  const [forbidden, setForbidden] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [repoRef, setRepoRef] = useState('');
  const [environmentType, setEnvironmentType] = useState<EnvironmentType>('DEVELOPMENT');
  const [saving, setSaving] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!projectId) return;
    setLoading(true);
    setError(null);
    setForbidden(false);
    try {
      const data = await projectsApi.get(projectId);
      setProject(data);
      setName(data.name);
      setDescription(data.description ?? '');
      setRepoRef(data.repositoryReference ?? '');
      setEnvironmentType(data.environmentType);
    } catch (err) {
      if (axios.isAxiosError(err) && err.response?.status === 403) {
        setForbidden(true);
      } else {
        setError(extractApiError(err, 'Unable to load project details.'));
      }
    } finally {
      setLoading(false);
    }
  }, [projectId]);

  useEffect(() => {
    void load();
  }, [load]);

  if (loading) return <LoadingState message="Loading project..." />;
  if (forbidden) return <PermissionDeniedState message="You do not have access to this project." />;
  if (error || !project) {
    return <ErrorState message={error ?? 'Project not found.'} onRetry={() => void load()} />;
  }

  const canModify =
    user?.roles.includes('ADMIN') ||
    (project.ownerId === user?.id && !user?.roles.every((r) => r === 'READ_ONLY'));

  const handleSave = async (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setStatusMsg(null);
    setError(null);
    try {
      const updated = await projectsApi.update(project.id, {
        name: name.trim(),
        description: description.trim(),
        repositoryReference: repoRef.trim(),
        environmentType,
      });
      setProject(updated);
      setStatusMsg('Project updated.');
    } catch (err) {
      setError(extractApiError(err, 'Unable to update project.'));
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async () => {
    if (!window.confirm(`Delete project "${project.name}"? This cannot be undone.`)) {
      return;
    }
    try {
      await projectsApi.remove(project.id);
      navigate('/projects', { replace: true });
    } catch (err) {
      setError(extractApiError(err, 'Unable to delete project.'));
    }
  };

  return (
    <div className="space-y-6">
      <Link to="/projects" className="inline-flex items-center gap-1.5 text-sm text-sky-400 hover:text-sky-300">
        <ArrowLeft className="h-4 w-4" />
        Back to Projects
      </Link>

      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">{project.name}</h1>
          <p className="mt-1 text-xs text-slate-400">
            Owner: {project.ownerName} ({project.ownerEmail}) · ID: {project.id}
          </p>
        </div>
        {canModify && (
          <button
            type="button"
            onClick={() => void handleDelete()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-rose-800/70 bg-rose-950/30 px-3 py-2 text-sm text-rose-200 hover:bg-rose-950/70"
          >
            <Trash2 className="h-4 w-4" />
            Delete
          </button>
        )}
      </div>

      {statusMsg && (
        <div className="rounded-lg border border-emerald-800/70 bg-emerald-950/40 px-3 py-2 text-sm text-emerald-200">
          {statusMsg}
        </div>
      )}

      <form onSubmit={(e) => void handleSave(e)} className="space-y-4 rounded-xl border border-slate-800 bg-surface p-6">
        <h2 className="text-base font-semibold text-white">Project Settings</h2>
        <div className="grid gap-4 md:grid-cols-2">
          <div>
            <label htmlFor="detail-name" className="mb-1 block text-xs font-medium text-slate-300">
              Name
            </label>
            <input
              id="detail-name"
              type="text"
              disabled={!canModify}
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-2 text-sm text-white disabled:opacity-60"
            />
          </div>
          <div>
            <label htmlFor="detail-env" className="mb-1 block text-xs font-medium text-slate-300">
              Environment
            </label>
            <select
              id="detail-env"
              disabled={!canModify}
              value={environmentType}
              onChange={(e) => setEnvironmentType(e.target.value as EnvironmentType)}
              className="w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-2 text-sm text-white disabled:opacity-60"
            >
              <option value="DEVELOPMENT">DEVELOPMENT</option>
              <option value="STAGING">STAGING</option>
              <option value="PRODUCTION">PRODUCTION</option>
              <option value="LAB">LAB</option>
            </select>
          </div>
        </div>
        <div>
          <label htmlFor="detail-repo" className="mb-1 block text-xs font-medium text-slate-300">
            Repository Reference
          </label>
          <input
            id="detail-repo"
            type="text"
            disabled={!canModify}
            value={repoRef}
            onChange={(e) => setRepoRef(e.target.value)}
            className="w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-2 text-sm text-white disabled:opacity-60"
          />
        </div>
        <div>
          <label htmlFor="detail-desc" className="mb-1 block text-xs font-medium text-slate-300">
            Description
          </label>
          <textarea
            id="detail-desc"
            rows={3}
            disabled={!canModify}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            className="w-full rounded-lg border border-slate-700 bg-slatebg px-3 py-2 text-sm text-white disabled:opacity-60"
          />
        </div>
        {canModify && (
          <button
            type="submit"
            disabled={saving}
            className="rounded-lg bg-sky-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-60"
          >
            {saving ? 'Saving...' : 'Save Changes'}
          </button>
        )}
      </form>

      <section className="rounded-xl border border-dashed border-slate-700 bg-surface/60 p-6">
        <h2 className="text-sm font-semibold text-slate-200">Assets, Authorisation & Scans (Upcoming)</h2>
        <p className="mt-1 text-xs text-slate-400">
          Phase 2 adds target registration, multi-module links, authorisation records, and SSRF allowlist
          validation. Phase 3 adds Gitleaks, Trivy/CycloneDX, and Semgrep scanning.
        </p>
      </section>
    </div>
  );
}
