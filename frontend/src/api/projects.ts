import { api } from './client';
import type {
  CreateProjectPayload,
  PageResponse,
  Project,
  UpdateProjectPayload,
} from '../types';

export const projectsApi = {
  async list(search = '', page = 0, size = 20): Promise<PageResponse<Project>> {
    const res = await api.get<PageResponse<Project>>('/api/v1/projects', {
      params: { search: search.trim() || undefined, page, size },
    });
    return res.data;
  },

  async get(projectId: string): Promise<Project> {
    const res = await api.get<Project>(`/api/v1/projects/${projectId}`);
    return res.data;
  },

  async create(payload: CreateProjectPayload): Promise<Project> {
    const res = await api.post<Project>('/api/v1/projects', payload);
    return res.data;
  },

  async update(projectId: string, payload: UpdateProjectPayload): Promise<Project> {
    const res = await api.patch<Project>(`/api/v1/projects/${projectId}`, payload);
    return res.data;
  },

  async remove(projectId: string): Promise<void> {
    await api.delete(`/api/v1/projects/${projectId}`);
  },
};
