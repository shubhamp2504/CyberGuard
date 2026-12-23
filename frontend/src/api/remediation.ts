import { api } from './client';
import type { FindingComment, RemediationPriority, RemediationTask } from '../types';

export const remediationApi = {
  async listComments(findingId: string): Promise<FindingComment[]> {
    const res = await api.get<FindingComment[]>(`/api/v1/findings/${findingId}/comments`);
    return res.data;
  },

  async addComment(findingId: string, body: string): Promise<FindingComment> {
    const res = await api.post<FindingComment>(`/api/v1/findings/${findingId}/comments`, { body });
    return res.data;
  },

  async getTask(findingId: string): Promise<RemediationTask | null> {
    const res = await api.get<RemediationTask>(`/api/v1/findings/${findingId}/remediation`);
    return res.status === 204 ? null : res.data;
  },

  async upsertTask(
    findingId: string,
    payload: { assigneeEmail?: string; priority: RemediationPriority; dueDate?: string; notes?: string }
  ): Promise<RemediationTask> {
    const res = await api.post<RemediationTask>(`/api/v1/findings/${findingId}/remediation`, payload);
    return res.data;
  },

  async board(): Promise<RemediationTask[]> {
    const res = await api.get<RemediationTask[]>('/api/v1/remediation/board');
    return res.data;
  },
};
