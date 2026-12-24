import { api } from './client';
import type { FindingComment, RemediationPriority, RemediationTask, User } from '../types';

export const remediationApi = {
  async assignableUsers(): Promise<User[]> {
    const res = await api.get<User[]>('/api/v1/users/assignable');
    return res.data;
  },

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

  async bulkAssign(payload: {
    findingIds: string[];
    assigneeEmail?: string;
    priority: RemediationPriority;
    dueDate?: string;
    notes?: string;
  }): Promise<{ updatedCount: number; assigneeEmail: string | null; priority: RemediationPriority }> {
    const res = await api.post<{
      updatedCount: number;
      assigneeEmail: string | null;
      priority: RemediationPriority;
    }>('/api/v1/remediation/bulk-assign', payload);
    return res.data;
  },

  async board(assignedToMe = false): Promise<RemediationTask[]> {
    const res = await api.get<RemediationTask[]>('/api/v1/remediation/board', {
      params: { assignedToMe: assignedToMe ? true : undefined },
    });
    return res.data;
  },
};
