import { api } from './client';
import type { Finding, FindingSeverity, FindingStatus, PageResponse } from '../types';

export interface FindingFilters {
  projectId?: string;
  assetId?: string;
  scanJobId?: string;
  severity?: FindingSeverity | '';
  status?: FindingStatus | '';
  category?: string;
  rule?: string;
  path?: string;
  assignedToMe?: boolean;
  unassignedOnly?: boolean;
  toolName?: string;
  page?: number;
  size?: number;
}

export const findingsApi = {
  async list(filters: FindingFilters = {}): Promise<PageResponse<Finding>> {
    const res = await api.get<PageResponse<Finding>>('/api/v1/findings', {
      params: {
        projectId: filters.projectId || undefined,
        assetId: filters.assetId || undefined,
        scanJobId: filters.scanJobId || undefined,
        severity: filters.severity || undefined,
        status: filters.status || undefined,
        category: filters.category || undefined,
        rule: filters.rule || undefined,
        path: filters.path || undefined,
        assignedToMe: filters.assignedToMe ? true : undefined,
        unassignedOnly: filters.unassignedOnly ? true : undefined,
        toolName: filters.toolName || undefined,
        page: filters.page ?? 0,
        size: filters.size ?? 100,
      },
    });
    return res.data;
  },

  async updateStatus(findingId: string, status: FindingStatus): Promise<Finding> {
    const res = await api.patch<Finding>(`/api/v1/findings/${findingId}`, { status });
    return res.data;
  },

  async bulkUpdateStatus(
    findingIds: string[],
    status: FindingStatus
  ): Promise<{ updatedCount: number; status: string }> {
    const res = await api.patch<{ updatedCount: number; status: string }>(
      '/api/v1/findings/bulk-status',
      { findingIds, status }
    );
    return res.data;
  },
};
