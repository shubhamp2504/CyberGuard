import { api } from './client';
import type { Finding, FindingSeverity, FindingStatus, PageResponse } from '../types';

export interface FindingFilters {
  projectId?: string;
  assetId?: string;
  scanJobId?: string;
  severity?: FindingSeverity | '';
  status?: FindingStatus | '';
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
        toolName: filters.toolName || undefined,
        page: filters.page ?? 0,
        size: filters.size ?? 50,
      },
    });
    return res.data;
  },

  async updateStatus(findingId: string, status: FindingStatus): Promise<Finding> {
    const res = await api.patch<Finding>(`/api/v1/findings/${findingId}`, { status });
    return res.data;
  },
};
