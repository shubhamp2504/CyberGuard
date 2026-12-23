import { api } from './client';
import type { AuditEvent, DashboardSummary, HealthResponse, PageResponse } from '../types';

export const dashboardApi = {
  async summary(): Promise<DashboardSummary> {
    const res = await api.get<DashboardSummary>('/api/v1/dashboard/summary');
    return res.data;
  },

  async health(): Promise<HealthResponse> {
    const res = await api.get<HealthResponse>('/actuator/health');
    return res.data;
  },

  async auditEvents(page = 0, size = 20): Promise<PageResponse<AuditEvent>> {
    const res = await api.get<PageResponse<AuditEvent>>('/api/v1/audit-events', {
      params: { page, size },
    });
    return res.data;
  },
};
