import { api } from './client';
import type { PageResponse, ThreatAdvisory, ThreatIntelSummary, ThreatSyncResult } from '../types';

export const threatIntelApi = {
  async summary(): Promise<ThreatIntelSummary> {
    const res = await api.get<ThreatIntelSummary>('/api/v1/threat-intel/summary');
    return res.data;
  },

  async list(params: {
    search?: string;
    stackOnly?: boolean;
    ransomwareOnly?: boolean;
    page?: number;
    size?: number;
  }): Promise<PageResponse<ThreatAdvisory>> {
    const res = await api.get<PageResponse<ThreatAdvisory>>('/api/v1/threat-intel/advisories', {
      params: {
        search: params.search || undefined,
        stackOnly: params.stackOnly ? true : undefined,
        ransomwareOnly: params.ransomwareOnly ? true : undefined,
        page: params.page ?? 0,
        size: params.size ?? 25,
      },
    });
    return res.data;
  },

  async sync(): Promise<ThreatSyncResult> {
    const res = await api.post<ThreatSyncResult>('/api/v1/threat-intel/sync');
    return res.data;
  },
};
