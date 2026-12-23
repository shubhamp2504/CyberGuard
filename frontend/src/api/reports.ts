import { api } from './client';
import type { ScanReport } from '../types';

export const reportsApi = {
  async get(scanId: string): Promise<ScanReport> {
    const res = await api.get<ScanReport>(`/api/v1/reports/${scanId}`);
    return res.data;
  },

  csvDownloadUrl(scanId: string): string {
    return `/api/v1/reports/${scanId}/export/csv`;
  },

  pdfDownloadUrl(scanId: string): string {
    return `/api/v1/reports/${scanId}/export/pdf`;
  },
};
