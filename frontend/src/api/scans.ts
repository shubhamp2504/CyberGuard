import { api } from './client';
import type { PageResponse, ScanJob, ScannerStatus } from '../types';

export interface UploadProgressInfo {
  loaded: number;
  total: number;
  percent: number;
}

export const scansApi = {
  async scannerStatuses(): Promise<ScannerStatus[]> {
    const res = await api.get<ScannerStatus[]>('/api/v1/scanners/status');
    return res.data;
  },

  async list(page = 0, size = 25): Promise<PageResponse<ScanJob>> {
    const res = await api.get<PageResponse<ScanJob>>('/api/v1/scans', { params: { page, size } });
    return res.data;
  },

  async get(scanId: string): Promise<ScanJob> {
    const res = await api.get<ScanJob>(`/api/v1/scans/${scanId}`);
    return res.data;
  },

  async listGitBranches(repoUrl: string): Promise<string[]> {
    const res = await api.get<string[]>('/api/v1/git/branches', { params: { repoUrl } });
    return res.data;
  },

  async launchGitScan(
    assetId: string,
    payload: { repoUrl: string; branch: string; methods: string[]; scanGitHistory?: boolean }
  ): Promise<ScanJob> {
    const res = await api.post<ScanJob>(`/api/v1/assets/${assetId}/scans/git`, payload);
    return res.data;
  },

  async uploadZipScan(
    assetId: string,
    file: File,
    methods: string[],
    onProgress?: (info: UploadProgressInfo) => void
  ): Promise<ScanJob> {
    const form = new FormData();
    form.append('file', file);
    if (methods.length > 0) {
      form.append('methods', methods.join(','));
    }
    const res = await api.post<ScanJob>(`/api/v1/assets/${assetId}/scans/upload`, form, {
      onUploadProgress: (evt) => {
        if (!onProgress) return;
        const total = evt.total && evt.total > 0 ? evt.total : file.size;
        const loaded = Math.min(evt.loaded, total);
        const percent = total > 0 ? Math.min(100, Math.round((loaded / total) * 100)) : 0;
        onProgress({ loaded, total, percent });
      },
    });
    return res.data;
  },

  async launchPassiveWeb(assetId: string): Promise<ScanJob> {
    const res = await api.post<ScanJob>(`/api/v1/assets/${assetId}/scans/passive-web`);
    return res.data;
  },

  async cancel(scanId: string): Promise<ScanJob> {
    const res = await api.post<ScanJob>(`/api/v1/scans/${scanId}/cancel`);
    return res.data;
  },
};
