import { api } from './client';
import type {
  EndpointAuthStatus,
  EndpointEntry,
  EndpointImportResult,
  EndpointSourceKind,
  EndpointSummary,
  PageResponse,
} from '../types';

export interface EndpointFilters {
  projectId?: string;
  assetId?: string;
  sourceKind?: EndpointSourceKind | '';
  authStatus?: EndpointAuthStatus | '';
  search?: string;
  page?: number;
  size?: number;
}

export const endpointsApi = {
  async summary(): Promise<EndpointSummary> {
    const res = await api.get<EndpointSummary>('/api/v1/endpoints/summary');
    return res.data;
  },

  async list(filters: EndpointFilters = {}): Promise<PageResponse<EndpointEntry>> {
    const res = await api.get<PageResponse<EndpointEntry>>('/api/v1/endpoints', {
      params: {
        projectId: filters.projectId || undefined,
        assetId: filters.assetId || undefined,
        sourceKind: filters.sourceKind || undefined,
        authStatus: filters.authStatus || undefined,
        search: filters.search?.trim() || undefined,
        page: filters.page ?? 0,
        size: filters.size ?? 100,
      },
    });
    return res.data;
  },

  async importOpenApi(assetId: string, content: string, sourceLabel: string): Promise<EndpointImportResult> {
    const res = await api.post<EndpointImportResult>(`/api/v1/assets/${assetId}/openapi/import`, {
      content,
      sourceLabel,
    });
    return res.data;
  },

  async discoverRoutes(assetId: string, file: File): Promise<EndpointImportResult> {
    const form = new FormData();
    form.append('file', file);
    const res = await api.post<EndpointImportResult>(`/api/v1/assets/${assetId}/routes/discover`, form);
    return res.data;
  },
};
