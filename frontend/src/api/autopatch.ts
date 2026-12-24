import { api } from './client';
import type {
  AutoPatchEligibilityItem,
  AutoPatchRequestPayload,
  PatchPreviewResponse,
} from '../types';

export const autopatchApi = {
  async checkEligibility(findingIds: string[]): Promise<AutoPatchEligibilityItem[]> {
    const res = await api.post<AutoPatchEligibilityItem[]>('/api/v1/autopatch/eligibility', {
      findingIds,
    });
    return res.data;
  },

  async preview(
    file: File,
    payload: AutoPatchRequestPayload,
    onProgress?: (percent: number) => void,
  ): Promise<PatchPreviewResponse> {
    const form = new FormData();
    form.append('file', file);
    form.append('request', JSON.stringify(payload));
    const res = await api.post<PatchPreviewResponse>('/api/v1/autopatch/preview', form, {
      onUploadProgress: (evt) => {
        if (onProgress && evt.total) {
          onProgress(Math.min(100, Math.round((evt.loaded * 100) / evt.total)));
        }
      },
    });
    return res.data;
  },

  async applyAndDownloadZip(
    file: File,
    payload: AutoPatchRequestPayload,
    onProgress?: (percent: number) => void,
  ): Promise<{ filename: string; appliedCount: number; sha256: string }> {
    const form = new FormData();
    form.append('file', file);
    form.append('request', JSON.stringify(payload));
    const res = await api.post<Blob>('/api/v1/autopatch/apply-zip', form, {
      responseType: 'blob',
      onUploadProgress: (evt) => {
        if (onProgress && evt.total) {
          onProgress(Math.min(100, Math.round((evt.loaded * 100) / evt.total)));
        }
      },
    });

    const cd = String(res.headers['content-disposition'] ?? '');
    const match = cd.match(/filename="([^"]+)"/i);
    const filename = match?.[1] ?? 'cyberguard-patched.zip';
    const appliedCount = Number(res.headers['x-cyberguard-applied-count'] ?? 0);
    const sha256 = String(res.headers['x-cyberguard-patch-sha256'] ?? '');

    const blobUrl = window.URL.createObjectURL(res.data);
    const a = document.createElement('a');
    a.href = blobUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.URL.revokeObjectURL(blobUrl);

    return { filename, appliedCount, sha256 };
  },
};
