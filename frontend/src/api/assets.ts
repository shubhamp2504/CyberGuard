import { api } from './client';
import type {
  Asset,
  AuthorisationRecord,
  CreateAssetPayload,
  CreateAuthorisationPayload,
  SafetyCheckResult,
} from '../types';

export const assetsApi = {
  async listByProject(projectId: string): Promise<Asset[]> {
    const res = await api.get<Asset[]>(`/api/v1/projects/${projectId}/assets`);
    return res.data;
  },

  async create(projectId: string, payload: CreateAssetPayload): Promise<Asset> {
    const res = await api.post<Asset>(`/api/v1/projects/${projectId}/assets`, payload);
    return res.data;
  },

  async remove(assetId: string): Promise<void> {
    await api.delete(`/api/v1/assets/${assetId}`);
  },

  async recordAuthorisation(assetId: string, payload: CreateAuthorisationPayload): Promise<AuthorisationRecord> {
    const res = await api.post<AuthorisationRecord>(`/api/v1/assets/${assetId}/authorisation`, payload);
    return res.data;
  },

  async history(assetId: string): Promise<AuthorisationRecord[]> {
    const res = await api.get<AuthorisationRecord[]>(`/api/v1/assets/${assetId}/authorisation`);
    return res.data;
  },

  async safetyCheck(assetId: string, requestedMethod?: string): Promise<SafetyCheckResult> {
    const res = await api.post<SafetyCheckResult>(`/api/v1/assets/${assetId}/safety-check`, {
      requestedMethod: requestedMethod || undefined,
    });
    return res.data;
  },
};
