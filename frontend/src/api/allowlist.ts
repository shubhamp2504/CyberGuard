import { api } from './client';
import type { AllowlistEntry, CreateAllowlistPayload } from '../types';

export const allowlistApi = {
  async list(): Promise<AllowlistEntry[]> {
    const res = await api.get<AllowlistEntry[]>('/api/v1/admin/allowlist');
    return res.data;
  },

  async create(payload: CreateAllowlistPayload): Promise<AllowlistEntry> {
    const res = await api.post<AllowlistEntry>('/api/v1/admin/allowlist', payload);
    return res.data;
  },

  async setActive(entryId: string, active: boolean): Promise<AllowlistEntry> {
    const res = await api.patch<AllowlistEntry>(`/api/v1/admin/allowlist/${entryId}`, { active });
    return res.data;
  },

  async remove(entryId: string): Promise<void> {
    await api.delete(`/api/v1/admin/allowlist/${entryId}`);
  },
};
