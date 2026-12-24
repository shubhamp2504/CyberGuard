import { api } from './client';
import type { AdminUser, UpdateAdminUserPayload } from '../types';

export const adminUsersApi = {
  async list(): Promise<AdminUser[]> {
    const res = await api.get<AdminUser[]>('/api/v1/admin/users');
    return res.data;
  },

  async update(userId: string, payload: UpdateAdminUserPayload): Promise<AdminUser> {
    const res = await api.patch<AdminUser>(`/api/v1/admin/users/${userId}`, payload);
    return res.data;
  },
};
