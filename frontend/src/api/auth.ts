import { api, clearCsrfCache, ensureCsrfToken } from './client';
import type { User } from '../types';

export const authApi = {
  async me(): Promise<User> {
    const res = await api.get<User>('/api/v1/auth/me');
    return res.data;
  },

  async register(fullName: string, email: string, password: string): Promise<User> {
    await ensureCsrfToken(true);
    const res = await api.post<User>('/api/v1/auth/register', { fullName, email, password });
    return res.data;
  },

  async login(email: string, password: string): Promise<User> {
    await ensureCsrfToken(true);
    const res = await api.post<User>('/api/v1/auth/login', { email, password });
    clearCsrfCache();
    await ensureCsrfToken(true);
    return res.data;
  },

  async logout(): Promise<void> {
    await api.post('/api/v1/auth/logout');
    clearCsrfCache();
  },
};
