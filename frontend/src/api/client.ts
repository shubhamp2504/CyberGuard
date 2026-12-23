import axios, { AxiosError, InternalAxiosRequestConfig } from 'axios';
import type { ApiErrorPayload } from '../types';

export const api = axios.create({
  baseURL: '',
  withCredentials: true,
  headers: {
    Accept: 'application/json',
  },
});

let cachedCsrf: { headerName: string; token: string } | null = null;
let csrfPromise: Promise<{ headerName: string; token: string }> | null = null;

export function clearCsrfCache(): void {
  cachedCsrf = null;
}

export async function ensureCsrfToken(force = false): Promise<{ headerName: string; token: string }> {
  if (cachedCsrf && !force) {
    return cachedCsrf;
  }
  if (!csrfPromise || force) {
    csrfPromise = api
      .get<{ headerName: string; token: string }>('/api/v1/auth/csrf')
      .then((res) => {
        cachedCsrf = res.data;
        return res.data;
      })
      .finally(() => {
        csrfPromise = null;
      });
  }
  return csrfPromise;
}

const MUTATING_METHODS = new Set(['post', 'put', 'patch', 'delete']);

api.interceptors.request.use(async (config: InternalAxiosRequestConfig) => {
  const method = (config.method ?? 'get').toLowerCase();
  if (MUTATING_METHODS.has(method)) {
    const csrf = await ensureCsrfToken();
    config.headers.set(csrf.headerName, csrf.token);
  }
  return config;
});

export function extractApiError(error: unknown, fallback = 'Something went wrong.'): string {
  if (axios.isAxiosError(error)) {
    const axiosError = error as AxiosError<ApiErrorPayload>;
    const data = axiosError.response?.data;
    if (data?.fieldErrors && Object.keys(data.fieldErrors).length > 0) {
      return Object.values(data.fieldErrors).join(' ');
    }
    if (data?.message) {
      return data.message;
    }
    if (axiosError.response?.status === 403) {
      return 'You do not have permission to perform this action.';
    }
    if (axiosError.response?.status === 401) {
      return 'Please sign in to continue.';
    }
  }
  return fallback;
}
