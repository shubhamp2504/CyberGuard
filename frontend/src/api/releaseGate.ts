import { api } from './client';
import type { ReleaseGateReport } from '../types';

export const releaseGateApi = {
  async evaluate(projectId: string): Promise<ReleaseGateReport> {
    const res = await api.get<ReleaseGateReport>(`/api/v1/release-gate/projects/${projectId}`);
    return res.data;
  },

  async syncSonarQube(
    projectId: string,
    sonarProjectKey: string,
    token?: string,
  ): Promise<ReleaseGateReport> {
    const res = await api.post<ReleaseGateReport>(
      `/api/v1/release-gate/projects/${projectId}/sonarqube-sync`,
      {
        sonarProjectKey,
        token: token && token.trim() ? token.trim() : undefined,
      },
    );
    return res.data;
  },
};
