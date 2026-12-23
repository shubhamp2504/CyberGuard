import { render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { assetsApi } from '../api/assets';
import { endpointsApi } from '../api/endpoints';
import { projectsApi } from '../api/projects';
import { EndpointsPage } from '../pages/EndpointsPage';

vi.mock('../api/endpoints', () => ({
  endpointsApi: {
    summary: vi.fn(),
    list: vi.fn(),
    importOpenApi: vi.fn(),
    discoverRoutes: vi.fn(),
  },
}));
vi.mock('../api/projects', () => ({
  projectsApi: { list: vi.fn() },
}));
vi.mock('../api/assets', () => ({
  assetsApi: { listByProject: vi.fn() },
}));
vi.mock('../auth/AuthContext', () => ({
  useAuth: () => ({ canMutateProjects: true }),
}));

describe('EndpointsPage', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(projectsApi.list).mockResolvedValue({
      items: [], page: 0, size: 50, totalItems: 0, totalPages: 0,
    });
    vi.mocked(assetsApi.listByProject).mockResolvedValue([]);
    vi.mocked(endpointsApi.summary).mockResolvedValue({
      totalEndpoints: 1,
      openApiCount: 0,
      springMvcCount: 1,
      missingAuthCount: 0,
      anonOrPublicCount: 1,
      bolaReviewCount: 1,
    });
    vi.mocked(endpointsApi.list).mockResolvedValue({
      items: [{
        id: 'ep-1',
        projectId: 'p-1',
        projectName: 'Unified Portal',
        assetId: 'a-1',
        assetName: 'employer',
        sourceKind: 'SPRING_MVC_SOURCE',
        httpMethod: 'GET',
        path: '/no-auth/member/{uan}',
        controllerClass: 'MemberController',
        handlerMethod: 'getMember',
        responseMode: 'JSON_BODY',
        authStatus: 'ANON_OR_PUBLIC',
        securityDetails: 'Matches shiro.xml anon rule',
        reviewFlags: ['ANON_RULE_MATCH', 'BOLA_MANUAL_REVIEW'],
        filePath: 'MemberController.java',
        lineNumber: 12,
        updatedAt: new Date().toISOString(),
      }],
      page: 0, size: 100, totalItems: 1, totalPages: 1,
    });
  });

  it('renders source-derived endpoint inventory and review flags', async () => {
    render(<EndpointsPage />);
    expect(await screen.findByText('/no-auth/member/{uan}')).toBeInTheDocument();
    expect(screen.getByText('BOLA_MANUAL_REVIEW')).toBeInTheDocument();
    expect(screen.getByText('ANON_RULE_MATCH')).toBeInTheDocument();
  });
});
