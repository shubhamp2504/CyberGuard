import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { findingsApi } from '../api/findings';
import { FindingsPage } from '../pages/FindingsPage';

vi.mock('../api/findings', () => ({
  findingsApi: {
    list: vi.fn(),
    updateStatus: vi.fn(),
  },
}));

vi.mock('../api/remediation', () => ({
  remediationApi: {
    listComments: vi.fn().mockResolvedValue([]),
    getTask: vi.fn().mockResolvedValue(null),
    addComment: vi.fn(),
    upsertTask: vi.fn(),
    board: vi.fn().mockResolvedValue([]),
  },
}));

vi.mock('../auth/AuthContext', () => ({
  useAuth: () => ({ canMutateProjects: true }),
}));

describe('FindingsPage', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('displays redacted evidence on expand and updates finding status', async () => {
    const sample = {
      id: 'f-1',
      projectId: 'p-1',
      projectName: 'Unified Portal',
      assetId: 'a-1',
      assetName: 'employer',
      scanJobId: 's-1',
      toolName: 'CYBERGUARD_BUILTIN',
      ruleId: 'CG-SECRET-TOKEN',
      title: 'Potential hardcoded API/access token',
      description: 'Redacted credential pattern found.',
      category: 'SECRETS',
      severity: 'CRITICAL' as const,
      confidence: 'HIGH' as const,
      status: 'OPEN' as const,
      filePath: 'sonar-project.properties',
      lineNumber: 4,
      redactedEvidence: 'Redacted token: sqp_...[REDACTED](40 chars)',
      impact: 'Token exposure risk.',
      remediation: 'Rotate immediately.',
      referenceUrl: null,
      firstSeenAt: new Date().toISOString(),
      lastSeenAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    vi.mocked(findingsApi.list).mockResolvedValue({
      items: [sample],
      page: 0,
      size: 100,
      totalItems: 1,
      totalPages: 1,
    });
    vi.mocked(findingsApi.updateStatus).mockResolvedValue({ ...sample, status: 'IN_PROGRESS' });

    render(<FindingsPage />);

    const user = userEvent.setup();
    await user.click(await screen.findByText('Potential hardcoded API/access token'));
    expect(screen.getByText(/\[REDACTED\]/)).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText(/Status for/i), 'IN_PROGRESS');
    await waitFor(() => {
      expect(findingsApi.updateStatus).toHaveBeenCalledWith('f-1', 'IN_PROGRESS');
    });
  });
});
