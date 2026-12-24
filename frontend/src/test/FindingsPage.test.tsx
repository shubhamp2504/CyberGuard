import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { findingsApi } from '../api/findings';
import { FindingsPage } from '../pages/FindingsPage';

vi.mock('../api/projects', () => ({
  projectsApi: {
    list: vi.fn().mockResolvedValue({ items: [], page: 0, size: 100, totalItems: 0, totalPages: 0 }),
  },
}));

vi.mock('../api/assets', () => ({
  assetsApi: {
    listByProject: vi.fn().mockResolvedValue([]),
  },
}));

vi.mock('../api/findings', () => ({
  findingsApi: {
    list: vi.fn(),
    updateStatus: vi.fn(),
    bulkUpdateStatus: vi.fn(),
  },
}));

vi.mock('../api/remediation', () => ({
  remediationApi: {
    assignableUsers: vi.fn().mockResolvedValue([
      {
        id: 'u-1',
        email: 'dev@cyberguard.local',
        fullName: 'Dev User',
        roles: ['DEVELOPER'],
        createdAt: new Date().toISOString(),
      },
    ]),
    listComments: vi.fn().mockResolvedValue([]),
    getTask: vi.fn().mockResolvedValue(null),
    addComment: vi.fn(),
    upsertTask: vi.fn(),
    bulkAssign: vi.fn(),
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
      guidance: {
        whyItMatters: 'Hardcoded credentials leak via Git history.',
        codeLanguage: 'properties / env',
        vulnerableExample: 'sonar.token=redacted',
        secureExample: 'sonar.token=${SONAR_TOKEN}',
        verificationSteps: ['Rotate token immediately.'],
        standards: ['CWE-798', 'OWASP A02:2021'],
        slaDays: 7,
        references: [
          { label: 'CWE-798', url: 'https://cwe.mitre.org/data/definitions/798.html' },
        ],
      },
    };
    vi.mocked(findingsApi.list).mockResolvedValue({
      items: [sample],
      page: 0,
      size: 100,
      totalItems: 1,
      totalPages: 1,
    });
    vi.mocked(findingsApi.updateStatus).mockResolvedValue({ ...sample, status: 'IN_PROGRESS' });

    render(
      <MemoryRouter>
        <FindingsPage />
      </MemoryRouter>,
    );

    const user = userEvent.setup();
    await user.click(await screen.findByText('sonar-project.properties'));
    await user.click(await screen.findByText('Potential hardcoded API/access token'));
    expect(screen.getByText(/\[REDACTED\]/)).toBeInTheDocument();
    expect(screen.getByText('SLA: 7d')).toBeInTheDocument();
    expect(screen.getByText(/Before — Noncompliant Pattern/i)).toBeInTheDocument();
    expect(screen.getByText(/After — Compliant Fix/i)).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText(/Status for/i), 'IN_PROGRESS');
    await waitFor(() => {
      expect(findingsApi.updateStatus).toHaveBeenCalledWith('f-1', 'IN_PROGRESS');
    });
  });
});
