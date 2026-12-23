import { render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { reportsApi } from '../api/reports';
import { scansApi } from '../api/scans';
import { ReportsPage } from '../pages/ReportsPage';

vi.mock('../api/scans', () => ({
  scansApi: { list: vi.fn() },
}));
vi.mock('../api/reports', () => ({
  reportsApi: {
    get: vi.fn(),
    csvDownloadUrl: (id: string) => `/api/v1/reports/${id}/export/csv`,
    pdfDownloadUrl: (id: string) => `/api/v1/reports/${id}/export/pdf`,
  },
}));

describe('ReportsPage', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(scansApi.list).mockResolvedValue({
      items: [{
        id: 'scan-1',
        projectId: 'p-1',
        projectName: 'Unified Portal',
        assetId: 'a-1',
        assetName: 'employer',
        requestedByEmail: 'dev@example.org',
        scanProfile: 'SOURCE_BASELINE',
        status: 'PARTIAL',
        requestedMethods: ['SAST', 'SECRETS'],
        sourceKind: 'ZIP_UPLOAD',
        sourceLabel: 'employer.zip',
        totalFindings: 1,
        criticalCount: 1, highCount: 0, mediumCount: 0, lowCount: 0, infoCount: 0,
        summary: 'done', errorMessage: null,
        createdAt: new Date().toISOString(), startedAt: null, finishedAt: null,
        executions: [],
      }],
      page: 0, size: 50, totalItems: 1, totalPages: 1,
    });
    vi.mocked(reportsApi.get).mockResolvedValue({
      scanId: 'scan-1',
      projectName: 'Unified Portal',
      assetName: 'employer',
      assetType: 'MODULE',
      targetScope: 'unified-portal/employer',
      scanProfile: 'SOURCE_BASELINE',
      scanStatus: 'PARTIAL',
      generatedAt: new Date().toISOString(),
      scanStartedAt: null, scanFinishedAt: null,
      totalFindings: 1, criticalCount: 1, highCount: 0, mediumCount: 0, lowCount: 0, infoCount: 0,
      rescanDiff: null,
      toolExecutions: [],
      limitations: ['Mapping aids only, not formal certification.'],
      findings: [{
        id: 'f-1', toolName: 'CYBERGUARD_BUILTIN', ruleId: 'CG-SECRET-TOKEN',
        title: 'Potential hardcoded token', category: 'SECRETS',
        severity: 'CRITICAL', confidence: 'HIGH', status: 'OPEN',
        filePath: 'sonar-project.properties', lineNumber: 4,
        redactedEvidence: '[REDACTED]', remediation: 'Rotate token.',
        complianceTags: ['CWE-798', 'OWASP A02:2021'],
      }],
    });
  });

  it('renders compliance tags and PDF/CSV export links', async () => {
    render(<ReportsPage />);
    expect(await screen.findByText('CWE-798')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /export pdf/i })).toHaveAttribute(
      'href', '/api/v1/reports/scan-1/export/pdf'
    );
    expect(screen.getByRole('link', { name: /export csv/i })).toHaveAttribute(
      'href', '/api/v1/reports/scan-1/export/csv'
    );
  });
});
