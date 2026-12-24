import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { DashboardPage } from '../pages/DashboardPage';

vi.mock('../auth/AuthContext', () => ({
  useAuth: () => ({
    user: {
      id: 'u1',
      email: 'admin@cyberguard.local',
      fullName: 'Security Lead',
      roles: ['ADMIN'],
      createdAt: '2026-12-23T00:00:00Z',
    },
    canMutateProjects: true,
    canViewAudit: true,
    isAdmin: true,
  }),
}));

vi.mock('../api/dashboard', () => ({
  dashboardApi: {
    summary: vi.fn().mockResolvedValue({
      totalProjects: 1,
      totalAssets: 2,
      authorisedAssets: 1,
      completedScans: 1,
      totalFindings: 206,
      openFindings: 206,
      fixedFindings: 0,
      dismissedFindings: 0,
      totalEndpoints: 1280,
      declaredAuthEndpoints: 1152,
      anonEndpoints: 128,
      missingAuthEndpoints: 0,
      bolaReviewEndpoints: 131,
      hdivExemptionEndpoints: 51,
      scopeLabel: 'All projects visible',
      phaseStatusNotes: ['Source & secret scanning active.'],
      findingsBySeverity: [
        { severity: 'CRITICAL', count: 1 },
        { severity: 'HIGH', count: 83 },
        { severity: 'MEDIUM', count: 121 },
        { severity: 'LOW', count: 1 },
        { severity: 'INFORMATIONAL', count: 0 },
      ],
      findingsByStatus: [
        { status: 'OPEN', count: 206 },
        { status: 'FIXED', count: 0 },
      ],
      findingsByCategory: [
        { category: 'SAST', count: 112 },
        { category: 'SECRETS', count: 83 },
      ],
      priorityFindings: [
        {
          id: 'f1',
          title: 'Potential hardcoded token',
          ruleId: 'CG-SECRET-TOKEN',
          category: 'SECRETS',
          severity: 'CRITICAL',
          status: 'OPEN',
          projectName: 'EPFO Unified Portal',
          assetName: 'employer',
          filePath: 'sonar-project.properties',
          lineNumber: 4,
          lastSeenAt: '2026-12-23T09:34:00Z',
        },
      ],
      recentScans: [
        {
          id: 's1',
          projectName: 'EPFO Unified Portal',
          assetName: 'employer',
          scanProfile: 'SOURCE_BASELINE',
          status: 'PARTIAL',
          totalFindings: 209,
          criticalCount: 1,
          highCount: 83,
          createdAt: '2026-12-23T09:33:56Z',
          finishedAt: '2026-12-23T09:34:03Z',
        },
      ],
      attackVectors: [
        {
          id: 'CREDENTIAL_THEFT',
          name: 'Credential & Token Theft',
          description: 'Hardcoded tokens and properties.',
          status: 'EXPOSED',
          findingCount: 83,
          endpointCount: 0,
          linkTo: '/findings?severity=CRITICAL',
        },
      ],
      overdueSlaFindings: 4,
      avgMttrDays: 3.5,
      trend30Days: [
        { date: '2026-12-22', detected: 2, fixed: 1 },
        { date: '2026-12-23', detected: 5, fixed: 0 },
      ],
    }),
    health: vi.fn().mockResolvedValue({
      status: 'UP',
      components: {
        db: { status: 'UP' },
        redis: { status: 'UP' },
      },
    }),
  },
}));

vi.mock('../api/scans', () => ({
  scansApi: {
    list: vi.fn().mockResolvedValue({
      items: [],
      page: 0,
      size: 10,
      totalItems: 0,
      totalPages: 0,
    }),
  },
}));

vi.mock('../api/threatIntel', () => ({
  threatIntelApi: {
    summary: vi.fn().mockResolvedValue({
      source: 'CISA_KEV',
      synced: true,
      catalogVersion: '2026.12.23',
      dateReleased: '2026-12-23T00:00:00Z',
      lastSyncStatus: 'SUCCESS',
      lastSyncedAt: '2026-12-23T09:34:00Z',
      lastSyncMessage: 'Synced',
      totalAdvisories: 1200,
      stackMatchedCount: 45,
      ransomwareCount: 280,
      addedLast30Days: 12,
      recentStackMatches: [
        {
          cveId: 'CVE-2022-22965',
          vendorProject: 'VMware',
          product: 'Spring Framework',
          vulnerabilityName: 'Spring Framework RCE',
          dateAdded: '2022-04-04',
          shortDescription: null,
          requiredAction: null,
          dueDate: '2022-04-25',
          knownRansomwareUse: false,
          cwes: ['CWE-94'],
          stackMatched: true,
          stackMatches: ['Spring'],
          referenceUrls: ['https://nvd.nist.gov/vuln/detail/CVE-2022-22965'],
          source: 'CISA_KEV',
          syncedAt: '2026-12-23T09:34:00Z',
        },
      ],
    }),
    sync: vi.fn(),
  },
}));

describe('DashboardPage', () => {
  it('renders live security posture metrics, priority findings, and recent scans', async () => {
    render(
      <MemoryRouter>
        <DashboardPage />
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect(screen.getByText('Security Posture Overview')).toBeInTheDocument();
    });

    expect(screen.getByText(/1 critical finding requires immediate attention/i)).toBeInTheDocument();
    expect(screen.getByText('1,280')).toBeInTheDocument();
    expect(screen.getByText('Potential hardcoded token')).toBeInTheDocument();
    expect(screen.getByText('ALL SYSTEMS UP')).toBeInTheDocument();
    expect(screen.getByText('PARTIAL')).toBeInTheDocument();
    expect(screen.getByText('Attack-Vector Readiness Matrix')).toBeInTheDocument();
    expect(screen.getByText('Credential & Token Theft')).toBeInTheDocument();
    expect(screen.getByText('CVE-2022-22965')).toBeInTheDocument();
    expect(screen.getByText('Asset Authorisation')).toBeInTheDocument();
    expect(screen.getByText('Protected Endpoints')).toBeInTheDocument();
    expect(screen.getByText('Remediation Progress')).toBeInTheDocument();
    expect(screen.getByText(/4 open findings are past SLA target/i)).toBeInTheDocument();
    expect(screen.getByText('30-Day Open vs Fixed Trend')).toBeInTheDocument();
    expect(screen.getByText('3.5d avg')).toBeInTheDocument();
    expect(screen.queryByText(/arrives in Phase 2/i)).not.toBeInTheDocument();
  });
});
