import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { assetsApi } from '../api/assets';
import { AssetsPanel } from '../components/AssetsPanel';

vi.mock('../api/assets', () => ({
  assetsApi: {
    listByProject: vi.fn(),
    create: vi.fn(),
    remove: vi.fn(),
    recordAuthorisation: vi.fn(),
    history: vi.fn(),
    safetyCheck: vi.fn(),
  },
}));

describe('AssetsPanel', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('renders asset hierarchy badge and displays live safety gate denial', async () => {
    vi.mocked(assetsApi.listByProject).mockResolvedValue([
      {
        id: 'asset-1',
        projectId: 'proj-1',
        parentAssetId: 'parent-1',
        parentAssetName: 'unified-portal',
        name: 'employer',
        assetType: 'MODULE',
        canonicalTarget: 'unified-portal/employer',
        ownerContact: 'team@example.org',
        authorisationStatus: 'PENDING',
        approvedScope: null,
        exclusions: null,
        allowedTestMethods: ['SAST', 'SECRETS'],
        windowStart: null,
        windowEnd: null,
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      },
    ]);

    vi.mocked(assetsApi.safetyCheck).mockResolvedValue({
      assetId: 'asset-1',
      assetName: 'employer',
      assetType: 'MODULE',
      requestedMethod: 'SAST',
      allowed: false,
      authorisationStatus: 'PENDING',
      allowlistMatched: false,
      matchedAllowlistEntry: null,
      resolvedAddresses: [],
      reasons: ['Asset authorisation status is PENDING; must be AUTHORISED before scanning.'],
    });

    render(<AssetsPanel projectId="proj-1" canModify={true} />);

    expect(await screen.findByText('employer')).toBeInTheDocument();
    expect(screen.getByText(/child of unified-portal/i)).toBeInTheDocument();

    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: /safety check/i }));

    await waitFor(() => {
      expect(screen.getByText(/Safety Gate \(SAST\): BLOCKED/i)).toBeInTheDocument();
      expect(screen.getByText(/must be AUTHORISED before scanning/i)).toBeInTheDocument();
    });
  });
});
