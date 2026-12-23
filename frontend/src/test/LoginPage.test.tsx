import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { authApi } from '../api/auth';
import { AuthProvider } from '../auth/AuthContext';
import { LoginPage } from '../pages/LoginPage';

vi.mock('../api/auth', () => ({
  authApi: {
    me: vi.fn(),
    login: vi.fn(),
    register: vi.fn(),
    logout: vi.fn(),
  },
}));

describe('LoginPage', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(authApi.me).mockRejectedValue(new Error('Unauthenticated'));
  });

  it('submits credentials and redirects to dashboard on success', async () => {
    vi.mocked(authApi.login).mockResolvedValue({
      id: '11111111-1111-1111-1111-111111111111',
      email: 'alice@example.org',
      fullName: 'Alice Dev',
      roles: ['DEVELOPER'],
      createdAt: new Date().toISOString(),
    });

    render(
      <AuthProvider>
        <MemoryRouter initialEntries={['/login']}>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route path="/" element={<div>Dashboard Home</div>} />
          </Routes>
        </MemoryRouter>
      </AuthProvider>
    );

    const user = userEvent.setup();
    await user.type(await screen.findByLabelText(/email address/i), 'alice@example.org');
    await user.type(screen.getByLabelText(/password/i), 'StrongPass!123');
    await user.click(screen.getByRole('button', { name: /sign in/i }));

    await waitFor(() => {
      expect(authApi.login).toHaveBeenCalledWith('alice@example.org', 'StrongPass!123');
      expect(screen.getByText('Dashboard Home')).toBeInTheDocument();
    });
  });

  it('shows an error alert when login fails', async () => {
    vi.mocked(authApi.login).mockRejectedValue(new Error('Network error'));

    render(
      <AuthProvider>
        <MemoryRouter initialEntries={['/login']}>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
          </Routes>
        </MemoryRouter>
      </AuthProvider>
    );

    const user = userEvent.setup();
    await user.type(await screen.findByLabelText(/email address/i), 'alice@example.org');
    await user.type(screen.getByLabelText(/password/i), 'BadPassword!');
    await user.click(screen.getByRole('button', { name: /sign in/i }));

    expect(await screen.findByRole('alert')).toHaveTextContent('Unable to sign in.');
  });
});
