import { Suspense, lazy } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider } from './auth/AuthContext';
import { Layout } from './components/Layout';
import { ProtectedRoute } from './components/ProtectedRoute';
import { LoadingState } from './components/StateViews';
import { LoginPage } from './pages/LoginPage';
import { RegisterPage } from './pages/RegisterPage';

const AdminUsersPage = lazy(() => import('./pages/AdminUsersPage').then((m) => ({ default: m.AdminUsersPage })));
const AllowlistPage = lazy(() => import('./pages/AllowlistPage').then((m) => ({ default: m.AllowlistPage })));
const AuditLogPage = lazy(() => import('./pages/AuditLogPage').then((m) => ({ default: m.AuditLogPage })));
const DashboardPage = lazy(() => import('./pages/DashboardPage').then((m) => ({ default: m.DashboardPage })));
const EndpointsPage = lazy(() => import('./pages/EndpointsPage').then((m) => ({ default: m.EndpointsPage })));
const FindingsPage = lazy(() => import('./pages/FindingsPage').then((m) => ({ default: m.FindingsPage })));
const ProjectDetailPage = lazy(() => import('./pages/ProjectDetailPage').then((m) => ({ default: m.ProjectDetailPage })));
const ProjectsPage = lazy(() => import('./pages/ProjectsPage').then((m) => ({ default: m.ProjectsPage })));
const ReleaseGatePage = lazy(() => import('./pages/ReleaseGatePage').then((m) => ({ default: m.ReleaseGatePage })));
const RemediationPage = lazy(() => import('./pages/RemediationPage').then((m) => ({ default: m.RemediationPage })));
const ReportsPage = lazy(() => import('./pages/ReportsPage').then((m) => ({ default: m.ReportsPage })));
const ScanDetailPage = lazy(() => import('./pages/ScanDetailPage').then((m) => ({ default: m.ScanDetailPage })));
const ScansPage = lazy(() => import('./pages/ScansPage').then((m) => ({ default: m.ScansPage })));
const ThreatIntelPage = lazy(() => import('./pages/ThreatIntelPage').then((m) => ({ default: m.ThreatIntelPage })));

export function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Suspense fallback={<LoadingState message="Loading view..." />}>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route path="/register" element={<RegisterPage />} />

            <Route
              element={
                <ProtectedRoute>
                  <Layout />
                </ProtectedRoute>
              }
            >
              <Route path="/" element={<DashboardPage />} />
              <Route path="/projects" element={<ProjectsPage />} />
              <Route path="/projects/:projectId" element={<ProjectDetailPage />} />
              <Route path="/scans" element={<ScansPage />} />
              <Route path="/scans/:scanId" element={<ScanDetailPage />} />
              <Route path="/endpoints" element={<EndpointsPage />} />
              <Route path="/findings" element={<FindingsPage />} />
              <Route path="/remediation" element={<RemediationPage />} />
              <Route path="/release-gate" element={<ReleaseGatePage />} />
              <Route path="/reports" element={<ReportsPage />} />
              <Route path="/threat-intel" element={<ThreatIntelPage />} />
              <Route path="/allowlist" element={<AllowlistPage />} />
              <Route path="/audit-events" element={<AuditLogPage />} />
              <Route path="/admin/users" element={<AdminUsersPage />} />
            </Route>

            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </Suspense>
      </BrowserRouter>
    </AuthProvider>
  );
}

export default App;
