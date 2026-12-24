import {
  CheckSquare,
  ClipboardList,
  FileText,
  FolderGit2,
  Gauge,
  LayoutDashboard,
  Lock,
  LogOut,
  Menu,
  Radar,
  Route as RouteIcon,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  ShieldEllipsis,
  Users,
  X,
} from 'lucide-react';
import { useState } from 'react';
import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import { useAuth } from '../auth/AuthContext';

const overviewItems = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true },
  { to: '/threat-intel', label: 'Threat Intel (KEV)', icon: Radar, end: false },
];

const workflowItems = [
  { to: '/projects', label: 'Projects & Assets', icon: FolderGit2, end: false },
  { to: '/scans', label: 'Scans (Source & Web)', icon: ScanSearch, end: false },
  { to: '/endpoints', label: 'Endpoint Inventory', icon: RouteIcon, end: false },
  { to: '/findings', label: 'Findings', icon: ShieldAlert, end: false },
  { to: '/remediation', label: 'Remediation Board', icon: CheckSquare, end: false },
  { to: '/release-gate', label: 'Release Gate', icon: Gauge, end: false },
  { to: '/reports', label: 'Reports & Export', icon: FileText, end: false },
];

function navLinkClass(isActive: boolean): string {
  return `flex items-center gap-3 rounded-lg border-l-2 px-3 py-2 text-sm font-medium transition ${
    isActive
      ? 'border-sky-400 bg-sky-500/10 text-sky-200'
      : 'border-transparent text-slate-300 hover:bg-slate-800/70 hover:text-white'
  }`;
}

export function Layout() {
  const { user, logout, canViewAudit, canMutateProjects, isAdmin } = useAuth();
  const navigate = useNavigate();
  const [sidebarOpen, setSidebarOpen] = useState(false);

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  const sidebarContent = (
    <div className="flex h-full flex-col justify-between bg-surface p-4">
      <div className="space-y-6">
        <div className="flex items-center justify-between px-2">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-sky-500/30 bg-sky-500/15 text-sky-300">
              <ShieldCheck className="h-5 w-5" aria-hidden="true" />
            </div>
            <div>
              <p className="text-sm font-bold tracking-wide text-white">CyberGuard</p>
              <p className="text-[11px] text-slate-400">Security Posture Console</p>
            </div>
          </div>
          <button
            type="button"
            aria-label="Close sidebar"
            className="rounded-md p-1 text-slate-400 hover:text-white lg:hidden"
            onClick={() => setSidebarOpen(false)}
          >
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>

        <nav className="space-y-5" aria-label="Main">
          <div>
            <p className="mb-1.5 px-3 text-[10px] font-semibold uppercase tracking-widest text-slate-500">
              Overview
            </p>
            <div className="space-y-0.5">
              {overviewItems.map((item) => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.end}
                  onClick={() => setSidebarOpen(false)}
                  className={({ isActive }) => navLinkClass(isActive)}
                >
                  <item.icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>{item.label}</span>
                </NavLink>
              ))}
            </div>
          </div>

          <div>
            <p className="mb-1.5 px-3 text-[10px] font-semibold uppercase tracking-widest text-slate-500">
              Security Workflow
            </p>
            <div className="space-y-0.5">
              {workflowItems.map((item) => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.end}
                  onClick={() => setSidebarOpen(false)}
                  className={({ isActive }) => navLinkClass(isActive)}
                >
                  <item.icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>{item.label}</span>
                </NavLink>
              ))}
            </div>
          </div>

          {(canViewAudit || isAdmin) && (
            <div>
              <p className="mb-1.5 px-3 text-[10px] font-semibold uppercase tracking-widest text-slate-500">
                Governance
              </p>
              <div className="space-y-0.5">
                {canViewAudit && (
                  <>
                    <NavLink
                      to="/allowlist"
                      onClick={() => setSidebarOpen(false)}
                      className={({ isActive }) => navLinkClass(isActive)}
                    >
                      <ShieldEllipsis className="h-4 w-4 shrink-0" aria-hidden="true" />
                      <span>Staging Allowlist</span>
                    </NavLink>
                    <NavLink
                      to="/audit-events"
                      onClick={() => setSidebarOpen(false)}
                      className={({ isActive }) => navLinkClass(isActive)}
                    >
                      <ClipboardList className="h-4 w-4 shrink-0" aria-hidden="true" />
                      <span>Audit Log</span>
                    </NavLink>
                  </>
                )}
                {isAdmin && (
                  <NavLink
                    to="/admin/users"
                    onClick={() => setSidebarOpen(false)}
                    className={({ isActive }) => navLinkClass(isActive)}
                  >
                    <Users className="h-4 w-4 shrink-0" aria-hidden="true" />
                    <span>Users &amp; Roles</span>
                  </NavLink>
                )}
              </div>
            </div>
          )}
        </nav>
      </div>

      <div className="border-t border-slate-800/90 pt-4">
        <div className="mb-3 rounded-lg border border-slate-800/80 bg-slatebg/60 p-2.5">
          <p className="truncate text-sm font-medium text-white">{user?.fullName}</p>
          <p className="truncate text-xs text-slate-400">{user?.email}</p>
          <div className="mt-2 flex flex-wrap gap-1">
            {user?.roles.map((role) => (
              <span
                key={role}
                className="rounded border border-sky-500/20 bg-sky-950/50 px-1.5 py-0.5 text-[10px] font-semibold tracking-wide text-sky-300"
              >
                {role}
              </span>
            ))}
          </div>
        </div>
        <button
          type="button"
          onClick={() => void handleLogout()}
          className="flex w-full items-center gap-2 rounded-lg px-3 py-2 text-sm text-slate-300 transition hover:bg-slate-800 hover:text-white"
        >
          <LogOut className="h-4 w-4" aria-hidden="true" />
          Sign out
        </button>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-dvh bg-slatebg text-slate-100">
      <a
        href="#main-content"
        className="visually-hidden fixed left-3 top-3 z-50 rounded-lg bg-sky-500 px-3 py-2 text-xs font-semibold text-slate-950"
      >
        Skip to main content
      </a>

      <aside className="hidden w-64 shrink-0 border-r border-slate-800/90 lg:sticky lg:top-0 lg:block lg:h-dvh lg:overflow-y-auto">
        {sidebarContent}
      </aside>

      {sidebarOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div className="w-64 overflow-y-auto border-r border-slate-800">{sidebarContent}</div>
          <button
            type="button"
            aria-label="Close overlay"
            className="flex-1 bg-black/60"
            onClick={() => setSidebarOpen(false)}
          />
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex h-14 items-center justify-between gap-3 border-b border-slate-800/90 bg-slatebg/85 px-4 backdrop-blur-md lg:px-8">
          <div className="flex items-center gap-3">
            <button
              type="button"
              aria-label="Open menu"
              className="rounded-md p-1.5 text-slate-300 hover:bg-slate-800 lg:hidden"
              onClick={() => setSidebarOpen(true)}
            >
              <Menu className="h-5 w-5" aria-hidden="true" />
            </button>
            <span className="text-xs font-medium text-slate-400">
              Defensive Security Assessment Console · Authorised Targets Only
            </span>
          </div>

          <div className="flex items-center gap-2.5">
            {canMutateProjects && (
              <NavLink
                to="/scans"
                className="hidden rounded-lg border border-sky-500/30 bg-sky-500/10 px-3 py-1 text-xs font-semibold text-sky-300 transition hover:bg-sky-500/20 sm:inline-flex"
              >
                New Scan
              </NavLink>
            )}
            <span className="hidden items-center gap-1.5 rounded-full border border-emerald-800/70 bg-emerald-950/50 px-2.5 py-0.5 text-[11px] font-medium text-emerald-300 md:inline-flex">
              <Lock className="h-3 w-3" aria-hidden="true" />
              Session + CSRF
            </span>
          </div>
        </header>

        <main id="main-content" className="flex-1 p-4 lg:p-8">
          <div className="mx-auto max-w-7xl">
            <Outlet />
          </div>
        </main>
      </div>
    </div>
  );
}
