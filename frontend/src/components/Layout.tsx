import {
  CheckSquare,
  ClipboardList,
  FileText,
  FolderGit2,
  LayoutDashboard,
  LogOut,
  Menu,
  Route as RouteIcon,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import { useState } from 'react';
import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import { useAuth } from '../auth/AuthContext';

const navItems = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true },
  { to: '/projects', label: 'Projects & Assets', icon: FolderGit2, end: false },
  { to: '/scans', label: 'Scans (Source & Web)', icon: ScanSearch, end: false },
  { to: '/endpoints', label: 'Endpoint Inventory', icon: RouteIcon, end: false },
  { to: '/findings', label: 'Findings', icon: ShieldAlert, end: false },
  { to: '/remediation', label: 'Remediation Board', icon: CheckSquare, end: false },
  { to: '/reports', label: 'Reports & Export', icon: FileText, end: false },
];

const upcomingItems: { label: string; phase: string }[] = [];

export function Layout() {
  const { user, logout, canViewAudit } = useAuth();
  const navigate = useNavigate();
  const [sidebarOpen, setSidebarOpen] = useState(false);

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  const sidebarContent = (
    <div className="flex h-full flex-col justify-between bg-surface p-4">
      <div>
        <div className="mb-8 flex items-center justify-between px-2">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-sky-500/15 text-sky-400">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <p className="text-sm font-bold tracking-wide text-white">CyberGuard</p>
              <p className="text-[11px] text-slate-400">Phase 6 Reporting</p>
            </div>
          </div>
          <button
            type="button"
            aria-label="Close sidebar"
            className="rounded-md p-1 text-slate-400 hover:text-white lg:hidden"
            onClick={() => setSidebarOpen(false)}
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav className="space-y-1" aria-label="Main navigation">
          {navItems.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              onClick={() => setSidebarOpen(false)}
              className={({ isActive }) =>
                `flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition ${
                  isActive
                    ? 'bg-sky-500/15 text-sky-300'
                    : 'text-slate-300 hover:bg-slate-800/80 hover:text-white'
                }`
              }
            >
              <item.icon className="h-4 w-4" />
              {item.label}
            </NavLink>
          ))}

          {canViewAudit && (
            <>
              <NavLink
                to="/allowlist"
                onClick={() => setSidebarOpen(false)}
                className={({ isActive }) =>
                  `flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition ${
                    isActive
                      ? 'bg-sky-500/15 text-sky-300'
                      : 'text-slate-300 hover:bg-slate-800/80 hover:text-white'
                  }`
                }
              >
                <ShieldAlert className="h-4 w-4" />
                Staging Allowlist
              </NavLink>
              <NavLink
                to="/audit-events"
                onClick={() => setSidebarOpen(false)}
                className={({ isActive }) =>
                  `flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition ${
                    isActive
                      ? 'bg-sky-500/15 text-sky-300'
                      : 'text-slate-300 hover:bg-slate-800/80 hover:text-white'
                  }`
                }
              >
                <ClipboardList className="h-4 w-4" />
                Audit Log
              </NavLink>
            </>
          )}
        </nav>

        {upcomingItems.length > 0 && (
          <div className="mt-8 border-t border-slate-800 pt-4">
            <p className="mb-2 px-3 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
              Upcoming Modules
            </p>
            <div className="space-y-1">
              {upcomingItems.map((item) => (
                <div
                  key={item.label}
                  className="flex items-center justify-between rounded-lg px-3 py-1.5 text-xs text-slate-500"
                >
                  <span>{item.label}</span>
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-400">
                    {item.phase}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      <div className="border-t border-slate-800 pt-4">
        <div className="mb-3 px-2">
          <p className="truncate text-sm font-medium text-white">{user?.fullName}</p>
          <p className="truncate text-xs text-slate-400">{user?.email}</p>
          <div className="mt-1.5 flex flex-wrap gap-1">
            {user?.roles.map((role) => (
              <span
                key={role}
                className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] font-medium text-sky-300"
              >
                {role}
              </span>
            ))}
          </div>
        </div>
        <button
          type="button"
          onClick={() => void handleLogout()}
          className="flex w-full items-center gap-2 rounded-lg px-3 py-2 text-sm text-slate-300 hover:bg-slate-800 hover:text-white"
        >
          <LogOut className="h-4 w-4" />
          Sign out
        </button>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-slatebg text-slate-100">
      <aside className="hidden w-64 shrink-0 border-r border-slate-800 lg:block">{sidebarContent}</aside>

      {sidebarOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div className="w-64 border-r border-slate-800">{sidebarContent}</div>
          <button
            type="button"
            aria-label="Close overlay"
            className="flex-1 bg-black/60"
            onClick={() => setSidebarOpen(false)}
          />
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-14 items-center justify-between border-b border-slate-800 bg-surface/60 px-4 backdrop-blur lg:px-8">
          <button
            type="button"
            aria-label="Open menu"
            className="rounded-md p-1.5 text-slate-300 hover:bg-slate-800 lg:hidden"
            onClick={() => setSidebarOpen(true)}
          >
            <Menu className="h-5 w-5" />
          </button>
          <span className="text-xs font-medium text-slate-400">
            Defensive Security Assessment Console · Authorised Targets Only
          </span>
          <span className="hidden rounded-full border border-emerald-800/70 bg-emerald-950/50 px-2.5 py-0.5 text-[11px] font-medium text-emerald-300 sm:inline-flex">
            Session + CSRF Protected
          </span>
        </header>

        <main className="flex-1 p-4 lg:p-8">
          <div className="mx-auto max-w-6xl">
            <Outlet />
          </div>
        </main>
      </div>
    </div>
  );
}
