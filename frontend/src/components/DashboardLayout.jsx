import React, { useState } from 'react';
import { NavLink, useNavigate } from 'react-router-dom';
import {
  Activity,
  Bot,
  FileSearch,
  FileText,
  FolderKanban,
  GitBranch,
  LogOut,
  Menu,
  ShieldAlert,
  Sparkles,
  UploadCloud,
  X,
} from 'lucide-react';
import CyberTraceLogo from './CyberTraceLogo';
import { DemoBadge } from './SeverityBadge';

const NAV_ITEMS = [
  { to: '/dashboard', label: 'Overview', icon: Activity, end: true },
  { to: '/dashboard/investigations', label: 'Investigations', icon: FolderKanban },
  { to: '/dashboard/evidence', label: 'Evidence & Upload', icon: UploadCloud },
  { to: '/dashboard/threats', label: 'Threat Analysis', icon: ShieldAlert },
  { to: '/dashboard/timeline', label: 'Attack Timeline', icon: FileSearch },
  { to: '/dashboard/graph', label: 'Attack Flow Graph', icon: GitBranch },
  { to: '/dashboard/assistant', label: 'CyberTrace AI', icon: Bot },
  { to: '/dashboard/reports', label: 'Reports & Custody', icon: FileText },
];

export default function DashboardLayout({
  user,
  investigations,
  activeInvestigationId,
  onSelectInvestigation,
  onRunDemo,
  demoLoading,
  onLogout,
  children,
}) {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [demoDataset, setDemoDataset] = useState('ssh');
  const navigate = useNavigate();

  const activeInv = investigations.find((i) => i.id === Number(activeInvestigationId));

  const handleLogoutClick = async () => {
    await onLogout();
    navigate('/login');
  };

  return (
    <div className="min-h-screen bg-[#050814] cyber-grid-bg text-slate-100 flex">
      {/* Mobile backdrop */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 bg-black/60 z-30 lg:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside
        className={`fixed lg:static inset-y-0 left-0 z-40 w-68 w-72 glass-panel border-r border-cyan-500/15 flex flex-col transition-transform duration-200 ${
          sidebarOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'
        }`}
      >
        <div className="p-5 border-b border-slate-800/80 flex items-center justify-between">
          <CyberTraceLogo size="sm" />
          <button
            className="lg:hidden text-slate-400 hover:text-white"
            onClick={() => setSidebarOpen(false)}
            aria-label="Close navigation"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <nav className="flex-1 p-4 space-y-1 overflow-y-auto">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                onClick={() => setSidebarOpen(false)}
                className={({ isActive }) =>
                  `flex items-center gap-3 px-3.5 py-2.5 rounded-xl text-sm font-medium transition-all ${
                    isActive
                      ? 'bg-gradient-to-r from-cyan-500/20 to-blue-600/15 text-cyan-300 border border-cyan-400/35 shadow-glow'
                      : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/50 border border-transparent'
                  }`
                }
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-800/80 space-y-3">
          <div className="glass-card rounded-xl p-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-white truncate">{user?.username}</span>
              <span className="text-[10px] font-mono uppercase px-2 py-0.5 rounded bg-blue-500/15 text-blue-300 border border-blue-400/30">
                {user?.role || 'analyst'}
              </span>
            </div>
            <p className="text-[11px] text-slate-400 truncate mt-1">{user?.email}</p>
          </div>
          <button
            onClick={handleLogoutClick}
            className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-xl text-xs font-medium text-slate-300 hover:text-rose-300 bg-slate-900/70 hover:bg-rose-500/10 border border-slate-800 hover:border-rose-500/30 transition"
          >
            <LogOut className="w-3.5 h-3.5" />
            Sign Out
          </button>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar */}
        <header className="sticky top-0 z-20 glass-panel border-b border-cyan-500/15 px-3 sm:px-4 lg:px-6 py-3 flex flex-wrap items-center justify-between gap-2 sm:gap-3">
          <div className="flex items-center gap-2 sm:gap-3 min-w-0 flex-1">
            <button
              className="lg:hidden p-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-300"
              onClick={() => setSidebarOpen(true)}
              aria-label="Open navigation"
            >
              <Menu className="w-5 h-5" />
            </button>

            <div className="flex items-center gap-2 min-w-0">
              <span className="text-xs uppercase tracking-wider text-slate-400 hidden sm:inline">
                Active Case:
              </span>
              <select
                value={activeInvestigationId || ''}
                onChange={(e) => onSelectInvestigation(e.target.value ? Number(e.target.value) : null)}
                className="bg-slate-900/90 border border-slate-700/80 rounded-lg px-3 py-1.5 text-xs sm:text-sm text-slate-100 max-w-[230px] sm:max-w-xs focus:outline-none focus:border-cyan-400"
              >
                {investigations.length === 0 && <option value="">No investigations yet</option>}
                {investigations.map((inv) => (
                  <option key={inv.id} value={inv.id}>
                    INV-{inv.id}: {inv.title}
                  </option>
                ))}
              </select>
              {activeInv?.is_demo && <DemoBadge />}
            </div>
          </div>

          <div className="flex items-center gap-2 w-full sm:w-auto">
            <select
              value={demoDataset}
              onChange={(e) => setDemoDataset(e.target.value)}
              className="min-w-0 flex-1 sm:flex-none bg-slate-900/90 border border-slate-700/80 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-violet-400"
              aria-label="Demo dataset preset"
            >
              <option value="ssh">SSH Intrusion Demo</option>
              <option value="cloud">Cloud IAM Demo</option>
              <option value="endpoint">RDP & PowerShell Demo</option>
            </select>
            <button
              onClick={() => onRunDemo(demoDataset)}
              disabled={demoLoading}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-2 sm:py-1.5 rounded-lg text-xs font-semibold bg-gradient-to-r from-violet-600/80 to-cyan-600/80 hover:from-violet-500 hover:to-cyan-500 text-white border border-cyan-400/30 shadow-glow transition disabled:opacity-60 shrink-0"
            >
              <Sparkles className="w-3.5 h-3.5" />
              {demoLoading ? 'Loading Demo...' : 'Demo Investigation'}
            </button>
          </div>
        </header>

        <main className="flex-1 p-3 sm:p-4 lg:p-6 max-w-7xl w-full mx-auto">{children}</main>
      </div>
    </div>
  );
}
