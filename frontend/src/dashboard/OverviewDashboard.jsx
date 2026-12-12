import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  FileSearch,
  FolderKanban,
  Plus,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../services/api';
import { DemoBadge, SeverityBadge } from '../components/SeverityBadge';

const PIE_COLORS = {
  critical: '#f43f5e',
  high: '#f59e0b',
  medium: '#06b6d4',
  low: '#10b981',
};

export default function OverviewDashboard({ onSelectInvestigation, onRunDemo, onInvestigationCreated }) {
  const navigate = useNavigate();
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [showCreate, setShowCreate] = useState(false);
  const [newCase, setNewCase] = useState({ title: '', description: '' });
  const [creating, setCreating] = useState(false);

  const loadStats = async () => {
    setLoading(true);
    try {
      const data = await api.getDashboardStats();
      setStats(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadStats();
  }, []);

  const handleCreate = async (e) => {
    e.preventDefault();
    setCreating(true);
    try {
      const res = await api.createInvestigation(newCase);
      setShowCreate(false);
      setNewCase({ title: '', description: '' });
      onInvestigationCreated(res.investigation);
      await loadStats();
      navigate('/dashboard/evidence');
    } catch (err) {
      setError(err.message);
    } finally {
      setCreating(false);
    }
  };

  if (loading) {
    return (
      <div className="glass-card rounded-2xl p-10 text-center text-slate-400 text-sm">
        Loading real-time investigation telemetry...
      </div>
    );
  }

  const summary = stats?.summary || {
    total_investigations: 0,
    total_evidence: 0,
    suspicious_events: 0,
    critical_alerts: 0,
  };
  const sevData = (stats?.severity_distribution || []).filter((s) => s.value > 0);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Investigation Command Dashboard</h1>
          <p className="text-sm text-slate-400 mt-0.5">
            Live database metrics across uploaded evidence, threat detections, and attack reconstructions.
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <button
            onClick={() => onRunDemo('ssh')}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl text-xs font-semibold bg-violet-600/25 hover:bg-violet-600/40 text-violet-200 border border-violet-400/40 transition"
          >
            <Sparkles className="w-4 h-4" /> Load Synthetic Demo
          </button>
          <button
            onClick={() => setShowCreate(true)}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl text-xs font-bold bg-gradient-to-r from-cyan-400 to-blue-500 text-slate-950 shadow-glow transition"
          >
            <Plus className="w-4 h-4" /> New Investigation
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3 rounded-xl bg-rose-500/15 border border-rose-500/40 text-rose-200 text-xs">
          {error}
        </div>
      )}

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        {[
          {
            label: 'Total Investigations',
            value: summary.total_investigations,
            icon: FolderKanban,
            accent: 'text-cyan-300 bg-cyan-500/15 border-cyan-500/30',
          },
          {
            label: 'Evidence Files Analyzed',
            value: summary.total_evidence,
            icon: FileSearch,
            accent: 'text-blue-300 bg-blue-500/15 border-blue-500/30',
          },
          {
            label: 'Suspicious Events Detected',
            value: summary.suspicious_events,
            icon: ShieldAlert,
            accent: 'text-amber-300 bg-amber-500/15 border-amber-500/30',
          },
          {
            label: 'Critical Security Alerts',
            value: summary.critical_alerts,
            icon: AlertTriangle,
            accent: 'text-rose-300 bg-rose-500/15 border-rose-500/30',
          },
        ].map((card) => {
          const Icon = card.icon;
          return (
            <div key={card.label} className="glass-card rounded-2xl p-5 flex items-center justify-between">
              <div>
                <p className="text-xs text-slate-400 font-medium">{card.label}</p>
                <p className="text-3xl font-extrabold text-white mt-1.5 font-mono">{card.value}</p>
              </div>
              <div className={`w-11 h-11 rounded-xl border flex items-center justify-center ${card.accent}`}>
                <Icon className="w-5 h-5" />
              </div>
            </div>
          );
        })}
      </div>

      {/* Charts Row */}
      <div className="grid lg:grid-cols-12 gap-5">
        <div className="lg:col-span-7 glass-card rounded-2xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <Activity className="w-4 h-4 text-cyan-400" /> Attack Activity Timeline
            </h2>
            <span className="text-[11px] font-mono text-slate-400">Events per hour</span>
          </div>
          <div className="h-64">
            {stats?.activity_timeline?.length ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={stats.activity_timeline}>
                  <defs>
                    <linearGradient id="cyberArea" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.45} />
                      <stop offset="95%" stopColor="#06b6d4" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="time" stroke="#94a3b8" fontSize={11} />
                  <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      border: '1px solid rgba(56,189,248,0.3)',
                      borderRadius: '10px',
                      fontSize: '12px',
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="events"
                    stroke="#22d3ee"
                    strokeWidth={2}
                    fill="url(#cyberArea)"
                  />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-xs text-slate-500">
                No analyzed activity yet. Upload evidence or run Demo Investigation to populate charts.
              </div>
            )}
          </div>
        </div>

        <div className="lg:col-span-5 glass-card rounded-2xl p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Threat Severity Distribution</h2>
          <div className="h-64">
            {sevData.length ? (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={sevData}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={52}
                    outerRadius={82}
                    paddingAngle={4}
                  >
                    {sevData.map((entry) => (
                      <Cell key={entry.key} fill={PIE_COLORS[entry.key] || '#38bdf8'} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      border: '1px solid rgba(56,189,248,0.3)',
                      borderRadius: '10px',
                      fontSize: '12px',
                    }}
                  />
                </PieChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-xs text-slate-500">
                No threat detections recorded yet.
              </div>
            )}
          </div>
          <div className="flex flex-wrap justify-center gap-4 mt-2">
            {(stats?.severity_distribution || []).map((s) => (
              <div key={s.key} className="flex items-center gap-1.5 text-xs text-slate-300">
                <span
                  className="w-2.5 h-2.5 rounded-full"
                  style={{ backgroundColor: PIE_COLORS[s.key] }}
                />
                {s.name}: <span className="font-mono font-semibold">{s.value}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Category Breakdown + Recent Investigations */}
      <div className="grid lg:grid-cols-12 gap-5">
        <div className="lg:col-span-5 glass-card rounded-2xl p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Top Suspicious Pattern Categories</h2>
          <div className="h-56">
            {stats?.top_categories?.length ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={stats.top_categories} layout="vertical" margin={{ left: 10 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis type="number" stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                  <YAxis
                    type="category"
                    dataKey="category"
                    stroke="#cbd5e1"
                    fontSize={10}
                    width={150}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      border: '1px solid rgba(56,189,248,0.3)',
                      borderRadius: '10px',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="count" fill="#3b82f6" radius={[0, 6, 6, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-xs text-slate-500">
                No categories detected yet.
              </div>
            )}
          </div>
        </div>

        <div className="lg:col-span-7 glass-card rounded-2xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-white">Recent Investigations</h2>
            <button
              onClick={() => navigate('/dashboard/investigations')}
              className="text-xs text-cyan-400 hover:text-cyan-300"
            >
              View All
            </button>
          </div>
          {stats?.recent_investigations?.length ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="pb-2.5 font-medium">Case</th>
                    <th className="pb-2.5 font-medium">Severity</th>
                    <th className="pb-2.5 font-medium">Evidence</th>
                    <th className="pb-2.5 font-medium">Detections</th>
                    <th className="pb-2.5 font-medium text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {stats.recent_investigations.map((inv) => (
                    <tr key={inv.id} className="hover:bg-slate-800/30">
                      <td className="py-3 pr-3">
                        <div className="font-semibold text-slate-100 flex items-center gap-2 flex-wrap">
                          <span>INV-{inv.id}: {inv.title}</span>
                          {inv.is_demo && <DemoBadge />}
                        </div>
                      </td>
                      <td className="py-3 pr-3">
                        <SeverityBadge severity={inv.severity} />
                      </td>
                      <td className="py-3 pr-3 font-mono text-slate-300">{inv.evidence_count}</td>
                      <td className="py-3 pr-3 font-mono text-slate-300">{inv.detection_count}</td>
                      <td className="py-3 text-right">
                        <button
                          onClick={() => {
                            onSelectInvestigation(inv.id);
                            navigate('/dashboard/timeline');
                          }}
                          className="px-2.5 py-1 rounded-lg bg-cyan-500/15 text-cyan-300 hover:bg-cyan-500/25 border border-cyan-500/30 transition"
                        >
                          Inspect
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="py-12 text-center text-xs text-slate-500">
              No investigations found. Click <span className="text-cyan-300">New Investigation</span> or{' '}
              <span className="text-violet-300">Load Synthetic Demo</span> to begin.
            </div>
          )}
        </div>
      </div>

      {/* Create Investigation Modal */}
      {showCreate && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <div className="glass-card rounded-2xl p-6 w-full max-w-md border border-cyan-500/30 shadow-glow">
            <h3 className="text-lg font-bold text-white">Create New Investigation</h3>
            <p className="text-xs text-slate-400 mt-1 mb-4">
              Initialize a forensic case container before uploading digital evidence.
            </p>
            <form onSubmit={handleCreate} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Case Title</label>
                <input
                  type="text"
                  required
                  minLength={3}
                  value={newCase.title}
                  onChange={(e) => setNewCase({ ...newCase, title: e.target.value })}
                  placeholder="e.g., Suspicious SSH Access on Web-01"
                  className="w-full px-3 py-2 rounded-xl bg-slate-900 border border-slate-700 text-sm text-white focus:outline-none focus:border-cyan-400"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Description</label>
                <textarea
                  rows={3}
                  value={newCase.description}
                  onChange={(e) => setNewCase({ ...newCase, description: e.target.value })}
                  placeholder="Scope, affected assets, or initial alert notes..."
                  className="w-full px-3 py-2 rounded-xl bg-slate-900 border border-slate-700 text-sm text-white focus:outline-none focus:border-cyan-400"
                />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowCreate(false)}
                  className="px-4 py-2 rounded-xl text-xs text-slate-300 hover:bg-slate-800"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={creating}
                  className="px-4 py-2 rounded-xl text-xs font-bold bg-cyan-500 text-slate-950 hover:bg-cyan-400 transition"
                >
                  {creating ? 'Creating...' : 'Create Case'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
