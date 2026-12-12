import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { FolderPlus, Search, Sparkles } from 'lucide-react';
import { api } from '../services/api';
import { DemoBadge, SeverityBadge } from '../components/SeverityBadge';

export default function InvestigationsPage({
  investigations,
  onSelectInvestigation,
  onInvestigationCreated,
  onRunDemo,
}) {
  const navigate = useNavigate();
  const [query, setQuery] = useState('');
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState('');

  const handleCreate = async (e) => {
    e.preventDefault();
    setError('');
    setCreating(true);
    try {
      const res = await api.createInvestigation({ title, description });
      setTitle('');
      setDescription('');
      onInvestigationCreated(res.investigation);
      navigate('/dashboard/evidence');
    } catch (err) {
      setError(err.message);
    } finally {
      setCreating(false);
    }
  };

  const filtered = investigations.filter(
    (inv) =>
      inv.title.toLowerCase().includes(query.toLowerCase()) ||
      (inv.description || '').toLowerCase().includes(query.toLowerCase())
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white">Forensic Investigations</h1>
          <p className="text-sm text-slate-400">
            Create investigation cases, manage active evidence sets, or launch synthetic demo scenarios.
          </p>
        </div>
        <button
          onClick={() => onRunDemo('cloud')}
          className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl text-xs font-semibold bg-violet-600/25 hover:bg-violet-600/40 text-violet-200 border border-violet-400/40 transition"
        >
          <Sparkles className="w-4 h-4" /> Launch Cloud IAM Demo
        </button>
      </div>

      <div className="grid lg:grid-cols-12 gap-6">
        {/* Create form */}
        <div className="lg:col-span-4 glass-card rounded-2xl p-5 h-fit">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2 mb-4">
            <FolderPlus className="w-4 h-4 text-cyan-400" /> Open New Case
          </h2>
          {error && (
            <div className="mb-3 p-2.5 rounded-lg bg-rose-500/15 border border-rose-500/40 text-rose-200 text-xs">
              {error}
            </div>
          )}
          <form onSubmit={handleCreate} className="space-y-3">
            <div>
              <label className="block text-xs text-slate-300 mb-1">Title</label>
              <input
                type="text"
                required
                minLength={3}
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="e.g., Auth Server Brute-Force Triage"
                className="w-full px-3 py-2 rounded-xl bg-slate-900 border border-slate-700 text-sm text-white focus:outline-none focus:border-cyan-400"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-300 mb-1">Scope & Notes</label>
              <textarea
                rows={4}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Describe incident trigger, hosts involved, or collection notes..."
                className="w-full px-3 py-2 rounded-xl bg-slate-900 border border-slate-700 text-sm text-white focus:outline-none focus:border-cyan-400"
              />
            </div>
            <button
              type="submit"
              disabled={creating}
              className="w-full py-2.5 rounded-xl text-xs font-bold bg-gradient-to-r from-cyan-400 to-blue-500 text-slate-950 shadow-glow transition disabled:opacity-60"
            >
              {creating ? 'Creating...' : 'Create Investigation'}
            </button>
          </form>
        </div>

        {/* List */}
        <div className="lg:col-span-8 glass-card rounded-2xl p-5 space-y-4">
          <div className="relative">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search investigations by title or description..."
              className="w-full pl-9 pr-3 py-2 rounded-xl bg-slate-900/90 border border-slate-700/80 text-sm text-white focus:outline-none focus:border-cyan-400"
            />
          </div>

          <div className="space-y-3">
            {filtered.length === 0 ? (
              <p className="text-center py-10 text-xs text-slate-500">
                No matching investigations found.
              </p>
            ) : (
              filtered.map((inv) => (
                <div
                  key={inv.id}
                  className="p-4 rounded-xl bg-slate-900/60 border border-slate-800 hover:border-cyan-500/40 transition flex flex-col sm:flex-row sm:items-center justify-between gap-4"
                >
                  <div className="space-y-1">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="text-xs font-mono text-cyan-400">INV-{inv.id}</span>
                      <h3 className="text-sm font-semibold text-white">{inv.title}</h3>
                      {inv.is_demo && <DemoBadge />}
                      <SeverityBadge severity={inv.severity} />
                    </div>
                    <p className="text-xs text-slate-400 line-clamp-2">
                      {inv.description || 'No description provided.'}
                    </p>
                    <div className="flex flex-wrap gap-4 text-[11px] font-mono text-slate-500 pt-1">
                      <span>Evidence: {inv.evidence_count}</span>
                      <span>Events: {inv.event_count}</span>
                      <span>Detections: {inv.detection_count}</span>
                      <span>Status: {inv.status}</span>
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      onClick={() => {
                        onSelectInvestigation(inv.id);
                        navigate('/dashboard/evidence');
                      }}
                      className="px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
                    >
                      Evidence
                    </button>
                    <button
                      onClick={() => {
                        onSelectInvestigation(inv.id);
                        navigate('/dashboard/timeline');
                      }}
                      className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 border border-cyan-500/30"
                    >
                      Reconstruct
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
