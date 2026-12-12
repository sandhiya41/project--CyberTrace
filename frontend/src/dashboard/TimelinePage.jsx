import React, { useEffect, useState } from 'react';
import { Clock, Eye, FileText, Layers } from 'lucide-react';
import { api } from '../services/api';
import { ObservationBadge } from '../components/SeverityBadge';

export default function TimelinePage({ activeInvestigationId }) {
  const [timeline, setTimeline] = useState([]);
  const [selectedStep, setSelectedStep] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!activeInvestigationId) {
      setTimeline([]);
      setSelectedStep(null);
      return;
    }
    setLoading(true);
    setError('');
    api
      .getTimeline(activeInvestigationId)
      .then((res) => {
        const items = res.timeline || [];
        setTimeline(items);
        setSelectedStep(items[0] || null);
      })
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false));
  }, [activeInvestigationId]);

  if (!activeInvestigationId) {
    return (
      <div className="glass-card rounded-2xl p-8 text-center text-sm text-slate-300">
        Select an investigation to view its reconstructed cyberattack timeline.
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Cyberattack Reconstruction Timeline</h1>
        <p className="text-sm text-slate-400">
          Chronological incident sequence distinguishing directly observed log events from inferred correlation stages.
        </p>
      </div>

      {error && (
        <div className="p-3 rounded-xl bg-rose-500/15 border border-rose-500/40 text-rose-200 text-xs">
          {error}
        </div>
      )}

      {loading ? (
        <div className="glass-card rounded-2xl p-8 text-center text-xs text-slate-400">
          Reconstructing chronological timeline...
        </div>
      ) : timeline.length === 0 ? (
        <div className="glass-card rounded-2xl p-8 text-center text-xs text-slate-400">
          No attack timeline steps available yet. Upload and analyze evidence first.
        </div>
      ) : (
        <div className="grid lg:grid-cols-12 gap-6">
          {/* Chronological Step List */}
          <div className="lg:col-span-7 space-y-4 relative before:absolute before:left-5 before:top-4 before:bottom-4 before:w-px before:bg-gradient-to-b before:from-cyan-500/60 before:via-blue-500/40 before:to-violet-500/30">
            {timeline.map((step) => {
              const isSelected = selectedStep?.id === step.id;
              return (
                <button
                  key={step.id}
                  onClick={() => setSelectedStep(step)}
                  className={`w-full text-left pl-12 pr-4 py-4 rounded-2xl glass-card transition relative border ${
                    isSelected
                      ? 'border-cyan-400/70 shadow-glow bg-slate-900/90'
                      : 'border-slate-800 hover:border-cyan-500/40'
                  }`}
                >
                  <span
                    className={`absolute left-3 top-5 w-4 h-4 rounded-full border-2 flex items-center justify-center text-[9px] font-bold ${
                      step.observation_type === 'observed'
                        ? 'bg-cyan-500 border-cyan-200 text-slate-950'
                        : 'bg-violet-500 border-violet-200 text-white'
                    }`}
                  >
                    {step.step_order}
                  </span>

                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="text-sm font-semibold text-white">{step.stage_name}</span>
                      <ObservationBadge type={step.observation_type} />
                    </div>
                    <span className="text-[11px] font-mono text-slate-400 uppercase">
                      Confidence: {step.confidence_level}
                    </span>
                  </div>

                  <p className="text-xs text-slate-300 mt-1.5">{step.event_description}</p>

                  <div className="flex flex-wrap items-center gap-4 mt-2 text-[11px] font-mono text-slate-500">
                    <span className="flex items-center gap-1">
                      <Clock className="w-3 h-3 text-cyan-400" />
                      {new Date(step.timestamp).toLocaleString()}
                    </span>
                    {step.source_ip && <span>IP: {step.source_ip}</span>}
                    {step.username && <span>User: {step.username}</span>}
                    {step.target_system && <span>Host: {step.target_system}</span>}
                  </div>
                </button>
              );
            })}
          </div>

          {/* Evidence Inspector Panel */}
          <div className="lg:col-span-5">
            {selectedStep ? (
              <div className="glass-card rounded-2xl p-5 sticky top-20 space-y-4 border border-cyan-500/25">
                <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                  <div className="flex items-center gap-2">
                    <Eye className="w-4 h-4 text-cyan-400" />
                    <h2 className="text-sm font-bold text-white">
                      Step #{selectedStep.step_order} Evidence Inspector
                    </h2>
                  </div>
                  <ObservationBadge type={selectedStep.observation_type} />
                </div>

                <div className="space-y-2 text-xs">
                  <div>
                    <span className="text-slate-400">Stage:</span>{' '}
                    <span className="text-white font-semibold">{selectedStep.stage_name}</span>
                  </div>
                  <div>
                    <span className="text-slate-400">Confidence Level:</span>{' '}
                    <span className="text-cyan-300 font-mono uppercase">
                      {selectedStep.confidence_level}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-400">Analysis Rationale:</span>
                    <p className="text-slate-300 mt-1 leading-relaxed">
                      {selectedStep.supporting_details || selectedStep.event_description}
                    </p>
                  </div>
                </div>

                <div className="space-y-2">
                  <h3 className="text-xs font-semibold text-slate-300 flex items-center gap-1.5">
                    <FileText className="w-3.5 h-3.5 text-cyan-400" /> Supporting Raw Evidence
                  </h3>
                  {(selectedStep.evidence_references || []).length === 0 ? (
                    <div className="p-3 rounded-xl bg-violet-500/10 border border-violet-500/30 text-xs text-violet-200 flex items-start gap-2">
                      <Layers className="w-4 h-4 shrink-0 mt-0.5" />
                      <span>
                        This step is an analytical inference or correlation note. No single raw log line
                        directly proves it without analyst corroboration.
                      </span>
                    </div>
                  ) : (
                    selectedStep.evidence_references.map((ref, idx) => (
                      <div
                        key={idx}
                        className="p-3 rounded-xl bg-slate-950/90 border border-slate-800 text-[11px] font-mono space-y-1"
                      >
                        <div className="text-cyan-400">
                          {ref.filename} (Line {ref.line_number})
                        </div>
                        <div className="text-slate-300 break-all">{ref.raw_line}</div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            ) : null}
          </div>
        </div>
      )}
    </div>
  );
}
