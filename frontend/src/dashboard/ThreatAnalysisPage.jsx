import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { ChevronDown, ChevronUp, Info, ShieldAlert } from 'lucide-react';
import { api } from '../services/api';
import { SeverityBadge } from '../components/SeverityBadge';

export default function ThreatAnalysisPage({ activeInvestigationId }) {
  const navigate = useNavigate();
  const [detections, setDetections] = useState([]);
  const [events, setEvents] = useState([]);
  const [sevFilter, setSevFilter] = useState('all');
  const [expandedId, setExpandedId] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!activeInvestigationId) {
      setDetections([]);
      setEvents([]);
      return;
    }
    setLoading(true);
    setError('');
    api
      .getAnalysis(activeInvestigationId)
      .then((res) => {
        setDetections(res.detections || []);
        setEvents(res.events || []);
      })
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false));
  }, [activeInvestigationId]);

  if (!activeInvestigationId) {
    return (
      <div className="glass-card rounded-2xl p-8 text-center text-sm text-slate-300">
        Select an investigation to inspect AI-assisted threat detections.
      </div>
    );
  }

  const filtered =
    sevFilter === 'all'
      ? detections
      : detections.filter((d) => d.threat_severity === sevFilter);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white">AI-Assisted Threat Detections</h1>
          <p className="text-sm text-slate-400">
            Combining rule-based heuristics, TF-IDF NLP scoring, and Scikit-learn Isolation Forest anomaly detection.
          </p>
        </div>

        <div className="flex items-center gap-2">
          {['all', 'critical', 'high', 'medium', 'low'].map((s) => (
            <button
              key={s}
              onClick={() => setSevFilter(s)}
              className={`px-3 py-1.5 rounded-lg text-xs font-semibold uppercase transition border ${
                sevFilter === s
                  ? 'bg-cyan-500/20 text-cyan-300 border-cyan-400/50'
                  : 'bg-slate-900/70 text-slate-400 border-slate-800 hover:text-slate-200'
              }`}
            >
              {s}
            </button>
          ))}
        </div>
      </div>

      <div className="p-3.5 rounded-xl bg-blue-500/10 border border-blue-400/30 text-xs text-blue-200 flex items-start gap-2.5">
        <Info className="w-4 h-4 shrink-0 mt-0.5 text-cyan-300" />
        <span>
          <strong>Forensic Precision Notice:</strong> Detections represent suspicious behavioral indicators
          observed in uploaded evidence ({events.length} parsed events total). Do not treat automated
          indicators as confirmed attribution without corroborating investigation.
        </span>
      </div>

      {error && (
        <div className="p-3 rounded-xl bg-rose-500/15 border border-rose-500/40 text-rose-200 text-xs">
          {error}
        </div>
      )}

      {loading ? (
        <div className="glass-card rounded-2xl p-8 text-center text-xs text-slate-400">
          Loading threat analysis...
        </div>
      ) : filtered.length === 0 ? (
        <div className="glass-card rounded-2xl p-8 text-center space-y-3">
          <ShieldAlert className="w-8 h-8 text-slate-500 mx-auto" />
          <p className="text-sm text-slate-400">
            No detections match the current filter. Upload and analyze evidence to generate findings.
          </p>
          <button
            onClick={() => navigate('/dashboard/evidence')}
            className="px-4 py-2 rounded-xl text-xs font-bold bg-cyan-500 text-slate-950"
          >
            Go to Evidence & Upload
          </button>
        </div>
      ) : (
        <div className="space-y-3">
          {filtered.map((det) => {
            const isOpen = expandedId === det.id;
            return (
              <div key={det.id} className="glass-card rounded-2xl p-5 space-y-3">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1.5">
                    <div className="flex items-center gap-2 flex-wrap">
                      <SeverityBadge severity={det.threat_severity} />
                      <span className="text-sm font-semibold text-white">
                        {det.event_category}
                      </span>
                      <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-800 text-cyan-300 border border-slate-700">
                        {det.detection_method}
                      </span>
                      <span className="text-[11px] font-mono text-slate-400">
                        Confidence: {Math.round(det.confidence_score * 100)}%
                      </span>
                    </div>
                    <p className="text-sm text-slate-200">{det.description}</p>
                    <p className="text-xs text-slate-400">
                      <strong className="text-slate-300">Detection Reason:</strong> {det.detection_reason}
                    </p>
                    <div className="flex flex-wrap gap-4 text-[11px] font-mono text-slate-400 pt-1">
                      <span>Time: {new Date(det.timestamp).toLocaleString()}</span>
                      <span>Source IP: {det.source_ip || 'N/A'}</span>
                      <span>Account: {det.username || 'N/A'}</span>
                      <span>Target: {det.target_system || 'N/A'}</span>
                    </div>
                  </div>

                  <button
                    onClick={() => setExpandedId(isOpen ? null : det.id)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-900 hover:bg-slate-800 text-cyan-300 border border-slate-700 shrink-0"
                  >
                    Supporting Evidence
                    {isOpen ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                  </button>
                </div>

                {isOpen && (
                  <div className="pt-3 border-t border-slate-800 space-y-2">
                    <p className="text-[11px] font-mono text-violet-300">{det.assessment_note}</p>
                    {(det.supporting_evidence || []).length === 0 ? (
                      <p className="text-xs text-slate-500">No raw log excerpts attached.</p>
                    ) : (
                      det.supporting_evidence.map((ref, idx) => (
                        <div
                          key={`${det.id}-ref-${idx}`}
                          className="p-2.5 rounded-lg bg-slate-950/90 border border-slate-800 text-[11px] font-mono"
                        >
                          <div className="text-cyan-400 mb-1">
                            File: {ref.filename} • Line {ref.line_number} • {ref.timestamp}
                          </div>
                          <div className="text-slate-300 break-all">{ref.raw_line}</div>
                        </div>
                      ))
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
