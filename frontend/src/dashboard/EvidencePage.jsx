import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  CheckCircle2,
  Cpu,
  FileCode2,
  Fingerprint,
  ShieldCheck,
  UploadCloud,
  X,
} from 'lucide-react';
import { api } from '../services/api';
import { DemoBadge } from '../components/SeverityBadge';

export default function EvidencePage({ activeInvestigationId, onRefreshCases }) {
  const navigate = useNavigate();
  const [evidences, setEvidences] = useState([]);
  const [selectedFile, setSelectedFile] = useState(null);
  const [uploading, setUploading] = useState(false);
  const [analyzingId, setAnalyzingId] = useState(null);
  const [custodyModal, setCustodyModal] = useState(null);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  const loadEvidence = async () => {
    if (!activeInvestigationId) {
      setEvidences([]);
      return;
    }
    try {
      const res = await api.listEvidence(activeInvestigationId);
      setEvidences(res.evidences || []);
    } catch (err) {
      setError(err.message);
    }
  };

  useEffect(() => {
    loadEvidence();
  }, [activeInvestigationId]);

  const handleUpload = async (e) => {
    e.preventDefault();
    if (!activeInvestigationId || !selectedFile) return;
    setError('');
    setMessage('');
    setUploading(true);
    try {
      const res = await api.uploadEvidence(activeInvestigationId, selectedFile);
      setMessage(
        `Uploaded "${res.evidence.original_filename}" — SHA-256: ${res.evidence.sha256_hash}`
      );
      setSelectedFile(null);
      await loadEvidence();
      if (onRefreshCases) await onRefreshCases();
    } catch (err) {
      setError(err.message);
    } finally {
      setUploading(false);
    }
  };

  const handleAnalyze = async (evId) => {
    setError('');
    setMessage('');
    setAnalyzingId(evId);
    try {
      const res = await api.analyzeEvidence(evId);
      setMessage(
        `Analysis complete: ${res.events_parsed} events parsed, ${res.detections_found} suspicious detections flagged, ${res.timeline_steps} timeline steps reconstructed.`
      );
      await loadEvidence();
      if (onRefreshCases) await onRefreshCases();
    } catch (err) {
      setError(err.message);
    } finally {
      setAnalyzingId(null);
    }
  };

  const handleInspectCustody = async (evId) => {
    setError('');
    try {
      const detail = await api.getEvidenceDetail(evId);
      setCustodyModal(detail);
    } catch (err) {
      setError(err.message);
    }
  };

  if (!activeInvestigationId) {
    return (
      <div className="glass-card rounded-2xl p-8 text-center space-y-3">
        <p className="text-slate-300 text-sm">
          Select or create an investigation first to upload and analyze digital evidence.
        </p>
        <button
          onClick={() => navigate('/dashboard/investigations')}
          className="px-4 py-2 rounded-xl text-xs font-bold bg-cyan-500 text-slate-950"
        >
          Go to Investigations
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Evidence Upload & Integrity Verification</h1>
        <p className="text-sm text-slate-400">
          Uploaded files are treated strictly as untrusted data, never executed, and hashed with SHA-256 on ingestion.
        </p>
      </div>

      {error && (
        <div className="p-3 rounded-xl bg-rose-500/15 border border-rose-500/40 text-rose-200 text-xs">
          {error}
        </div>
      )}
      {message && (
        <div className="p-3 rounded-xl bg-emerald-500/15 border border-emerald-500/40 text-emerald-200 text-xs flex items-center justify-between gap-2">
          <span>{message}</span>
          <button
            onClick={() => navigate('/dashboard/threats')}
            className="underline font-semibold shrink-0"
          >
            View Findings →
          </button>
        </div>
      )}

      {/* Upload Dropzone */}
      <form onSubmit={handleUpload} className="glass-card rounded-2xl p-6 space-y-4">
        <div className="border-2 border-dashed border-cyan-500/30 hover:border-cyan-400/60 rounded-2xl p-6 text-center bg-slate-900/40 transition">
          <UploadCloud className="w-10 h-10 text-cyan-400 mx-auto mb-2" />
          <p className="text-sm font-medium text-white">
            Select forensic log file (.log, .csv, .json, .txt — max 10 MB)
          </p>
          <p className="text-xs text-slate-400 mt-1">
            Original evidence files remain unmodified during parsing and AI detection.
          </p>
          <input
            type="file"
            accept=".log,.csv,.json,.txt"
            onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
            className="mt-4 text-xs text-slate-300 file:mr-4 file:py-2 file:px-4 file:rounded-xl file:border-0 file:text-xs file:font-semibold file:bg-cyan-500/20 file:text-cyan-300 hover:file:bg-cyan-500/30 cursor-pointer"
          />
          {selectedFile && (
            <p className="mt-3 text-xs font-mono text-cyan-300">
              Selected: {selectedFile.name} ({(selectedFile.size / 1024).toFixed(2)} KB)
            </p>
          )}
        </div>

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={!selectedFile || uploading}
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl text-xs font-bold bg-gradient-to-r from-cyan-400 to-blue-500 text-slate-950 shadow-glow transition disabled:opacity-50"
          >
            <ShieldCheck className="w-4 h-4" />
            {uploading ? 'Hashing & Storing...' : 'Upload & Compute SHA-256'}
          </button>
        </div>
      </form>

      {/* Evidence List */}
      <div className="glass-card rounded-2xl p-5 space-y-4">
        <h2 className="text-sm font-semibold text-white">
          Evidence Locker (INV-{activeInvestigationId})
        </h2>

        {evidences.length === 0 ? (
          <p className="text-xs text-slate-500 py-8 text-center">
            No evidence uploaded to this investigation yet.
          </p>
        ) : (
          <div className="space-y-3">
            {evidences.map((ev) => (
              <div
                key={ev.id}
                className="p-4 rounded-xl bg-slate-900/70 border border-slate-800 space-y-3"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="flex items-start gap-3">
                    <div className="w-10 h-10 rounded-xl bg-blue-500/15 border border-blue-400/30 flex items-center justify-center text-blue-300 shrink-0">
                      <FileCode2 className="w-5 h-5" />
                    </div>
                    <div>
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="text-sm font-semibold text-white">
                          {ev.original_filename}
                        </span>
                        <span className="text-[10px] font-mono uppercase px-2 py-0.5 rounded bg-slate-800 text-cyan-300 border border-slate-700">
                          .{ev.file_type}
                        </span>
                        {ev.is_synthetic && <DemoBadge />}
                        <span
                          className={`text-[10px] font-mono uppercase px-2 py-0.5 rounded border ${
                            ev.analysis_status === 'completed'
                              ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                              : 'bg-amber-500/15 text-amber-300 border-amber-500/40'
                          }`}
                        >
                          {ev.analysis_status}
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-400 mt-1">
                        Size: {(ev.file_size / 1024).toFixed(2)} KB • Uploaded:{' '}
                        {new Date(ev.upload_timestamp).toLocaleString()} • Events:{' '}
                        {ev.event_count} • Detections: {ev.detection_count}
                      </p>
                    </div>
                  </div>

                  <div className="flex items-center gap-2">
                    <button
                      onClick={() => handleInspectCustody(ev.id)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
                    >
                      <Fingerprint className="w-3.5 h-3.5 text-cyan-400" />
                      Verify Custody
                    </button>
                    <button
                      onClick={() => handleAnalyze(ev.id)}
                      disabled={analyzingId === ev.id}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-slate-950 disabled:opacity-60"
                    >
                      <Cpu className="w-3.5 h-3.5" />
                      {analyzingId === ev.id
                        ? 'Analyzing...'
                        : ev.analysis_status === 'completed'
                        ? 'Re-Analyze'
                        : 'Run AI Analysis'}
                    </button>
                  </div>
                </div>

                <div className="px-3 py-2 rounded-lg bg-slate-950/70 border border-slate-800/80 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                  <span className="text-slate-400">
                    SHA-256: <span className="text-cyan-300 break-all">{ev.sha256_hash}</span>
                  </span>
                  <span className="inline-flex items-center gap-1 text-emerald-300">
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    {ev.integrity_verified ? 'Integrity Verified' : 'Integrity Warning'}
                  </span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Chain of Custody Modal */}
      {custodyModal && (
        <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
          <div className="glass-card rounded-2xl p-6 w-full max-w-2xl max-h-[85vh] overflow-y-auto border border-cyan-500/30 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-bold text-white">
                Chain of Custody — EV-{custodyModal.evidence.id} ({custodyModal.evidence.original_filename})
              </h3>
              <button
                onClick={() => setCustodyModal(null)}
                className="text-slate-400 hover:text-white"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="p-3.5 rounded-xl bg-slate-900/90 border border-slate-800 text-xs font-mono space-y-1.5">
              <div>
                Integrity Check:{' '}
                <span
                  className={
                    custodyModal.integrity_check.verified ? 'text-emerald-300' : 'text-rose-400'
                  }
                >
                  {custodyModal.integrity_check.verified ? 'PASSED (Exact Match)' : 'MISMATCH'}
                </span>
              </div>
              <div className="text-slate-400 break-all">
                Recorded SHA-256: {custodyModal.integrity_check.recorded_sha256}
              </div>
              <div className="text-slate-400 break-all">
                Current SHA-256:  {custodyModal.integrity_check.current_sha256}
              </div>
            </div>

            <div>
              <h4 className="text-xs font-semibold text-slate-300 uppercase tracking-wider mb-2">
                Evidence Access & Audit History
              </h4>
              <div className="space-y-2">
                {custodyModal.custody_history.map((log) => (
                  <div
                    key={log.id}
                    className="p-2.5 rounded-lg bg-slate-900/60 border border-slate-800 text-xs"
                  >
                    <div className="flex items-center justify-between font-mono text-[11px]">
                      <span className="text-cyan-300">{log.action}</span>
                      <span className="text-slate-500">
                        {new Date(log.timestamp).toLocaleString()}
                      </span>
                    </div>
                    <p className="text-slate-300 mt-1">{log.details}</p>
                    <p className="text-[10px] font-mono text-slate-500 mt-0.5">
                      Actor: {log.username} • IP: {log.ip_address || 'local'}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
