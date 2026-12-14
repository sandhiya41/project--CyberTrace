import React from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowRight,
  Bot,
  CheckCircle2,
  Cpu,
  FileCheck2,
  FileText,
  GitBranch,
  Lock,
  ShieldCheck,
  Terminal,
  UploadCloud,
} from 'lucide-react';
import CyberTraceLogo from '../components/CyberTraceLogo';

const FEATURES = [
  {
    icon: Lock,
    title: 'SHA-256 Evidence Custody',
    desc: 'Every uploaded log, CSV, or JSON file is hashed immediately, verified before analysis, and preserved untouched with full audit history.',
  },
  {
    icon: Cpu,
    title: 'Hybrid AI Threat Detection',
    desc: 'Combines deterministic forensic rules, TF-IDF NLP log scoring, and Scikit-learn Isolation Forest anomaly detection.',
  },
  {
    icon: GitBranch,
    title: 'Cyberattack Reconstruction',
    desc: 'Correlates fragmented events into an interactive chronological timeline and visual attack-flow graph distinguishing observed vs. inferred stages.',
  },
  {
    icon: Bot,
    title: 'CyberTrace AI Assistant',
    desc: 'Ask natural-language forensic questions grounded directly in your evidence, log lines, and detection findings.',
  },
  {
    icon: FileText,
    title: 'Forensic PDF Reports',
    desc: 'Generate downloadable investigation reports containing SHA-256 hashes, severity summaries, timeline steps, and limitations.',
  },
  {
    icon: ShieldCheck,
    title: 'Evidence-First Rigor',
    desc: 'Never fabricates missing events or claims confirmed causation when logs only show suspicious indicators.',
  },
];

const WORKFLOW_STEPS = [
  {
    step: '01',
    title: 'Ingest & Hash Evidence',
    desc: 'Upload .log, .csv, .json, or .txt evidence. CyberTrace validates text safety and records an immutable SHA-256 digest.',
  },
  {
    step: '02',
    title: 'Parse & Detect Anomalies',
    desc: 'The analysis pipeline normalizes timestamps, IPs, and accounts, then applies rules, NLP scoring, and Isolation Forest ML.',
  },
  {
    step: '03',
    title: 'Reconstruct Attack Chain',
    desc: 'Correlated detections are sequenced into an interactive timeline and node-link attack graph for investigator inspection.',
  },
  {
    step: '04',
    title: 'Interrogate & Export Report',
    desc: 'Query CyberTrace AI for triage priorities and export a signed forensic PDF report with chain-of-custody logs.',
  },
];

const TECH_STACK = [
  'React.js + Vite',
  'Tailwind CSS',
  'Recharts & React Flow',
  'Python + Flask REST API',
  'SQLite + SQLAlchemy',
  'Scikit-learn Isolation Forest',
  'ReportLab PDF Engine',
  'JWT + SHA-256 Custody',
];

export default function LandingPage({ isAuthenticated }) {
  return (
    <div className="min-h-screen bg-[#050814] cyber-grid-bg text-slate-100">
      {/* Top Navbar */}
      <header className="sticky top-0 z-30 glass-panel border-b border-cyan-500/15">
        <div className="max-w-7xl mx-auto px-3 sm:px-6 py-3 sm:py-4 flex items-center justify-between gap-2">
          <CyberTraceLogo showTagline />
          <div className="flex items-center gap-2 sm:gap-3">
            {isAuthenticated ? (
              <Link
                to="/dashboard"
                className="inline-flex items-center gap-2 px-4 py-2 rounded-xl text-sm font-semibold bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-slate-950 shadow-glow transition"
              >
                Open Workspace <ArrowRight className="w-4 h-4" />
              </Link>
            ) : (
              <>
                <Link
                  to="/login"
                  className="px-4 py-2 rounded-xl text-sm font-medium text-slate-200 hover:text-cyan-300 border border-slate-700/80 hover:border-cyan-500/40 transition"
                >
                  Login
                </Link>
                <Link
                  to="/register"
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl text-sm font-semibold bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-slate-950 shadow-glow transition"
                >
                  Register
                </Link>
              </>
            )}
          </div>
        </div>
      </header>

      {/* Hero Section */}
      <section className="max-w-7xl mx-auto px-4 sm:px-6 pt-16 pb-20 lg:pt-24 lg:pb-24">
        <div className="grid lg:grid-cols-12 gap-10 items-center">
          <div className="lg:col-span-7 space-y-6">
            <div className="inline-flex items-center gap-2 px-3.5 py-1.5 rounded-full bg-cyan-500/10 border border-cyan-400/30 text-cyan-300 text-xs font-mono">
              <Terminal className="w-3.5 h-3.5" />
              AI-ASSISTED DIGITAL FORENSICS & ATTACK RECONSTRUCTION
            </div>

            <h1 className="text-4xl sm:text-5xl lg:text-6xl font-extrabold tracking-tight leading-tight text-white">
              Uncover the Digital Evidence.{' '}
              <span className="bg-gradient-to-r from-cyan-400 via-blue-400 to-violet-400 bg-clip-text text-transparent">
                Reconstruct the Cyberattack.
              </span>
            </h1>

            <p className="text-lg text-slate-300 max-w-2xl leading-relaxed">
              An AI-assisted digital forensics platform that transforms raw security evidence into
              actionable cyberattack intelligence.
            </p>

            <div className="flex flex-wrap items-center gap-4 pt-2">
              <Link
                to={isAuthenticated ? '/dashboard' : '/register'}
                className="inline-flex items-center gap-2 px-6 py-3.5 rounded-xl text-sm font-bold bg-gradient-to-r from-cyan-400 to-blue-500 hover:from-cyan-300 hover:to-blue-400 text-slate-950 shadow-glow transition"
              >
                Get Started <ArrowRight className="w-4 h-4" />
              </Link>
              <Link
                to="/login"
                className="inline-flex items-center gap-2 px-6 py-3.5 rounded-xl text-sm font-semibold glass-card text-slate-100 hover:border-cyan-400/50 transition"
              >
                Investigator Login
              </Link>
            </div>

            <div className="flex flex-wrap items-center gap-6 pt-3 text-xs text-slate-400 font-mono">
              <span className="flex items-center gap-1.5">
                <CheckCircle2 className="w-4 h-4 text-cyan-400" /> SHA-256 Chain of Custody
              </span>
              <span className="flex items-center gap-1.5">
                <CheckCircle2 className="w-4 h-4 text-cyan-400" /> Interactive Attack Graph
              </span>
              <span className="flex items-center gap-1.5">
                <CheckCircle2 className="w-4 h-4 text-cyan-400" /> Synthetic Demo Mode
              </span>
            </div>
          </div>

          {/* Right Hero Forensic Preview Card */}
          <div className="lg:col-span-5">
            <div className="glass-card rounded-2xl p-6 border border-cyan-500/25 shadow-glow space-y-4">
              <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                <span className="text-xs font-mono text-cyan-300">RECONSTRUCTION PREVIEW // SAMPLE FLOW</span>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-violet-500/20 text-violet-200 border border-violet-400/30">
                  ILLUSTRATIVE
                </span>
              </div>
              {[
                { stage: '1. Brute-Force Probing', detail: '10 failed SSH logins from 185.220.101.47', sev: 'HIGH', color: 'border-amber-500/40 text-amber-300' },
                { stage: '2. Off-Hours Authentication', detail: 'Accepted password for svc_backup at 03:01 UTC', sev: 'HIGH', color: 'border-amber-500/40 text-amber-300' },
                { stage: '3. Privilege Escalation', detail: 'usermod -aG sudo svc_backup executed', sev: 'CRITICAL', color: 'border-rose-500/40 text-rose-300' },
                { stage: '4. Sensitive Data Access', detail: 'Read /etc/shadow & customer_records.sql.gz', sev: 'HIGH', color: 'border-cyan-500/40 text-cyan-300' },
                { stage: '5. Potential Exfiltration', detail: '482 MB outbound HTTPS transfer to 198.51.100.88', sev: 'CRITICAL', color: 'border-rose-500/40 text-rose-300' },
              ].map((item) => (
                <div
                  key={item.stage}
                  className="flex items-start justify-between gap-3 p-3 rounded-xl bg-slate-900/70 border border-slate-800/80"
                >
                  <div>
                    <p className="text-xs font-semibold text-white">{item.stage}</p>
                    <p className="text-[11px] font-mono text-slate-400 mt-0.5">{item.detail}</p>
                  </div>
                  <span className={`text-[10px] font-mono px-2 py-0.5 rounded border shrink-0 ${item.color}`}>
                    {item.sev}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* Features */}
      <section className="max-w-7xl mx-auto px-4 sm:px-6 py-16 border-t border-slate-800/70">
        <div className="max-w-2xl mb-10">
          <h2 className="text-2xl sm:text-3xl font-bold text-white">What CyberTrace Does</h2>
          <p className="text-slate-400 mt-2">
            Built for SOC analysts, incident responders, and digital forensics learners who need
            transparent, evidence-backed incident reconstruction.
          </p>
        </div>

        <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-5">
          {FEATURES.map((f) => {
            const Icon = f.icon;
            return (
              <div
                key={f.title}
                className="glass-card rounded-2xl p-6 hover:border-cyan-400/40 transition group"
              >
                <div className="w-10 h-10 rounded-xl bg-cyan-500/15 border border-cyan-400/30 flex items-center justify-center text-cyan-300 mb-4 group-hover:scale-105 transition">
                  <Icon className="w-5 h-5" />
                </div>
                <h3 className="text-base font-semibold text-white">{f.title}</h3>
                <p className="text-sm text-slate-400 mt-2 leading-relaxed">{f.desc}</p>
              </div>
            );
          })}
        </div>
      </section>

      {/* How It Works */}
      <section className="max-w-7xl mx-auto px-4 sm:px-6 py-16 border-t border-slate-800/70">
        <h2 className="text-2xl sm:text-3xl font-bold text-white mb-10">
          How the Investigation Process Works
        </h2>
        <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-5">
          {WORKFLOW_STEPS.map((w) => (
            <div key={w.step} className="glass-card rounded-2xl p-5 relative">
              <span className="text-xs font-mono text-cyan-400 font-bold">PHASE {w.step}</span>
              <h3 className="text-base font-semibold text-white mt-2">{w.title}</h3>
              <p className="text-xs text-slate-400 mt-2 leading-relaxed">{w.desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Tech Stack & Footer */}
      <section className="max-w-7xl mx-auto px-4 sm:px-6 py-14 border-t border-slate-800/70">
        <div className="glass-card rounded-2xl p-6 sm:p-8 flex flex-col lg:flex-row lg:items-center justify-between gap-6">
          <div>
            <h3 className="text-lg font-bold text-white">Modern Forensics Technology Stack</h3>
            <p className="text-sm text-slate-400 mt-1">
              Full-stack architecture pairing Python/Scikit-learn analytics with React interactive visualization.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            {TECH_STACK.map((t) => (
              <span
                key={t}
                className="px-3 py-1.5 rounded-lg text-xs font-mono bg-slate-900/90 border border-slate-700/80 text-cyan-200"
              >
                {t}
              </span>
            ))}
          </div>
        </div>

        <footer className="mt-10 pt-6 border-t border-slate-800/60 flex flex-col sm:flex-row items-center justify-between gap-3 text-xs text-slate-500">
          <span>CyberTrace — Trace the Evidence. Reconstruct the Attack. Reveal the Truth.</span>
          <span className="flex items-center gap-1.5">
            <FileCheck2 className="w-3.5 h-3.5 text-cyan-400" /> Untrusted Evidence Sandboxed & Read-Only
          </span>
        </footer>
      </section>
    </div>
  );
}
