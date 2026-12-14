import React from 'react';

export default function CyberTraceLogo({ size = 'md', showTagline = false }) {
  const iconSizes = {
    sm: 'w-8 h-8',
    md: 'w-9 h-9',
    lg: 'w-12 h-12',
  };

  return (
    <div className="flex items-center gap-2 sm:gap-3 select-none min-w-0">
      <div
        className={`${iconSizes[size]} relative flex items-center justify-center rounded-xl bg-gradient-to-br from-cyan-500/20 via-blue-600/20 to-violet-600/25 border border-cyan-400/40 shadow-glow`}
      >
        <svg viewBox="0 0 36 36" className="w-6 h-6" fill="none">
          <path
            d="M18 3L30 8V17C30 24.5 24.8 30.8 18 33C11.2 30.8 6 24.5 6 17V8L18 3Z"
            stroke="#22d3ee"
            strokeWidth="2"
            fill="rgba(6, 182, 212, 0.12)"
          />
          <circle cx="13" cy="15" r="2.2" fill="#38bdf8" />
          <circle cx="23" cy="14" r="2.2" fill="#a78bfa" />
          <circle cx="18" cy="23" r="2.4" fill="#22d3ee" />
          <path
            d="M14.8 16.4L16.8 21M21.2 15.8L19.1 21M15.1 14.8L20.9 14.2"
            stroke="#38bdf8"
            strokeWidth="1.5"
            strokeLinecap="round"
          />
        </svg>
      </div>
      <div>
        <div className="flex items-center gap-1.5">
          <span className="font-bold tracking-tight text-white text-lg">
            Cyber<span className="text-cyan-400">Trace</span>
          </span>
        </div>
        {showTagline && (
          <p className="cybertrace-logo-tagline text-[11px] font-mono text-cyan-300/80 tracking-wide">
            Trace the Evidence. Reconstruct the Attack.
          </p>
        )}
      </div>
    </div>
  );
}
