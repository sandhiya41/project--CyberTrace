/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      fontFamily: {
        sans: ['Inter', 'system-ui', 'sans-serif'],
        mono: ['JetBrains Mono', 'ui-monospace', 'monospace'],
      },
      colors: {
        obsidian: '#050814',
        navy: '#0a1026',
        panel: '#0f172a',
        cyanGlow: '#06b6d4',
        electric: '#3b82f6',
        violetAccent: '#8b5cf6',
      },
      boxShadow: {
        glow: '0 0 24px -4px rgba(6, 182, 212, 0.25)',
        'glow-blue': '0 0 24px -4px rgba(59, 130, 246, 0.25)',
      },
    },
  },
  plugins: [],
};
