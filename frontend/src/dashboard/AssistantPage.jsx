import React, { useState } from 'react';
import { Bot, Send, Sparkles, User } from 'lucide-react';
import { api } from '../services/api';

const QUICK_PROMPTS = [
  'What happened in this investigation?',
  'Why is this IP suspicious?',
  'Which event should I investigate first?',
  'Explain this attack timeline.',
  'What evidence supports this finding?',
  'What additional evidence should I collect?',
];

export default function AssistantPage({ activeInvestigationId }) {
  const [messages, setMessages] = useState([
    {
      role: 'assistant',
      mode: 'forensic_rule_engine',
      content:
        'Hello Investigator. I am **CyberTrace AI**. Ask me anything about the active investigation—I ground every answer strictly in your uploaded evidence, parsed events, and reconstructed timeline.',
    },
  ]);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);

  const sendQuestion = async (questionText) => {
    const trimmed = questionText.trim();
    if (!trimmed || !activeInvestigationId) return;

    setMessages((prev) => [...prev, { role: 'user', content: trimmed }]);
    setInput('');
    setLoading(true);
    try {
      const res = await api.chatAssistant(activeInvestigationId, trimmed);
      setMessages((prev) => [
        ...prev,
        { role: 'assistant', content: res.answer, mode: res.mode },
      ]);
    } catch (err) {
      setMessages((prev) => [
        ...prev,
        { role: 'assistant', content: `Error: ${err.message}`, mode: 'error' },
      ]);
    } finally {
      setLoading(false);
    }
  };

  if (!activeInvestigationId) {
    return (
      <div className="glass-card rounded-2xl p-8 text-center text-sm text-slate-300">
        Select an investigation to chat with CyberTrace AI.
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold text-white flex items-center gap-2">
          <Bot className="w-6 h-6 text-cyan-400" /> CyberTrace AI Investigation Assistant
        </h1>
        <p className="text-sm text-slate-400">
          Evidence-grounded forensic Q&A for INV-{activeInvestigationId}. Uses configured LLM or deterministic forensic rule engine.
        </p>
      </div>

      {/* Quick Prompts */}
      <div className="flex flex-wrap gap-2">
        {QUICK_PROMPTS.map((q) => (
          <button
            key={q}
            onClick={() => sendQuestion(q)}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs bg-slate-900/90 hover:bg-cyan-500/15 text-cyan-200 border border-slate-700 hover:border-cyan-400/50 transition"
          >
            <Sparkles className="w-3 h-3 text-cyan-400" />
            {q}
          </button>
        ))}
      </div>

      {/* Chat Window */}
      <div className="glass-card rounded-2xl flex flex-col h-[500px] border border-cyan-500/20">
        <div className="flex-1 overflow-y-auto p-5 space-y-4">
          {messages.map((msg, idx) => (
            <div
              key={idx}
              className={`flex items-start gap-3 ${
                msg.role === 'user' ? 'justify-end' : 'justify-start'
              }`}
            >
              {msg.role === 'assistant' && (
                <div className="w-8 h-8 rounded-xl bg-cyan-500/20 border border-cyan-400/40 flex items-center justify-center text-cyan-300 shrink-0">
                  <Bot className="w-4 h-4" />
                </div>
              )}
              <div
                className={`max-w-2xl rounded-2xl px-4 py-3 text-xs sm:text-sm whitespace-pre-wrap leading-relaxed ${
                  msg.role === 'user'
                    ? 'bg-blue-600/30 border border-blue-400/40 text-white'
                    : 'bg-slate-900/90 border border-slate-800 text-slate-200'
                }`}
              >
                {msg.mode && msg.role === 'assistant' && (
                  <div className="text-[10px] font-mono uppercase text-cyan-400 mb-1.5">
                    Engine: {msg.mode === 'llm' ? 'External LLM (Grounded)' : 'CyberTrace Forensic Rule Engine'}
                  </div>
                )}
                {msg.content}
              </div>
              {msg.role === 'user' && (
                <div className="w-8 h-8 rounded-xl bg-violet-500/20 border border-violet-400/40 flex items-center justify-center text-violet-300 shrink-0">
                  <User className="w-4 h-4" />
                </div>
              )}
            </div>
          ))}
          {loading && (
            <div className="text-xs font-mono text-cyan-300 animate-pulse">
              Analyzing investigation evidence...
            </div>
          )}
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            sendQuestion(input);
          }}
          className="p-3 sm:p-4 border-t border-slate-800 flex flex-col sm:flex-row items-stretch sm:items-center gap-2 sm:gap-3"
        >
          <input
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Ask CyberTrace AI about IPs, events, timeline, or next forensic steps..."
            className="flex-1 px-4 py-2.5 rounded-xl bg-slate-900 border border-slate-700 text-sm text-white focus:outline-none focus:border-cyan-400"
          />
          <button
            type="submit"
            disabled={loading || !input.trim()}
            className="inline-flex items-center justify-center gap-1.5 px-4 py-2.5 rounded-xl text-xs font-bold bg-gradient-to-r from-cyan-400 to-blue-500 text-slate-950 disabled:opacity-50 w-full sm:w-auto"
          >
            <Send className="w-4 h-4" /> Send
          </button>
        </form>
      </div>
    </div>
  );
}
