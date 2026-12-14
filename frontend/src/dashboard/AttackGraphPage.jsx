import React, { useEffect, useState } from 'react';
import {
  Background,
  Controls,
  Handle,
  MiniMap,
  Position,
  ReactFlow,
  useEdgesState,
  useNodesState,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { Globe, Server, ShieldAlert, User } from 'lucide-react';
import { api } from '../services/api';
import { SeverityBadge } from '../components/SeverityBadge';

const NODE_THEMES = {
  source_ip: {
    icon: Globe,
    border: 'border-rose-400/60',
    badge: 'bg-rose-500/20 text-rose-300',
  },
  user: {
    icon: User,
    border: 'border-amber-400/60',
    badge: 'bg-amber-500/20 text-amber-300',
  },
  system: {
    icon: Server,
    border: 'border-cyan-400/60',
    badge: 'bg-cyan-500/20 text-cyan-300',
  },
  activity: {
    icon: ShieldAlert,
    border: 'border-violet-400/60',
    badge: 'bg-violet-500/20 text-violet-300',
  },
};

function CyberNode({ data }) {
  const theme = NODE_THEMES[data.nodeType] || NODE_THEMES.system;
  const Icon = theme.icon;

  return (
    <div
      className={`min-w-[210px] max-w-[250px] rounded-xl bg-slate-900/95 backdrop-blur border ${theme.border} p-3 shadow-glow`}
    >
      <Handle type="target" position={Position.Left} className="!bg-cyan-400 !w-2.5 !h-2.5" />
      <div className="flex items-start gap-2.5">
        <div className={`p-2 rounded-lg ${theme.badge} shrink-0`}>
          <Icon className="w-4 h-4" />
        </div>
        <div className="min-w-0">
          <p className="text-xs font-bold text-white break-words">{data.label}</p>
          <p className="text-[10px] font-mono text-slate-400 mt-0.5">{data.subtitle}</p>
        </div>
      </div>
      <Handle type="source" position={Position.Right} className="!bg-cyan-400 !w-2.5 !h-2.5" />
    </div>
  );
}

const nodeTypes = { cyberNode: CyberNode };

export default function AttackGraphPage({ activeInvestigationId }) {
  const [nodes, setNodes, onNodesChange] = useNodesState([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState([]);
  const [selectedNode, setSelectedNode] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!activeInvestigationId) {
      setNodes([]);
      setEdges([]);
      setSelectedNode(null);
      return;
    }
    setLoading(true);
    setError('');
    api
      .getAttackGraph(activeInvestigationId)
      .then((res) => {
        setNodes(res.nodes || []);
        const styledEdges = (res.edges || []).map((e) => ({
          ...e,
          style: {
            stroke:
              e.data?.severity === 'critical'
                ? '#f43f5e'
                : e.data?.severity === 'high'
                ? '#f59e0b'
                : '#22d3ee',
            strokeWidth: 2,
          },
          labelStyle: { fill: '#cbd5e1', fontSize: 10, fontFamily: 'JetBrains Mono, monospace' },
          labelBgStyle: { fill: '#0f172a', fillOpacity: 0.85 },
        }));
        setEdges(styledEdges);
        setSelectedNode(null);
      })
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false));
  }, [activeInvestigationId]);

  if (!activeInvestigationId) {
    return (
      <div className="glass-card rounded-2xl p-8 text-center text-sm text-slate-300">
        Select an investigation to explore the interactive cyberattack flow graph.
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold text-white">Interactive Attack-Flow Graph</h1>
        <p className="text-sm text-slate-400">
          Drag nodes, zoom, and click any entity (Source IP, Account, Host, or Detection) to inspect supporting evidence.
        </p>
      </div>

      {error && (
        <div className="p-3 rounded-xl bg-rose-500/15 border border-rose-500/40 text-rose-200 text-xs">
          {error}
        </div>
      )}

      <div className="grid lg:grid-cols-12 gap-5">
        <div className="lg:col-span-8 glass-card rounded-2xl overflow-hidden h-[420px] sm:h-[500px] lg:h-[560px] relative border border-cyan-500/25">
          {loading ? (
            <div className="h-full flex items-center justify-center text-xs text-slate-400">
              Generating attack-flow graph...
            </div>
          ) : nodes.length === 0 ? (
            <div className="h-full flex items-center justify-center text-xs text-slate-500 px-6 text-center">
              No graph entities yet. Upload and analyze evidence or load a Demo Investigation.
            </div>
          ) : (
            <ReactFlow
              nodes={nodes}
              edges={edges}
              onNodesChange={onNodesChange}
              onEdgesChange={onEdgesChange}
              onNodeClick={(_evt, node) => setSelectedNode(node)}
              nodeTypes={nodeTypes}
              fitView
              colorMode="dark"
            >
              <Background color="#1e293b" gap={24} />
              <Controls />
              <MiniMap nodeColor="#06b6d4" maskColor="rgba(5, 8, 20, 0.75)" />
            </ReactFlow>
          )}
        </div>

        {/* Node Detail Side Panel */}
        <div className="lg:col-span-4 glass-card rounded-2xl p-5 h-[420px] sm:h-[500px] lg:h-[560px] overflow-y-auto space-y-4">
          <h2 className="text-sm font-bold text-white border-b border-slate-800 pb-3">
            Node Evidence Inspector
          </h2>
          {!selectedNode ? (
            <p className="text-xs text-slate-400">
              Click any node in the graph to inspect connected log excerpts, timestamps, and detection rationale.
            </p>
          ) : (
            <div className="space-y-3 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-bold text-cyan-300 text-sm">{selectedNode.data.label}</span>
                {selectedNode.data.severity && (
                  <SeverityBadge severity={selectedNode.data.severity} />
                )}
              </div>
              <p className="font-mono text-slate-400">{selectedNode.data.subtitle}</p>
              {selectedNode.data.description && (
                <p className="text-slate-200 leading-relaxed">{selectedNode.data.description}</p>
              )}
              {selectedNode.data.reason && (
                <p className="text-slate-400">
                  <strong className="text-slate-300">Reason:</strong> {selectedNode.data.reason}
                </p>
              )}

              <div className="space-y-2 pt-2">
                <h3 className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Supporting Evidence Lines
                </h3>
                {(selectedNode.data.evidence || []).length === 0 ? (
                  <p className="text-slate-500">No direct log lines attached to this node.</p>
                ) : (
                  selectedNode.data.evidence.map((ref, idx) => (
                    <div
                      key={idx}
                      className="p-2.5 rounded-lg bg-slate-950/90 border border-slate-800 font-mono text-[11px]"
                    >
                      <div className="text-cyan-400">
                        {ref.filename} : Line {ref.line_number}
                      </div>
                      <div className="text-slate-300 break-all mt-1">{ref.raw_line}</div>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
