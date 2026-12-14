import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { GitBranch, Link2 } from 'lucide-react';
import { apiRequest } from '../lib/api';

interface GraphNode {
  id: string;
  label: string;
  type: string;
  riskScore: number;
  riskLevel: string;
  degree: number;
  degreeCentrality: number;
  closenessCentrality: number;
  betweennessCentrality: number;
  componentId: number;
  isSample: boolean;
}

interface GraphEdge {
  id: string;
  source: string;
  target: string;
  relationType: string;
  confidence: number;
}

interface GraphResponse {
  nodes: GraphNode[];
  edges: GraphEdge[];
  summary: { nodeCount: number; edgeCount: number; componentCount: number; density: number };
}

export function GraphXPage({ onMutated }: { onMutated: () => void }) {
  const [graph, setGraph] = useState<GraphResponse | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [sourceId, setSourceId] = useState('');
  const [targetId, setTargetId] = useState('');
  const [relationType, setRelationType] = useState<'resolves_to' | 'hosts_url' | 'observed_in' | 'associated_with' | 'drops_hash'>('associated_with');
  const [error, setError] = useState<string | null>(null);

  async function loadGraph() {
    try {
      const res = await apiRequest<GraphResponse>('/graphx');
      setGraph(res);
      if (res.nodes.length >= 2 && !sourceId) {
        setSourceId(res.nodes[0].id);
        setTargetId(res.nodes[1].id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load graph analytics');
    }
  }

  useEffect(() => {
    void loadGraph();
  }, []);

  const positions = useMemo(() => {
    const map = new Map<string, { x: number; y: number }>();
    if (!graph) return map;
    const cx = 360;
    const cy = 190;
    const n = graph.nodes.length;
    graph.nodes.forEach((node, idx) => {
      if (n === 1) {
        map.set(node.id, { x: cx, y: cy });
        return;
      }
      const angle = (2 * Math.PI * idx) / n - Math.PI / 2;
      const radius = n <= 6 ? 128 : 148;
      map.set(node.id, {
        x: cx + Math.cos(angle) * radius,
        y: cy + Math.sin(angle) * radius,
      });
    });
    return map;
  }, [graph]);

  async function handleAddEdge(e: FormEvent) {
    e.preventDefault();
    if (!sourceId || !targetId || sourceId === targetId) return;
    setError(null);
    try {
      await apiRequest('/graphx/relationships', {
        method: 'POST',
        body: JSON.stringify({ sourceId, targetId, relationType }),
      });
      await loadGraph();
      onMutated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not create relationship');
    }
  }

  const selectedNode = graph?.nodes.find((n) => n.id === selectedId) ?? null;

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
        <div className="bg-[#11151B] border border-[#222933] rounded-xl p-4">
          <div className="text-xs text-[#8B949E]">Nodes</div>
          <div className="text-xl font-bold font-mono tabular-nums text-[#E6EDF3] mt-1">{graph?.summary.nodeCount ?? 0}</div>
        </div>
        <div className="bg-[#11151B] border border-[#222933] rounded-xl p-4">
          <div className="text-xs text-[#8B949E]">Edges</div>
          <div className="text-xl font-bold font-mono tabular-nums text-[#E6EDF3] mt-1">{graph?.summary.edgeCount ?? 0}</div>
        </div>
        <div className="bg-[#11151B] border border-[#222933] rounded-xl p-4">
          <div className="text-xs text-[#8B949E]">Connected Components</div>
          <div className="text-xl font-bold font-mono tabular-nums text-[#06B6D4] mt-1">{graph?.summary.componentCount ?? 0}</div>
        </div>
        <div className="bg-[#11151B] border border-[#222933] rounded-xl p-4">
          <div className="text-xs text-[#8B949E]">Graph Density</div>
          <div className="text-xl font-bold font-mono tabular-nums text-[#22C55E] mt-1">{graph?.summary.density ?? 0}</div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 bg-[#11151B] border border-[#222933] rounded-xl p-5">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold text-[#E6EDF3] flex items-center gap-2">
              <GitBranch className="w-4 h-4 text-[#06B6D4]" />
              Interactive Correlation Map
            </h3>
            <span className="text-xs text-[#8B949E]">Click any node to inspect centrality</span>
          </div>
          {!graph || graph.nodes.length === 0 ? (
            <div className="h-80 flex items-center justify-center text-sm text-[#6E7681]">
              No indicators in the graph yet. Add indicators in Intel or load the sample dataset.
            </div>
          ) : (
            <svg viewBox="0 0 720 380" className="w-full h-80 bg-[#090B0E] border border-[#1B212A] rounded-lg">
              {graph.edges.map((e) => {
                const p1 = positions.get(e.source);
                const p2 = positions.get(e.target);
                if (!p1 || !p2) return null;
                const isHighlighted = selectedId === e.source || selectedId === e.target;
                return (
                  <g key={e.id}>
                    <line
                      x1={p1.x}
                      y1={p1.y}
                      x2={p2.x}
                      y2={p2.y}
                      stroke={isHighlighted ? '#22C55E' : '#2C3645'}
                      strokeWidth={isHighlighted ? 2.2 : 1.4}
                    />
                  </g>
                );
              })}
              {graph.nodes.map((node) => {
                const p = positions.get(node.id);
                if (!p) return null;
                const isSelected = selectedId === node.id;
                const stroke = node.riskScore >= 75 ? '#EF4444' : node.riskScore >= 55 ? '#F59E0B' : node.riskScore >= 30 ? '#06B6D4' : '#22C55E';
                const r = 14 + Math.min(10, node.degree * 3);
                const shortLabel = node.label.length > 20 ? `${node.label.slice(0, 18)}…` : node.label;
                return (
                  <g key={node.id} onClick={() => setSelectedId(node.id)} className="cursor-pointer">
                    <circle
                      cx={p.x}
                      cy={p.y}
                      r={r}
                      fill={isSelected ? '#1E2A22' : '#11151B'}
                      stroke={stroke}
                      strokeWidth={isSelected ? 3 : 2}
                    />
                    <text
                      x={p.x}
                      y={p.y + 4}
                      textAnchor="middle"
                      fill="#E6EDF3"
                      fontSize="10"
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {node.type.slice(0, 3).toUpperCase()}
                    </text>
                    <text
                      x={p.x}
                      y={p.y + r + 14}
                      textAnchor="middle"
                      fill="#8B949E"
                      fontSize="10"
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {shortLabel}
                    </text>
                  </g>
                );
              })}
            </svg>
          )}
        </div>

        <div className="space-y-4">
          <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5">
            <h3 className="text-sm font-semibold text-[#E6EDF3] mb-3">Selected Node</h3>
            {!selectedNode ? (
              <p className="text-xs text-[#6E7681]">Select a node from the map or centrality table.</p>
            ) : (
              <div className="space-y-2 text-xs">
                <div className="font-mono text-[#E6EDF3] break-all">{selectedNode.label}</div>
                <div className="text-[#8B949E]">
                  {selectedNode.type} · component #{selectedNode.componentId} · risk {selectedNode.riskScore}/100
                </div>
                <div className="border-t border-[#1B212A] pt-2 space-y-1 font-mono tabular-nums text-[#8B949E]">
                  <div>Degree: {selectedNode.degree} ({selectedNode.degreeCentrality})</div>
                  <div>Closeness: {selectedNode.closenessCentrality}</div>
                  <div>Betweenness: {selectedNode.betweennessCentrality}</div>
                </div>
              </div>
            )}
          </div>

          <form onSubmit={handleAddEdge} className="bg-[#11151B] border border-[#222933] rounded-xl p-5 space-y-3">
            <h3 className="text-sm font-semibold text-[#E6EDF3] flex items-center gap-2">
              <Link2 className="w-4 h-4 text-[#22C55E]" />
              Link Indicators
            </h3>
            <select
              value={sourceId}
              onChange={(e) => setSourceId(e.target.value)}
              className="w-full bg-[#090B0E] border border-[#222933] rounded-lg px-2.5 py-2 text-xs font-mono text-[#E6EDF3]"
            >
              <option value="">Source indicator…</option>
              {graph?.nodes.map((n) => (
                <option key={n.id} value={n.id}>{n.label.slice(0, 36)}</option>
              ))}
            </select>
            <select
              value={relationType}
              onChange={(e) => setRelationType(e.target.value as typeof relationType)}
              className="w-full bg-[#090B0E] border border-[#222933] rounded-lg px-2.5 py-2 text-xs text-[#E6EDF3]"
            >
              <option value="resolves_to">resolves_to</option>
              <option value="hosts_url">hosts_url</option>
              <option value="observed_in">observed_in</option>
              <option value="associated_with">associated_with</option>
              <option value="drops_hash">drops_hash</option>
            </select>
            <select
              value={targetId}
              onChange={(e) => setTargetId(e.target.value)}
              className="w-full bg-[#090B0E] border border-[#222933] rounded-lg px-2.5 py-2 text-xs font-mono text-[#E6EDF3]"
            >
              <option value="">Target indicator…</option>
              {graph?.nodes.map((n) => (
                <option key={n.id} value={n.id}>{n.label.slice(0, 36)}</option>
              ))}
            </select>
            {error && <div className="text-xs text-[#F87171]">{error}</div>}
            <button
              type="submit"
              className="w-full py-2 bg-[#161B23] hover:bg-[#1E2530] border border-[#222933] rounded-lg text-xs font-medium text-[#E6EDF3] cursor-pointer"
            >
              Add Relationship
            </button>
          </form>
        </div>
      </div>

      <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5 overflow-x-auto">
        <h3 className="text-sm font-semibold text-[#E6EDF3] mb-3">Centrality Metrics Table</h3>
        <table className="w-full text-xs text-left">
          <thead className="border-b border-[#222933] text-[#8B949E]">
            <tr>
              <th className="py-2 pr-4 font-medium">Indicator</th>
              <th className="py-2 pr-4 font-medium">Type</th>
              <th className="py-2 pr-4 font-medium text-right">Degree</th>
              <th className="py-2 pr-4 font-medium text-right">Closeness</th>
              <th className="py-2 pr-4 font-medium text-right">Betweenness</th>
              <th className="py-2 font-medium text-right">Risk</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1B212A]">
            {graph?.nodes.map((n) => (
              <tr key={n.id} onClick={() => setSelectedId(n.id)} className="hover:bg-[#141921] cursor-pointer">
                <td className="py-2 pr-4 font-mono text-[#E6EDF3] truncate max-w-xs">{n.label}</td>
                <td className="py-2 pr-4 text-[#8B949E]">{n.type}</td>
                <td className="py-2 pr-4 font-mono tabular-nums text-right text-[#E6EDF3]">{n.degree}</td>
                <td className="py-2 pr-4 font-mono tabular-nums text-right text-[#06B6D4]">{n.closenessCentrality}</td>
                <td className="py-2 pr-4 font-mono tabular-nums text-right text-[#22C55E]">{n.betweennessCentrality}</td>
                <td className="py-2 font-mono tabular-nums text-right text-[#E6EDF3]">{n.riskScore}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
