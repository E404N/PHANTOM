import { useEffect, useState, type FormEvent } from 'react';
import { Download, Plus, Trash2 } from 'lucide-react';
import { apiRequest } from '../lib/api';

interface IndicatorItem {
  id: string;
  type: 'domain' | 'url' | 'ipv4' | 'ipv6' | 'sha256' | 'email';
  value: string;
  riskScore: number;
  riskLevel: string;
  confidence: number;
  tags: string[];
  source: string;
  notes: string;
  isSample: boolean;
  updatedAt: string;
}

export function IntelPage({ onMutated }: { onMutated: () => void }) {
  const [items, setItems] = useState<IndicatorItem[]>([]);
  const [q, setQ] = useState('');
  const [typeFilter, setTypeFilter] = useState('all');
  const [type, setType] = useState<IndicatorItem['type']>('domain');
  const [value, setValue] = useState('');
  const [riskScore, setRiskScore] = useState(50);
  const [confidence, setConfidence] = useState(0.75);
  const [tags, setTags] = useState('');
  const [notes, setNotes] = useState('');
  const [status, setStatus] = useState<string | null>(null);

  async function loadIndicators() {
    const params = new URLSearchParams();
    if (q) params.set('q', q);
    if (typeFilter !== 'all') params.set('type', typeFilter);
    const res = await apiRequest<{ items: IndicatorItem[] }>(`/indicators?${params.toString()}`);
    setItems(res.items);
  }

  useEffect(() => {
    void loadIndicators();
  }, [typeFilter]);

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    setStatus(null);
    try {
      const res = await apiRequest<{ deduplicated: boolean }>('/indicators', {
        method: 'POST',
        body: JSON.stringify({
          type,
          value,
          riskScore,
          confidence,
          tags: tags.split(',').map((t) => t.trim()).filter(Boolean),
          source: 'analyst-console',
          notes,
        }),
      });
      setStatus(res.deduplicated ? 'Duplicate detected — merged with existing indicator.' : 'Indicator added to library.');
      setValue('');
      setTags('');
      setNotes('');
      await loadIndicators();
      onMutated();
    } catch (err) {
      setStatus(err instanceof Error ? err.message : 'Failed to save indicator');
    }
  }

  async function handleDelete(id: string) {
    await apiRequest(`/indicators/${id}`, { method: 'DELETE' });
    await loadIndicators();
    onMutated();
  }

  async function handleExportStix() {
    const bundle = await apiRequest<Record<string, unknown>>('/indicators/stix');
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'phantom-stix-2.1-bundle.json';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return (
    <div className="space-y-6">
      <form onSubmit={handleCreate} className="bg-[#11151B] border border-[#222933] rounded-xl p-5 space-y-4">
        <div className="flex items-center justify-between gap-4 flex-wrap">
          <div>
            <h2 className="text-base font-semibold text-[#E6EDF3]">Threat Intelligence Library (IOCs)</h2>
            <p className="text-xs text-[#8B949E] mt-0.5">Automatic normalization, deduplication, tagging, and STIX 2.1 bundle export.</p>
          </div>
          <button
            type="button"
            onClick={handleExportStix}
            className="flex items-center gap-2 px-3.5 py-2 text-xs font-medium bg-[#161B23] hover:bg-[#1E2530] border border-[#222933] rounded-lg text-[#06B6D4] cursor-pointer whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            Export STIX 2.1 Bundle
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-6 gap-3">
          <select
            value={type}
            onChange={(e) => setType(e.target.value as IndicatorItem['type'])}
            className="bg-[#090B0E] border border-[#222933] rounded-lg px-3 py-2 text-xs text-[#E6EDF3]"
          >
            <option value="domain">domain</option>
            <option value="url">url</option>
            <option value="ipv4">ipv4</option>
            <option value="ipv6">ipv6</option>
            <option value="sha256">sha256</option>
            <option value="email">email</option>
          </select>
          <input
            type="text"
            required
            value={value}
            onChange={(e) => setValue(e.target.value)}
            placeholder="Indicator value…"
            className="md:col-span-2 bg-[#090B0E] border border-[#222933] rounded-lg px-3 py-2 text-xs font-mono text-[#E6EDF3]"
          />
          <input
            type="number"
            min={0}
            max={100}
            value={riskScore}
            onChange={(e) => setRiskScore(Number(e.target.value))}
            title="Risk score (0-100)"
            className="bg-[#090B0E] border border-[#222933] rounded-lg px-3 py-2 text-xs font-mono text-[#E6EDF3]"
          />
          <input
            type="number"
            min={0.05}
            max={1}
            step={0.05}
            value={confidence}
            onChange={(e) => setConfidence(Number(e.target.value))}
            title="Confidence (0.05-1)"
            className="bg-[#090B0E] border border-[#222933] rounded-lg px-3 py-2 text-xs font-mono text-[#E6EDF3]"
          />
          <button
            type="submit"
            className="flex items-center justify-center gap-1.5 px-4 py-2 bg-[#22C55E] hover:bg-[#16A34A] text-[#090B0E] text-xs font-semibold rounded-lg cursor-pointer whitespace-nowrap shrink-0"
          >
            <Plus className="w-3.5 h-3.5" />
            Save IOC
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <input
            type="text"
            value={tags}
            onChange={(e) => setTags(e.target.value)}
            placeholder="Comma-separated tags (e.g. phishing, review)"
            className="bg-[#090B0E] border border-[#222933] rounded-lg px-3 py-2 text-xs text-[#E6EDF3]"
          />
          <input
            type="text"
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            placeholder="Analyst notes or context…"
            className="bg-[#090B0E] border border-[#222933] rounded-lg px-3 py-2 text-xs text-[#E6EDF3]"
          />
        </div>
        {status && <div className="text-xs text-[#22C55E]">{status}</div>}
      </form>

      <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-1 p-1 bg-[#090B0E] border border-[#222933] rounded-lg overflow-x-auto">
            {['all', 'domain', 'url', 'ipv4', 'sha256', 'email'].map((t) => (
              <button
                key={t}
                onClick={() => setTypeFilter(t)}
                className={`px-2.5 py-1 text-xs rounded-md whitespace-nowrap shrink-0 cursor-pointer ${
                  typeFilter === t ? 'bg-[#161B23] text-[#E6EDF3] font-medium' : 'text-[#8B949E] hover:text-[#E6EDF3]'
                }`}
              >
                {t}
              </button>
            ))}
          </div>
          <div className="flex items-center gap-2">
            <input
              type="text"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && void loadIndicators()}
              placeholder="Search indicators or tags…"
              className="bg-[#090B0E] border border-[#222933] rounded-lg px-3 py-1.5 text-xs text-[#E6EDF3]"
            />
            <button
              onClick={() => void loadIndicators()}
              className="px-3 py-1.5 text-xs bg-[#161B23] border border-[#222933] rounded-lg text-[#E6EDF3] cursor-pointer"
            >
              Search
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="border-b border-[#222933] text-[#8B949E]">
              <tr>
                <th className="py-2 pr-4 font-medium">Type</th>
                <th className="py-2 pr-4 font-medium">Indicator</th>
                <th className="py-2 pr-4 font-medium text-right">Risk</th>
                <th className="py-2 pr-4 font-medium">Tags</th>
                <th className="py-2 pr-4 font-medium">Source</th>
                <th className="py-2 font-medium text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1B212A]">
              {items.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-[#6E7681]">No indicators found.</td>
                </tr>
              ) : (
                items.map((item) => (
                  <tr key={item.id} className="hover:bg-[#141921]">
                    <td className="py-2.5 pr-4 font-mono text-[#06B6D4] whitespace-nowrap">{item.type}</td>
                    <td className="py-2.5 pr-4 font-mono text-[#E6EDF3] max-w-sm truncate">
                      {item.value}{item.isSample ? ' (Sample)' : ''}
                    </td>
                    <td className={`py-2.5 pr-4 font-mono tabular-nums text-right whitespace-nowrap ${item.riskScore >= 55 ? 'text-[#F87171]' : item.riskScore >= 30 ? 'text-[#F59E0B]' : 'text-[#22C55E]'}`}>
                      {item.riskScore} · {item.riskLevel}
                    </td>
                    <td className="py-2.5 pr-4 text-[#8B949E]">{item.tags.join(' · ') || '—'}</td>
                    <td className="py-2.5 pr-4 text-[#8B949E]">{item.source}</td>
                    <td className="py-2.5 text-right">
                      <button
                        onClick={() => void handleDelete(item.id)}
                        title="Delete indicator"
                        className="text-[#8B949E] hover:text-[#F87171] cursor-pointer p-1"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
