import { useEffect, useState, type FormEvent } from 'react';
import { Shield, Search } from 'lucide-react';
import { apiRequest } from '../lib/api';

interface EvidenceItem {
  category: 'observed' | 'inferred';
  source: string;
  label: string;
  detail: string;
  weight: number;
}

interface SentinelAnalysis {
  id: string;
  target: string;
  targetType: string;
  normalizedTarget: string;
  riskScore: number;
  riskLevel: string;
  confidence: number;
  summary: string;
  observedEvidence: EvidenceItem[];
  inferredSignals: EvidenceItem[];
  dnsRecords: { a: string[]; aaaa: string[]; mx: string[]; txt: string[]; ns: string[]; error?: string };
  tlsInfo?: { authorized: boolean; subjectCN?: string; issuerCN?: string; validFrom?: string; validTo?: string; protocol?: string; error?: string };
  ssrfStatus: string;
  durationMs: number;
  isSample: boolean;
  createdAt: string;
}

export function SentinelPage({ onMutated }: { onMutated: () => void }) {
  const [target, setTarget] = useState('');
  const [saveToIntel, setSaveToIntel] = useState(true);
  const [items, setItems] = useState<SentinelAnalysis[]>([]);
  const [selected, setSelected] = useState<SentinelAnalysis | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function loadHistory() {
    try {
      const res = await apiRequest<{ items: SentinelAnalysis[] }>('/sentinel/history');
      setItems(res.items);
      if (!selected && res.items.length > 0) setSelected(res.items[0]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load analysis history');
    }
  }

  useEffect(() => {
    void loadHistory();
  }, []);

  async function handleAnalyze(e: FormEvent) {
    e.preventDefault();
    if (!target.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest<{ analysis: SentinelAnalysis }>('/sentinel/analyze', {
        method: 'POST',
        body: JSON.stringify({ target: target.trim(), saveToIntel }),
      });
      setItems((prev) => [res.analysis, ...prev]);
      setSelected(res.analysis);
      setTarget('');
      onMutated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Analysis failed');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-6">
      <form onSubmit={handleAnalyze} className="bg-[#11151B] border border-[#222933] rounded-xl p-5 space-y-4">
        <div className="flex items-center justify-between gap-4 flex-wrap">
          <div>
            <h2 className="text-base font-semibold text-[#E6EDF3]">Sentinel Indicator Inspector</h2>
            <p className="text-xs text-[#8B949E] mt-0.5">
              Validates URLs, domains, and IPs with strict SSRF protections. Separates observed evidence from inferred heuristic signals.
            </p>
          </div>
          <label className="flex items-center gap-2 text-xs text-[#8B949E] cursor-pointer">
            <input
              type="checkbox"
              checked={saveToIntel}
              onChange={(e) => setSaveToIntel(e.target.checked)}
              className="accent-[#22C55E]"
            />
            Save indicator to Intel
          </label>
        </div>

        <div className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-[#6E7681] absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              required
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="https://example.org/path, domain.example, or 203.0.113.42"
              className="w-full bg-[#090B0E] border border-[#222933] rounded-lg pl-10 pr-4 py-2.5 text-sm font-mono text-[#E6EDF3] focus:outline-none focus:border-[#22C55E]"
            />
          </div>
          <button
            type="submit"
            disabled={loading}
            className="flex items-center justify-center gap-2 px-5 py-2.5 bg-[#22C55E] hover:bg-[#16A34A] disabled:opacity-60 text-[#090B0E] text-sm font-semibold rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Shield className="w-4 h-4" />
            {loading ? 'Analyzing…' : 'Analyze Target'}
          </button>
        </div>

        {error && <div className="text-xs text-[#F87171]">{error}</div>}
      </form>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5">
          <h3 className="text-sm font-semibold text-[#E6EDF3] mb-3">Analysis History ({items.length})</h3>
          {items.length === 0 ? (
            <p className="text-xs text-[#6E7681] py-6">No Sentinel inspections yet. Analyze a URL, domain, or IP above.</p>
          ) : (
            <div className="divide-y divide-[#1B212A] max-h-[520px] overflow-y-auto">
              {items.map((item) => (
                <button
                  key={item.id}
                  onClick={() => setSelected(item)}
                  className={`w-full text-left py-3 px-2 rounded-md transition-colors cursor-pointer ${
                    selected?.id === item.id ? 'bg-[#161B23]' : 'hover:bg-[#141921]'
                  }`}
                >
                  <div className="text-xs font-mono text-[#E6EDF3] truncate">{item.target}</div>
                  <div className="flex items-center justify-between text-xs mt-1">
                    <span className="text-[#8B949E]">
                      {item.targetType}{item.isSample ? ' · Sample' : ''}
                    </span>
                    <span className={`font-mono tabular-nums ${item.riskScore >= 55 ? 'text-[#F87171]' : item.riskScore >= 30 ? 'text-[#F59E0B]' : 'text-[#22C55E]'}`}>
                      {item.riskScore}/100
                    </span>
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="lg:col-span-2 bg-[#11151B] border border-[#222933] rounded-xl p-5">
          {!selected ? (
            <div className="py-16 text-center text-sm text-[#6E7681]">Select or run an analysis to inspect evidence.</div>
          ) : (
            <div className="space-y-6">
              <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-4 border-b border-[#1B212A] pb-4">
                <div className="min-w-0">
                  <div className="text-xs text-[#8B949E] mb-1">
                    {selected.targetType.toUpperCase()} · SSRF: {selected.ssrfStatus} · {selected.durationMs}ms
                    {selected.isSample ? ' · Sample' : ''}
                  </div>
                  <div className="text-sm font-mono text-[#E6EDF3] break-all">{selected.target}</div>
                  <p className="text-xs text-[#8B949E] mt-2 leading-relaxed">{selected.summary}</p>
                </div>
                <div className="shrink-0 text-right">
                  <div className={`text-3xl font-bold font-mono tabular-nums ${selected.riskScore >= 55 ? 'text-[#F87171]' : selected.riskScore >= 30 ? 'text-[#F59E0B]' : 'text-[#22C55E]'}`}>
                    {selected.riskScore}
                  </div>
                  <div className="text-xs text-[#8B949E] mt-0.5">
                    {selected.riskLevel} · conf {Math.round(selected.confidence * 100)}%
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                <div>
                  <h4 className="text-xs font-semibold text-[#06B6D4] mb-3">Observed Evidence</h4>
                  <div className="divide-y divide-[#1B212A]">
                    {selected.observedEvidence.map((ev, idx) => (
                      <div key={idx} className="py-2 text-xs">
                        <div className="flex justify-between text-[#E6EDF3] font-medium">
                          <span>{ev.label}</span>
                          <span className="text-[#8B949E] font-mono">{ev.source}</span>
                        </div>
                        <div className="text-[#8B949E] mt-0.5">{ev.detail}</div>
                      </div>
                    ))}
                  </div>
                </div>

                <div>
                  <h4 className="text-xs font-semibold text-[#F59E0B] mb-3">Inferred Heuristic Signals</h4>
                  {selected.inferredSignals.length === 0 ? (
                    <p className="text-xs text-[#6E7681]">No heuristic risk signals triggered.</p>
                  ) : (
                    <div className="divide-y divide-[#1B212A]">
                      {selected.inferredSignals.map((sig, idx) => (
                        <div key={idx} className="py-2 text-xs">
                          <div className="flex justify-between text-[#E6EDF3] font-medium">
                            <span>{sig.label}</span>
                            <span className="font-mono tabular-nums text-[#F59E0B]">+{sig.weight}</span>
                          </div>
                          <div className="text-[#8B949E] mt-0.5">{sig.detail}</div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>

              <div className="border-t border-[#1B212A] pt-4 grid grid-cols-1 md:grid-cols-2 gap-6 text-xs">
                <div>
                  <h4 className="font-semibold text-[#E6EDF3] mb-2">DNS Inspection</h4>
                  {selected.dnsRecords.error && <p className="text-[#8B949E] mb-2">{selected.dnsRecords.error}</p>}
                  <div className="space-y-1 font-mono text-[#8B949E]">
                    <div>A: {selected.dnsRecords.a.join(', ') || '—'}</div>
                    <div>AAAA: {selected.dnsRecords.aaaa.join(', ') || '—'}</div>
                    <div>MX: {selected.dnsRecords.mx.join(', ') || '—'}</div>
                    <div>NS: {selected.dnsRecords.ns.join(', ') || '—'}</div>
                  </div>
                </div>
                <div>
                  <h4 className="font-semibold text-[#E6EDF3] mb-2">TLS Certificate</h4>
                  {!selected.tlsInfo ? (
                    <p className="text-[#6E7681]">No TLS handshake performed for this target.</p>
                  ) : selected.tlsInfo.error ? (
                    <p className="text-[#8B949E]">{selected.tlsInfo.error}</p>
                  ) : (
                    <div className="space-y-1 font-mono text-[#8B949E]">
                      <div>Trusted: {selected.tlsInfo.authorized ? 'Yes' : 'No'}</div>
                      <div>Subject CN: {selected.tlsInfo.subjectCN ?? '—'}</div>
                      <div>Issuer CN: {selected.tlsInfo.issuerCN ?? '—'}</div>
                      <div>Protocol: {selected.tlsInfo.protocol ?? '—'}</div>
                      <div>Valid To: {selected.tlsInfo.validTo ?? '—'}</div>
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
