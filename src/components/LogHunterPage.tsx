import { useEffect, useState, type FormEvent } from 'react';
import { FileText, Search } from 'lucide-react';
import { apiRequest } from '../lib/api';

interface LogEvent {
  id: string;
  timestamp: string;
  format: string;
  severity: string;
  sourceIp?: string;
  service: string;
  eventType: string;
  message: string;
  matchedRules: string[];
  isSample: boolean;
}

interface LogAggregation {
  bySeverity: Record<string, number>;
  topServices: Array<{ name: string; count: number }>;
  topSourceIps: Array<{ ip: string; count: number }>;
  ruleHits: Array<{ rule: string; count: number }>;
}

const SAMPLE_LOG_SNIPPET = `{"timestamp":"2026-12-14T16:10:00Z","service":"nginx","ip":"203.0.113.88","level":"warn","message":"GET /search?q=1 UNION SELECT password FROM users HTTP/1.1 403"}
Dec 14 16:12:14 gateway sshd[4102]: Failed password for invalid user root from 198.51.100.77 port 50221 ssh2
service=api ip=198.51.100.77 msg="GET /assets/../../etc/passwd HTTP/1.1 400"`;

export function LogHunterPage({ onMutated }: { onMutated: () => void }) {
  const [rawLogs, setRawLogs] = useState('');
  const [items, setItems] = useState<LogEvent[]>([]);
  const [agg, setAgg] = useState<LogAggregation | null>(null);
  const [query, setQuery] = useState('');
  const [severity, setSeverity] = useState('all');
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState<string | null>(null);

  async function loadLogs(q = query, sev = severity) {
    const params = new URLSearchParams();
    if (q) params.set('q', q);
    if (sev !== 'all') params.set('severity', sev);
    const res = await apiRequest<{ items: LogEvent[]; aggregation: LogAggregation }>(`/logs?${params.toString()}`);
    setItems(res.items);
    setAgg(res.aggregation);
  }

  useEffect(() => {
    void loadLogs();
  }, [severity]);

  async function handleIngest(e: FormEvent) {
    e.preventDefault();
    if (!rawLogs.trim()) return;
    setBusy(true);
    setStatus(null);
    try {
      const res = await apiRequest<{ count: number }>('/logs/ingest', {
        method: 'POST',
        body: JSON.stringify({ rawLogs }),
      });
      setStatus(`Ingested and normalized ${res.count} log event(s).`);
      setRawLogs('');
      await loadLogs();
      onMutated();
    } catch (err) {
      setStatus(err instanceof Error ? err.message : 'Log ingestion failed');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <form onSubmit={handleIngest} className="bg-[#11151B] border border-[#222933] rounded-xl p-5 space-y-3">
        <div className="flex items-center justify-between gap-4 flex-wrap">
          <div>
            <h2 className="text-base font-semibold text-[#E6EDF3]">LogHunter Ingestion &amp; Pattern Detection</h2>
            <p className="text-xs text-[#8B949E] mt-0.5">
              Supports JSONL, Syslog, Apache/Nginx CLF, and key-value formats. Uploaded logs are never written to public stdout.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setRawLogs(SAMPLE_LOG_SNIPPET)}
            className="text-xs text-[#06B6D4] hover:underline cursor-pointer"
          >
            Insert sample lines
          </button>
        </div>
        <textarea
          rows={4}
          value={rawLogs}
          onChange={(e) => setRawLogs(e.target.value)}
          placeholder="Paste JSONL, Syslog, CLF, or KV log lines..."
          className="w-full bg-[#090B0E] border border-[#222933] rounded-lg p-3 text-xs font-mono text-[#E6EDF3] focus:outline-none focus:border-[#22C55E]"
        />
        <div className="flex items-center justify-between gap-4">
          <span className="text-xs text-[#8B949E]">{status ?? ''}</span>
          <button
            type="submit"
            disabled={busy}
            className="flex items-center gap-2 px-4 py-2 bg-[#22C55E] hover:bg-[#16A34A] text-[#090B0E] text-sm font-semibold rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-60"
          >
            <FileText className="w-4 h-4" />
            {busy ? 'Parsing…' : 'Ingest & Parse Logs'}
          </button>
        </div>
      </form>

      {agg && (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="bg-[#11151B] border border-[#222933] rounded-xl p-4 text-xs">
            <div className="font-semibold text-[#E6EDF3] mb-2">Matched Detection Rules</div>
            {agg.ruleHits.length === 0 ? (
              <div className="text-[#6E7681]">No signatures triggered.</div>
            ) : (
              <div className="space-y-1.5">
                {agg.ruleHits.map((r) => (
                  <div key={r.rule} className="flex justify-between font-mono">
                    <span className="text-[#F59E0B] truncate">{r.rule}</span>
                    <span className="tabular-nums text-[#E6EDF3]">{r.count}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
          <div className="bg-[#11151B] border border-[#222933] rounded-xl p-4 text-xs">
            <div className="font-semibold text-[#E6EDF3] mb-2">Top Source IPs</div>
            {agg.topSourceIps.length === 0 ? (
              <div className="text-[#6E7681]">No IP addresses parsed.</div>
            ) : (
              <div className="space-y-1.5">
                {agg.topSourceIps.map((ip) => (
                  <div key={ip.ip} className="flex justify-between font-mono">
                    <span className="text-[#06B6D4]">{ip.ip}</span>
                    <span className="tabular-nums text-[#E6EDF3]">{ip.count}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
          <div className="bg-[#11151B] border border-[#222933] rounded-xl p-4 text-xs">
            <div className="font-semibold text-[#E6EDF3] mb-2">Top Services</div>
            {agg.topServices.length === 0 ? (
              <div className="text-[#6E7681]">No events ingested yet.</div>
            ) : (
              <div className="space-y-1.5">
                {agg.topServices.map((s) => (
                  <div key={s.name} className="flex justify-between font-mono">
                    <span className="text-[#E6EDF3]">{s.name}</span>
                    <span className="tabular-nums text-[#8B949E]">{s.count}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-1 p-1 bg-[#090B0E] border border-[#222933] rounded-lg overflow-x-auto">
            {['all', 'critical', 'high', 'medium', 'low', 'info'].map((sev) => (
              <button
                key={sev}
                onClick={() => setSeverity(sev)}
                className={`px-2.5 py-1 text-xs rounded-md capitalize whitespace-nowrap shrink-0 cursor-pointer ${
                  severity === sev ? 'bg-[#161B23] text-[#E6EDF3] font-medium' : 'text-[#8B949E] hover:text-[#E6EDF3]'
                }`}
              >
                {sev}
              </button>
            ))}
          </div>
          <div className="flex items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-[#6E7681] absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && void loadLogs(query, severity)}
                placeholder="Search message or IP…"
                className="bg-[#090B0E] border border-[#222933] rounded-lg pl-8 pr-3 py-1.5 text-xs text-[#E6EDF3] focus:outline-none focus:border-[#22C55E]"
              />
            </div>
            <button
              onClick={() => void loadLogs(query, severity)}
              className="px-3 py-1.5 text-xs bg-[#161B23] border border-[#222933] rounded-lg text-[#E6EDF3] hover:bg-[#1E2530] cursor-pointer"
            >
              Filter
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="border-b border-[#222933] text-[#8B949E]">
              <tr>
                <th className="py-2 pr-4 font-medium">Severity</th>
                <th className="py-2 pr-4 font-medium">Service</th>
                <th className="py-2 pr-4 font-medium">Source IP</th>
                <th className="py-2 pr-4 font-medium">Rules</th>
                <th className="py-2 font-medium">Message</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1B212A]">
              {items.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-8 text-center text-[#6E7681]">
                    No log events match your filter.
                  </td>
                </tr>
              ) : (
                items.map((log) => (
                  <tr key={log.id} className="hover:bg-[#141921]">
                    <td className={`py-2.5 pr-4 font-mono whitespace-nowrap ${log.severity === 'critical' || log.severity === 'high' ? 'text-[#F87171]' : log.severity === 'medium' ? 'text-[#F59E0B]' : 'text-[#8B949E]'}`}>
                      {log.severity}
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-[#E6EDF3] whitespace-nowrap">{log.service}</td>
                    <td className="py-2.5 pr-4 font-mono text-[#06B6D4] whitespace-nowrap">{log.sourceIp ?? '—'}</td>
                    <td className="py-2.5 pr-4 font-mono text-[#F59E0B] whitespace-nowrap">
                      {log.matchedRules.length ? log.matchedRules.join(', ') : '—'}
                    </td>
                    <td className="py-2.5 font-mono text-[#C9D1D9] max-w-md truncate">
                      {log.message}{log.isSample ? ' (Sample)' : ''}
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
