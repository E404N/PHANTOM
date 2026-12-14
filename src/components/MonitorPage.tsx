import { useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { apiRequest } from '../lib/api';

interface MonitorData {
  uptimeSeconds: number;
  nodeVersion: string;
  platform: string;
  memory: { rssMb: number; heapUsedMb: number; heapTotalMb: number };
  cpuLoadAvg: number[];
  requests: { total: number; errors: number; p50Ms: number; p95Ms: number };
  queue: { total: number; completed: number; failed: number; running: number };
  recentAudit: Array<{ id: string; timestamp: string; actor: string; action: string; resource: string; outcome: string; requestId: string }>;
}

export function MonitorPage() {
  const [data, setData] = useState<MonitorData | null>(null);

  async function load() {
    const res = await apiRequest<MonitorData>('/monitor');
    setData(res);
  }

  useEffect(() => {
    void load();
  }, []);

  if (!data) {
    return <div className="text-sm text-[#8B949E]">Loading operational telemetry…</div>;
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-base font-semibold text-[#E6EDF3]">Platform Observability</h2>
          <p className="text-xs text-[#8B949E] mt-0.5">Live telemetry from Express runtime · {data.nodeVersion} · {data.platform}</p>
        </div>
        <button
          onClick={() => void load()}
          className="flex items-center gap-2 px-3.5 py-2 text-xs font-medium bg-[#161B23] hover:bg-[#1E2530] border border-[#222933] rounded-lg text-[#E6EDF3] cursor-pointer"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh
        </button>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5">
          <div className="text-xs text-[#8B949E]">Server Uptime</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-[#22C55E] mt-2">{data.uptimeSeconds}s</div>
        </div>
        <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5">
          <div className="text-xs text-[#8B949E]">Memory (RSS / Heap)</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-[#E6EDF3] mt-2">{data.memory.rssMb} MB</div>
          <div className="text-xs text-[#8B949E] font-mono tabular-nums mt-1">
            Heap {data.memory.heapUsedMb} / {data.memory.heapTotalMb} MB
          </div>
        </div>
        <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5">
          <div className="text-xs text-[#8B949E]">API Requests &amp; Latency</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-[#06B6D4] mt-2">{data.requests.total}</div>
          <div className="text-xs text-[#8B949E] font-mono tabular-nums mt-1">
            p50 {data.requests.p50Ms}ms · p95 {data.requests.p95Ms}ms · {data.requests.errors} err
          </div>
        </div>
        <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5">
          <div className="text-xs text-[#8B949E]">Task Queue</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-[#E6EDF3] mt-2">{data.queue.completed}</div>
          <div className="text-xs text-[#8B949E] font-mono tabular-nums mt-1">
            {data.queue.running} running · {data.queue.failed} failed
          </div>
        </div>
      </div>

      <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5 overflow-x-auto">
        <h3 className="text-sm font-semibold text-[#E6EDF3] mb-3">Audit Event Log</h3>
        <table className="w-full text-xs text-left">
          <thead className="border-b border-[#222933] text-[#8B949E]">
            <tr>
              <th className="py-2 pr-4 font-medium">Timestamp</th>
              <th className="py-2 pr-4 font-medium">Actor</th>
              <th className="py-2 pr-4 font-medium">Action</th>
              <th className="py-2 pr-4 font-medium">Resource</th>
              <th className="py-2 font-medium text-right">Outcome</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1B212A]">
            {data.recentAudit.length === 0 ? (
              <tr>
                <td colSpan={5} className="py-6 text-center text-[#6E7681]">No audit events recorded.</td>
              </tr>
            ) : (
              data.recentAudit.map((ev) => (
                <tr key={ev.id}>
                  <td className="py-2 pr-4 font-mono text-[#8B949E] whitespace-nowrap">{new Date(ev.timestamp).toLocaleTimeString()}</td>
                  <td className="py-2 pr-4 font-mono text-[#E6EDF3] whitespace-nowrap">{ev.actor}</td>
                  <td className="py-2 pr-4 font-mono text-[#06B6D4] whitespace-nowrap">{ev.action}</td>
                  <td className="py-2 pr-4 font-mono text-[#8B949E] max-w-xs truncate">{ev.resource}</td>
                  <td className={`py-2 font-mono text-right ${ev.outcome === 'success' ? 'text-[#22C55E]' : 'text-[#F87171]'}`}>
                    {ev.outcome}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
