import {
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  Tooltip,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
} from 'recharts';
import { Database, ArrowRight } from 'lucide-react';

export interface OverviewData {
  totals: {
    indicators: number;
    analyses: number;
    logs: number;
    forensics: number;
    relationships: number;
    reports: number;
    highRiskIndicators: number;
    suspiciousLogs: number;
  };
  sampleDataLoaded: boolean;
  riskDistribution: Array<{ name: string; value: number; color: string }>;
  trends: Array<{ date: string; analyses: number; logs: number; indicators: number }>;
  recentAnalyses: Array<{
    id: string;
    target: string;
    targetType: string;
    riskScore: number;
    riskLevel: string;
    isSample: boolean;
    createdAt: string;
  }>;
  recentTasks: Array<{
    id: string;
    type: string;
    status: string;
    detail: string;
    durationMs: number;
    createdAt: string;
  }>;
  recentAudit: Array<{
    id: string;
    timestamp: string;
    actor: string;
    action: string;
    resource: string;
    outcome: string;
  }>;
  moduleHealth: Array<{ name: string; status: string; records: number }>;
  activeModel: { name: string; version: string; f1: number } | null;
}

interface OverviewPageProps {
  data: OverviewData | null;
  loading: boolean;
  onNavigate: (page: string) => void;
  onLoadSample: () => void;
  sampleBusy: boolean;
}

export function OverviewPage({ data, loading, onNavigate, onLoadSample, sampleBusy }: OverviewPageProps) {
  if (loading && !data) {
    return (
      <div className="space-y-6">
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
          {[0, 1, 2, 3].map((i) => (
            <div key={i} className="h-24 rounded-lg bg-[#11151B] border border-[#222933] animate-pulse" />
          ))}
        </div>
        <div className="h-72 rounded-lg bg-[#11151B] border border-[#222933] animate-pulse" />
      </div>
    );
  }

  if (!data) return null;

  const isEmpty =
    data.totals.indicators === 0 &&
    data.totals.analyses === 0 &&
    data.totals.logs === 0 &&
    data.totals.forensics === 0;

  const activeRiskData = data.riskDistribution.filter((d) => d.value > 0);

  return (
    <div className="space-y-6">
      {isEmpty && (
        <div className="bg-[#11151B] border border-[#222933] rounded-xl p-6 flex flex-col md:flex-row md:items-center md:justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-[#E6EDF3]">Workspace Ready — No Records Yet</h2>
            <p className="text-sm text-[#8B949E] mt-1 max-w-2xl">
              Run your first Sentinel inspection, ingest logs in LogHunter, or load the explicitly labeled RFC 2606/5737 sample dataset to evaluate correlation graphs and dashboards.
            </p>
          </div>
          <div className="flex items-center gap-3 shrink-0">
            <button
              onClick={onLoadSample}
              disabled={sampleBusy}
              className="flex items-center gap-2 px-4 py-2 text-sm font-medium rounded-lg bg-[#22C55E] hover:bg-[#16A34A] text-[#090B0E] transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-60"
            >
              <Database className="w-4 h-4" />
              {sampleBusy ? 'Loading…' : 'Load Sample Dataset'}
            </button>
            <button
              onClick={() => onNavigate('sentinel')}
              className="flex items-center gap-2 px-4 py-2 text-sm font-medium rounded-lg bg-[#161B23] hover:bg-[#1E2530] border border-[#222933] text-[#E6EDF3] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Open Sentinel
              <ArrowRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      )}

      {data.sampleDataLoaded && (
        <div className="text-xs text-[#06B6D4] bg-[#0B1B22] border border-[#164E63] rounded-lg px-4 py-2.5 flex items-center justify-between gap-4">
          <span>Sample dataset active — RFC 2606/5737 documentation records are included for demonstration and clearly marked.</span>
          <button
            onClick={() => onNavigate('settings')}
            className="underline hover:text-[#67E8F9] whitespace-nowrap shrink-0 cursor-pointer"
          >
            Manage in Settings
          </button>
        </div>
      )}

      {/* Primary KPI row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5">
          <div className="text-xs text-[#8B949E]">Analyzed Indicators</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-[#E6EDF3] mt-2">{data.totals.indicators}</div>
          <div className="text-xs text-[#8B949E] mt-2">
            {data.totals.highRiskIndicators} high or critical · {data.totals.relationships} links
          </div>
        </div>

        <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5">
          <div className="text-xs text-[#8B949E]">Sentinel Inspections</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-[#E6EDF3] mt-2">{data.totals.analyses}</div>
          <div className="text-xs text-[#22C55E] mt-2">SSRF guard active</div>
        </div>

        <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5">
          <div className="text-xs text-[#8B949E]">Ingested Log Events</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-[#E6EDF3] mt-2">{data.totals.logs}</div>
          <div className="text-xs text-[#8B949E] mt-2">
            {data.totals.suspiciousLogs} flagged high/critical
          </div>
        </div>

        <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5">
          <div className="text-xs text-[#8B949E]">Forensic Evidence &amp; Reports</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-[#E6EDF3] mt-2">{data.totals.forensics}</div>
          <div className="text-xs text-[#8B949E] mt-2">
            {data.totals.reports} report(s) · Model {data.activeModel?.version ?? 'none'}
          </div>
        </div>
      </div>

      {/* Charts row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 bg-[#11151B] border border-[#222933] rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-[#E6EDF3]">Activity Trends</h3>
            <span className="text-xs text-[#8B949E]">Indicators · Analyses · Logs</span>
          </div>
          {data.trends.length === 0 ? (
            <div className="h-60 flex items-center justify-center text-sm text-[#6E7681]">
              No timeline events yet. Ingest logs or analyze targets to populate trends.
            </div>
          ) : (
            <div className="h-60">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.trends} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E2530" vertical={false} />
                  <XAxis dataKey="date" tick={{ fill: '#8B949E', fontSize: 11 }} axisLine={{ stroke: '#222933' }} />
                  <YAxis tick={{ fill: '#8B949E', fontSize: 11 }} axisLine={{ stroke: '#222933' }} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{ backgroundColor: '#161B23', border: '1px solid #222933', borderRadius: 8, fontSize: 12 }}
                    labelStyle={{ color: '#E6EDF3' }}
                  />
                  <Bar dataKey="indicators" name="Indicators" fill="#22C55E" radius={[3, 3, 0, 0]} />
                  <Bar dataKey="analyses" name="Analyses" fill="#06B6D4" radius={[3, 3, 0, 0]} />
                  <Bar dataKey="logs" name="Logs" fill="#64748B" radius={[3, 3, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-[#E6EDF3]">Risk Distribution</h3>
            <span className="text-xs text-[#8B949E] font-mono tabular-nums">{data.totals.indicators} total</span>
          </div>
          {activeRiskData.length === 0 ? (
            <div className="h-60 flex items-center justify-center text-sm text-[#6E7681]">
              No indicator risk data available.
            </div>
          ) : (
            <div className="h-44">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={activeRiskData}
                    dataKey="value"
                    nameKey="name"
                    innerRadius={46}
                    outerRadius={72}
                    paddingAngle={2}
                    stroke="none"
                  >
                    {activeRiskData.map((entry) => (
                      <Cell key={entry.name} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{ backgroundColor: '#161B23', border: '1px solid #222933', borderRadius: 8, fontSize: 12 }}
                  />
                </PieChart>
              </ResponsiveContainer>
            </div>
          )}
          <div className="grid grid-cols-2 gap-2 mt-3 text-xs">
            {data.riskDistribution.map((item) => (
              <div key={item.name} className="flex items-center justify-between border-t border-[#1B212A] pt-1.5">
                <span className="text-[#8B949E]">{item.name}</span>
                <span className="font-mono tabular-nums text-[#E6EDF3]">{item.value}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Bottom operational grids */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-[#E6EDF3]">Recent Sentinel Analyses</h3>
            <button onClick={() => onNavigate('sentinel')} className="text-xs text-[#22C55E] hover:underline cursor-pointer">
              View all
            </button>
          </div>
          {data.recentAnalyses.length === 0 ? (
            <p className="text-sm text-[#6E7681] py-6">No Sentinel inspections executed yet.</p>
          ) : (
            <div className="divide-y divide-[#1B212A]">
              {data.recentAnalyses.map((item) => (
                <div key={item.id} className="py-2.5 flex items-center justify-between gap-4">
                  <div className="min-w-0">
                    <div className="text-xs font-mono text-[#E6EDF3] truncate">{item.target}</div>
                    <div className="text-xs text-[#8B949E] mt-0.5">
                      {item.targetType} · {new Date(item.createdAt).toLocaleString()}
                      {item.isSample ? ' · Sample' : ''}
                    </div>
                  </div>
                  <div className="text-right shrink-0 font-mono tabular-nums text-xs">
                    <div className={item.riskLevel === 'critical' || item.riskLevel === 'high' ? 'text-[#F87171]' : item.riskLevel === 'medium' ? 'text-[#F59E0B]' : 'text-[#22C55E]'}>
                      {item.riskScore}/100 · {item.riskLevel}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-[#E6EDF3]">Module Registry</h3>
            <span className="text-xs text-[#8B949E]">8 modules active</span>
          </div>
          <div className="grid grid-cols-2 gap-x-6 divide-y divide-[#1B212A]">
            {data.moduleHealth.map((mod) => (
              <div key={mod.name} className="py-2.5 flex items-center justify-between text-xs">
                <span className="text-[#E6EDF3] font-medium">{mod.name}</span>
                <span className="text-[#8B949E] font-mono tabular-nums">{mod.records} rec · {mod.status}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Recent Tasks & System Events */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-[#E6EDF3]">Processing Queue</h3>
            <button onClick={() => onNavigate('tasks')} className="text-xs text-[#06B6D4] hover:underline cursor-pointer">
              History
            </button>
          </div>
          {data.recentTasks.length === 0 ? (
            <p className="text-sm text-[#6E7681] py-4">No background tasks recorded yet.</p>
          ) : (
            <div className="divide-y divide-[#1B212A] text-xs">
              {data.recentTasks.map((t) => (
                <div key={t.id} className="py-2 flex items-center justify-between gap-3">
                  <div className="min-w-0 truncate text-[#E6EDF3]">{t.detail}</div>
                  <div className="shrink-0 font-mono tabular-nums text-[#8B949E]">
                    {t.status} · {t.durationMs}ms
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-[#E6EDF3]">Recent System Events</h3>
            <button onClick={() => onNavigate('monitor')} className="text-xs text-[#06B6D4] hover:underline cursor-pointer">
              Monitor
            </button>
          </div>
          {data.recentAudit.length === 0 ? (
            <p className="text-sm text-[#6E7681] py-4">No audit events recorded yet.</p>
          ) : (
            <div className="divide-y divide-[#1B212A] text-xs">
              {data.recentAudit.map((ev) => (
                <div key={ev.id} className="py-2 flex items-center justify-between gap-3">
                  <div className="min-w-0 truncate text-[#E6EDF3]">
                    {ev.action} · <span className="font-mono text-[#8B949E]">{ev.resource}</span>
                  </div>
                  <div className="shrink-0 text-[#8B949E] font-mono tabular-nums">{ev.outcome}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
