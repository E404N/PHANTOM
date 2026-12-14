import { useEffect, useState, type FormEvent } from 'react';
import { Download, FileBarChart } from 'lucide-react';
import { apiRequest, downloadReport } from '../lib/api';

interface ReportItem {
  id: string;
  title: string;
  format: 'json' | 'csv' | 'html';
  scope: 'full' | 'sentinel' | 'intel' | 'logs' | 'forensic';
  summary: { indicators: number; analyses: number; logs: number; forensics: number; highRiskCount: number };
  createdAt: string;
  createdBy: string;
}

export function ReportsPage({ onMutated }: { onMutated: () => void }) {
  const [items, setItems] = useState<ReportItem[]>([]);
  const [title, setTitle] = useState('Security Intelligence Summary');
  const [scope, setScope] = useState<ReportItem['scope']>('full');
  const [format, setFormat] = useState<ReportItem['format']>('json');
  const [busy, setBusy] = useState(false);

  async function loadReports() {
    const res = await apiRequest<{ items: ReportItem[] }>('/reports');
    setItems(res.items);
  }

  useEffect(() => {
    void loadReports();
  }, []);

  async function handleGenerate(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await apiRequest<{ report: ReportItem }>('/reports', {
        method: 'POST',
        body: JSON.stringify({ title, scope, format }),
      });
      setItems((prev) => [res.report, ...prev]);
      await downloadReport(format, scope, title);
      onMutated();
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <form onSubmit={handleGenerate} className="bg-[#11151B] border border-[#222933] rounded-xl p-5 space-y-4">
        <div>
          <h2 className="text-base font-semibold text-[#E6EDF3]">Unified Reporting Engine</h2>
          <p className="text-xs text-[#8B949E] mt-0.5">
            Generate JSON, RFC-4180 CSV, or printable HTML/PDF reports directly from stored analysis results.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
          <input
            type="text"
            required
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            className="md:col-span-2 bg-[#090B0E] border border-[#222933] rounded-lg px-3 py-2 text-sm text-[#E6EDF3]"
          />
          <select
            value={scope}
            onChange={(e) => setScope(e.target.value as ReportItem['scope'])}
            className="bg-[#090B0E] border border-[#222933] rounded-lg px-3 py-2 text-sm text-[#E6EDF3]"
          >
            <option value="full">Full Platform</option>
            <option value="intel">Threat Intelligence</option>
            <option value="sentinel">Sentinel Analyses</option>
            <option value="logs">LogHunter Events</option>
            <option value="forensic">Forensic Evidence</option>
          </select>
          <select
            value={format}
            onChange={(e) => setFormat(e.target.value as ReportItem['format'])}
            className="bg-[#090B0E] border border-[#222933] rounded-lg px-3 py-2 text-sm text-[#E6EDF3]"
          >
            <option value="json">JSON</option>
            <option value="csv">CSV</option>
            <option value="html">Printable HTML / PDF</option>
          </select>
        </div>

        <button
          type="submit"
          disabled={busy}
          className="flex items-center gap-2 px-5 py-2.5 bg-[#22C55E] hover:bg-[#16A34A] text-[#090B0E] text-sm font-semibold rounded-lg cursor-pointer disabled:opacity-60"
        >
          <FileBarChart className="w-4 h-4" />
          {busy ? 'Generating…' : 'Generate & Download'}
        </button>
      </form>

      <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5">
        <h3 className="text-sm font-semibold text-[#E6EDF3] mb-3">Generated Reports ({items.length})</h3>
        {items.length === 0 ? (
          <p className="text-xs text-[#6E7681] py-6">No reports generated yet.</p>
        ) : (
          <div className="divide-y divide-[#1B212A]">
            {items.map((r) => (
              <div key={r.id} className="py-3 flex items-center justify-between gap-4 text-xs">
                <div>
                  <div className="font-medium text-[#E6EDF3]">{r.title}</div>
                  <div className="text-[#8B949E] mt-0.5 font-mono">
                    {r.format.toUpperCase()} · {r.scope} · {r.summary.indicators} IOCs · {new Date(r.createdAt).toLocaleString()}
                  </div>
                </div>
                <button
                  onClick={() => void downloadReport(r.format, r.scope, r.title)}
                  className="flex items-center gap-1.5 px-3 py-1.5 bg-[#161B23] border border-[#222933] rounded-lg text-[#06B6D4] hover:bg-[#1E2530] cursor-pointer whitespace-nowrap shrink-0"
                >
                  <Download className="w-3.5 h-3.5" />
                  Download
                </button>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
