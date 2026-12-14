import { useEffect, useState } from 'react';
import { Database, Trash2 } from 'lucide-react';
import { apiRequest } from '../lib/api';

interface TaskItem {
  id: string;
  type: string;
  status: string;
  detail: string;
  durationMs: number;
  actor: string;
  createdAt: string;
}

export function TasksPage() {
  const [items, setItems] = useState<TaskItem[]>([]);
  useEffect(() => {
    void apiRequest<{ items: TaskItem[] }>('/tasks').then((res) => setItems(res.items));
  }, []);

  return (
    <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5 overflow-x-auto">
      <h2 className="text-base font-semibold text-[#E6EDF3] mb-4">Background Task History ({items.length})</h2>
      <table className="w-full text-xs text-left">
        <thead className="border-b border-[#222933] text-[#8B949E]">
          <tr>
            <th className="py-2 pr-4 font-medium">Type</th>
            <th className="py-2 pr-4 font-medium">Detail</th>
            <th className="py-2 pr-4 font-medium">Status</th>
            <th className="py-2 pr-4 font-medium text-right">Duration</th>
            <th className="py-2 font-medium text-right">Created</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-[#1B212A]">
          {items.length === 0 ? (
            <tr>
              <td colSpan={5} className="py-8 text-center text-[#6E7681]">No task runs recorded.</td>
            </tr>
          ) : (
            items.map((t) => (
              <tr key={t.id}>
                <td className="py-2.5 pr-4 font-mono text-[#06B6D4] whitespace-nowrap">{t.type}</td>
                <td className="py-2.5 pr-4 text-[#E6EDF3] max-w-md truncate">{t.detail}</td>
                <td className={`py-2.5 pr-4 font-mono ${t.status === 'completed' ? 'text-[#22C55E]' : t.status === 'failed' ? 'text-[#F87171]' : 'text-[#F59E0B]'}`}>
                  {t.status}
                </td>
                <td className="py-2.5 pr-4 font-mono tabular-nums text-right text-[#8B949E]">{t.durationMs}ms</td>
                <td className="py-2.5 font-mono text-right text-[#8B949E] whitespace-nowrap">
                  {new Date(t.createdAt).toLocaleTimeString()}
                </td>
              </tr>
            ))
          )}
        </tbody>
      </table>
    </div>
  );
}

interface SettingsState {
  allowLiveNetworkLookups: boolean;
  maxForensicUploadBytes: number;
  rateLimitPerMinute: number;
  sampleDataLoaded: boolean;
}

export function SettingsPage({ onMutated }: { onMutated: () => void }) {
  const [settings, setSettings] = useState<SettingsState | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  async function load() {
    const res = await apiRequest<{ settings: SettingsState }>('/settings');
    setSettings(res.settings);
  }

  useEffect(() => {
    void load();
  }, []);

  async function toggleLookups() {
    if (!settings) return;
    const res = await apiRequest<{ settings: SettingsState }>('/settings', {
      method: 'PATCH',
      body: JSON.stringify({ allowLiveNetworkLookups: !settings.allowLiveNetworkLookups }),
    });
    setSettings(res.settings);
    setMessage('Updated live lookup policy.');
    onMutated();
  }

  async function loadSample() {
    const res = await apiRequest<{ addedIndicators: number; addedLogs: number }>('/sample-data/load', { method: 'POST' });
    setMessage(`Loaded sample dataset (${res.addedIndicators} IOCs, ${res.addedLogs} logs).`);
    await load();
    onMutated();
  }

  async function clearSample() {
    await apiRequest('/sample-data/clear', { method: 'POST' });
    setMessage('Removed all explicitly marked sample records.');
    await load();
    onMutated();
  }

  if (!settings) return null;

  return (
    <div className="space-y-6 max-w-3xl">
      <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5 space-y-4">
        <h2 className="text-base font-semibold text-[#E6EDF3]">Security &amp; Runtime Controls</h2>
        <div className="flex items-center justify-between border-t border-[#1B212A] pt-4">
          <div>
            <div className="text-sm text-[#E6EDF3] font-medium">Live DNS &amp; TLS Lookups</div>
            <div className="text-xs text-[#8B949E]">Strictly constrained by SSRF guard blocking private, loopback, and metadata IPs.</div>
          </div>
          <button
            onClick={() => void toggleLookups()}
            className={`px-3.5 py-1.5 rounded-lg text-xs font-medium border cursor-pointer ${
              settings.allowLiveNetworkLookups
                ? 'bg-[#102619] border-[#166534] text-[#22C55E]'
                : 'bg-[#161B23] border-[#222933] text-[#8B949E]'
            }`}
          >
            {settings.allowLiveNetworkLookups ? 'Enabled' : 'Disabled'}
          </button>
        </div>

        <div className="flex items-center justify-between border-t border-[#1B212A] pt-4 text-xs">
          <span className="text-[#8B949E]">Max Forensic Artifact Size</span>
          <span className="font-mono tabular-nums text-[#E6EDF3]">{Math.round(settings.maxForensicUploadBytes / 1024)} KB</span>
        </div>
        <div className="flex items-center justify-between border-t border-[#1B212A] pt-4 text-xs">
          <span className="text-[#8B949E]">API Rate Limit (per minute)</span>
          <span className="font-mono tabular-nums text-[#E6EDF3]">{settings.rateLimitPerMinute} req/min</span>
        </div>
      </div>

      <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5 space-y-4">
        <div>
          <h3 className="text-sm font-semibold text-[#E6EDF3]">Demonstration Dataset</h3>
          <p className="text-xs text-[#8B949E] mt-1">
            Load or clear explicitly tagged RFC 2606 / RFC 5737 sample records for evaluating GraphX, LogHunter, and reporting.
          </p>
        </div>
        <div className="flex flex-wrap gap-3">
          <button
            onClick={() => void loadSample()}
            className="flex items-center gap-2 px-4 py-2 bg-[#22C55E] hover:bg-[#16A34A] text-[#090B0E] text-xs font-semibold rounded-lg cursor-pointer"
          >
            <Database className="w-3.5 h-3.5" />
            Load Sample Dataset
          </button>
          <button
            onClick={() => void clearSample()}
            className="flex items-center gap-2 px-4 py-2 bg-[#161B23] hover:bg-[#1E2530] border border-[#222933] text-[#F87171] text-xs font-medium rounded-lg cursor-pointer"
          >
            <Trash2 className="w-3.5 h-3.5" />
            Clear Sample Records
          </button>
        </div>
        {message && <div className="text-xs text-[#06B6D4]">{message}</div>}
      </div>
    </div>
  );
}

export function ApiDocsPage() {
  const [spec, setSpec] = useState<{
    info: { title: string; version: string; description: string };
    paths: Record<string, Record<string, { summary?: string }>>;
  } | null>(null);

  useEffect(() => {
    void fetch('/api/v1/openapi.json')
      .then((r) => r.json())
      .then(setSpec);
  }, []);

  if (!spec) return <div className="text-sm text-[#8B949E]">Loading OpenAPI specification…</div>;

  return (
    <div className="space-y-6">
      <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5">
        <div className="flex items-center justify-between gap-4 flex-wrap">
          <div>
            <h2 className="text-base font-semibold text-[#E6EDF3]">{spec.info.title}</h2>
            <p className="text-xs text-[#8B949E] mt-1 max-w-2xl">{spec.info.description}</p>
          </div>
          <a
            href="/api/v1/openapi.json"
            target="_blank"
            rel="noreferrer"
            className="text-xs font-mono text-[#06B6D4] hover:underline"
          >
            /api/v1/openapi.json
          </a>
        </div>
      </div>

      <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5 divide-y divide-[#1B212A]">
        {Object.entries(spec.paths).map(([route, methods]) =>
          Object.entries(methods).map(([method, def]) => (
            <div key={`${method}-${route}`} className="py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
              <div className="flex items-center gap-3 font-mono">
                <span className={`w-14 font-semibold uppercase ${method === 'get' ? 'text-[#22C55E]' : method === 'post' ? 'text-[#06B6D4]' : method === 'delete' ? 'text-[#F87171]' : 'text-[#F59E0B]'}`}>
                  {method}
                </span>
                <span className="text-[#E6EDF3]">/api/v1{route}</span>
              </div>
              <span className="text-[#8B949E]">{def.summary ?? ''}</span>
            </div>
          ))
        )}
      </div>
    </div>
  );
}

export function AboutPage() {
  return (
    <div className="space-y-6 max-w-5xl">
      <div className="bg-[#11151B] border border-[#222933] rounded-xl overflow-hidden">
        <img src="/assets/banners/phantom-banner.svg" alt="PHANTOM Project Banner" className="w-full h-auto block" />
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5">
          <h3 className="text-sm font-semibold text-[#E6EDF3] mb-2">Mission</h3>
          <p className="text-sm text-[#8B949E] leading-relaxed">
            PHANTOM is a modular open-source defensive security intelligence platform built by <strong className="text-[#E6EDF3]">Error404NotFound!</strong>. Every indicator, anomaly score, log match, and forensic record is designed to remain explainable, reproducible, and safe by default.
          </p>
        </div>
        <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5">
          <h3 className="text-sm font-semibold text-[#E6EDF3] mb-2">Guiding Principles</h3>
          <p className="text-sm text-[#8B949E] leading-relaxed">
            Find the Signal. Understand the Threat. Build the Defense. When others see an error, we investigate it — without fabricating metrics, bypassing authorization, or hiding limitations.
          </p>
        </div>
      </div>

      <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5 space-y-4">
        <h3 className="text-sm font-semibold text-[#E6EDF3]">System Architecture</h3>
        <img src="/assets/diagrams/phantom-architecture.svg" alt="PHANTOM Architecture Diagram" className="w-full h-auto rounded-lg" />
      </div>

      <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5 space-y-4">
        <h3 className="text-sm font-semibold text-[#E6EDF3]">Investigation Workflow</h3>
        <img src="/assets/diagrams/phantom-workflow.svg" alt="PHANTOM Workflow Diagram" className="w-full h-auto rounded-lg" />
      </div>

      <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5 space-y-4">
        <h3 className="text-sm font-semibold text-[#E6EDF3]">Release Roadmap</h3>
        <img src="/assets/diagrams/phantom-release.svg" alt="PHANTOM Release Roadmap" className="w-full h-auto rounded-lg" />
      </div>
    </div>
  );
}
