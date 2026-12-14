import { useEffect, useState, type ChangeEvent } from 'react';
import { Fingerprint, Upload } from 'lucide-react';
import { apiRequest } from '../lib/api';

interface ForensicRecord {
  id: string;
  filename: string;
  sizeBytes: number;
  declaredMime: string;
  detectedType: string;
  sha256: string;
  sha1: string;
  md5: string;
  entropy: number;
  entropyAssessment: string;
  printableStringsSample: string[];
  custodyHistory: Array<{ timestamp: string; actor: string; action: string; note: string }>;
  createdAt: string;
}

export function ForensicPage({ onMutated }: { onMutated: () => void }) {
  const [items, setItems] = useState<ForensicRecord[]>([]);
  const [selected, setSelected] = useState<ForensicRecord | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function loadRecords() {
    const res = await apiRequest<{ items: ForensicRecord[] }>('/forensic');
    setItems(res.items);
    if (!selected && res.items.length > 0) setSelected(res.items[0]);
  }

  useEffect(() => {
    void loadRecords();
  }, []);

  async function handleFileChange(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 2 * 1024 * 1024) {
      setError('File exceeds 2 MB safe inspection limit.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const buf = await file.arrayBuffer();
      const bytes = new Uint8Array(buf);
      let binary = '';
      for (let i = 0; i < bytes.byteLength; i++) binary += String.fromCharCode(bytes[i]);
      const contentBase64 = btoa(binary);
      const res = await apiRequest<{ record: ForensicRecord }>('/forensic/inspect', {
        method: 'POST',
        body: JSON.stringify({
          filename: file.name,
          mimeType: file.type || 'application/octet-stream',
          contentBase64,
        }),
      });
      setItems((prev) => [res.record, ...prev]);
      setSelected(res.record);
      onMutated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Forensic inspection failed');
    } finally {
      setBusy(false);
      e.target.value = '';
    }
  }

  return (
    <div className="space-y-6">
      <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-[#E6EDF3]">Safe Forensic Artifact Inspection</h2>
          <p className="text-xs text-[#8B949E] mt-0.5">
            Files are hashed, typed by magic bytes, and analyzed strictly in memory (max 2 MB). Uploaded artifacts are never executed.
          </p>
        </div>
        <label className="flex items-center gap-2 px-4 py-2.5 bg-[#22C55E] hover:bg-[#16A34A] text-[#090B0E] text-sm font-semibold rounded-lg cursor-pointer whitespace-nowrap shrink-0">
          <Upload className="w-4 h-4" />
          {busy ? 'Inspecting…' : 'Select Artifact'}
          <input type="file" className="hidden" onChange={handleFileChange} disabled={busy} />
        </label>
      </div>
      {error && <div className="text-xs text-[#F87171]">{error}</div>}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5">
          <h3 className="text-sm font-semibold text-[#E6EDF3] mb-3">Evidence Locker ({items.length})</h3>
          {items.length === 0 ? (
            <p className="text-xs text-[#6E7681] py-6">No evidence files inspected yet.</p>
          ) : (
            <div className="divide-y divide-[#1B212A]">
              {items.map((item) => (
                <button
                  key={item.id}
                  onClick={() => setSelected(item)}
                  className={`w-full text-left py-3 px-2 rounded-md cursor-pointer ${
                    selected?.id === item.id ? 'bg-[#161B23]' : 'hover:bg-[#141921]'
                  }`}
                >
                  <div className="text-xs font-mono text-[#E6EDF3] truncate">{item.filename}</div>
                  <div className="text-xs text-[#8B949E] mt-0.5 font-mono tabular-nums">
                    {item.sizeBytes} B · entropy {item.entropy}
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="lg:col-span-2 bg-[#11151B] border border-[#222933] rounded-xl p-5">
          {!selected ? (
            <div className="py-16 text-center text-sm text-[#6E7681] flex flex-col items-center gap-2">
              <Fingerprint className="w-8 h-8 text-[#222933]" />
              Select an evidence record to inspect hashes and chain of custody.
            </div>
          ) : (
            <div className="space-y-5 text-xs">
              <div className="border-b border-[#1B212A] pb-3">
                <div className="text-sm font-mono text-[#E6EDF3] font-semibold">{selected.filename}</div>
                <div className="text-[#8B949E] mt-1">
                  {selected.detectedType} · {selected.sizeBytes} bytes · Shannon entropy {selected.entropy} ({selected.entropyAssessment})
                </div>
              </div>

              <div className="space-y-2 font-mono">
                <div className="break-all"><span className="text-[#8B949E]">SHA-256:</span> <span className="text-[#22C55E]">{selected.sha256}</span></div>
                <div className="break-all"><span className="text-[#8B949E]">SHA-1:</span> <span className="text-[#E6EDF3]">{selected.sha1}</span></div>
                <div className="break-all"><span className="text-[#8B949E]">MD5:</span> <span className="text-[#E6EDF3]">{selected.md5}</span></div>
              </div>

              <div>
                <h4 className="font-semibold text-[#E6EDF3] mb-2">Printable Strings Sample</h4>
                <div className="bg-[#090B0E] border border-[#1B212A] rounded-lg p-3 font-mono text-[#8B949E] max-h-32 overflow-y-auto space-y-1">
                  {selected.printableStringsSample.length === 0 ? (
                    <div>No ASCII strings extracted.</div>
                  ) : (
                    selected.printableStringsSample.map((s, idx) => <div key={idx}>{s}</div>)
                  )}
                </div>
              </div>

              <div>
                <h4 className="font-semibold text-[#E6EDF3] mb-2">Chain of Custody</h4>
                <div className="divide-y divide-[#1B212A]">
                  {selected.custodyHistory.map((ev, idx) => (
                    <div key={idx} className="py-2 flex items-center justify-between gap-4">
                      <div>
                        <span className="text-[#06B6D4] font-mono">{ev.action}</span> · <span className="text-[#E6EDF3]">{ev.note}</span>
                      </div>
                      <div className="text-[#8B949E] font-mono shrink-0">{ev.actor}</div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
