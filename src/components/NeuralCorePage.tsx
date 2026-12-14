import { useEffect, useState, type FormEvent } from 'react';
import { Brain, RefreshCw } from 'lucide-react';
import { apiRequest } from '../lib/api';

interface ModelRecord {
  id: string;
  name: string;
  version: string;
  algorithm: string;
  featureNames: string[];
  threshold: number;
  trainedAt: string;
  datasetSize: number;
  metrics: {
    precision: number;
    recall: number;
    f1: number;
    accuracy: number;
    truePositives: number;
    falsePositives: number;
    trueNegatives: number;
    falseNegatives: number;
  };
  limitations: string[];
  isActive: boolean;
}

interface InferenceRecord {
  id: string;
  modelVersionId: string;
  inputValue: string;
  anomalyScore: number;
  classification: string;
  confidence: number;
  attributions: Array<{ feature: string; value: number; zScore: number; contribution: number }>;
  createdAt: string;
}

export function NeuralCorePage({ onMutated }: { onMutated: () => void }) {
  const [models, setModels] = useState<ModelRecord[]>([]);
  const [inferences, setInferences] = useState<InferenceRecord[]>([]);
  const [inputValue, setInputValue] = useState('');
  const [threshold, setThreshold] = useState(0.48);
  const [latest, setLatest] = useState<InferenceRecord | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function loadData() {
    try {
      const res = await apiRequest<{ models: ModelRecord[]; inferences: InferenceRecord[] }>('/neuralcore/models');
      setModels(res.models);
      setInferences(res.inferences);
      if (!latest && res.inferences.length > 0) setLatest(res.inferences[0]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load NeuralCore models');
    }
  }

  useEffect(() => {
    void loadData();
  }, []);

  const active = models.find((m) => m.isActive) ?? models[0];

  async function handleInfer(e: FormEvent) {
    e.preventDefault();
    if (!inputValue.trim()) return;
    setBusy(true);
    setError(null);
    try {
      const res = await apiRequest<{ inference: InferenceRecord }>('/neuralcore/infer', {
        method: 'POST',
        body: JSON.stringify({ inputValue: inputValue.trim() }),
      });
      setLatest(res.inference);
      setInferences((prev) => [res.inference, ...prev]);
      setInputValue('');
      onMutated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Inference failed');
    } finally {
      setBusy(false);
    }
  }

  async function handleRetrain() {
    setBusy(true);
    setError(null);
    try {
      await apiRequest('/neuralcore/train', {
        method: 'POST',
        body: JSON.stringify({ threshold }),
      });
      await loadData();
      onMutated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Training failed');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      {active && (
        <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5 space-y-5">
          <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-[#E6EDF3]">{active.name} · {active.version}</h2>
              <p className="text-xs text-[#8B949E] mt-1">
                {active.algorithm} · Deterministic corpus: {active.datasetSize} samples · Threshold {active.threshold}
              </p>
            </div>
            <div className="flex items-center gap-3">
              <label className="text-xs text-[#8B949E] flex items-center gap-2">
                Threshold
                <input
                  type="number"
                  min={0.2}
                  max={0.9}
                  step={0.02}
                  value={threshold}
                  onChange={(e) => setThreshold(Number(e.target.value))}
                  className="w-20 bg-[#090B0E] border border-[#222933] rounded px-2 py-1 text-xs font-mono text-[#E6EDF3]"
                />
              </label>
              <button
                onClick={handleRetrain}
                disabled={busy}
                className="flex items-center gap-2 px-3.5 py-2 text-xs font-medium bg-[#161B23] hover:bg-[#1E2530] border border-[#222933] rounded-lg text-[#E6EDF3] cursor-pointer disabled:opacity-60 whitespace-nowrap shrink-0"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                Train New Version
              </button>
            </div>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 border-t border-[#1B212A] pt-4">
            <div>
              <div className="text-xs text-[#8B949E]">Precision</div>
              <div className="text-xl font-bold font-mono tabular-nums text-[#22C55E] mt-1">{active.metrics.precision}</div>
            </div>
            <div>
              <div className="text-xs text-[#8B949E]">Recall</div>
              <div className="text-xl font-bold font-mono tabular-nums text-[#06B6D4] mt-1">{active.metrics.recall}</div>
            </div>
            <div>
              <div className="text-xs text-[#8B949E]">F1 Score</div>
              <div className="text-xl font-bold font-mono tabular-nums text-[#E6EDF3] mt-1">{active.metrics.f1}</div>
            </div>
            <div>
              <div className="text-xs text-[#8B949E]">Confusion Matrix</div>
              <div className="text-xs font-mono tabular-nums text-[#8B949E] mt-2">
                TP {active.metrics.truePositives} · FP {active.metrics.falsePositives} · TN {active.metrics.trueNegatives} · FN {active.metrics.falseNegatives}
              </div>
            </div>
          </div>

          <div className="text-xs text-[#8B949E] border-t border-[#1B212A] pt-3 space-y-1">
            <div className="text-[#E6EDF3] font-medium">Model Limitations</div>
            {active.limitations.map((lim, i) => (
              <div key={i}>· {lim}</div>
            ))}
          </div>
        </div>
      )}

      <form onSubmit={handleInfer} className="bg-[#11151B] border border-[#222933] rounded-xl p-5 space-y-3">
        <h3 className="text-sm font-semibold text-[#E6EDF3]">Explainable Anomaly Inference</h3>
        <div className="flex flex-col sm:flex-row gap-3">
          <input
            type="text"
            required
            value={inputValue}
            onChange={(e) => setInputValue(e.target.value)}
            placeholder="Enter domain or URL (e.g. login-verify-4812.example/reset?token=1)"
            className="flex-1 bg-[#090B0E] border border-[#222933] rounded-lg px-3.5 py-2.5 text-sm font-mono text-[#E6EDF3] focus:outline-none focus:border-[#06B6D4]"
          />
          <button
            type="submit"
            disabled={busy}
            className="flex items-center justify-center gap-2 px-5 py-2.5 bg-[#06B6D4] hover:bg-[#0891B2] text-[#090B0E] text-sm font-semibold rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-60"
          >
            <Brain className="w-4 h-4" />
            Score Input
          </button>
        </div>
        {error && <div className="text-xs text-[#F87171]">{error}</div>}
      </form>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5">
          <h3 className="text-sm font-semibold text-[#E6EDF3] mb-3">Feature Attribution</h3>
          {!latest ? (
            <p className="text-xs text-[#6E7681] py-6">Run an inference query to inspect feature z-scores and contributions.</p>
          ) : (
            <div className="space-y-4">
              <div className="flex items-center justify-between border-b border-[#1B212A] pb-3">
                <div className="text-xs font-mono text-[#E6EDF3] truncate pr-4">{latest.inputValue}</div>
                <div className="shrink-0 font-mono tabular-nums text-xs">
                  <span className={latest.classification === 'anomalous' ? 'text-[#F87171]' : latest.classification === 'suspicious' ? 'text-[#F59E0B]' : 'text-[#22C55E]'}>
                    {latest.anomalyScore} · {latest.classification}
                  </span>
                </div>
              </div>
              <div className="space-y-3">
                {latest.attributions.map((attr) => {
                  const pct = Math.min(100, Math.abs(attr.contribution) * 35);
                  const pushesSuspicious = attr.contribution > 0;
                  return (
                    <div key={attr.feature} className="text-xs">
                      <div className="flex justify-between mb-1">
                        <span className="font-mono text-[#E6EDF3]">{attr.feature} = {attr.value}</span>
                        <span className="font-mono tabular-nums text-[#8B949E]">
                          z={attr.zScore} · {attr.contribution >= 0 ? '+' : ''}{attr.contribution}
                        </span>
                      </div>
                      <div className="h-1.5 bg-[#090B0E] rounded overflow-hidden">
                        <div
                          className={pushesSuspicious ? 'h-full bg-[#F59E0B]' : 'h-full bg-[#22C55E]'}
                          style={{ width: `${Math.max(4, pct)}%` }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>

        <div className="bg-[#11151B] border border-[#222933] rounded-xl p-5">
          <h3 className="text-sm font-semibold text-[#E6EDF3] mb-3">Recent Inferences ({inferences.length})</h3>
          {inferences.length === 0 ? (
            <p className="text-xs text-[#6E7681] py-6">No scoring events yet.</p>
          ) : (
            <div className="divide-y divide-[#1B212A] max-h-80 overflow-y-auto text-xs">
              {inferences.map((inf) => (
                <button
                  key={inf.id}
                  onClick={() => setLatest(inf)}
                  className="w-full py-2.5 text-left flex items-center justify-between gap-3 hover:bg-[#141921] px-2 rounded cursor-pointer"
                >
                  <span className="font-mono text-[#E6EDF3] truncate">{inf.inputValue}</span>
                  <span className="font-mono tabular-nums text-[#8B949E] shrink-0">
                    {inf.anomalyScore} · {inf.classification}
                  </span>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
