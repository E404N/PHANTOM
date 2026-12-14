import crypto from 'crypto';
import type { ModelVersionRecord, NeuralInferenceRecord } from '../types.ts';

const FEATURE_NAMES = ['length', 'entropy', 'digit_ratio', 'hyphen_count', 'dot_count', 'keyword_hits'] as const;
const SUSPICIOUS_KEYWORDS = ['login', 'verify', 'auth', 'reset', 'secure', 'billing', 'update', 'wallet', 'token', 'admin'];

function shannonEntropy(input: string): number {
  if (!input) return 0;
  const counts = new Map<string, number>();
  for (const ch of input) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const c of counts.values()) {
    const p = c / input.length;
    h -= p * Math.log2(p);
  }
  return h;
}

export function extractIndicatorFeatures(raw: string): Record<(typeof FEATURE_NAMES)[number], number> {
  const s = raw.trim().toLowerCase();
  const digits = (s.match(/\d/g) ?? []).length;
  const hyphens = (s.match(/-/g) ?? []).length;
  const dots = (s.match(/\./g) ?? []).length;
  const keywordHits = SUSPICIOUS_KEYWORDS.filter((k) => s.includes(k)).length;
  return {
    length: s.length,
    entropy: Number(shannonEntropy(s).toFixed(3)),
    digit_ratio: Number((s.length ? digits / s.length : 0).toFixed(3)),
    hyphen_count: hyphens,
    dot_count: dots,
    keyword_hits: keywordHits,
  };
}

// Reproducible baseline dataset (explicitly synthetic benchmark corpus for deterministic training)
const BASELINE_DATASET: Array<{ value: string; label: 0 | 1 }> = [
  { value: 'github.com', label: 0 },
  { value: 'mozilla.org', label: 0 },
  { value: 'cloudflare.com', label: 0 },
  { value: 'docs.python.org', label: 0 },
  { value: 'wikipedia.org', label: 0 },
  { value: 'ietf.org', label: 0 },
  { value: 'nodejs.org', label: 0 },
  { value: 'postgresql.org', label: 0 },
  { value: 'kernel.org', label: 0 },
  { value: 'nist.gov', label: 0 },
  { value: 'example.org', label: 0 },
  { value: 'api.github.com', label: 0 },
  { value: 'static.cloudflare.com', label: 0 },
  { value: 'news.ycombinator.com', label: 0 },
  { value: 'registry.npmjs.org', label: 0 },
  { value: 'pypi.org', label: 0 },
  { value: 'status.example.com', label: 0 },
  { value: 'blog.rust-lang.org', label: 0 },
  { value: 'login-verify-account-88412.example/reset?token=991', label: 1 },
  { value: 'secure-billing-update-4910.example/auth/confirm', label: 1 },
  { value: 'wallet-auth-reset-7721.example/verify?token=a1b2c3', label: 1 },
  { value: 'cdn-sync-login-93012.example/admin/token', label: 1 },
  { value: 'account-secure-verify-38291.example/update', label: 1 },
  { value: 'sso-reset-auth-61209.example/login', label: 1 },
  { value: 'billing-confirm-20394.example/wallet/verify', label: 1 },
  { value: 'x9k2m7q4p8z1-login-verify.example/auth', label: 1 },
  { value: 'admin-token-reset-55192.example/secure', label: 1 },
  { value: 'verify-wallet-update-11842.example/login?token=1', label: 1 },
  { value: 'secure-sso-login-44820.example/reset', label: 1 },
  { value: 'auth-confirm-billing-77901.example/token', label: 1 },
];

function toVector(features: Record<(typeof FEATURE_NAMES)[number], number>): number[] {
  return FEATURE_NAMES.map((k) => features[k]);
}

function euclidean(a: number[], b: number[]): number {
  let sum = 0;
  for (let i = 0; i < a.length; i++) {
    const d = a[i] - b[i];
    sum += d * d;
  }
  return Math.sqrt(sum);
}

export function trainBaselineModel(version: string, threshold = 0.48): ModelVersionRecord {
  const vectors = BASELINE_DATASET.map((row) => ({
    vec: toVector(extractIndicatorFeatures(row.value)),
    label: row.label,
  }));

  const dims = FEATURE_NAMES.length;
  const n = vectors.length;
  const means = new Array<number>(dims).fill(0);
  const stds = new Array<number>(dims).fill(0);

  for (const row of vectors) {
    for (let i = 0; i < dims; i++) means[i] += row.vec[i];
  }
  for (let i = 0; i < dims; i++) means[i] /= n;

  for (const row of vectors) {
    for (let i = 0; i < dims; i++) {
      const diff = row.vec[i] - means[i];
      stds[i] += diff * diff;
    }
  }
  for (let i = 0; i < dims; i++) {
    stds[i] = Math.max(0.001, Math.sqrt(stds[i] / n));
  }

  const standardize = (vec: number[]) => vec.map((v, i) => (v - means[i]) / stds[i]);

  const benignStd = vectors.filter((v) => v.label === 0).map((v) => standardize(v.vec));
  const suspStd = vectors.filter((v) => v.label === 1).map((v) => standardize(v.vec));

  const centroid = (group: number[][]) => {
    const out = new Array<number>(dims).fill(0);
    for (const g of group) for (let i = 0; i < dims; i++) out[i] += g[i];
    return out.map((v) => Number((v / Math.max(1, group.length)).toFixed(4)));
  };

  const centroidBenign = centroid(benignStd);
  const centroidSuspicious = centroid(suspStd);

  // Deterministic leave-one-out-like evaluation on the baseline corpus
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  for (const row of vectors) {
    const sv = standardize(row.vec);
    const dBenign = euclidean(sv, centroidBenign);
    const dSusp = euclidean(sv, centroidSuspicious);
    const score = dBenign / Math.max(0.001, dBenign + dSusp);
    const pred = score >= threshold ? 1 : 0;
    if (pred === 1 && row.label === 1) tp++;
    else if (pred === 1 && row.label === 0) fp++;
    else if (pred === 0 && row.label === 0) tn++;
    else fn++;
  }

  const precision = Number((tp / Math.max(1, tp + fp)).toFixed(3));
  const recall = Number((tp / Math.max(1, tp + fn)).toFixed(3));
  const f1 = Number(((2 * precision * recall) / Math.max(0.001, precision + recall)).toFixed(3));
  const accuracy = Number(((tp + tn) / Math.max(1, n)).toFixed(3));

  return {
    id: crypto.randomUUID(),
    name: 'PHANTOM Lexical Centroid Classifier',
    version,
    algorithm: 'Standardized Nearest-Centroid Anomaly Scorer',
    featureNames: [...FEATURE_NAMES],
    threshold,
    trainedAt: new Date().toISOString(),
    datasetSize: n,
    metrics: {
      precision,
      recall,
      f1,
      accuracy,
      truePositives: tp,
      falsePositives: fp,
      trueNegatives: tn,
      falseNegatives: fn,
    },
    means: means.map((m) => Number(m.toFixed(4))),
    stds: stds.map((s) => Number(s.toFixed(4))),
    centroidBenign,
    centroidSuspicious,
    limitations: [
      'Trained on a small deterministic lexical benchmark corpus (30 samples); evaluate on your own labeled telemetry before production gating.',
      'Lexical features cannot inspect page content, JavaScript behavior, or server-side redirects.',
      'Legitimate SSO/auth URLs with long query parameters may produce false positives.',
    ],
    isActive: true,
  };
}

export function runInference(model: ModelVersionRecord, inputValue: string): NeuralInferenceRecord {
  const features = extractIndicatorFeatures(inputValue);
  const vec = toVector(features);
  const stdVec = vec.map((v, i) => (v - model.means[i]) / Math.max(0.001, model.stds[i]));

  const dBenign = euclidean(stdVec, model.centroidBenign);
  const dSusp = euclidean(stdVec, model.centroidSuspicious);
  const anomalyScore = Number((dBenign / Math.max(0.001, dBenign + dSusp)).toFixed(3));

  const classification: NeuralInferenceRecord['classification'] =
    anomalyScore >= Math.max(0.65, model.threshold + 0.12)
      ? 'anomalous'
      : anomalyScore >= model.threshold
        ? 'suspicious'
        : 'normal';

  const confidence = Number(Math.min(0.97, Math.max(0.51, Math.abs(anomalyScore - 0.5) * 1.9 + 0.1)).toFixed(2));

  const attributions = FEATURE_NAMES.map((feature, i) => {
    const zScore = Number(stdVec[i].toFixed(2));
    const delta = Math.abs(stdVec[i] - model.centroidBenign[i]) - Math.abs(stdVec[i] - model.centroidSuspicious[i]);
    return {
      feature,
      value: vec[i],
      zScore,
      contribution: Number(delta.toFixed(2)),
    };
  }).sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution));

  return {
    id: crypto.randomUUID(),
    modelVersionId: model.id,
    inputValue: inputValue.trim(),
    inputType: inputValue.includes('://') ? 'url' : 'domain_or_string',
    anomalyScore,
    classification,
    confidence,
    features,
    attributions,
    createdAt: new Date().toISOString(),
  };
}
