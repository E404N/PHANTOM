export type UserRole = 'admin' | 'analyst' | 'viewer';

export interface UserRecord {
  id: string;
  email: string;
  displayName: string;
  role: UserRole;
  passwordHash: string;
  createdAt: string;
  lastLoginAt?: string;
}

export type IndicatorType = 'domain' | 'url' | 'ipv4' | 'ipv6' | 'sha256' | 'email';
export type RiskLevel = 'low' | 'medium' | 'high' | 'critical' | 'unknown';

export interface EvidenceItem {
  category: 'observed' | 'inferred';
  source: string;
  label: string;
  detail: string;
  weight: number;
}

export interface IndicatorRecord {
  id: string;
  type: IndicatorType;
  value: string;
  normalizedValue: string;
  riskScore: number;
  riskLevel: RiskLevel;
  confidence: number;
  tags: string[];
  source: string;
  notes: string;
  isSample: boolean;
  createdAt: string;
  updatedAt: string;
  history: Array<{
    timestamp: string;
    actor: string;
    action: string;
    detail: string;
  }>;
}

export interface IndicatorRelationship {
  id: string;
  sourceId: string;
  targetId: string;
  relationType: 'resolves_to' | 'hosts_url' | 'observed_in' | 'associated_with' | 'drops_hash';
  confidence: number;
  isSample: boolean;
  createdAt: string;
}

export interface SentinelAnalysisRecord {
  id: string;
  target: string;
  targetType: 'url' | 'domain' | 'ip';
  normalizedTarget: string;
  riskScore: number;
  riskLevel: RiskLevel;
  confidence: number;
  summary: string;
  observedEvidence: EvidenceItem[];
  inferredSignals: EvidenceItem[];
  dnsRecords: {
    a: string[];
    aaaa: string[];
    mx: string[];
    txt: string[];
    ns: string[];
    error?: string;
  };
  tlsInfo?: {
    authorized: boolean;
    subjectCN?: string;
    issuerCN?: string;
    validFrom?: string;
    validTo?: string;
    protocol?: string;
    error?: string;
  };
  ssrfStatus: 'allowed_public' | 'blocked_private' | 'syntax_only';
  durationMs: number;
  isSample: boolean;
  createdAt: string;
  createdBy: string;
}

export interface ModelVersionRecord {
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
  means: number[];
  stds: number[];
  centroidBenign: number[];
  centroidSuspicious: number[];
  limitations: string[];
  isActive: boolean;
}

export interface NeuralInferenceRecord {
  id: string;
  modelVersionId: string;
  inputValue: string;
  inputType: string;
  anomalyScore: number;
  classification: 'normal' | 'suspicious' | 'anomalous';
  confidence: number;
  features: Record<string, number>;
  attributions: Array<{
    feature: string;
    value: number;
    zScore: number;
    contribution: number;
  }>;
  createdAt: string;
}

export interface LogEventRecord {
  id: string;
  timestamp: string;
  format: 'jsonl' | 'syslog' | 'clf' | 'kv' | 'raw';
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  sourceIp?: string;
  service: string;
  eventType: string;
  message: string;
  matchedRules: string[];
  isSample: boolean;
  ingestedAt: string;
}

export interface CustodyEvent {
  timestamp: string;
  actor: string;
  action: 'ingested' | 'hashed' | 'inspected' | 'exported' | 'noted';
  note: string;
}

export interface ForensicRecord {
  id: string;
  filename: string;
  sizeBytes: number;
  declaredMime: string;
  detectedType: string;
  sha256: string;
  sha512?: string;
  sha1: string;
  md5: string;
  entropy: number;
  entropyAssessment: 'low' | 'normal' | 'elevated' | 'high';
  printableStringsSample: string[];
  metadata: Record<string, string | number | boolean>;
  custodyHistory: CustodyEvent[];
  isSample: boolean;
  createdAt: string;
  createdBy: string;
}

export interface ReportRecord {
  id: string;
  title: string;
  format: 'json' | 'csv' | 'html';
  scope: 'full' | 'sentinel' | 'intel' | 'logs' | 'forensic';
  summary: {
    indicators: number;
    analyses: number;
    logs: number;
    forensics: number;
    highRiskCount: number;
  };
  isSample: boolean;
  createdAt: string;
  createdBy: string;
}

export interface TaskRecord {
  id: string;
  type: 'sentinel_scan' | 'model_train' | 'log_ingest' | 'report_export' | 'sample_seed';
  status: 'queued' | 'running' | 'completed' | 'failed';
  detail: string;
  durationMs: number;
  createdAt: string;
  completedAt?: string;
  actor: string;
}

export interface AuditEventRecord {
  id: string;
  timestamp: string;
  actor: string;
  action: string;
  resource: string;
  outcome: 'success' | 'denied' | 'error';
  requestId?: string;
  detail?: string;
}

export interface PhantomDatabase {
  schemaVersion: number;
  users: UserRecord[];
  indicators: IndicatorRecord[];
  relationships: IndicatorRelationship[];
  sentinelAnalyses: SentinelAnalysisRecord[];
  models: ModelVersionRecord[];
  inferences: NeuralInferenceRecord[];
  logs: LogEventRecord[];
  forensics: ForensicRecord[];
  reports: ReportRecord[];
  tasks: TaskRecord[];
  auditEvents: AuditEventRecord[];
  settings: {
    allowLiveNetworkLookups: boolean;
    maxForensicUploadBytes: number;
    rateLimitPerMinute: number;
    sampleDataLoaded: boolean;
  };
}
