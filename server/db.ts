import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import type {
  AuditEventRecord,
  IndicatorRecord,
  IndicatorRelationship,
  PhantomDatabase,
  TaskRecord,
} from './types.ts';
import { trainBaselineModel } from './modules/neuralcore.ts';

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_PATH = path.join(DATA_DIR, 'phantom-db.json');
const SCHEMA_VERSION = 1;

function createEmptyDb(): PhantomDatabase {
  const baselineModel = trainBaselineModel('v1.0.0');
  return {
    schemaVersion: SCHEMA_VERSION,
    users: [],
    indicators: [],
    relationships: [],
    sentinelAnalyses: [],
    models: [baselineModel],
    inferences: [],
    logs: [],
    forensics: [],
    reports: [],
    tasks: [],
    auditEvents: [],
    settings: {
      allowLiveNetworkLookups: true,
      maxForensicUploadBytes: 2 * 1024 * 1024,
      rateLimitPerMinute: 120,
      sampleDataLoaded: false,
    },
  };
}

let cachedDb: PhantomDatabase | null = null;

export function getDb(): PhantomDatabase {
  if (cachedDb) return cachedDb;
  try {
    if (fs.existsSync(DB_PATH)) {
      const raw = fs.readFileSync(DB_PATH, 'utf8');
      const parsed = JSON.parse(raw) as PhantomDatabase;
      if (!parsed.models || parsed.models.length === 0) {
        parsed.models = [trainBaselineModel('v1.0.0')];
      }
      parsed.schemaVersion = SCHEMA_VERSION;
      cachedDb = parsed;
      return cachedDb;
    }
  } catch {
    // Fall back to fresh schema if file is corrupted or unreadable
  }
  cachedDb = createEmptyDb();
  persistDb(cachedDb);
  return cachedDb;
}

export function persistDb(db: PhantomDatabase = getDb()): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  const tmpPath = `${DB_PATH}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(db, null, 2), 'utf8');
  fs.renameSync(tmpPath, DB_PATH);
}

export function recordAudit(entry: Omit<AuditEventRecord, 'id' | 'timestamp'>): void {
  const db = getDb();
  const evt: AuditEventRecord = {
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    ...entry,
  };
  db.auditEvents.unshift(evt);
  if (db.auditEvents.length > 500) {
    db.auditEvents = db.auditEvents.slice(0, 500);
  }
  persistDb(db);
}

export function runTrackedTask<T>(
  type: TaskRecord['type'],
  actor: string,
  detail: string,
  fn: () => T
): { result: T; task: TaskRecord } {
  const db = getDb();
  const started = Date.now();
  const task: TaskRecord = {
    id: crypto.randomUUID(),
    type,
    status: 'running',
    detail,
    durationMs: 0,
    createdAt: new Date().toISOString(),
    actor,
  };
  db.tasks.unshift(task);
  if (db.tasks.length > 200) db.tasks = db.tasks.slice(0, 200);
  try {
    const result = fn();
    task.status = 'completed';
    task.durationMs = Math.max(1, Date.now() - started);
    task.completedAt = new Date().toISOString();
    persistDb(db);
    return { result, task };
  } catch (err) {
    task.status = 'failed';
    task.durationMs = Math.max(1, Date.now() - started);
    task.detail = `${detail} — ${err instanceof Error ? err.message : 'Task failed'}`;
    task.completedAt = new Date().toISOString();
    persistDb(db);
    throw err;
  }
}

export async function runTrackedAsyncTask<T>(
  type: TaskRecord['type'],
  actor: string,
  detail: string,
  fn: () => Promise<T>
): Promise<{ result: T; task: TaskRecord }> {
  const db = getDb();
  const started = Date.now();
  const task: TaskRecord = {
    id: crypto.randomUUID(),
    type,
    status: 'running',
    detail,
    durationMs: 0,
    createdAt: new Date().toISOString(),
    actor,
  };
  db.tasks.unshift(task);
  if (db.tasks.length > 200) db.tasks = db.tasks.slice(0, 200);
  try {
    const result = await fn();
    task.status = 'completed';
    task.durationMs = Math.max(1, Date.now() - started);
    task.completedAt = new Date().toISOString();
    persistDb(db);
    return { result, task };
  } catch (err) {
    task.status = 'failed';
    task.durationMs = Math.max(1, Date.now() - started);
    task.detail = `${detail} — ${err instanceof Error ? err.message : 'Task failed'}`;
    task.completedAt = new Date().toISOString();
    persistDb(db);
    throw err;
  }
}

export function loadSampleDataset(actor: string): { addedIndicators: number; addedLogs: number; addedAnalyses: number } {
  const db = getDb();
  const now = Date.now();
  const isoAgo = (minutes: number) => new Date(now - minutes * 60_000).toISOString();

  // Only add if not already present (idempotent sample seeding)
  const sampleIndicators: Array<Omit<IndicatorRecord, 'id' | 'history' | 'createdAt' | 'updatedAt'>> = [
    {
      type: 'domain',
      value: 'cdn-sync-verify.example',
      normalizedValue: 'cdn-sync-verify.example',
      riskScore: 76,
      riskLevel: 'high',
      confidence: 0.81,
      tags: ['sample', 'lookalike', 'phishing-review'],
      source: 'sample-dataset',
      notes: 'Sample RFC 2606 domain exhibiting suspicious keyword composition.',
      isSample: true,
    },
    {
      type: 'ipv4',
      value: '203.0.113.42',
      normalizedValue: '203.0.113.42',
      riskScore: 84,
      riskLevel: 'critical',
      confidence: 0.86,
      tags: ['sample', 'brute-force', 'auth-anomaly'],
      source: 'sample-dataset',
      notes: 'Documentation-reserved TEST-NET-3 IP representing repeated failed SSH/API attempts.',
      isSample: true,
    },
    {
      type: 'url',
      value: 'https://login-check-8841.example/auth/reset?token=sample',
      normalizedValue: 'https://login-check-8841.example/auth/reset?token=sample',
      riskScore: 68,
      riskLevel: 'high',
      confidence: 0.78,
      tags: ['sample', 'credential-lure'],
      source: 'sample-dataset',
      notes: 'Sample URL containing numeric subdomain and authentication query lure.',
      isSample: true,
    },
    {
      type: 'domain',
      value: 'telemetry-gateway.example',
      normalizedValue: 'telemetry-gateway.example',
      riskScore: 42,
      riskLevel: 'medium',
      confidence: 0.64,
      tags: ['sample', 'egress-review'],
      source: 'sample-dataset',
      notes: 'Sample domain observed in elevated outbound request frequency.',
      isSample: true,
    },
    {
      type: 'ipv4',
      value: '198.51.100.19',
      normalizedValue: '198.51.100.19',
      riskScore: 22,
      riskLevel: 'low',
      confidence: 0.74,
      tags: ['sample', 'cdn-node'],
      source: 'sample-dataset',
      notes: 'Documentation-reserved TEST-NET-2 IP acting as benign baseline.',
      isSample: true,
    },
    {
      type: 'sha256',
      value: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      normalizedValue: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      riskScore: 15,
      riskLevel: 'low',
      confidence: 0.99,
      tags: ['sample', 'empty-file-hash'],
      source: 'sample-dataset',
      notes: 'Standard SHA-256 digest of a zero-byte artifact.',
      isSample: true,
    },
  ];

  let addedIndicators = 0;
  const idByValue = new Map<string, string>();
  for (const existing of db.indicators) {
    idByValue.set(`${existing.type}:${existing.normalizedValue}`, existing.id);
  }

  sampleIndicators.forEach((item, idx) => {
    const key = `${item.type}:${item.normalizedValue}`;
    if (!idByValue.has(key)) {
      const id = crypto.randomUUID();
      const ts = isoAgo((idx + 1) * 45);
      db.indicators.unshift({
        id,
        ...item,
        createdAt: ts,
        updatedAt: ts,
        history: [{ timestamp: ts, actor, action: 'created', detail: 'Loaded from explicit sample dataset' }],
      });
      idByValue.set(key, id);
      addedIndicators++;
    }
  });

  const relPairs: Array<[string, string, IndicatorRelationship['relationType']]> = [
    ['domain:cdn-sync-verify.example', 'ipv4:203.0.113.42', 'resolves_to'],
    ['url:https://login-check-8841.example/auth/reset?token=sample', 'domain:cdn-sync-verify.example', 'associated_with'],
    ['domain:telemetry-gateway.example', 'ipv4:203.0.113.42', 'resolves_to'],
    ['domain:telemetry-gateway.example', 'ipv4:198.51.100.19', 'resolves_to'],
    ['url:https://login-check-8841.example/auth/reset?token=sample', 'sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'drops_hash'],
  ];

  for (const [srcKey, tgtKey, relType] of relPairs) {
    const sourceId = idByValue.get(srcKey);
    const targetId = idByValue.get(tgtKey);
    if (!sourceId || !targetId) continue;
    const exists = db.relationships.some(
      (r) => r.sourceId === sourceId && r.targetId === targetId && r.relationType === relType
    );
    if (!exists) {
      db.relationships.push({
        id: crypto.randomUUID(),
        sourceId,
        targetId,
        relationType: relType,
        confidence: 0.85,
        isSample: true,
        createdAt: isoAgo(120),
      });
    }
  }

  let addedLogs = 0;
  if (!db.logs.some((l) => l.isSample)) {
    const sampleLogs = [
      { min: 15, severity: 'high' as const, sourceIp: '203.0.113.42', service: 'sshd', eventType: 'auth_failure', message: 'Failed password for invalid user admin from 203.0.113.42 port 51244 ssh2', rules: ['brute_force_indicator'] },
      { min: 32, severity: 'critical' as const, sourceIp: '203.0.113.42', service: 'nginx', eventType: 'http_probe', message: 'GET /api/v1/users?id=1%20UNION%20SELECT%20* HTTP/1.1 403', rules: ['sqli_probe_pattern'] },
      { min: 55, severity: 'medium' as const, sourceIp: '198.51.100.19', service: 'nginx', eventType: 'http_request', message: 'GET /health HTTP/1.1 200 42B', rules: [] },
      { min: 80, severity: 'high' as const, sourceIp: '203.0.113.42', service: 'nginx', eventType: 'path_traversal', message: 'GET /assets/../../etc/passwd HTTP/1.1 400', rules: ['path_traversal_attempt'] },
      { min: 110, severity: 'low' as const, sourceIp: '198.51.100.19', service: 'api', eventType: 'rate_limit', message: 'Rate limit warning for client 198.51.100.19 on /api/v1/indicators', rules: ['elevated_request_rate'] },
      { min: 140, severity: 'medium' as const, sourceIp: '203.0.113.42', service: 'api', eventType: 'auth_failure', message: 'Invalid Bearer token presented from 203.0.113.42', rules: ['token_validation_failure'] },
      { min: 185, severity: 'info' as const, sourceIp: '198.51.100.19', service: 'worker', eventType: 'job_complete', message: 'Background baseline aggregation completed in 38ms', rules: [] },
      { min: 240, severity: 'high' as const, sourceIp: '203.0.113.42', service: 'nginx', eventType: 'xss_probe', message: 'GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1 400', rules: ['xss_probe_pattern'] },
    ];
    for (const row of sampleLogs) {
      db.logs.unshift({
        id: crypto.randomUUID(),
        timestamp: isoAgo(row.min),
        format: 'syslog',
        severity: row.severity,
        sourceIp: row.sourceIp,
        service: row.service,
        eventType: row.eventType,
        message: row.message,
        matchedRules: row.rules,
        isSample: true,
        ingestedAt: new Date().toISOString(),
      });
      addedLogs++;
    }
  }

  let addedAnalyses = 0;
  if (!db.sentinelAnalyses.some((a) => a.isSample)) {
    db.sentinelAnalyses.unshift(
      {
        id: crypto.randomUUID(),
        target: 'https://login-check-8841.example/auth/reset?token=sample',
        targetType: 'url',
        normalizedTarget: 'https://login-check-8841.example/auth/reset?token=sample',
        riskScore: 68,
        riskLevel: 'high',
        confidence: 0.78,
        summary: 'Sample analysis: elevated heuristic risk based on numeric hostname pattern, credential-related path, and query token lure.',
        observedEvidence: [
          { category: 'observed', source: 'url-parser', label: 'Scheme', detail: 'Uses HTTPS scheme', weight: 0 },
          { category: 'observed', source: 'url-parser', label: 'Query Parameters', detail: 'Contains parameter "token"', weight: 10 },
          { category: 'observed', source: 'syntax-check', label: 'RFC 2606 Domain', detail: 'Reserved .example documentation domain (no live lookup performed)', weight: 0 },
        ],
        inferredSignals: [
          { category: 'inferred', source: 'heuristic-engine', label: 'Auth Lure Keywords', detail: 'Hostname/path contains login, check, auth, reset', weight: 32 },
          { category: 'inferred', source: 'heuristic-engine', label: 'Numeric Substring', detail: 'Hostname contains 4+ digit suffix pattern', weight: 16 },
          { category: 'inferred', source: 'entropy', label: 'Lexical Complexity', detail: 'Above-baseline URL length and token diversity', weight: 10 },
        ],
        dnsRecords: { a: [], aaaa: [], mx: [], txt: [], ns: [], error: 'Sample RFC 2606 domain — skipped live lookup' },
        ssrfStatus: 'syntax_only',
        durationMs: 12,
        isSample: true,
        createdAt: isoAgo(50),
        createdBy: actor,
      },
      {
        id: crypto.randomUUID(),
        target: '203.0.113.42',
        targetType: 'ip',
        normalizedTarget: '203.0.113.42',
        riskScore: 84,
        riskLevel: 'critical',
        confidence: 0.86,
        summary: 'Sample analysis: documentation TEST-NET-3 IP correlated with repeated authentication failures and injection probes in sample logs.',
        observedEvidence: [
          { category: 'observed', source: 'ip-validator', label: 'IPv4 Range', detail: 'RFC 5737 TEST-NET-3 documentation block (non-routable)', weight: 0 },
          { category: 'observed', source: 'log-correlator', label: 'Correlated Events', detail: '5 suspicious events recorded in sample log store', weight: 54 },
        ],
        inferredSignals: [
          { category: 'inferred', source: 'risk-correlator', label: 'Multi-Vector Probe', detail: 'Exhibits auth brute-force and web parameter probes', weight: 30 },
        ],
        dnsRecords: { a: [], aaaa: [], mx: [], txt: [], ns: [], error: 'Documentation range — blocked from live outbound lookup' },
        ssrfStatus: 'blocked_private',
        durationMs: 4,
        isSample: true,
        createdAt: isoAgo(95),
        createdBy: actor,
      }
    );
    addedAnalyses = 2;
  }

  db.settings.sampleDataLoaded = true;
  persistDb(db);
  return { addedIndicators, addedLogs, addedAnalyses };
}

export function clearSampleDataset(): void {
  const db = getDb();
  db.indicators = db.indicators.filter((i) => !i.isSample);
  db.relationships = db.relationships.filter((r) => !r.isSample);
  db.logs = db.logs.filter((l) => !l.isSample);
  db.sentinelAnalyses = db.sentinelAnalyses.filter((a) => !a.isSample);
  db.forensics = db.forensics.filter((f) => !f.isSample);
  db.reports = db.reports.filter((r) => !r.isSample);
  db.settings.sampleDataLoaded = false;
  persistDb(db);
}
