import crypto from 'crypto';
import dotenv from 'dotenv';
import express, { type NextFunction, type Request, type Response } from 'express';
import os from 'os';
import path from 'path';
import { fileURLToPath } from 'url';
import { createServer as createViteServer } from 'vite';
import { z } from 'zod';
import {
  clearSampleDataset,
  getDb,
  loadSampleDataset,
  persistDb,
  recordAudit,
  runTrackedAsyncTask,
  runTrackedTask,
} from './server/db.ts';
import { inspectForensicBuffer } from './server/modules/forensic.ts';
import { analyzeGraph } from './server/modules/graphx.ts';
import { buildStixBundle, deriveRiskLevel, normalizeIndicatorValue } from './server/modules/intel.ts';
import { aggregateLogs, parseLogLine } from './server/modules/loghunter.ts';
import { runInference, trainBaselineModel } from './server/modules/neuralcore.ts';
import { buildReportPayload, renderReportCsv, renderReportHtml } from './server/modules/reporting.ts';
import { runSentinelAnalysis } from './server/modules/sentinel.ts';
import { openApiSpec } from './server/openapi.ts';
import {
  RateLimiter,
  createSessionToken,
  hashPassword,
  verifyPassword,
  verifySessionToken,
  type SessionPayload,
} from './server/security.ts';
import type { IndicatorRecord, IndicatorType, LogEventRecord, ReportRecord } from './server/types.ts';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PORT = Number(process.env.PORT) || 3000;

declare global {
  namespace Express {
    interface Request {
      requestId?: string;
      session?: SessionPayload;
    }
  }
}

type AuthedRequest = Request;

// Runtime metrics tracker (real telemetry collected from incoming Express requests)
const bootTime = Date.now();
const latencySamplesMs: number[] = [];
let totalRequests = 0;
let totalErrors = 0;
const rateLimiter = new RateLimiter();

function percentile(values: number[], p: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return Number(sorted[idx].toFixed(1));
}

function getEnvAdminPassword(): string | null {
  const raw = process.env.PHANTOM_ADMIN_PASSWORD?.trim();
  return raw && raw.length >= 6 ? raw : null;
}

function isSetupRequired(): boolean {
  if (getEnvAdminPassword()) return false;
  return getDb().users.length === 0;
}

function requireAuth(req: Request, res: Response, next: NextFunction): void {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required', requestId: req.requestId ?? 'unknown' });
    return;
  }
  const token = header.slice('Bearer '.length).trim();
  const payload = verifySessionToken(token);
  if (!payload) {
    res.status(401).json({ error: 'Invalid or expired session token', requestId: req.requestId ?? 'unknown' });
    return;
  }
  req.session = payload;
  next();
}

function requireRole(roles: SessionPayload['role'][]) {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (!req.session || !roles.includes(req.session.role)) {
      recordAudit({
        actor: req.session?.email ?? 'anonymous',
        action: 'rbac_denied',
        resource: req.path,
        outcome: 'denied',
        requestId: req.requestId ?? 'unknown',
      });
      res.status(403).json({ error: 'Insufficient permissions for this action', requestId: req.requestId ?? 'unknown' });
      return;
    }
    next();
  };
}

async function startServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');
  app.use(express.json({ limit: '4mb' }));

  // Request ID, basic security headers, rate limiting, and live latency telemetry
  app.use((req: Request, res: Response, next: NextFunction) => {
    const aReq = req as AuthedRequest;
    aReq.requestId = crypto.randomUUID().slice(0, 12);
    res.setHeader('X-Request-Id', aReq.requestId);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');

    const start = performance.now();
    res.on('finish', () => {
      if (req.path.startsWith('/api/')) {
        totalRequests += 1;
        if (res.statusCode >= 500) totalErrors += 1;
        const elapsed = performance.now() - start;
        latencySamplesMs.push(elapsed);
        if (latencySamplesMs.length > 200) latencySamplesMs.shift();
      }
    });

    if (req.path.startsWith('/api/v1/') && req.path !== '/api/v1/health') {
      const limit = getDb().settings.rateLimitPerMinute || 120;
      const clientKey = req.ip || 'local';
      const check = rateLimiter.check(clientKey, limit);
      res.setHeader('X-RateLimit-Remaining', String(check.remaining));
      if (!check.allowed) {
        res.status(429).json({ error: 'Rate limit exceeded. Try again shortly.', requestId: aReq.requestId });
        return;
      }
    }
    next();
  });

  // Expose original SVG branding assets so the app renders them directly
  app.use('/assets', express.static(path.join(__dirname, 'assets')));

  const api = express.Router();

  // Public health & OpenAPI endpoints
  api.get('/health', (_req, res) => {
    res.json({
      status: 'ok',
      service: 'phantom-api',
      version: '1.0.0-rc.1',
      uptimeSeconds: Math.floor((Date.now() - bootTime) / 1000),
      schemaVersion: getDb().schemaVersion,
    });
  });

  api.get('/health/live', (_req, res) => {
    res.json({ status: 'live', uptimeSeconds: Math.floor((Date.now() - bootTime) / 1000) });
  });

  api.get('/health/ready', (_req, res) => {
    try {
      const db = getDb();
      res.json({ status: 'ready', schemaVersion: db.schemaVersion, modelsLoaded: db.models.length });
    } catch {
      res.status(503).json({ status: 'not_ready' });
    }
  });

  api.get('/metrics', requireAuth, requireRole(['admin', 'analyst']), (_req: AuthedRequest, res: Response) => {
    const db = getDb();
    const mem = process.memoryUsage();
    const lines = [
      '# HELP phantom_uptime_seconds Process uptime in seconds.',
      '# TYPE phantom_uptime_seconds gauge',
      `phantom_uptime_seconds ${Math.floor((Date.now() - bootTime) / 1000)}`,
      '# HELP phantom_http_requests_total Total API requests served.',
      '# TYPE phantom_http_requests_total counter',
      `phantom_http_requests_total ${totalRequests}`,
      '# HELP phantom_http_errors_total Total HTTP 5xx API responses.',
      '# TYPE phantom_http_errors_total counter',
      `phantom_http_errors_total ${totalErrors}`,
      '# HELP phantom_memory_rss_bytes Resident set size in bytes.',
      '# TYPE phantom_memory_rss_bytes gauge',
      `phantom_memory_rss_bytes ${mem.rss}`,
      '# HELP phantom_indicators_total Stored indicator count.',
      '# TYPE phantom_indicators_total gauge',
      `phantom_indicators_total ${db.indicators.length}`,
      '# HELP phantom_logs_total Stored log event count.',
      '# TYPE phantom_logs_total gauge',
      `phantom_logs_total ${db.logs.length}`,
    ];
    res.setHeader('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
    res.send(`${lines.join('\n')}\n`);
  });

  api.get('/openapi.json', (_req, res) => {
    res.json(openApiSpec);
  });

  // Auth status & first-run claim / login flow
  api.get('/auth/status', (_req, res) => {
    res.json({
      setupRequired: isSetupRequired(),
      envPasswordConfigured: Boolean(getEnvAdminPassword()),
      userCount: getDb().users.length,
    });
  });

  api.post('/auth/setup', (req: AuthedRequest, res: Response) => {
    if (!isSetupRequired()) {
      res.status(409).json({ error: 'Initial administrator account is already configured.', requestId: req.requestId });
      return;
    }
    const schema = z.object({
      email: z.string().email().max(160),
      displayName: z.string().trim().min(2).max(80),
      password: z.string().min(8).max(128),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Provide a valid email, display name, and password (8+ chars).', requestId: req.requestId });
      return;
    }
    const db = getDb();
    const user = {
      id: crypto.randomUUID(),
      email: parsed.data.email.toLowerCase(),
      displayName: parsed.data.displayName,
      role: 'admin' as const,
      passwordHash: hashPassword(parsed.data.password),
      createdAt: new Date().toISOString(),
      lastLoginAt: new Date().toISOString(),
    };
    db.users.push(user);
    persistDb(db);
    const token = createSessionToken(user);
    recordAudit({
      actor: user.email,
      action: 'admin_claimed',
      resource: 'auth',
      outcome: 'success',
      requestId: req.requestId,
      detail: 'First-run administrator password initialized',
    });
    res.status(201).json({
      token,
      user: { id: user.id, email: user.email, displayName: user.displayName, role: user.role },
    });
  });

  api.post('/auth/login', (req: AuthedRequest, res: Response) => {
    const schema = z.object({
      email: z.string().trim().email().max(160).optional(),
      password: z.string().min(1).max(128),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Password is required.', requestId: req.requestId });
      return;
    }

    const envPw = getEnvAdminPassword();
    if (envPw) {
      const a = Buffer.from(parsed.data.password, 'utf8');
      const b = Buffer.from(envPw, 'utf8');
      if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
        const envUser = {
          id: 'env-admin',
          email: parsed.data.email?.toLowerCase() || 'admin@phantom.local',
          displayName: 'Administrator',
          role: 'admin' as const,
        };
        const token = createSessionToken(envUser);
        recordAudit({ actor: envUser.email, action: 'login', resource: 'auth', outcome: 'success', requestId: req.requestId });
        res.json({ token, user: envUser });
        return;
      }
    }

    const db = getDb();
    const emailLower = parsed.data.email?.toLowerCase();
    const user = emailLower
      ? db.users.find((u) => u.email === emailLower)
      : db.users[0];

    if (!user || !verifyPassword(parsed.data.password, user.passwordHash)) {
      recordAudit({
        actor: emailLower || 'unknown',
        action: 'login_failed',
        resource: 'auth',
        outcome: 'denied',
        requestId: req.requestId,
      });
      res.status(401).json({ error: 'Invalid email or password.', requestId: req.requestId });
      return;
    }

    user.lastLoginAt = new Date().toISOString();
    persistDb(db);
    const token = createSessionToken(user);
    recordAudit({ actor: user.email, action: 'login', resource: 'auth', outcome: 'success', requestId: req.requestId });
    res.json({
      token,
      user: { id: user.id, email: user.email, displayName: user.displayName, role: user.role },
    });
  });

  api.get('/auth/me', requireAuth, (req: AuthedRequest, res: Response) => {
    res.json({ user: req.session });
  });

  // Protected Overview Dashboard (real data from persistent store)
  api.get('/dashboard/overview', requireAuth, (_req: AuthedRequest, res: Response) => {
    const db = getDb();
    const riskDist = { low: 0, medium: 0, high: 0, critical: 0, unknown: 0 };
    for (const ind of db.indicators) riskDist[ind.riskLevel] += 1;

    const activityByDay = new Map<string, { date: string; analyses: number; logs: number; indicators: number }>();
    const touchDay = (iso: string) => {
      const day = iso.slice(0, 10);
      if (!activityByDay.has(day)) {
        activityByDay.set(day, { date: day, analyses: 0, logs: 0, indicators: 0 });
      }
      return activityByDay.get(day)!;
    };
    for (const a of db.sentinelAnalyses) touchDay(a.createdAt).analyses += 1;
    for (const l of db.logs) touchDay(l.timestamp).logs += 1;
    for (const i of db.indicators) touchDay(i.createdAt).indicators += 1;

    const activeModel = db.models.find((m) => m.isActive) ?? db.models[0];
    res.json({
      totals: {
        indicators: db.indicators.length,
        analyses: db.sentinelAnalyses.length,
        logs: db.logs.length,
        forensics: db.forensics.length,
        relationships: db.relationships.length,
        reports: db.reports.length,
        highRiskIndicators: riskDist.high + riskDist.critical,
        suspiciousLogs: db.logs.filter((l) => l.severity === 'high' || l.severity === 'critical').length,
      },
      sampleDataLoaded: db.settings.sampleDataLoaded,
      riskDistribution: [
        { name: 'Critical', value: riskDist.critical, color: '#EF4444' },
        { name: 'High', value: riskDist.high, color: '#F97316' },
        { name: 'Medium', value: riskDist.medium, color: '#F59E0B' },
        { name: 'Low', value: riskDist.low, color: '#22C55E' },
      ],
      trends: [...activityByDay.values()].sort((a, b) => a.date.localeCompare(b.date)).slice(-14),
      recentAnalyses: db.sentinelAnalyses.slice(0, 6),
      recentTasks: db.tasks.slice(0, 6),
      recentAudit: db.auditEvents.slice(0, 6),
      moduleHealth: [
        { name: 'Sentinel', status: 'operational', records: db.sentinelAnalyses.length },
        { name: 'NeuralCore', status: 'operational', records: db.inferences.length },
        { name: 'LogHunter', status: 'operational', records: db.logs.length },
        { name: 'GraphX', status: 'operational', records: db.relationships.length },
        { name: 'Intel', status: 'operational', records: db.indicators.length },
        { name: 'Forensic', status: 'operational', records: db.forensics.length },
        { name: 'Monitor', status: 'operational', records: totalRequests },
        { name: 'Reporting', status: 'operational', records: db.reports.length },
      ],
      activeModel: activeModel ? { name: activeModel.name, version: activeModel.version, f1: activeModel.metrics.f1 } : null,
    });
  });

  // MODULE 01 — SENTINEL
  api.get('/sentinel/history', requireAuth, (_req: AuthedRequest, res: Response) => {
    res.json({ items: getDb().sentinelAnalyses });
  });

  api.post('/sentinel/analyze', requireAuth, requireRole(['admin', 'analyst']), async (req: AuthedRequest, res: Response) => {
    const schema = z.object({
      target: z.string().trim().min(3).max(512),
      saveToIntel: z.boolean().optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Provide a valid URL, domain, or IP address.', requestId: req.requestId });
      return;
    }

    const db = getDb();
    const { result: analysis } = await runTrackedAsyncTask(
      'sentinel_scan',
      req.session!.email,
      `Sentinel analysis: ${parsed.data.target.slice(0, 80)}`,
      () => runSentinelAnalysis(parsed.data.target, req.session!.email, { allowLiveNetworkLookups: db.settings.allowLiveNetworkLookups })
    );

    db.sentinelAnalyses.unshift(analysis);
    if (db.sentinelAnalyses.length > 200) db.sentinelAnalyses = db.sentinelAnalyses.slice(0, 200);

    if (parsed.data.saveToIntel) {
      const iocType: IndicatorType = analysis.targetType === 'ip' ? (analysis.target.includes(':') ? 'ipv6' : 'ipv4') : analysis.targetType;
      const norm = normalizeIndicatorValue(iocType, analysis.normalizedTarget);
      if (!db.indicators.some((i) => i.type === iocType && i.normalizedValue === norm)) {
        const now = new Date().toISOString();
        db.indicators.unshift({
          id: crypto.randomUUID(),
          type: iocType,
          value: analysis.target,
          normalizedValue: norm,
          riskScore: analysis.riskScore,
          riskLevel: analysis.riskLevel,
          confidence: analysis.confidence,
          tags: ['sentinel-scan'],
          source: 'sentinel',
          notes: analysis.summary,
          isSample: false,
          createdAt: now,
          updatedAt: now,
          history: [{ timestamp: now, actor: req.session!.email, action: 'created', detail: 'Saved from Sentinel analysis' }],
        });
      }
    }

    persistDb(db);
    recordAudit({
      actor: req.session!.email,
      action: 'sentinel_analyze',
      resource: analysis.target.slice(0, 80),
      outcome: 'success',
      requestId: req.requestId,
    });
    res.status(201).json({ analysis });
  });

  // MODULE 02 — NEURALCORE
  api.get('/neuralcore/models', requireAuth, (_req: AuthedRequest, res: Response) => {
    const db = getDb();
    res.json({ models: db.models, inferences: db.inferences.slice(0, 40) });
  });

  api.post('/neuralcore/train', requireAuth, requireRole(['admin', 'analyst']), (req: AuthedRequest, res: Response) => {
    const schema = z.object({
      version: z.string().trim().min(1).max(32).optional(),
      threshold: z.number().min(0.2).max(0.9).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid training parameters.', requestId: req.requestId });
      return;
    }

    const db = getDb();
    const version = parsed.data.version || `v1.${db.models.length}.0`;
    const threshold = parsed.data.threshold ?? 0.48;
    const { result: model } = runTrackedTask('model_train', req.session!.email, `Trained NeuralCore ${version}`, () =>
      trainBaselineModel(version, threshold)
    );
    for (const m of db.models) m.isActive = false;
    db.models.unshift(model);
    persistDb(db);
    recordAudit({ actor: req.session!.email, action: 'neuralcore_train', resource: version, outcome: 'success', requestId: req.requestId });
    res.status(201).json({ model });
  });

  api.post('/neuralcore/infer', requireAuth, (req: AuthedRequest, res: Response) => {
    const schema = z.object({ inputValue: z.string().trim().min(2).max(512) });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Provide an input string, domain, or URL to score.', requestId: req.requestId });
      return;
    }
    const db = getDb();
    const activeModel = db.models.find((m) => m.isActive) ?? db.models[0];
    const inference = runInference(activeModel, parsed.data.inputValue);
    db.inferences.unshift(inference);
    if (db.inferences.length > 100) db.inferences = db.inferences.slice(0, 100);
    persistDb(db);
    res.json({ inference, modelVersion: activeModel.version });
  });

  // MODULE 03 — LOGHUNTER
  api.get('/logs', requireAuth, (req: AuthedRequest, res: Response) => {
    const q = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
    const severity = typeof req.query.severity === 'string' ? req.query.severity : 'all';
    const all = getDb().logs;
    const filtered = all.filter((log) => {
      if (severity !== 'all' && log.severity !== severity) return false;
      if (q && !`${log.message} ${log.service} ${log.sourceIp ?? ''} ${log.eventType}`.toLowerCase().includes(q)) return false;
      return true;
    });
    res.json({ items: filtered.slice(0, 200), total: filtered.length, aggregation: aggregateLogs(filtered) });
  });

  api.post('/logs/ingest', requireAuth, requireRole(['admin', 'analyst']), (req: AuthedRequest, res: Response) => {
    const schema = z.object({
      rawLogs: z.string().min(1).max(200_000),
      format: z.enum(['jsonl', 'syslog', 'clf', 'kv', 'raw']).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Provide log lines to ingest (max 200 KB).', requestId: req.requestId });
      return;
    }

    const lines = parsed.data.rawLogs.split(/\r?\n/).slice(0, 500);
    const { result: ingested } = runTrackedTask('log_ingest', req.session!.email, `Parsed ${lines.length} log line(s)`, () => {
      const items: LogEventRecord[] = [];
      for (const line of lines) {
        const parsedLine = parseLogLine(line, parsed.data.format);
        if (parsedLine) items.push(parsedLine);
      }
      return items;
    });

    const db = getDb();
    db.logs.unshift(...ingested);
    if (db.logs.length > 1000) db.logs = db.logs.slice(0, 1000);
    persistDb(db);
    recordAudit({
      actor: req.session!.email,
      action: 'logs_ingest',
      resource: 'loghunter',
      outcome: 'success',
      requestId: req.requestId,
      detail: `Ingested ${ingested.length} structured event(s)`,
    });
    res.status(201).json({ count: ingested.length, items: ingested.slice(0, 50) });
  });

  // MODULE 04 — GRAPHX
  api.get('/graphx', requireAuth, (_req: AuthedRequest, res: Response) => {
    const db = getDb();
    res.json(analyzeGraph(db.indicators, db.relationships));
  });

  api.post('/graphx/relationships', requireAuth, requireRole(['admin', 'analyst']), (req: AuthedRequest, res: Response) => {
    const schema = z.object({
      sourceId: z.string().min(1),
      targetId: z.string().min(1),
      relationType: z.enum(['resolves_to', 'hosts_url', 'observed_in', 'associated_with', 'drops_hash']),
      confidence: z.number().min(0.1).max(1).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success || parsed.data.sourceId === parsed.data.targetId) {
      res.status(400).json({ error: 'Provide two distinct indicator IDs and a valid relationship type.', requestId: req.requestId });
      return;
    }
    const db = getDb();
    const rel = {
      id: crypto.randomUUID(),
      sourceId: parsed.data.sourceId,
      targetId: parsed.data.targetId,
      relationType: parsed.data.relationType,
      confidence: parsed.data.confidence ?? 0.8,
      isSample: false,
      createdAt: new Date().toISOString(),
    };
    db.relationships.push(rel);
    persistDb(db);
    res.status(201).json({ relationship: rel });
  });

  // MODULE 05 — INTEL
  api.get('/indicators', requireAuth, (req: AuthedRequest, res: Response) => {
    const q = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
    const type = typeof req.query.type === 'string' ? req.query.type : 'all';
    const items = getDb().indicators.filter((ind) => {
      if (type !== 'all' && ind.type !== type) return false;
      if (q && !`${ind.value} ${ind.tags.join(' ')} ${ind.source} ${ind.notes}`.toLowerCase().includes(q)) return false;
      return true;
    });
    res.json({ items, total: items.length });
  });

  api.post('/indicators', requireAuth, requireRole(['admin', 'analyst']), (req: AuthedRequest, res: Response) => {
    const schema = z.object({
      type: z.enum(['domain', 'url', 'ipv4', 'ipv6', 'sha256', 'email']),
      value: z.string().trim().min(2).max(512),
      riskScore: z.number().min(0).max(100),
      confidence: z.number().min(0.05).max(1),
      tags: z.array(z.string().trim().min(1).max(32)).max(12).optional(),
      source: z.string().trim().min(1).max(64).optional(),
      notes: z.string().max(1000).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid indicator payload.', requestId: req.requestId });
      return;
    }

    const db = getDb();
    const norm = normalizeIndicatorValue(parsed.data.type, parsed.data.value);
    const now = new Date().toISOString();
    const existing = db.indicators.find((i) => i.type === parsed.data.type && i.normalizedValue === norm);
    if (existing) {
      existing.riskScore = parsed.data.riskScore;
      existing.riskLevel = deriveRiskLevel(parsed.data.riskScore);
      existing.confidence = parsed.data.confidence;
      existing.tags = [...new Set([...existing.tags, ...(parsed.data.tags ?? [])])];
      existing.notes = parsed.data.notes ?? existing.notes;
      existing.updatedAt = now;
      existing.history.unshift({ timestamp: now, actor: req.session!.email, action: 'deduplicated_update', detail: 'Merged duplicate indicator submission' });
      persistDb(db);
      res.status(200).json({ indicator: existing, deduplicated: true });
      return;
    }

    const record: IndicatorRecord = {
      id: crypto.randomUUID(),
      type: parsed.data.type,
      value: parsed.data.value,
      normalizedValue: norm,
      riskScore: parsed.data.riskScore,
      riskLevel: deriveRiskLevel(parsed.data.riskScore),
      confidence: parsed.data.confidence,
      tags: parsed.data.tags ?? [],
      source: parsed.data.source || 'manual',
      notes: parsed.data.notes || '',
      isSample: false,
      createdAt: now,
      updatedAt: now,
      history: [{ timestamp: now, actor: req.session!.email, action: 'created', detail: 'Added via Threat Intelligence console' }],
    };
    db.indicators.unshift(record);
    persistDb(db);
    recordAudit({ actor: req.session!.email, action: 'indicator_created', resource: record.normalizedValue, outcome: 'success', requestId: req.requestId });
    res.status(201).json({ indicator: record, deduplicated: false });
  });

  api.delete('/indicators/:id', requireAuth, requireRole(['admin', 'analyst']), (req: AuthedRequest, res: Response) => {
    const db = getDb();
    const idx = db.indicators.findIndex((i) => i.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Indicator not found.', requestId: req.requestId });
      return;
    }
    const [removed] = db.indicators.splice(idx, 1);
    db.relationships = db.relationships.filter((r) => r.sourceId !== removed.id && r.targetId !== removed.id);
    persistDb(db);
    recordAudit({ actor: req.session!.email, action: 'indicator_deleted', resource: removed.normalizedValue, outcome: 'success', requestId: req.requestId });
    res.json({ deleted: removed.id });
  });

  api.get('/indicators/stix', requireAuth, (_req: AuthedRequest, res: Response) => {
    const db = getDb();
    res.json(buildStixBundle(db.indicators, db.relationships));
  });

  // MODULE 06 — FORENSIC
  api.get('/forensic', requireAuth, (_req: AuthedRequest, res: Response) => {
    res.json({ items: getDb().forensics });
  });

  api.post('/forensic/inspect', requireAuth, requireRole(['admin', 'analyst']), (req: AuthedRequest, res: Response) => {
    const schema = z.object({
      filename: z.string().trim().min(1).max(160),
      mimeType: z.string().max(120).optional(),
      contentBase64: z.string().min(1).max(3_000_000),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Provide filename and base64 content (max 2 MB decoded).', requestId: req.requestId });
      return;
    }
    const db = getDb();
    const buffer = Buffer.from(parsed.data.contentBase64, 'base64');
    if (buffer.length > db.settings.maxForensicUploadBytes) {
      res.status(413).json({ error: `File exceeds configured limit (${db.settings.maxForensicUploadBytes} bytes).`, requestId: req.requestId });
      return;
    }
    const record = inspectForensicBuffer({
      filename: parsed.data.filename,
      declaredMime: parsed.data.mimeType || 'application/octet-stream',
      buffer,
      actor: req.session!.email,
    });
    db.forensics.unshift(record);
    if (db.forensics.length > 100) db.forensics = db.forensics.slice(0, 100);
    persistDb(db);
    recordAudit({ actor: req.session!.email, action: 'forensic_inspect', resource: record.filename, outcome: 'success', requestId: req.requestId });
    res.status(201).json({ record });
  });

  // MODULE 07 — MONITOR
  api.get('/monitor', requireAuth, (_req: AuthedRequest, res: Response) => {
    const db = getDb();
    const mem = process.memoryUsage();
    res.json({
      uptimeSeconds: Math.floor((Date.now() - bootTime) / 1000),
      nodeVersion: process.version,
      platform: `${os.platform()} ${os.arch()}`,
      memory: {
        rssMb: Number((mem.rss / (1024 * 1024)).toFixed(1)),
        heapUsedMb: Number((mem.heapUsed / (1024 * 1024)).toFixed(1)),
        heapTotalMb: Number((mem.heapTotal / (1024 * 1024)).toFixed(1)),
      },
      cpuLoadAvg: os.loadavg().map((n) => Number(n.toFixed(2))),
      requests: {
        total: totalRequests,
        errors: totalErrors,
        p50Ms: percentile(latencySamplesMs, 50),
        p95Ms: percentile(latencySamplesMs, 95),
      },
      queue: {
        total: db.tasks.length,
        completed: db.tasks.filter((t) => t.status === 'completed').length,
        failed: db.tasks.filter((t) => t.status === 'failed').length,
        running: db.tasks.filter((t) => t.status === 'running').length,
      },
      recentTasks: db.tasks.slice(0, 12),
      recentAudit: db.auditEvents.slice(0, 15),
    });
  });

  // MODULE 08 — REPORTING
  api.get('/reports', requireAuth, (_req: AuthedRequest, res: Response) => {
    res.json({ items: getDb().reports });
  });

  api.post('/reports', requireAuth, requireRole(['admin', 'analyst']), (req: AuthedRequest, res: Response) => {
    const schema = z.object({
      title: z.string().trim().min(2).max(120),
      format: z.enum(['json', 'csv', 'html']),
      scope: z.enum(['full', 'sentinel', 'intel', 'logs', 'forensic']),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid report parameters.', requestId: req.requestId });
      return;
    }
    const db = getDb();
    const payload = buildReportPayload(db, parsed.data.scope);
    const report: ReportRecord = {
      id: crypto.randomUUID(),
      title: parsed.data.title,
      format: parsed.data.format,
      scope: parsed.data.scope,
      summary: payload.summary,
      isSample: false,
      createdAt: new Date().toISOString(),
      createdBy: req.session!.email,
    };
    const { result } = runTrackedTask('report_export', req.session!.email, `Report: ${report.title} (${report.format})`, () => report);
    db.reports.unshift(result);
    persistDb(db);
    recordAudit({ actor: req.session!.email, action: 'report_generated', resource: report.title, outcome: 'success', requestId: req.requestId });
    res.status(201).json({ report: result });
  });

  api.get('/reports/export', requireAuth, (req: AuthedRequest, res: Response) => {
    const format = (typeof req.query.format === 'string' ? req.query.format : 'json') as ReportRecord['format'];
    const scope = (typeof req.query.scope === 'string' ? req.query.scope : 'full') as ReportRecord['scope'];
    const title = typeof req.query.title === 'string' ? req.query.title.slice(0, 120) : 'PHANTOM Security Report';
    const db = getDb();

    if (format === 'csv') {
      const body = renderReportCsv(db, scope);
      const digest = crypto.createHash('sha256').update(body, 'utf8').digest('hex');
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="phantom-${scope}-report.csv"`);
      res.setHeader('X-Report-SHA256', digest);
      res.send(body);
      return;
    }
    if (format === 'html') {
      const body = renderReportHtml(db, title, scope);
      const digest = crypto.createHash('sha256').update(body, 'utf8').digest('hex');
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.setHeader('X-Report-SHA256', digest);
      res.send(body);
      return;
    }
    const body = JSON.stringify(buildReportPayload(db, scope), null, 2);
    const digest = crypto.createHash('sha256').update(body, 'utf8').digest('hex');
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('X-Report-SHA256', digest);
    res.send(body);
  });

  // Tasks, Audit, Settings, Sample Dataset
  api.get('/tasks', requireAuth, (_req: AuthedRequest, res: Response) => {
    res.json({ items: getDb().tasks });
  });

  api.get('/audit', requireAuth, (_req: AuthedRequest, res: Response) => {
    res.json({ items: getDb().auditEvents });
  });

  api.get('/settings', requireAuth, (_req: AuthedRequest, res: Response) => {
    res.json({ settings: getDb().settings });
  });

  api.patch('/settings', requireAuth, requireRole(['admin']), (req: AuthedRequest, res: Response) => {
    const schema = z.object({
      allowLiveNetworkLookups: z.boolean().optional(),
      maxForensicUploadBytes: z.number().int().min(1024).max(5 * 1024 * 1024).optional(),
      rateLimitPerMinute: z.number().int().min(20).max(1000).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid settings update.', requestId: req.requestId });
      return;
    }
    const db = getDb();
    db.settings = { ...db.settings, ...parsed.data };
    persistDb(db);
    recordAudit({ actor: req.session!.email, action: 'settings_updated', resource: 'settings', outcome: 'success', requestId: req.requestId });
    res.json({ settings: db.settings });
  });

  api.post('/sample-data/load', requireAuth, requireRole(['admin', 'analyst']), (req: AuthedRequest, res: Response) => {
    const { result } = runTrackedTask('sample_seed', req.session!.email, 'Loaded explicit sample dataset', () =>
      loadSampleDataset(req.session!.email)
    );
    recordAudit({ actor: req.session!.email, action: 'sample_data_loaded', resource: 'database', outcome: 'success', requestId: req.requestId });
    res.json(result);
  });

  api.post('/sample-data/clear', requireAuth, requireRole(['admin', 'analyst']), (req: AuthedRequest, res: Response) => {
    clearSampleDataset();
    recordAudit({ actor: req.session!.email, action: 'sample_data_cleared', resource: 'database', outcome: 'success', requestId: req.requestId });
    res.json({ cleared: true });
  });

  app.use('/api/v1', api);

  // Error handler (safe messages, no stack traces exposed)
  app.use((err: Error, req: Request, res: Response, _next: NextFunction) => {
    const requestId = (req as AuthedRequest).requestId ?? 'unknown';
    console.error(`[PHANTOM] requestId=${requestId} error=${err.message}`);
    res.status(500).json({ error: 'Internal server error', requestId });
  });

  // Mount Vite middleware in dev or static dist in production
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  const server = app.listen(PORT, '0.0.0.0', () => {
    console.log(`PHANTOM listening on http://localhost:${PORT}`);
  });

  const shutdown = (signal: string) => {
    console.log(`[PHANTOM] Received ${signal}, draining active connections...`);
    server.close(() => {
      try {
        persistDb(getDb());
      } catch {
        // Best-effort flush during shutdown
      }
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10_000).unref();
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

startServer().catch((err) => {
  console.error('Failed to start PHANTOM server:', err);
  process.exit(1);
});
