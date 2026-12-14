import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { inspectForensicBuffer } from '../server/modules/forensic.ts';
import { analyzeGraph } from '../server/modules/graphx.ts';
import { buildStixBundle, deriveRiskLevel, normalizeIndicatorValue } from '../server/modules/intel.ts';
import { aggregateLogs, parseLogLine } from '../server/modules/loghunter.ts';
import { extractIndicatorFeatures, runInference, trainBaselineModel } from '../server/modules/neuralcore.ts';
import { renderReportCsv, renderReportHtml } from '../server/modules/reporting.ts';
import { runSentinelAnalysis } from '../server/modules/sentinel.ts';
import type { IndicatorRecord, IndicatorRelationship, PhantomDatabase } from '../server/types.ts';

describe('PHANTOM Core Modules Suite', () => {
  it('Sentinel blocks private IPs and separates observed vs inferred signals', async () => {
    const blocked = await runSentinelAnalysis('127.0.0.1', 'test@phantom.local', { allowLiveNetworkLookups: true });
    assert.equal(blocked.ssrfStatus, 'blocked_private');
    assert.ok(blocked.observedEvidence.length > 0);

    const urlResult = await runSentinelAnalysis(
      'http://login-verify-8821.example/reset?token=sample',
      'test@phantom.local',
      { allowLiveNetworkLookups: false }
    );
    assert.equal(urlResult.targetType, 'url');
    assert.equal(urlResult.ssrfStatus, 'syntax_only');
    assert.ok(urlResult.inferredSignals.length >= 2);
    assert.ok(urlResult.riskScore >= 40);
  });

  it('NeuralCore trains deterministically and scores benign vs suspicious strings', () => {
    const features = extractIndicatorFeatures('login-verify-9912.example/reset');
    assert.ok(features.keyword_hits >= 2);
    const model = trainBaselineModel('v1.0.0-test', 0.48);
    assert.ok(model.metrics.precision >= 0 && model.metrics.precision <= 1);
    assert.ok(model.metrics.f1 >= 0 && model.metrics.f1 <= 1);

    const benign = runInference(model, 'mozilla.org');
    const susp = runInference(model, 'secure-login-verify-88214.example/auth/reset?token=123');
    assert.ok(susp.anomalyScore > benign.anomalyScore);
    assert.ok(susp.attributions.length === model.featureNames.length);
  });

  it('LogHunter parses JSONL, Syslog, CLF, KV and detects suspicious rules', () => {
    const jsonl = parseLogLine('{"service":"api","ip":"203.0.113.10","level":"warn","message":"GET /users?id=1 UNION SELECT *"}');
    assert.ok(jsonl);
    assert.equal(jsonl.format, 'jsonl');
    assert.equal(jsonl.severity, 'critical');
    assert.ok(jsonl.matchedRules.includes('sqli_probe_pattern'));

    const syslog = parseLogLine('Dec 14 16:12:14 gw sshd[101]: Failed password for invalid user root from 198.51.100.5 port 22');
    assert.ok(syslog);
    assert.equal(syslog.format, 'syslog');
    assert.equal(syslog.sourceIp, '198.51.100.5');

    const agg = aggregateLogs([jsonl, syslog]);
    assert.equal(agg.bySeverity.critical, 1);
    assert.equal(agg.bySeverity.high, 1);
    assert.equal(parseLogLine('   '), null);
  });

  it('GraphX computes centrality and connected components accurately', () => {
    const now = new Date().toISOString();
    const indicators: IndicatorRecord[] = ['a', 'b', 'c'].map((id) => ({
      id,
      type: 'domain',
      value: `${id}.example`,
      normalizedValue: `${id}.example`,
      riskScore: 40,
      riskLevel: 'medium',
      confidence: 0.8,
      tags: [],
      source: 'test',
      notes: '',
      isSample: true,
      createdAt: now,
      updatedAt: now,
      history: [],
    }));
    const rels: IndicatorRelationship[] = [
      { id: 'r1', sourceId: 'a', targetId: 'b', relationType: 'associated_with', confidence: 0.8, isSample: true, createdAt: now },
      { id: 'r2', sourceId: 'b', targetId: 'c', relationType: 'associated_with', confidence: 0.8, isSample: true, createdAt: now },
    ];
    const g = analyzeGraph(indicators, rels);
    assert.equal(g.summary.componentCount, 1);
    const nodeB = g.nodes.find((n) => n.id === 'b')!;
    assert.equal(nodeB.degree, 2);
    assert.ok(nodeB.betweennessCentrality > 0);
  });

  it('Intel normalizes indicators and exports valid STIX 2.1 bundles', () => {
    assert.equal(normalizeIndicatorValue('domain', '  EXAMPLE.ORG  '), 'example.org');
    assert.equal(deriveRiskLevel(80), 'critical');
    const now = new Date().toISOString();
    const bundle = buildStixBundle(
      [
        {
          id: 'ind-1',
          type: 'ipv4',
          value: '203.0.113.42',
          normalizedValue: '203.0.113.42',
          riskScore: 70,
          riskLevel: 'high',
          confidence: 0.85,
          tags: ['test'],
          source: 'unit-test',
          notes: 'note',
          isSample: true,
          createdAt: now,
          updatedAt: now,
          history: [],
        },
      ],
      []
    );
    assert.equal(bundle.type, 'bundle');
    assert.equal(bundle.objects.length, 1);
    assert.equal((bundle.objects[0] as { spec_version: string }).spec_version, '2.1');
  });

  it('Forensic computes SHA-256, SHA-512, magic bytes, and entropy without execution', () => {
    const pngHeader = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x48, 0x45, 0x4c, 0x4c, 0x4f, 0x21]);
    const rec = inspectForensicBuffer({
      filename: 'evidence/../sample.png',
      declaredMime: 'image/png',
      buffer: pngHeader,
      actor: 'tester@phantom.local',
    });
    assert.equal(rec.detectedType, 'PNG Image (magic bytes)');
    assert.equal(rec.sha256.length, 64);
    assert.equal(rec.sha512?.length, 128);
    assert.equal(rec.metadata.executed, false);
    assert.ok(!rec.filename.includes('..'));
  });

  it('Reporting escapes untrusted values in CSV and HTML outputs', () => {
    const now = new Date().toISOString();
    const db = {
      schemaVersion: 1,
      users: [],
      indicators: [
        {
          id: '1',
          type: 'domain' as const,
          value: '<script>alert(1)</script>',
          normalizedValue: '<script>alert(1)</script>',
          riskScore: 50,
          riskLevel: 'medium' as const,
          confidence: 0.5,
          tags: [],
          source: '=HYPERLINK("bad")',
          notes: '',
          isSample: true,
          createdAt: now,
          updatedAt: now,
          history: [],
        },
      ],
      relationships: [],
      sentinelAnalyses: [],
      models: [],
      inferences: [],
      logs: [],
      forensics: [],
      reports: [],
      tasks: [],
      auditEvents: [],
      settings: { allowLiveNetworkLookups: false, maxForensicUploadBytes: 1024, rateLimitPerMinute: 60, sampleDataLoaded: true },
    } satisfies PhantomDatabase;

    const csv = renderReportCsv(db, 'intel');
    assert.ok(csv.includes(`"'=HYPERLINK(""bad"")"`));
    const html = renderReportHtml(db, '<b>Report</b>', 'intel');
    assert.ok(!html.includes('<script>alert(1)</script>'));
    assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  });
});
