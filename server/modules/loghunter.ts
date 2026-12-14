import crypto from 'crypto';
import type { LogEventRecord } from '../types.ts';

const DETECTION_RULES: Array<{ id: string; regex: RegExp; severity: LogEventRecord['severity']; eventType: string }> = [
  { id: 'sqli_probe_pattern', regex: /(union\s+select|or\s+1\s*=\s*1|drop\s+table|%20union%20select)/i, severity: 'critical', eventType: 'http_probe' },
  { id: 'path_traversal_attempt', regex: /(\.\.\/|\.\.\\|%2e%2e%2f|\/etc\/passwd)/i, severity: 'high', eventType: 'path_traversal' },
  { id: 'xss_probe_pattern', regex: /(<script|%3cscript%3e|javascript:|onerror=)/i, severity: 'high', eventType: 'xss_probe' },
  { id: 'brute_force_indicator', regex: /(failed password|invalid user|authentication failure|unauthorized)/i, severity: 'high', eventType: 'auth_failure' },
  { id: 'priv_escalation_keyword', regex: /(sudo|privilege|root login|chmod\s+777)/i, severity: 'medium', eventType: 'privilege_event' },
  { id: 'token_validation_failure', regex: /(invalid.*token|expired.*jwt|signature mismatch)/i, severity: 'medium', eventType: 'auth_failure' },
  { id: 'elevated_request_rate', regex: /(rate limit|too many requests|429)/i, severity: 'low', eventType: 'rate_limit' },
];

const IP_REGEX = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
const SEVERITY_RANK: Record<LogEventRecord['severity'], number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

function detectRules(message: string): { matchedRules: string[]; severity: LogEventRecord['severity']; eventType: string } {
  const matchedRules: string[] = [];
  let severity: LogEventRecord['severity'] = 'info';
  let eventType = 'general';

  for (const rule of DETECTION_RULES) {
    if (rule.regex.test(message)) {
      matchedRules.push(rule.id);
      if (SEVERITY_RANK[rule.severity] > SEVERITY_RANK[severity]) {
        severity = rule.severity;
        eventType = rule.eventType;
      }
    }
  }
  return { matchedRules, severity, eventType };
}

export function parseLogLine(line: string, forcedFormat?: LogEventRecord['format']): LogEventRecord | null {
  const trimmed = line.trim();
  if (!trimmed) return null;
  const now = new Date().toISOString();

  let format: LogEventRecord['format'] = forcedFormat ?? 'raw';
  let timestamp = now;
  let service = 'unknown';
  let sourceIp: string | undefined;
  let message = trimmed;
  let severityHint: LogEventRecord['severity'] | undefined;

  if ((forcedFormat === 'jsonl' || (!forcedFormat && trimmed.startsWith('{') && trimmed.endsWith('}')))) {
    try {
      const obj = JSON.parse(trimmed) as Record<string, unknown>;
      format = 'jsonl';
      timestamp = typeof obj.timestamp === 'string' ? obj.timestamp : (typeof obj.ts === 'string' ? obj.ts : now);
      service = typeof obj.service === 'string' ? obj.service : (typeof obj.app === 'string' ? obj.app : 'json-stream');
      sourceIp = typeof obj.sourceIp === 'string' ? obj.sourceIp : (typeof obj.ip === 'string' ? obj.ip : undefined);
      message = typeof obj.message === 'string' ? obj.message : (typeof obj.msg === 'string' ? obj.msg : trimmed);
      const sev = typeof obj.severity === 'string' ? obj.severity.toLowerCase() : (typeof obj.level === 'string' ? obj.level.toLowerCase() : '');
      if (sev === 'critical' || sev === 'high' || sev === 'medium' || sev === 'low' || sev === 'info') {
        severityHint = sev;
      } else if (sev === 'error' || sev === 'err') severityHint = 'high';
      else if (sev === 'warn' || sev === 'warning') severityHint = 'medium';
    } catch {
      format = 'raw';
    }
  } else if (trimmed.includes(' HTTP/')) {
    const clf = /^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([^"]+)"\s+(\d{3})/.exec(trimmed);
    if (clf) {
      format = 'clf';
      sourceIp = clf[1];
      service = 'nginx';
      const status = Number(clf[4]);
      message = `${clf[3]} HTTP/1.1 ${status}`;
      if (status >= 500) severityHint = 'high';
      else if (status >= 400) severityHint = 'medium';
    }
  } else if (/^[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+/.test(trimmed)) {
    const sys = /^[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\S+\s+([^\[:\s]+)(?:\[\d+\])?:\s*(.*)$/.exec(trimmed);
    if (sys) {
      format = 'syslog';
      service = sys[1];
      message = sys[2];
    }
  } else if (/\w+=\S+/.test(trimmed)) {
    format = 'kv';
    const pairs = new Map<string, string>();
    for (const part of trimmed.split(/\s+/)) {
      const idx = part.indexOf('=');
      if (idx > 0) pairs.set(part.slice(0, idx).toLowerCase(), part.slice(idx + 1).replace(/^"|"$/g, ''));
    }
    service = pairs.get('service') ?? pairs.get('app') ?? 'kv-stream';
    sourceIp = pairs.get('ip') ?? pairs.get('src') ?? pairs.get('source_ip');
    message = pairs.get('msg') ?? pairs.get('message') ?? trimmed;
  }

  if (!sourceIp) {
    const ipMatch = IP_REGEX.exec(message);
    if (ipMatch) sourceIp = ipMatch[0];
  }

  const ruleResult = detectRules(message);
  let severity = ruleResult.severity;
  if (severityHint && SEVERITY_RANK[severityHint] > SEVERITY_RANK[severity]) {
    severity = severityHint;
  }

  return {
    id: crypto.randomUUID(),
    timestamp,
    format,
    severity,
    sourceIp,
    service: service.slice(0, 64),
    eventType: ruleResult.eventType,
    message: message.slice(0, 1000),
    matchedRules: ruleResult.matchedRules,
    isSample: false,
    ingestedAt: now,
  };
}

export function aggregateLogs(logs: LogEventRecord[]) {
  const bySeverity: Record<LogEventRecord['severity'], number> = {
    info: 0,
    low: 0,
    medium: 0,
    high: 0,
    critical: 0,
  };
  const byService = new Map<string, number>();
  const byIp = new Map<string, number>();
  const byRule = new Map<string, number>();

  for (const log of logs) {
    bySeverity[log.severity] += 1;
    byService.set(log.service, (byService.get(log.service) ?? 0) + 1);
    if (log.sourceIp) byIp.set(log.sourceIp, (byIp.get(log.sourceIp) ?? 0) + 1);
    for (const r of log.matchedRules) {
      byRule.set(r, (byRule.get(r) ?? 0) + 1);
    }
  }

  return {
    bySeverity,
    topServices: [...byService.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8).map(([name, count]) => ({ name, count })),
    topSourceIps: [...byIp.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8).map(([ip, count]) => ({ ip, count })),
    ruleHits: [...byRule.entries()].sort((a, b) => b[1] - a[1]).map(([rule, count]) => ({ rule, count })),
  };
}
