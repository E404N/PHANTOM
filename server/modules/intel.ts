import crypto from 'crypto';
import type { IndicatorRecord, IndicatorRelationship, IndicatorType, RiskLevel } from '../types.ts';

export function normalizeIndicatorValue(type: IndicatorType, raw: string): string {
  const trimmed = raw.trim();
  if (type === 'domain' || type === 'email' || type === 'sha256' || type === 'ipv4' || type === 'ipv6') {
    return trimmed.toLowerCase();
  }
  return trimmed;
}

export function deriveRiskLevel(score: number): RiskLevel {
  if (score >= 75) return 'critical';
  if (score >= 55) return 'high';
  if (score >= 30) return 'medium';
  return 'low';
}

function toStixPattern(ind: IndicatorRecord): string {
  switch (ind.type) {
    case 'ipv4':
      return `[ipv4-addr:value = '${ind.normalizedValue}']`;
    case 'ipv6':
      return `[ipv6-addr:value = '${ind.normalizedValue}']`;
    case 'domain':
      return `[domain-name:value = '${ind.normalizedValue}']`;
    case 'url':
      return `[url:value = '${ind.normalizedValue.replace(/'/g, "\\'")}']`;
    case 'sha256':
      return `[file:hashes.'SHA-256' = '${ind.normalizedValue}']`;
    case 'email':
      return `[email-addr:value = '${ind.normalizedValue}']`;
  }
}

export function buildStixBundle(indicators: IndicatorRecord[], relationships: IndicatorRelationship[]) {
  const stixIdMap = new Map<string, string>();
  const objects: Array<Record<string, unknown>> = [];

  for (const ind of indicators) {
    const stixId = `indicator--${ind.id}`;
    stixIdMap.set(ind.id, stixId);
    objects.push({
      type: 'indicator',
      spec_version: '2.1',
      id: stixId,
      created: ind.createdAt,
      modified: ind.updatedAt,
      name: `${ind.type.toUpperCase()}: ${ind.value}`,
      description: ind.notes || `Risk score ${ind.riskScore}/100 (${ind.riskLevel})`,
      indicator_types: [ind.riskLevel === 'high' || ind.riskLevel === 'critical' ? 'malicious-activity' : 'anomalous-activity'],
      pattern: toStixPattern(ind),
      pattern_type: 'stix',
      valid_from: ind.createdAt,
      confidence: Math.round(ind.confidence * 100),
      labels: ind.tags,
      external_references: [{ source_name: ind.source }],
    });
  }

  for (const rel of relationships) {
    const src = stixIdMap.get(rel.sourceId);
    const tgt = stixIdMap.get(rel.targetId);
    if (!src || !tgt) continue;
    objects.push({
      type: 'relationship',
      spec_version: '2.1',
      id: `relationship--${rel.id}`,
      created: rel.createdAt,
      modified: rel.createdAt,
      relationship_type: rel.relationType.replace(/_/g, '-'),
      source_ref: src,
      target_ref: tgt,
      confidence: Math.round(rel.confidence * 100),
    });
  }

  return {
    type: 'bundle',
    id: `bundle--${crypto.randomUUID()}`,
    objects,
  };
}
