import crypto from 'crypto';
import dns from 'dns/promises';
import net from 'net';
import tls from 'tls';
import type { EvidenceItem, RiskLevel, SentinelAnalysisRecord } from '../types.ts';
import { isPrivateOrReservedIp, validatePublicHostForSSRF } from '../security.ts';

function shannonEntropy(input: string): number {
  if (!input) return 0;
  const freq = new Map<string, number>();
  for (const ch of input) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / input.length;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(3));
}

function classifyRisk(score: number): RiskLevel {
  if (score >= 75) return 'critical';
  if (score >= 55) return 'high';
  if (score >= 30) return 'medium';
  return 'low';
}

function inspectTlsCertificate(hostname: string, port = 443): Promise<SentinelAnalysisRecord['tlsInfo']> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: hostname,
        port,
        servername: hostname,
        timeout: 3000,
        rejectUnauthorized: false,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const authorized = socket.authorized;
          const protocol = socket.getProtocol() ?? undefined;
          socket.end();
          resolve({
            authorized,
            subjectCN: typeof cert?.subject?.CN === 'string' ? cert.subject.CN : undefined,
            issuerCN: typeof cert?.issuer?.CN === 'string' ? cert.issuer.CN : undefined,
            validFrom: cert?.valid_from,
            validTo: cert?.valid_to,
            protocol,
          });
        } catch (err) {
          socket.end();
          resolve({
            authorized: false,
            error: err instanceof Error ? err.message : 'Unable to parse TLS certificate',
          });
        }
      }
    );

    socket.on('timeout', () => {
      socket.destroy();
      resolve({ authorized: false, error: 'TLS handshake timeout (3s)' });
    });

    socket.on('error', (err) => {
      resolve({ authorized: false, error: err.message });
    });
  });
}

async function fetchDnsRecords(hostname: string): Promise<SentinelAnalysisRecord['dnsRecords']> {
  const result: SentinelAnalysisRecord['dnsRecords'] = { a: [], aaaa: [], mx: [], txt: [], ns: [] };
  const safe = async <T>(fn: () => Promise<T>, fallback: T): Promise<T> => {
    try {
      return await Promise.race([
        fn(),
        new Promise<T>((_, reject) => setTimeout(() => reject(new Error('timeout')), 2500)),
      ]);
    } catch {
      return fallback;
    }
  };
  const [a, aaaa, mx, txt, ns] = await Promise.all([
    safe(() => dns.resolve4(hostname), []),
    safe(() => dns.resolve6(hostname), []),
    safe(() => dns.resolveMx(hostname), []),
    safe(() => dns.resolveTxt(hostname), []),
    safe(() => dns.resolveNs(hostname), []),
  ]);
  result.a = a.slice(0, 8);
  result.aaaa = aaaa.slice(0, 8);
  result.mx = mx.map((m) => `${m.exchange} (prio ${m.priority})`).slice(0, 6);
  result.txt = txt.map((parts) => parts.join('')).slice(0, 6);
  result.ns = ns.slice(0, 6);
  if (!result.a.length && !result.aaaa.length && !result.mx.length && !result.ns.length) {
    result.error = 'No public DNS records returned (or resolver unreachable in sandbox).';
  }
  return result;
}

export async function runSentinelAnalysis(
  rawTarget: string,
  actor: string,
  options: { allowLiveNetworkLookups: boolean }
): Promise<SentinelAnalysisRecord> {
  const started = Date.now();
  const trimmed = rawTarget.trim();
  const observedEvidence: EvidenceItem[] = [];
  const inferredSignals: EvidenceItem[] = [];

  let targetType: 'url' | 'domain' | 'ip' = 'domain';
  let normalizedTarget = trimmed.toLowerCase();
  let hostname = trimmed.toLowerCase();
  let parsedUrl: URL | null = null;

  if (net.isIP(trimmed)) {
    targetType = 'ip';
    normalizedTarget = trimmed.toLowerCase();
    hostname = trimmed.toLowerCase();
  } else if (/^https?:\/\//i.test(trimmed)) {
    targetType = 'url';
    parsedUrl = new URL(trimmed);
    normalizedTarget = parsedUrl.toString();
    hostname = parsedUrl.hostname.toLowerCase();
  } else {
    targetType = 'domain';
    hostname = trimmed.replace(/^www\./i, '').split('/')[0].toLowerCase();
    normalizedTarget = hostname;
  }

  let ssrfStatus: SentinelAnalysisRecord['ssrfStatus'] = 'syntax_only';
  let dnsRecords: SentinelAnalysisRecord['dnsRecords'] = { a: [], aaaa: [], mx: [], txt: [], ns: [] };
  let tlsInfo: SentinelAnalysisRecord['tlsInfo'] | undefined;

  if (targetType === 'url' && parsedUrl) {
    observedEvidence.push({
      category: 'observed',
      source: 'url-parser',
      label: 'Protocol Scheme',
      detail: `Uses ${parsedUrl.protocol.replace(':', '').toUpperCase()} scheme`,
      weight: parsedUrl.protocol === 'http:' ? 14 : 0,
    });
    if (parsedUrl.protocol === 'http:') {
      inferredSignals.push({
        category: 'inferred',
        source: 'transport-policy',
        label: 'Unencrypted Transport',
        detail: 'Plaintext HTTP increases interception risk for sensitive paths.',
        weight: 14,
      });
    }
    if (parsedUrl.search) {
      observedEvidence.push({
        category: 'observed',
        source: 'url-parser',
        label: 'Query String Present',
        detail: `Query contains ${parsedUrl.searchParams.size} parameter(s)`,
        weight: parsedUrl.searchParams.size >= 3 ? 10 : 4,
      });
    }
    if (parsedUrl.port && !['80', '443'].includes(parsedUrl.port)) {
      inferredSignals.push({
        category: 'inferred',
        source: 'heuristic-engine',
        label: 'Non-Standard Port',
        detail: `Targets port ${parsedUrl.port} instead of standard web ports.`,
        weight: 12,
      });
    }
  }

  // Lexical & entropy analysis (always safe, local)
  const entropy = shannonEntropy(hostname);
  observedEvidence.push({
    category: 'observed',
    source: 'lexical-analyzer',
    label: 'Hostname Entropy',
    detail: `Shannon entropy ${entropy} bits/char over ${hostname.length} chars`,
    weight: 0,
  });

  if (entropy >= 3.8 && hostname.length >= 16) {
    inferredSignals.push({
      category: 'inferred',
      source: 'lexical-analyzer',
      label: 'Elevated Randomness',
      detail: 'High character entropy can indicate generated or obfuscated hostnames.',
      weight: 18,
    });
  }

  const suspiciousKeywords = ['login', 'verify', 'secure', 'auth', 'reset', 'billing', 'update', 'wallet', 'confirm', 'sso'];
  const matchedKeywords = suspiciousKeywords.filter((k) => normalizedTarget.includes(k));
  if (matchedKeywords.length >= 1) {
    inferredSignals.push({
      category: 'inferred',
      source: 'heuristic-engine',
      label: 'Sensitive Keyword Match',
      detail: `Contains keyword(s): ${matchedKeywords.join(', ')} (requires context verification).`,
      weight: Math.min(28, matchedKeywords.length * 11),
    });
  }

  const labelCount = hostname.split('.').length;
  if (targetType !== 'ip' && labelCount >= 4) {
    inferredSignals.push({
      category: 'inferred',
      source: 'heuristic-engine',
      label: 'Deep Subdomain Nesting',
      detail: `Hostname has ${labelCount} dot-separated labels.`,
      weight: 14,
    });
  }

  if (targetType !== 'ip' && /\d{4,}/.test(hostname)) {
    inferredSignals.push({
      category: 'inferred',
      source: 'heuristic-engine',
      label: 'Long Numeric Sequence',
      detail: 'Contains 4 or more consecutive digits in hostname.',
      weight: 12,
    });
  }

  const riskyTlds = ['.zip', '.mov', '.click', '.tk', '.ml', '.ga', '.cf', '.gq', '.top', '.xyz'];
  if (targetType !== 'ip' && riskyTlds.some((tld) => hostname.endsWith(tld))) {
    inferredSignals.push({
      category: 'inferred',
      source: 'tld-heuristics',
      label: 'Higher-Abuse TLD',
      detail: 'Top-level domain appears frequently in unsolicited campaigns; not proof of malice.',
      weight: 15,
    });
  }

  // SSRF Guard & Optional Live Lookups
  const isReservedDocDomain = hostname.endsWith('.example') || hostname === 'example.com' || hostname === 'example.org' || hostname === 'example.net';
  if (targetType === 'ip' && isPrivateOrReservedIp(hostname)) {
    ssrfStatus = 'blocked_private';
    observedEvidence.push({
      category: 'observed',
      source: 'ssrf-guard',
      label: 'Private / Reserved IP',
      detail: 'Address falls in loopback, private RFC1918, link-local, or documentation range. Live probing blocked.',
      weight: 0,
    });
    dnsRecords.error = 'Blocked by SSRF guard (private or reserved IP range).';
  } else if (isReservedDocDomain) {
    ssrfStatus = 'syntax_only';
    observedEvidence.push({
      category: 'observed',
      source: 'ssrf-guard',
      label: 'Documentation Domain',
      detail: 'RFC 2606 documentation domain analyzed locally without external DNS/TLS calls.',
      weight: 0,
    });
    dnsRecords.error = 'Documentation domain — skipped live network lookup.';
  } else if (options.allowLiveNetworkLookups) {
    const check = await validatePublicHostForSSRF(hostname);
    if (!check.allowed) {
      ssrfStatus = 'blocked_private';
      observedEvidence.push({
        category: 'observed',
        source: 'ssrf-guard',
        label: 'Outbound Lookup Blocked',
        detail: check.reason ?? 'Blocked by SSRF policy.',
        weight: 0,
      });
      dnsRecords.error = check.reason ?? 'Blocked by SSRF policy.';
    } else {
      ssrfStatus = 'allowed_public';
      if (check.resolvedIps.length > 0) {
        observedEvidence.push({
          category: 'observed',
          source: 'dns-resolver',
          label: 'Resolved Public IP(s)',
          detail: check.resolvedIps.slice(0, 4).join(', '),
          weight: 0,
        });
      }
      if (targetType !== 'ip') {
        dnsRecords = await fetchDnsRecords(hostname);
        if (dnsRecords.a.length > 0 || dnsRecords.aaaa.length > 0) {
          observedEvidence.push({
            category: 'observed',
            source: 'dns-resolver',
            label: 'DNS A/AAAA Records',
            detail: `Found ${dnsRecords.a.length} A and ${dnsRecords.aaaa.length} AAAA record(s).`,
            weight: 0,
          });
        }
        tlsInfo = await inspectTlsCertificate(hostname, parsedUrl?.port ? Number(parsedUrl.port) : 443);
        if (tlsInfo) {
          if (tlsInfo.error) {
            observedEvidence.push({
              category: 'observed',
              source: 'tls-inspector',
              label: 'TLS Status',
              detail: `No TLS certificate verified: ${tlsInfo.error}`,
              weight: 8,
            });
          } else {
            observedEvidence.push({
              category: 'observed',
              source: 'tls-inspector',
              label: 'TLS Certificate',
              detail: `${tlsInfo.authorized ? 'Chain trusted' : 'Chain untrusted'} · Issuer: ${tlsInfo.issuerCN ?? 'Unknown'} · Protocol: ${tlsInfo.protocol ?? 'Unknown'}`,
              weight: tlsInfo.authorized ? 0 : 18,
            });
            if (!tlsInfo.authorized) {
              inferredSignals.push({
                category: 'inferred',
                source: 'tls-inspector',
                label: 'Untrusted TLS Chain',
                detail: 'Certificate could not be verified against system root authorities.',
                weight: 18,
              });
            }
          }
        }
      }
    }
  } else {
    ssrfStatus = 'syntax_only';
    dnsRecords.error = 'Live outbound lookups disabled in Settings.';
  }

  const rawScore = inferredSignals.reduce((acc, item) => acc + item.weight, 0);
  const riskScore = Math.max(5, Math.min(98, rawScore || 10));
  const riskLevel = classifyRisk(riskScore);
  const confidenceBase = ssrfStatus === 'allowed_public' ? 0.72 : 0.56;
  const confidence = Number(Math.min(0.95, confidenceBase + (inferredSignals.length > 0 ? 0.1 : 0)).toFixed(2));

  const summary =
    riskLevel === 'low'
      ? `No strong heuristic risk signals observed for ${hostname}. Continue standard verification before trusting external destinations.`
      : `Detected ${inferredSignals.length} inferred heuristic signal(s) for ${hostname} (risk ${riskScore}/100). Signals are indicators for investigation, not definitive proof of malicious intent.`;

  return {
    id: crypto.randomUUID(),
    target: trimmed,
    targetType,
    normalizedTarget,
    riskScore,
    riskLevel,
    confidence,
    summary,
    observedEvidence,
    inferredSignals,
    dnsRecords,
    tlsInfo,
    ssrfStatus,
    durationMs: Math.max(1, Date.now() - started),
    isSample: false,
    createdAt: new Date().toISOString(),
    createdBy: actor,
  };
}
