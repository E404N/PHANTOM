import crypto from 'crypto';
import dns from 'dns/promises';
import net from 'net';
import path from 'path';
import type { UserRole } from './types.ts';

// Session signing secret uses process.env when provided, otherwise an ephemeral per-boot random key.
const SESSION_SECRET = process.env.SESSION_SECRET && process.env.SESSION_SECRET.length >= 16
  ? process.env.SESSION_SECRET
  : crypto.randomBytes(32).toString('hex');

export interface SessionPayload {
  userId: string;
  email: string;
  displayName: string;
  role: UserRole;
  iat: number;
  exp: number;
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  if (!salt || !expectedHex) return false;
  try {
    const derived = crypto.scryptSync(password, salt, 64);
    const expected = Buffer.from(expectedHex, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

export function createSessionToken(user: {
  id: string;
  email: string;
  displayName: string;
  role: UserRole;
}): string {
  const now = Math.floor(Date.now() / 1000);
  const payload: SessionPayload = {
    userId: user.id,
    email: user.email,
    displayName: user.displayName,
    role: user.role,
    iat: now,
    exp: now + 60 * 60 * 12, // 12 hours
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

export function verifySessionToken(token: string): SessionPayload | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  if (!encoded || !sig) return null;
  try {
    const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
    const a = Buffer.from(sig, 'utf8');
    const b = Buffer.from(expectedSig, 'utf8');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    const decoded = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as SessionPayload;
    if (!decoded.exp || decoded.exp < Math.floor(Date.now() / 1000)) return null;
    return decoded;
  } catch {
    return null;
  }
}

export function safeResolveWithin(baseDir: string, candidate: string): string {
  const resolvedBase = path.resolve(baseDir);
  const resolvedTarget = path.resolve(resolvedBase, candidate);
  if (resolvedTarget !== resolvedBase && !resolvedTarget.startsWith(resolvedBase + path.sep)) {
    throw new Error('Path traversal rejected');
  }
  return resolvedTarget;
}

function ipv4ToInt(ip: string): number {
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return -1;
  }
  return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
}

function inCidr(ipInt: number, base: string, prefix: number): boolean {
  const baseInt = ipv4ToInt(base);
  if (ipInt < 0 || baseInt < 0) return true;
  const mask = prefix === 0 ? 0 : (~((1 << (32 - prefix)) - 1)) >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}

export function isPrivateOrReservedIp(ip: string): boolean {
  const trimmed = ip.trim().toLowerCase();
  if (!trimmed) return true;

  // Unwrap IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1
  if (trimmed.startsWith('::ffff:')) {
    return isPrivateOrReservedIp(trimmed.slice(7));
  }

  const version = net.isIP(trimmed);
  if (version === 4) {
    const ipInt = ipv4ToInt(trimmed);
    const blockedCidrs: Array<[string, number]> = [
      ['0.0.0.0', 8],
      ['10.0.0.0', 8],
      ['100.64.0.0', 10],
      ['127.0.0.0', 8],
      ['169.254.0.0', 16], // Link-local & cloud metadata
      ['172.16.0.0', 12],
      ['192.0.0.0', 24],
      ['192.0.2.0', 24],
      ['192.168.0.0', 16],
      ['198.18.0.0', 15],
      ['198.51.100.0', 24],
      ['203.0.113.0', 24],
      ['224.0.0.0', 4],
      ['240.0.0.0', 4],
    ];
    return blockedCidrs.some(([base, prefix]) => inCidr(ipInt, base, prefix));
  }

  if (version === 6) {
    if (trimmed === '::' || trimmed === '::1') return true;
    if (trimmed.startsWith('fc') || trimmed.startsWith('fd')) return true; // Unique local
    if (trimmed.startsWith('fe80') || trimmed.startsWith('fe9') || trimmed.startsWith('fea') || trimmed.startsWith('feb')) {
      return true; // Link-local
    }
    if (trimmed.startsWith('ff')) return true; // Multicast
    return false;
  }

  return true;
}

function parseObfuscatedIpv4(host: string): string | null {
  const lower = host.trim().toLowerCase();
  if (/^0x[0-9a-f]+$/.test(lower)) {
    const val = Number.parseInt(lower, 16);
    if (Number.isInteger(val) && val >= 0 && val <= 0xffffffff) {
      return `${(val >>> 24) & 255}.${(val >>> 16) & 255}.${(val >>> 8) & 255}.${val & 255}`;
    }
  }
  if (/^\d+$/.test(lower)) {
    const val = Number.parseInt(lower, 10);
    if (Number.isInteger(val) && val >= 0 && val <= 0xffffffff) {
      return `${(val >>> 24) & 255}.${(val >>> 16) & 255}.${(val >>> 8) & 255}.${val & 255}`;
    }
  }
  if (/^(?:0[0-7]*|0x[0-9a-f]+|\d+)(?:\.(?:0[0-7]*|0x[0-9a-f]+|\d+)){1,3}$/.test(lower)) {
    const parts = lower.split('.').map((p) => {
      if (p.startsWith('0x')) return Number.parseInt(p, 16);
      if (p.length > 1 && p.startsWith('0')) return Number.parseInt(p, 8);
      return Number.parseInt(p, 10);
    });
    if (parts.some((n) => Number.isNaN(n) || n < 0)) return null;
    if (parts.length === 4 && parts.every((n) => n <= 255)) return parts.join('.');
    if (parts.length === 2 && parts[0] <= 255 && parts[1] <= 0xffffff) {
      return `${parts[0]}.${(parts[1] >>> 16) & 255}.${(parts[1] >>> 8) & 255}.${parts[1] & 255}`;
    }
    if (parts.length === 3 && parts[0] <= 255 && parts[1] <= 255 && parts[2] <= 0xffff) {
      return `${parts[0]}.${parts[1]}.${(parts[2] >>> 8) & 255}.${parts[2] & 255}`;
    }
  }
  return null;
}

export function isBlockedHostname(hostname: string): boolean {
  const lower = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!lower) return true;
  if (
    lower === 'localhost' ||
    lower.endsWith('.localhost') ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal') ||
    lower === 'metadata.google.internal' ||
    lower === 'metadata.goog'
  ) {
    return true;
  }
  const normalizedIp = parseObfuscatedIpv4(lower);
  if (normalizedIp && isPrivateOrReservedIp(normalizedIp)) {
    return true;
  }
  if (net.isIP(lower)) {
    return isPrivateOrReservedIp(lower);
  }
  return false;
}

export async function validatePublicHostForSSRF(hostname: string): Promise<{
  allowed: boolean;
  reason?: string;
  resolvedIps: string[];
}> {
  if (isBlockedHostname(hostname)) {
    return {
      allowed: false,
      reason: 'Target resolves to a loopback, private, link-local, or reserved host.',
      resolvedIps: [],
    };
  }

  if (net.isIP(hostname)) {
    if (isPrivateOrReservedIp(hostname)) {
      return {
        allowed: false,
        reason: 'Private or reserved IP address blocked by SSRF guard.',
        resolvedIps: [hostname],
      };
    }
    return { allowed: true, resolvedIps: [hostname] };
  }

  try {
    const records = await Promise.race([
      dns.lookup(hostname, { all: true, verbatim: true }),
      new Promise<never>((_, reject) => setTimeout(() => reject(new Error('DNS lookup timeout')), 2500)),
    ]);
    const ips = records.map((r) => r.address);
    for (const ip of ips) {
      if (isPrivateOrReservedIp(ip)) {
        return {
          allowed: false,
          reason: `Resolved IP ${ip} is private or reserved and blocked by SSRF guard.`,
          resolvedIps: ips,
        };
      }
    }
    return { allowed: true, resolvedIps: ips };
  } catch (err) {
    return {
      allowed: true,
      reason: err instanceof Error ? err.message : 'DNS lookup unavailable',
      resolvedIps: [],
    };
  }
}

export function sanitizeCsvCell(value: unknown): string {
  const str = String(value ?? '');
  const neutralized = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  if (/[",\n\r]/.test(neutralized)) {
    return `"${neutralized.replace(/"/g, '""')}"`;
  }
  return neutralized;
}

export function escapeHtml(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export class RateLimiter {
  private readonly buckets = new Map<string, { count: number; resetAt: number }>();

  check(key: string, maxRequests: number, windowMs = 60_000): { allowed: boolean; remaining: number } {
    const now = Date.now();
    const existing = this.buckets.get(key);
    if (!existing || existing.resetAt <= now) {
      this.buckets.set(key, { count: 1, resetAt: now + windowMs });
      return { allowed: true, remaining: Math.max(0, maxRequests - 1) };
    }
    existing.count += 1;
    if (existing.count > maxRequests) {
      return { allowed: false, remaining: 0 };
    }
    return { allowed: true, remaining: Math.max(0, maxRequests - existing.count) };
  }
}
