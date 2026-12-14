import assert from 'node:assert/strict';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  RateLimiter,
  createSessionToken,
  escapeHtml,
  hashPassword,
  isBlockedHostname,
  isPrivateOrReservedIp,
  safeResolveWithin,
  sanitizeCsvCell,
  verifyPassword,
  verifySessionToken,
} from '../server/security.ts';

describe('Security Controls & SSRF Regression Suite', () => {
  it('hashes and verifies passwords with per-user salts using scrypt', () => {
    const hashA = hashPassword('StrongP@ssword123');
    const hashB = hashPassword('StrongP@ssword123');
    assert.notEqual(hashA, hashB, 'Salts must differ between hashes');
    assert.equal(verifyPassword('StrongP@ssword123', hashA), true);
    assert.equal(verifyPassword('WrongPassword', hashA), false);
    assert.equal(verifyPassword('StrongP@ssword123', 'malformed-hash'), false);
  });

  it('issues verifiable HMAC Bearer tokens and rejects tampered tokens', () => {
    const token = createSessionToken({
      id: 'user-1',
      email: 'analyst@phantom.local',
      displayName: 'Analyst',
      role: 'analyst',
    });
    const verified = verifySessionToken(token);
    assert.ok(verified);
    assert.equal(verified.email, 'analyst@phantom.local');
    assert.equal(verified.role, 'analyst');

    const [encoded, sig] = token.split('.');
    const tampered = `${encoded}.${sig.slice(0, -1)}${sig.endsWith('a') ? 'b' : 'a'}`;
    assert.equal(verifySessionToken(tampered), null);
    assert.equal(verifySessionToken('invalid-token'), null);
  });

  it('blocks loopback, private, link-local metadata, and IPv4-mapped IPv6 addresses', () => {
    assert.equal(isPrivateOrReservedIp('127.0.0.1'), true);
    assert.equal(isPrivateOrReservedIp('10.0.0.5'), true);
    assert.equal(isPrivateOrReservedIp('172.16.10.20'), true);
    assert.equal(isPrivateOrReservedIp('192.168.1.1'), true);
    assert.equal(isPrivateOrReservedIp('169.254.169.254'), true);
    assert.equal(isPrivateOrReservedIp('::1'), true);
    assert.equal(isPrivateOrReservedIp('::ffff:127.0.0.1'), true);
    assert.equal(isPrivateOrReservedIp('fe80::1'), true);
    assert.equal(isPrivateOrReservedIp('93.184.216.34'), false);
  });

  it('blocks obfuscated decimal, hex, octal IPv4 and internal hostnames', () => {
    assert.equal(isBlockedHostname('localhost'), true);
    assert.equal(isBlockedHostname('metadata.google.internal'), true);
    assert.equal(isBlockedHostname('service.local'), true);
    assert.equal(isBlockedHostname('2130706433'), true, 'decimal 127.0.0.1');
    assert.equal(isBlockedHostname('0x7f000001'), true, 'hex 127.0.0.1');
    assert.equal(isBlockedHostname('0177.0.0.1'), true, 'octal 127.0.0.1');
    assert.equal(isBlockedHostname('0xa9fea9fe'), true, 'hex 169.254.169.254');
    assert.equal(isBlockedHostname('127.1'), true, 'shortened loopback');
    assert.equal(isBlockedHostname('example.org'), false);
  });

  it('enforces path traversal confinement', () => {
    const base = path.resolve('/tmp/phantom-safe-dir');
    assert.equal(safeResolveWithin(base, 'report.json'), path.join(base, 'report.json'));
    assert.throws(() => safeResolveWithin(base, '../../etc/passwd'));
  });

  it('neutralizes CSV formula injection and escapes HTML output', () => {
    assert.equal(sanitizeCsvCell('=CMD|"/c calc"!A0'), `"'=CMD|""/c calc""!A0"`);
    assert.equal(sanitizeCsvCell('+SUM(A1:A2)'), "'+SUM(A1:A2)");
    assert.equal(sanitizeCsvCell('normal-value'), 'normal-value');
    assert.equal(escapeHtml('<script>alert("x")</script>'), '&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;');
  });

  it('enforces per-key rate limits', () => {
    const limiter = new RateLimiter();
    assert.equal(limiter.check('client-a', 2, 60_000).allowed, true);
    assert.equal(limiter.check('client-a', 2, 60_000).allowed, true);
    assert.equal(limiter.check('client-a', 2, 60_000).allowed, false);
    assert.equal(limiter.check('client-b', 2, 60_000).allowed, true);
  });
});
