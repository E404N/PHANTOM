import crypto from 'crypto';
import type { ForensicRecord } from '../types.ts';

function computeEntropy(buf: Buffer): number {
  if (buf.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < buf.length; i++) counts[buf[i]] += 1;
  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue;
    const p = counts[i] / buf.length;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(3));
}

function detectMagicType(buf: Buffer, declaredMime: string): string {
  if (buf.length >= 4) {
    const hex4 = buf.subarray(0, 4).toString('hex').toUpperCase();
    if (hex4 === '89504E47') return 'PNG Image (magic bytes)';
    if (hex4.startsWith('FFD8FF')) return 'JPEG Image (magic bytes)';
    if (hex4 === '25504446') return 'PDF Document (magic bytes)';
    if (hex4 === '504B0304') return 'ZIP Archive / OOXML (magic bytes)';
    if (hex4 === '7F454C46') return 'ELF Binary (never executed)';
    if (hex4.startsWith('4D5A')) return 'PE/MZ Executable (never executed)';
    if (hex4 === '1F8B0800' || hex4.startsWith('1F8B')) return 'GZIP Compressed Stream';
    if (hex4 === '47494638') return 'GIF Image (magic bytes)';
    if (hex4 === '49443303' || hex4 === '49443304') return 'MP3 Audio (magic bytes)';
  }
  const sample = buf.subarray(0, Math.min(256, buf.length)).toString('utf8');
  if (sample.trimStart().startsWith('{') || sample.trimStart().startsWith('[')) {
    return 'JSON Text Data';
  }
  if (/^[\x09\x0A\x0D\x20-\x7E]*$/.test(sample)) {
    return declaredMime || 'Plain Text / ASCII';
  }
  return declaredMime || 'Binary Stream (unknown signature)';
}

function extractPrintableStrings(buf: Buffer, maxCount = 12): string[] {
  const results: string[] = [];
  let current = '';
  for (let i = 0; i < Math.min(buf.length, 65536); i++) {
    const b = buf[i];
    if (b >= 32 && b <= 126) {
      current += String.fromCharCode(b);
    } else {
      if (current.length >= 6) {
        results.push(current.slice(0, 80));
        if (results.length >= maxCount) return results;
      }
      current = '';
    }
  }
  if (current.length >= 6 && results.length < maxCount) {
    results.push(current.slice(0, 80));
  }
  return results;
}

export function inspectForensicBuffer(params: {
  filename: string;
  declaredMime: string;
  buffer: Buffer;
  actor: string;
}): ForensicRecord {
  const { filename, declaredMime, buffer, actor } = params;
  const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
  const sha512 = crypto.createHash('sha512').update(buffer).digest('hex');
  const sha1 = crypto.createHash('sha1').update(buffer).digest('hex');
  const md5 = crypto.createHash('md5').update(buffer).digest('hex');
  const entropy = computeEntropy(buffer);
  const detectedType = detectMagicType(buffer, declaredMime);

  const entropyAssessment: ForensicRecord['entropyAssessment'] =
    entropy >= 7.2 ? 'high' : entropy >= 6.0 ? 'elevated' : entropy >= 3.0 ? 'normal' : 'low';

  const now = new Date().toISOString();
  const safeName =
    filename
      .replace(/\\/g, '/')
      .split('/')
      .pop()
      ?.replace(/\.{2,}/g, '_')
      .replace(/[^\w.\-() ]+/g, '_')
      .slice(0, 128) || 'unnamed_evidence';

  return {
    id: crypto.randomUUID(),
    filename: safeName,
    sizeBytes: buffer.length,
    declaredMime: declaredMime || 'application/octet-stream',
    detectedType,
    sha256,
    sha512,
    sha1,
    md5,
    entropy,
    entropyAssessment,
    printableStringsSample: extractPrintableStrings(buffer),
    metadata: {
      byteLength: buffer.length,
      nonZeroBytes: buffer.reduce((acc, b) => (b !== 0 ? acc + 1 : acc), 0),
      executed: false,
      isolatedInMemory: true,
    },
    custodyHistory: [
      { timestamp: now, actor, action: 'ingested', note: `Received ${buffer.length} bytes safely in memory.` },
      { timestamp: now, actor: 'phantom-forensic', action: 'hashed', note: `Computed SHA-256 ${sha256.slice(0, 16)}…` },
      { timestamp: now, actor: 'phantom-forensic', action: 'inspected', note: `Identified type: ${detectedType} (entropy ${entropy})` },
    ],
    isSample: false,
    createdAt: now,
    createdBy: actor,
  };
}
