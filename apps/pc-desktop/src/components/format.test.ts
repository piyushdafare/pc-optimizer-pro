import { describe, expect, it } from 'vitest';
import { formatBytes, formatShortHash, formatTemp, healthBandColor } from './format';

describe('format helpers', () => {
  it('formats byte values across units', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(1024 * 1024 * 5.2)).toBe('5.2 MB');
    expect(formatBytes(1024 ** 3 * 120)).toBe('120 GB');
  });

  it('handles missing temperatures honestly', () => {
    expect(formatTemp(null)).toBe('N/A');
    expect(formatTemp(42.4)).toBe('42°C');
  });

  it('maps health score bands consistently', () => {
    expect(healthBandColor(92)).toBe('ok');
    expect(healthBandColor(65)).toBe('warn');
    expect(healthBandColor(30)).toBe('danger');
  });

  it('truncates long SHA-256 hashes cleanly', () => {
    const hash = 'a'.repeat(64);
    expect(formatShortHash(hash)).toBe('aaaaaaaa…aaaaaa');
  });
});
