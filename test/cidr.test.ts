import { describe, expect, it } from 'vitest';
import { describeSize, parseCidr, type Cidr } from '../src/policy/cidr.js';

const valid: [string, Cidr][] = [
  ['192.0.2.0/24', { version: 4, prefix: 24 }],
  ['198.51.100.7', { version: 4, prefix: 32 }],
  ['0.0.0.0/0', { version: 4, prefix: 0 }],
  ['2001:db8::/32', { version: 6, prefix: 32 }],
  ['2001:db8:0:0:0:0:0:1', { version: 6, prefix: 128 }],
  ['::/0', { version: 6, prefix: 0 }],
  ['::ffff:192.0.2.1/128', { version: 6, prefix: 128 }],
  [' 203.0.113.0/25 ', { version: 4, prefix: 25 }],
];

describe('parseCidr', () => {
  it.each(valid)('parses %s', (input, expected) => {
    expect(parseCidr(input)).toEqual(expected);
  });

  it.each([
    '192.0.2.256',
    '192.0.2.0/33',
    '192.0.2',
    '192.0.2.01',
    '2001:db8::/129',
    '2001:db8:::1',
    '2001:db8::1::2',
    '1:2:3:4:5:6:7',
    '1:2:3:4:5:6:7:8:9',
    'fe80::1%eth0',
    '192.0.2.0/abc',
    'example.com',
    '::192.0.2.1:5',
  ])('rejects %s', (input) => {
    expect(parseCidr(input)).toBeUndefined();
  });
});

describe('describeSize', () => {
  it('formats address counts', () => {
    expect(describeSize({ version: 4, prefix: 24 })).toBe('256 addresses');
    expect(describeSize({ version: 4, prefix: 0 })).toBe('4,294,967,296 addresses');
    expect(describeSize({ version: 6, prefix: 16 })).toBe('2^112 addresses');
  });
});
