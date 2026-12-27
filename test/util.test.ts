import { describe, expect, it } from 'vitest';
import { didYouMean, editDistance, stableStringify, suggest, toArray } from '../src/util.js';

describe('util', () => {
  it('computes edit distance', () => {
    expect(editDistance('kitten', 'sitting')).toBe(3);
    expect(editDistance('', 'abc')).toBe(3);
    expect(editDistance('same', 'same')).toBe(0);
  });

  it('suggests close candidates case-insensitively', () => {
    expect(suggest('aws:SecureTransprot', ['aws:SecureTransport', 'aws:SourceIp'])).toBe(
      'aws:SecureTransport',
    );
    expect(suggest('ALOW', ['Allow', 'Deny'])).toBe('Allow');
    expect(suggest('completely-different', ['Allow', 'Deny'])).toBeUndefined();
    expect(didYouMean('Alow', ['Allow'])).toBe(' (did you mean "Allow"?)');
    expect(didYouMean('zzz', ['Allow'])).toBe('');
  });

  it('wraps values in arrays', () => {
    expect(toArray(undefined)).toEqual([]);
    expect(toArray('a')).toEqual(['a']);
    expect(toArray(['a', 'b'])).toEqual(['a', 'b']);
  });

  it('stringifies with sorted keys', () => {
    expect(stableStringify({ b: 1, a: [{ d: 2, c: 3 }] })).toBe('{"a":[{"c":3,"d":2}],"b":1}');
  });
});
