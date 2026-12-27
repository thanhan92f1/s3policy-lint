import { describe, expect, it } from 'vitest';
import {
  childPointer,
  JsonSyntaxError,
  LineIndex,
  parseJson,
  splitPointer,
} from '../src/json.js';

describe('parseJson', () => {
  it('parses all JSON value types', () => {
    const { value } = parseJson('{"a": [1, -2.5e3, true, false, null, "x\\u0041\\n"], "b": {}}');
    expect(value).toEqual({ a: [1, -2500, true, false, null, 'xA\n'], b: {} });
  });

  it('records offsets of keys and array items', () => {
    const text = '{\n  "a": {\n    "b": [10, 20]\n  }\n}';
    const { offsets } = parseJson(text);
    const lines = new LineIndex(text);
    expect(lines.position(offsets.get('/a') ?? -1)).toEqual({ line: 2, column: 3 });
    expect(lines.position(offsets.get('/a/b') ?? -1)).toEqual({ line: 3, column: 5 });
    expect(lines.position(offsets.get('/a/b/1') ?? -1)).toEqual({ line: 3, column: 15 });
  });

  it('reports duplicate keys', () => {
    const { value, duplicates } = parseJson('{"a": 1, "b": 2, "a": 3}');
    expect(duplicates).toEqual(['/a']);
    expect(value).toEqual({ a: 3, b: 2 });
  });

  it('does not let __proto__ keys change the prototype', () => {
    const { value } = parseJson('{"__proto__": {"polluted": true}}');
    expect(Object.getPrototypeOf(value)).toBe(Object.prototype);
    expect(Object.keys(value as object)).toEqual(['__proto__']);
  });

  it('skips a byte order mark', () => {
    expect(parseJson('\uFEFF{"a": 1}').value).toEqual({ a: 1 });
  });

  it.each([
    ['{"a": 1,}', 'expected a property name'],
    ['[1, 2', "expected ',' or ']'"],
    ['{"a" 1}', "expected ':'"],
    ['{"a": tru}', 'unexpected'],
    ['"abc', 'unterminated string'],
    ['"a\\x"', 'invalid escape'],
    ['"\\u12"', 'invalid \\u escape'],
    ['"a\tb"', 'control character'],
    ['{} {}', 'after the JSON value'],
    ['', 'unexpected end of input'],
    ['01', 'after the JSON value'],
  ])('rejects %j', (text, message) => {
    expect(() => parseJson(text)).toThrow(JsonSyntaxError);
    expect(() => parseJson(text)).toThrow(message);
  });

  it('gives the offset of a syntax error', () => {
    try {
      parseJson('{\n  "a": 1,\n}');
      expect.unreachable();
    } catch (err) {
      expect(err).toBeInstanceOf(JsonSyntaxError);
      const pos = new LineIndex('{\n  "a": 1,\n}').position((err as JsonSyntaxError).offset);
      expect(pos).toEqual({ line: 3, column: 1 });
    }
  });
});

describe('JSON pointers', () => {
  it('escapes and splits segments', () => {
    const p = childPointer(childPointer('', 'a/b'), 'c~d');
    expect(p).toBe('/a~1b/c~0d');
    expect(splitPointer(p)).toEqual(['a/b', 'c~d']);
    expect(splitPointer('')).toEqual([]);
  });
});
