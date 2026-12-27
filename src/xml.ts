import { XMLParser, XMLValidator } from 'fast-xml-parser';
import { childPointer, LineIndex, splitPointer, type JsonObject, type JsonValue } from './json.js';
import type { Position } from './types.js';

/**
 * Lifecycle and CORS configurations as returned by the S3 REST API are XML.
 * This module converts them into the same shape the AWS CLI / SDKs use for
 * JSON (`Rules`, `Transitions`, `CORSRules`, `AllowedMethods`, ...), keeping a
 * map back to the XML element path so findings can still point at a line.
 */

export class XmlSyntaxError extends Error {
  readonly line: number;
  readonly column: number;
  constructor(message: string, line: number, column: number) {
    super(message);
    this.name = 'XmlSyntaxError';
    this.line = line;
    this.column = column;
  }
}

/** Repeated XML elements and their plural JSON names. */
const RENAME: Record<string, string> = {
  Rule: 'Rules',
  Transition: 'Transitions',
  NoncurrentVersionTransition: 'NoncurrentVersionTransitions',
  CORSRule: 'CORSRules',
  AllowedOrigin: 'AllowedOrigins',
  AllowedMethod: 'AllowedMethods',
  AllowedHeader: 'AllowedHeaders',
  ExposeHeader: 'ExposeHeaders',
};

const NUMERIC = new Set([
  'Days',
  'NoncurrentDays',
  'DaysAfterInitiation',
  'NewerNoncurrentVersions',
  'MaxAgeSeconds',
  'ObjectSizeGreaterThan',
  'ObjectSizeLessThan',
]);

const BOOLEAN = new Set(['ExpiredObjectDeleteMarker']);

/** Elements that are containers even when written empty (`<Filter/>`). */
const CONTAINERS = new Set([
  'Filter',
  'And',
  'Tag',
  'Expiration',
  'Transition',
  'NoncurrentVersionTransition',
  'NoncurrentVersionExpiration',
  'AbortIncompleteMultipartUpload',
  'Rule',
  'CORSRule',
]);

type XmlSeg = string | number;

export interface XmlDocument {
  rootName: string;
  value: JsonValue;
  locate(pointer: string): Position;
  display(pointer: string): string;
}

function lastSegment(jpath: unknown): string[] {
  return String(jpath).split('.');
}

function isArrayTag(name: string, jpath: unknown): boolean {
  if (name === 'Tag') {
    const parts = lastSegment(jpath);
    return parts[parts.length - 2] === 'And';
  }
  return Object.prototype.hasOwnProperty.call(RENAME, name);
}

function coerce(name: string, v: string): JsonValue {
  if (NUMERIC.has(name) && /^-?\d+$/.test(v)) return Number(v);
  if (BOOLEAN.has(name) && (v === 'true' || v === 'false')) return v === 'true';
  if (CONTAINERS.has(name) && v === '') return {};
  return v;
}

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function parseXmlDocument(text: string): XmlDocument {
  const valid = XMLValidator.validate(text);
  if (valid !== true) {
    throw new XmlSyntaxError(valid.err.msg, valid.err.line, valid.err.col);
  }
  const parser = new XMLParser({
    ignoreAttributes: true,
    ignoreDeclaration: true,
    ignorePiTags: true,
    parseTagValue: false,
    trimValues: true,
    removeNSPrefix: true,
    isArray: (name: string, jpath: unknown) => isArrayTag(name, jpath),
  });
  const parsed = parser.parse(text) as Record<string, unknown>;
  const roots = Object.keys(parsed);
  if (roots.length !== 1) {
    throw new XmlSyntaxError('expected exactly one root element', 1, 1);
  }
  const rootName = roots[0] as string;
  const map = new Map<string, XmlSeg[]>();

  const convert = (name: string, node: unknown, xml: XmlSeg[], ptr: string): JsonValue => {
    map.set(ptr, xml);
    if (typeof node === 'string') return coerce(name, node);
    if (typeof node === 'number' || typeof node === 'boolean') return node;
    if (node === null || node === undefined) return '';
    const out: JsonObject = {};
    for (const [key, val] of Object.entries(node as Record<string, unknown>)) {
      if (key === '#text') continue;
      const jsonKey = key === 'Tag' && Array.isArray(val) ? 'Tags' : (RENAME[key] ?? key);
      const keyPtr = childPointer(ptr, jsonKey);
      if (Array.isArray(val)) {
        map.set(keyPtr, [...xml, key, 0]);
        out[jsonKey] = val.map((item, idx) =>
          convert(key, item, [...xml, key, idx], childPointer(keyPtr, idx)),
        );
      } else {
        out[jsonKey] = convert(key, val, [...xml, key], keyPtr);
      }
    }
    return out;
  };

  const rootNode = parsed[rootName];
  const value = convert(rootName, rootNode === '' ? {} : rootNode, [rootName], '');
  const lines = new LineIndex(text);

  const xmlPathFor = (pointer: string): XmlSeg[] => {
    let p = pointer;
    while (true) {
      const hit = map.get(p);
      if (hit) return hit;
      if (p === '') return [rootName];
      p = p.slice(0, p.lastIndexOf('/'));
    }
  };

  const locateOffset = (segs: XmlSeg[]): number => {
    let pos = 0;
    for (let k = 0; k < segs.length; k++) {
      const s = segs[k];
      if (typeof s !== 'string') continue;
      const next = segs[k + 1];
      const nth = typeof next === 'number' ? next : 0;
      const re = new RegExp(`<(?:[A-Za-z_][\\w.-]*:)?${escapeRe(s)}(?=[\\s/>])`, 'g');
      re.lastIndex = pos;
      let found = -1;
      for (let c = 0; c <= nth; c++) {
        const m = re.exec(text);
        if (!m) {
          found = -1;
          break;
        }
        found = m.index;
      }
      if (found < 0) break;
      pos = found;
    }
    return pos;
  };

  return {
    rootName,
    value,
    locate: (pointer) => lines.position(locateOffset(xmlPathFor(pointer))),
    display: (pointer) => {
      const segs = xmlPathFor(pointer);
      let out = '';
      for (const s of segs) {
        if (typeof s === 'number') out += `[${s + 1}]`;
        else out += `/${s}`;
      }
      // Append the part of the pointer that has no XML element (missing child).
      const known = [...map.entries()].find(([, v]) => v === segs)?.[0] ?? '';
      const rest = splitPointer(pointer).slice(splitPointer(known).length);
      for (const r of rest) out += /^\d+$/.test(r) ? `[${Number(r) + 1}]` : `/${r}`;
      return out;
    },
  };
}
