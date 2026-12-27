import { describe, expect, it } from 'vitest';
import { parseXmlDocument, XmlSyntaxError } from '../src/xml.js';

const LIFECYCLE = `<?xml version="1.0" encoding="UTF-8"?>
<LifecycleConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Rule>
    <ID>one</ID>
    <Filter/>
    <Status>Enabled</Status>
    <AbortIncompleteMultipartUpload><DaysAfterInitiation>7</DaysAfterInitiation></AbortIncompleteMultipartUpload>
  </Rule>
  <Rule>
    <ID>two</ID>
    <Filter>
      <And>
        <Prefix>logs/</Prefix>
        <Tag><Key>a</Key><Value>1</Value></Tag>
        <ObjectSizeGreaterThan>1024</ObjectSizeGreaterThan>
      </And>
    </Filter>
    <Status>Enabled</Status>
    <Transition><Days>30</Days><StorageClass>STANDARD_IA</StorageClass></Transition>
    <Transition><Days>90</Days><StorageClass>GLACIER</StorageClass></Transition>
    <Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration>
  </Rule>
</LifecycleConfiguration>
`;

describe('parseXmlDocument', () => {
  it('converts lifecycle XML to the JSON API shape', () => {
    const doc = parseXmlDocument(LIFECYCLE);
    expect(doc.rootName).toBe('LifecycleConfiguration');
    expect(doc.value).toEqual({
      Rules: [
        {
          ID: 'one',
          Filter: {},
          Status: 'Enabled',
          AbortIncompleteMultipartUpload: { DaysAfterInitiation: 7 },
        },
        {
          ID: 'two',
          Filter: {
            And: { Prefix: 'logs/', Tags: [{ Key: 'a', Value: '1' }], ObjectSizeGreaterThan: 1024 },
          },
          Status: 'Enabled',
          Transitions: [
            { Days: 30, StorageClass: 'STANDARD_IA' },
            { Days: 90, StorageClass: 'GLACIER' },
          ],
          Expiration: { ExpiredObjectDeleteMarker: true },
        },
      ],
    });
  });

  it('locates elements and shows XML paths', () => {
    const doc = parseXmlDocument(LIFECYCLE);
    expect(doc.locate('/Rules/1/Transitions/1/Days')).toEqual({ line: 20, column: 17 });
    expect(doc.display('/Rules/1/Transitions/1/Days')).toBe(
      '/LifecycleConfiguration/Rule[2]/Transition[2]/Days',
    );
    expect(doc.locate('/Rules/0')).toEqual({ line: 3, column: 3 });
    // Missing elements resolve to the nearest existing ancestor.
    expect(doc.locate('/Rules/0/Expiration')).toEqual({ line: 3, column: 3 });
    expect(doc.display('/Rules/0/Expiration')).toBe('/LifecycleConfiguration/Rule[1]/Expiration');
  });

  it('converts CORS XML', () => {
    const doc = parseXmlDocument(
      '<CORSConfiguration><CORSRule><AllowedOrigin>*</AllowedOrigin><AllowedMethod>GET</AllowedMethod><MaxAgeSeconds>60</MaxAgeSeconds></CORSRule></CORSConfiguration>',
    );
    expect(doc.value).toEqual({
      CORSRules: [{ AllowedOrigins: ['*'], AllowedMethods: ['GET'], MaxAgeSeconds: 60 }],
    });
  });

  it('keeps non-numeric values as strings so the linter can report them', () => {
    const doc = parseXmlDocument(
      '<LifecycleConfiguration><Rule><Expiration><Days>ten</Days></Expiration></Rule></LifecycleConfiguration>',
    );
    expect(doc.value).toEqual({ Rules: [{ Expiration: { Days: 'ten' } }] });
  });

  it('throws XmlSyntaxError with a position for malformed XML', () => {
    try {
      parseXmlDocument('<CORSConfiguration>\n  <CORSRule>\n</CORSConfiguration>');
      expect.unreachable();
    } catch (err) {
      expect(err).toBeInstanceOf(XmlSyntaxError);
      expect((err as XmlSyntaxError).line).toBeGreaterThan(1);
    }
  });
});
