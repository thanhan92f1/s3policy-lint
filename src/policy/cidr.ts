/** Minimal IPv4 / IPv6 CIDR parsing for aws:SourceIp checks. */

export interface Cidr {
  version: 4 | 6;
  prefix: number;
}

function parseIpv4(s: string): boolean {
  const parts = s.split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255 && !/^0\d/.test(p));
}

function parseIpv6(s: string): boolean {
  if (!/^[0-9a-fA-F:.]+$/.test(s)) return false;
  const halves = s.split('::');
  if (halves.length > 2) return false;
  const groups = (part: string): string[] | undefined => {
    if (part === '') return [];
    const g = part.split(':');
    return g.every((x) => x !== '') ? g : undefined;
  };
  const head = groups(halves[0] ?? '');
  const tail = halves.length === 2 ? groups(halves[1] ?? '') : [];
  if (!head || !tail) return false;
  const all = [...head, ...tail];
  let count = 0;
  for (let i = 0; i < all.length; i++) {
    const g = all[i] as string;
    if (g.includes('.')) {
      // An embedded IPv4 address is allowed only as the final group.
      if (i !== all.length - 1 || !parseIpv4(g)) return false;
      count += 2;
    } else {
      if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return false;
      count += 1;
    }
  }
  return halves.length === 2 ? count < 8 : count === 8;
}

/** Parses `203.0.113.0/24`, `2001:db8::/32` or a bare address. */
export function parseCidr(input: string): Cidr | undefined {
  const s = input.trim();
  const slash = s.indexOf('/');
  const addr = slash >= 0 ? s.slice(0, slash) : s;
  const len = slash >= 0 ? s.slice(slash + 1) : undefined;
  let version: 4 | 6;
  if (parseIpv4(addr)) version = 4;
  else if (parseIpv6(addr)) version = 6;
  else return undefined;
  const max = version === 4 ? 32 : 128;
  if (len === undefined) return { version, prefix: max };
  if (!/^\d{1,3}$/.test(len)) return undefined;
  const prefix = Number(len);
  if (prefix > max) return undefined;
  return { version, prefix };
}

/** Number of addresses covered by a prefix, as a readable string. */
export function describeSize(c: Cidr): string {
  const bits = (c.version === 4 ? 32 : 128) - c.prefix;
  if (c.version === 4) return `${(2 ** bits).toLocaleString('en-US')} addresses`;
  return `2^${bits} addresses`;
}
