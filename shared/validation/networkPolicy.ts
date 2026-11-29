import type { RoutingMode } from '../types/index.ts';

export interface NetworkValidationResult {
  allowed: boolean;
  normalizedUrl: string;
  hostname: string;
  isInternalRoute: boolean;
  isOnion?: boolean;
  reason?: string;
}

const INTERNAL_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata',
  'instance-data',
]);

const INTERNAL_SUFFIXES = [
  '.local',
  '.internal',
  '.localhost',
  '.lan',
  '.home',
  '.corp',
  '.arpa',
];

function parseIpv4(host: string): number[] | null {
  const parts = host.split('.');
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => {
    if (!/^\d+$/.test(p)) return -1;
    const n = Number(p);
    return n >= 0 && n <= 255 ? n : -1;
  });
  if (nums.some((n) => n < 0)) return null;
  return nums;
}

export function isPrivateOrReservedIp(ip: string): boolean {
  const clean = ip.replace(/^\[|\]$/g, '').toLowerCase();

  // Check IPv4
  const v4 = parseIpv4(clean);
  if (v4) {
    const [a, b] = v4;
    if (a === 0) return true; // 0.0.0.0/8 "this network"
    if (a === 10) return true; // 10.0.0.0/8 RFC1918
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
    if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
    if (a === 192 && b === 0 && v4[2] === 0) return true; // 192.0.0.0/24
    if (a === 192 && b === 0 && v4[2] === 2) return true; // 192.0.2.0/24 TEST-NET
    if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
    if (a >= 224) return true; // multicast & reserved
    return false;
  }

  // IPv6 loopback / unspecified / ULA / link-local / mapped IPv4
  if (clean === '::' || clean === '::1') return true;
  if (clean.startsWith('::ffff:')) {
    const mappedV4 = clean.slice('::ffff:'.length);
    return isPrivateOrReservedIp(mappedV4);
  }
  if (clean.startsWith('fc') || clean.startsWith('fd')) return true; // fc00::/7 unique local
  if (clean.startsWith('fe8') || clean.startsWith('fe9') || clean.startsWith('fea') || clean.startsWith('feb')) {
    return true; // fe80::/10 link-local
  }
  if (clean.startsWith('ff')) return true; // multicast

  // Also reject decimal/hex/octal integer encoded IPv4 bypass attempts like http://2130706433 or 0x7f000001
  if (/^\d+$/.test(clean) || /^0x[0-9a-f]+$/i.test(clean)) {
    return true;
  }

  return false;
}

export function validateDestinationUrl(
  rawInput: string,
  _routingMode: RoutingMode = 'normal'
): NetworkValidationResult {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return {
      allowed: false,
      normalizedUrl: '',
      hostname: '',
      isInternalRoute: false,
      reason: 'Destination URL cannot be empty.',
    };
  }

  // Allow safe built-in rooh:// browser pages
  if (trimmed.startsWith('rooh://')) {
    const parsedInternal = trimmed.slice('rooh://'.length).split(/[/?#]/)[0].toLowerCase();
    const allowedPages = new Set(['home', 'search', 'guard', 'network']);
    if (!allowedPages.has(parsedInternal)) {
      return {
        allowed: false,
        normalizedUrl: trimmed,
        hostname: parsedInternal,
        isInternalRoute: true,
        reason: `Unknown internal route rooh://${parsedInternal}`,
      };
    }
    return {
      allowed: true,
      normalizedUrl: trimmed,
      hostname: parsedInternal,
      isInternalRoute: true,
    };
  }

  const candidate = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) ? trimmed : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return {
      allowed: false,
      normalizedUrl: trimmed,
      hostname: '',
      isInternalRoute: false,
      reason: 'Malformed URL syntax.',
    };
  }

  const protocol = parsed.protocol.toLowerCase();
  if (protocol !== 'https:' && protocol !== 'http:') {
    return {
      allowed: false,
      normalizedUrl: parsed.toString(),
      hostname: parsed.hostname,
      isInternalRoute: false,
      reason: `Blocked protocol "${protocol}". Only http:// and https:// are permitted.`,
    };
  }

  if (parsed.username || parsed.password) {
    return {
      allowed: false,
      normalizedUrl: parsed.toString(),
      hostname: parsed.hostname,
      isInternalRoute: false,
      reason: 'Embedded URL credentials are blocked by network security policy.',
    };
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!hostname) {
    return {
      allowed: false,
      normalizedUrl: parsed.toString(),
      hostname: '',
      isInternalRoute: false,
      reason: 'Missing destination hostname.',
    };
  }

  // Block localhost, metadata endpoints, internal suffixes, and raw private/reserved IPs
  if (INTERNAL_HOSTNAMES.has(hostname) || INTERNAL_SUFFIXES.some((s) => hostname.endsWith(s))) {
    return {
      allowed: false,
      normalizedUrl: parsed.toString(),
      hostname,
      isInternalRoute: false,
      reason: `Access denied: internal infrastructure and metadata host "${hostname}" is isolated.`,
    };
  }

  if (isPrivateOrReservedIp(hostname)) {
    return {
      allowed: false,
      normalizedUrl: parsed.toString(),
      hostname,
      isInternalRoute: false,
      reason: `Access denied: private or link-local IP range (${hostname}) is blocked by SSRF egress policy.`,
    };
  }

  // Block unusual infrastructure ports that facilitate internal port scanning
  if (parsed.port) {
    const portNum = Number(parsed.port);
    if (portNum !== 80 && portNum !== 443 && portNum !== 8080 && portNum !== 8443) {
      return {
        allowed: false,
        normalizedUrl: parsed.toString(),
        hostname,
        isInternalRoute: false,
        reason: `Port ${portNum} is blocked by egress port-scanning protection (only 80, 443, 8080, 8443 permitted).`,
      };
    }
  }

  // .onion domains are disabled since Tor browser mode has been removed
  if (hostname.endsWith('.onion')) {
    return {
      allowed: false,
      normalizedUrl: parsed.toString(),
      hostname,
      isInternalRoute: false,
      reason: 'Onion (.onion) destinations are disabled (Tor browser mode removed).',
    };
  }

  return {
    allowed: true,
    normalizedUrl: parsed.toString(),
    hostname,
    isInternalRoute: false,
  };
}
