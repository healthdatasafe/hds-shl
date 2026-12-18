/**
 * Rate limits: fixed windows per key, in a bounded table (least recently used key dropped first).
 * The client address is the core's `X-Forwarded-For` only when `TRUST_ADAPTER_HEADERS=true` (the core replaces the
 * header on adapter routes; read from the right as the facade does), else the TCP peer.
 */
import type { IncomingMessage } from 'node:http';

export interface WindowLimiter {
  /** Counts one call for `key`: 0 when allowed, else the seconds until the window ends (Retry-After). */
  take: (key: string) => number;
  /** Keys tracked now (tests, bounds). */
  size: () => number;
}

export interface WindowLimitOptions {
  limit: number;
  windowMs: number;
  maxKeys?: number;
  now?: () => number;
}

export const DEFAULT_MAX_KEYS = 10_000;

export function createWindowLimiter (opts: WindowLimitOptions): WindowLimiter {
  const maxKeys = opts.maxKeys ?? DEFAULT_MAX_KEYS;
  const now = opts.now ?? Date.now;
  const table = new Map<string, { start: number, count: number }>();
  return {
    take: (key) => {
      const t = now();
      let w = table.get(key);
      table.delete(key);
      if (w == null || t - w.start >= opts.windowMs) w = { start: t, count: 0 };
      table.set(key, w);
      while (table.size > maxKeys) table.delete(table.keys().next().value!);
      if (w.count >= opts.limit) return Math.max(1, Math.ceil((w.start + opts.windowMs - t) / 1000));
      w.count++;
      return 0;
    },
    size: () => table.size
  };
}

/**
 * The rate-limit key of a client address: an IPv4 address as is (an IPv4-mapped IPv6 address too), an IPv6 address
 * by its /64 prefix (one subscriber usually holds a whole /64, so per-address keys would be free to multiply).
 * Anything unparsable is its own key.
 */
export function ipKey (address: string): string {
  const ip = address.trim().replace(/%.*$/, '');
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(ip);
  if (mapped != null) return mapped[1]!;
  if (!ip.includes(':')) return ip;
  const halves = ip.split('::');
  if (halves.length > 2) return ip;
  const groups = (s: string): string[] | null => {
    if (s === '') return [];
    const parts = s.split(':');
    const out: string[] = [];
    for (const [i, p] of parts.entries()) {
      if (i === parts.length - 1 && /^\d{1,3}(?:\.\d{1,3}){3}$/.test(p)) {
        const b = p.split('.').map(Number);
        if (b.some((n) => n > 255)) return null;
        out.push(((b[0]! << 8) | b[1]!).toString(16), ((b[2]! << 8) | b[3]!).toString(16));
      } else if (/^[0-9a-f]{1,4}$/i.test(p)) {
        out.push(parseInt(p, 16).toString(16));
      } else {
        return null;
      }
    }
    return out;
  };
  const head = groups(halves[0]!);
  const tail = halves.length === 2 ? groups(halves[1]!) : [];
  if (head == null || tail == null) return ip;
  const fill = 8 - head.length - tail.length;
  if ((halves.length === 2 && fill < 1) || (halves.length === 1 && fill !== 0)) return ip;
  const all = [...head, ...Array<string>(fill).fill('0'), ...tail];
  return `${all.slice(0, 4).join(':')}::/64`;
}

export function clientIp (req: IncomingMessage, trustAdapterHeaders: boolean): string {
  if (trustAdapterHeaders) {
    const xff = req.headers['x-forwarded-for'];
    const last = (Array.isArray(xff) ? xff.join(',') : xff ?? '').split(',').map((s) => s.trim()).filter((s) => s !== '').at(-1);
    if (last != null) return ipKey(last);
  }
  return ipKey(req.socket.remoteAddress ?? 'unknown');
}
