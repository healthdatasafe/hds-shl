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

export function clientIp (req: IncomingMessage, trustAdapterHeaders: boolean): string {
  if (trustAdapterHeaders) {
    const xff = req.headers['x-forwarded-for'];
    const last = (Array.isArray(xff) ? xff.join(',') : xff ?? '').split(',').map((s) => s.trim()).filter((s) => s !== '').at(-1);
    if (last != null) return last;
  }
  return req.socket.remoteAddress ?? 'unknown';
}
