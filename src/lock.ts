/**
 * Two locks.
 *
 * `createKeyedLock`: the per-link lock. Calls for one key run one after the other, in arrival order;
 * a key is forgotten as soon as nothing waits on it, so the table holds only links with a call in flight.
 *
 * `acquireInstanceLock`: one hds-shl process per lock directory. The passcode lock above lives in memory, so a
 * second process would let two wrong guesses read the same counter. At start a lock file is created with O_EXCL; an
 * existing one is taken over only when it is stale:
 * - written on this host (same hostname, as inside one container): stale when its PID is ours or no longer alive;
 * - written on another host (another container on the same volume): stale when its heartbeat (the file's mtime,
 *   touched every `heartbeatMs`) is older than `staleMs`; a fresh one is waited for up to `waitMs`, then refused.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export interface KeyedLock {
  run: <T>(key: string, fn: () => Promise<T>) => Promise<T>;
  size: () => number;
}

export function createKeyedLock (): KeyedLock {
  const tails = new Map<string, Promise<void>>();
  return {
    run: async (key, fn) => {
      const prev = tails.get(key) ?? Promise.resolve();
      let release!: () => void;
      const mine = new Promise<void>((resolve) => { release = resolve; });
      const tail = prev.then(() => mine);
      tails.set(key, tail);
      await prev;
      try {
        return await fn();
      } finally {
        release();
        if (tails.get(key) === tail) tails.delete(key);
      }
    },
    size: () => tails.size
  };
}

export const LOCK_FILE = 'hds-shl.lock';

export class InstanceLockHeld extends Error {}

export interface InstanceLock {
  file: string;
  release: () => void;
}

export interface InstanceLockOptions {
  pid?: number;
  host?: string;
  /** How long to wait for a fresh lock of another host to go stale (default 45 s). */
  waitMs?: number;
  staleMs?: number;
  heartbeatMs?: number;
  isAlive?: (pid: number) => boolean;
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
}

export function pidAlive (pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === 'EPERM';
  }
}

interface Holder { pid: number, host: string }

function readHolder (file: string): Holder | null {
  try {
    const v = JSON.parse(fs.readFileSync(file, 'utf8')) as Partial<Holder>;
    return typeof v.pid === 'number' && typeof v.host === 'string' ? { pid: v.pid, host: v.host } : null;
  } catch {
    return null;
  }
}

export async function acquireInstanceLock (dir: string, opts: InstanceLockOptions = {}): Promise<InstanceLock> {
  const pid = opts.pid ?? process.pid;
  const host = opts.host ?? os.hostname();
  const waitMs = opts.waitMs ?? 45_000;
  const staleMs = opts.staleMs ?? 30_000;
  const heartbeatMs = opts.heartbeatMs ?? 10_000;
  const isAlive = opts.isAlive ?? pidAlive;
  const sleep = opts.sleep ?? (async (ms: number) => { await new Promise((resolve) => setTimeout(resolve, ms)); });
  const now = opts.now ?? Date.now;
  const file = path.join(dir, LOCK_FILE);
  const deadline = now() + waitMs;

  for (;;) {
    try {
      const fd = fs.openSync(file, 'wx', 0o600);
      fs.writeSync(fd, JSON.stringify({ pid, host, startedAt: new Date(now()).toISOString() }));
      fs.closeSync(fd);
      break;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'EEXIST') throw e;
    }
    const holder = readHolder(file);
    let stale: boolean;
    if (holder != null && holder.host === host) {
      if (holder.pid !== pid && isAlive(holder.pid)) throw new InstanceLockHeld(`another hds-shl process (pid ${holder.pid}) holds ${file}`);
      stale = true;
    } else {
      let mtime: number;
      try {
        mtime = fs.statSync(file).mtimeMs;
      } catch {
        continue; // removed meanwhile: try again
      }
      stale = now() - mtime >= staleMs;
      if (!stale) {
        if (now() >= deadline) throw new InstanceLockHeld(`another hds-shl instance${holder != null ? ` (host ${holder.host})` : ''} holds ${file}`);
        await sleep(1000);
        continue;
      }
    }
    try {
      fs.unlinkSync(file);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e;
    }
  }

  const beat = setInterval(() => {
    try {
      const t = new Date();
      fs.utimesSync(file, t, t);
    } catch { /* the next start decides */ }
  }, heartbeatMs);
  beat.unref();
  let released = false;
  return {
    file,
    release: () => {
      if (released) return;
      released = true;
      clearInterval(beat);
      const holder = readHolder(file);
      if (holder != null && holder.pid === pid && holder.host === host) {
        try { fs.unlinkSync(file); } catch { /* already gone */ }
      }
    }
  };
}
